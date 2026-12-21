//! Server side of automatic HTTPS: remembers which hostnames owners claimed,
//! writes them to the requests file and reads their state from the status
//! file.
//!
//! Claims arrive on the handshake path, which must not wait for a disk, so
//! [`HostRegistry::note_claimed`] only changes memory and one background
//! task, [`HostRegistry::run`], owns the requests file. Every write of that
//! file starts the root helper, so the writes are debounced and kept apart:
//! a client that reconnects in a loop cannot start the helper more than once
//! every few seconds.

use std::{
    collections::BTreeMap,
    io,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

use tokio::{
    sync::Notify,
    time::{MissedTickBehavior, interval, sleep},
};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use super::{
    AutoHttpsConfig, FILE_VERSION, RETENTION, RequestedHost, RequestsFile, StatusFile, eligible,
    read_state_file, unix_now, write_state_file,
};
use crate::{
    domain::normalize_host,
    protocol::{HostState, HostStatus, MAX_AUTO_HTTPS_HOSTS},
};

/// A claim of a hostname the requests file already lists rewrites the file
/// only once the claim time in the file is this far off. Far below
/// [`RETENTION`], so a name in use never expires, without a write for every
/// reconnect.
const CLAIM_REFRESH: Duration = Duration::from_secs(60 * 60);
/// How often the server notes the hostnames of its live sessions as claimed
/// again. A hostname is otherwise noted only when a session starts, so a
/// session that outlives [`RETENTION`] would lose its site while it is still
/// serving it.
pub(crate) const HELD_HOSTS_REFRESH: Duration = Duration::from_secs(6 * 60 * 60);
/// A hostname whose last claim is older than this is held by no session:
/// those of live sessions are noted every [`HELD_HOSTS_REFRESH`]. When the
/// registry is full, such a name makes room for a new one.
const UNHELD_AFTER: Duration = Duration::from_secs(2 * HELD_HOSTS_REFRESH.as_secs());
/// How long a copy of the status file is used before the file is read again.
/// Every handshake asks for the states.
const STATUS_MAX_AGE: Duration = Duration::from_secs(1);
/// Least time between two warnings of one kind that clients can cause.
const WARNING_INTERVAL: Duration = Duration::from_secs(60);

/// The waits of [`HostRegistry::run`]. Fixed outside tests.
#[derive(Debug, Clone, Copy)]
struct Timing {
    /// Claims that arrive within this time of the first one share a write.
    debounce: Duration,
    /// Least time between two writes that claims cause. It bounds how often
    /// clients can start the root helper.
    write_gap: Duration,
    /// Wait after a failed write.
    write_retry: Duration,
    /// How often expired hostnames are dropped when no claim causes a write.
    prune_every: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            debounce: Duration::from_millis(500),
            write_gap: Duration::from_secs(5),
            write_retry: Duration::from_secs(30),
            prune_every: Duration::from_secs(60 * 60),
        }
    }
}

/// One hostname the server wants served.
struct Tracked {
    /// Unix seconds of the most recent claim.
    last_claimed: u64,
    /// The claim time the requests file holds for this name; `None` while
    /// the name has not reached the file.
    written: Option<u64>,
}

#[derive(Default)]
struct Hosts {
    /// At most [`MAX_AUTO_HTTPS_HOSTS`] names.
    tracked: BTreeMap<String, Tracked>,
    /// The requests file is behind memory in a way that is worth a write.
    dirty: bool,
    /// When a claim was last logged as ignored because the registry is full.
    full_warned: Option<Instant>,
}

impl Hosts {
    /// Drops the hostname that was claimed longest ago, if no session holds
    /// it any more. A typo or an abandoned name therefore never keeps a new
    /// name out for the whole of [`RETENTION`].
    fn make_room(&mut self, now: u64) -> bool {
        let oldest = self
            .tracked
            .iter()
            .min_by_key(|(host, entry)| (entry.last_claimed, host.as_str()))
            .filter(|(_, entry)| now.saturating_sub(entry.last_claimed) > UNHELD_AFTER.as_secs())
            .map(|(host, _)| host.clone());
        let Some(host) = oldest else {
            return false;
        };
        info!(%host, "automatic HTTPS is full; dropping the hostname nobody has claimed for longest");
        self.tracked.remove(&host);
        self.dirty = true;
        true
    }
}

/// The status file's verdicts by hostname: state and detail.
type States = BTreeMap<String, (HostState, String)>;

#[derive(Default)]
struct StatusCache {
    /// When the status file was last read, or a read of it began.
    read_at: Option<Instant>,
    states: Arc<States>,
    /// When a failed read was last logged.
    read_warned: Option<Instant>,
}

/// The hostnames this server wants `auto-https-sync` to serve.
pub struct HostRegistry {
    config: AutoHttpsConfig,
    timing: Timing,
    hosts: Mutex<Hosts>,
    status: Mutex<StatusCache>,
    /// Wakes [`HostRegistry::run`] after `hosts.dirty` was set.
    wake: Notify,
}

// Neither lock guards an `.await` or file access, and every critical section
// leaves the state consistent, so a poisoned lock is recovered rather than
// turned into a panic on the handshake path.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether a warning that clients can cause may be logged at `now`: one per
/// [`WARNING_INTERVAL`], so it cannot flood the log.
fn may_warn(last: &mut Option<Instant>, now: Instant) -> bool {
    if last.is_some_and(|at| now.saturating_duration_since(at) < WARNING_INTERVAL) {
        return false;
    }
    *last = Some(now);
    true
}

/// Reads the requests file an earlier run left behind. Whatever is wrong with
/// it, the server starts: the file only repeats what owners claimed, and they
/// claim again when they reconnect.
fn load_requests(config: &AutoHttpsConfig, now: u64) -> BTreeMap<String, Tracked> {
    let path = config.requests_path.display();
    let bytes = match read_state_file(&config.requests_path) {
        Ok(Some(bytes)) => bytes,
        // Expected on a first start, so this is not a warning.
        Ok(None) => {
            info!(%path, "no automatic HTTPS requests file yet; starting without hostnames");
            return BTreeMap::new();
        }
        Err(error) => {
            warn!(
                %path,
                %error,
                "cannot read the automatic HTTPS requests file; starting without hostnames"
            );
            return BTreeMap::new();
        }
    };
    // Parsed once more without the filter, only to say what the filter did.
    let listed = match serde_json::from_slice::<RequestsFile>(&bytes) {
        Ok(file) if file.version == FILE_VERSION => file.hosts.len(),
        Ok(file) => {
            warn!(
                %path,
                version = file.version,
                "the automatic HTTPS requests file has an unknown version; starting without hostnames"
            );
            return BTreeMap::new();
        }
        Err(error) => {
            warn!(
                %path,
                %error,
                "the automatic HTTPS requests file is malformed; starting without hostnames"
            );
            return BTreeMap::new();
        }
    };
    let kept = RequestsFile::parse_filtered(&bytes, &config.domains, now, MAX_AUTO_HTTPS_HOSTS)
        .map(|file| file.hosts)
        .unwrap_or_default();
    // Ignored entries are usually names that expired while the server was
    // down, or names under a domain that is no longer approved.
    info!(
        %path,
        hosts = kept.len(),
        ignored = listed.saturating_sub(kept.len()),
        "loaded the automatic HTTPS hostnames"
    );
    kept.into_iter()
        .map(|entry| {
            let tracked = Tracked {
                last_claimed: entry.last_claimed,
                written: Some(entry.last_claimed),
            };
            (entry.host, tracked)
        })
        .collect()
}

/// The status file as a lookup table. `Ok` with no states when the helper
/// has not written one yet; an error when the file is there but is not a
/// status file, so that the caller keeps what it knew.
fn read_states(config: &AutoHttpsConfig) -> io::Result<States> {
    let Some(bytes) = read_state_file(&config.status_path)? else {
        return Ok(States::new());
    };
    let statuses = StatusFile::parse_statuses(&bytes)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "it is not a status file"))?;
    Ok(statuses
        .into_iter()
        .map(|status| (status.host, (status.state, status.detail)))
        .collect())
}

impl HostRegistry {
    /// Loads the requests file left by an earlier run, if any. Never fails:
    /// a missing, unreadable or malformed file means no hostnames yet.
    pub fn load(config: AutoHttpsConfig) -> Arc<Self> {
        Self::load_with(config, Timing::default())
    }

    fn load_with(config: AutoHttpsConfig, timing: Timing) -> Arc<Self> {
        let tracked = load_requests(&config, unix_now());
        // The states are read here once so that the owners reconnecting after
        // a restart are not all taken for owners of a name that needs another
        // look by the helper; see `note_claimed`.
        let now = Instant::now();
        let mut status = StatusCache {
            read_at: Some(now),
            ..StatusCache::default()
        };
        match read_states(&config) {
            Ok(states) => status.states = Arc::new(states),
            Err(error) => {
                status.read_warned = Some(now);
                warn!(
                    path = %config.status_path.display(),
                    %error,
                    "cannot read the automatic HTTPS status file"
                );
            }
        }
        Arc::new(Self {
            config,
            timing,
            hosts: Mutex::new(Hosts {
                tracked,
                ..Hosts::default()
            }),
            status: Mutex::new(status),
            wake: Notify::new(),
        })
    }

    /// Approved domains, as advertised to clients.
    pub fn domains(&self) -> &[String] {
        &self.config.domains
    }

    /// Records `http:` hostnames an owner just claimed. Names outside the
    /// approved domains are ignored. Never blocks: the requests file is
    /// written by [`HostRegistry::run`].
    pub fn note_claimed(&self, hosts: &[String]) {
        self.note_claimed_at(hosts, unix_now(), Instant::now());
    }

    fn note_claimed_at(&self, hosts: &[String], now: u64, instant: Instant) {
        // The copy at hand, however old it is: reading the status file here
        // would put a disk on the handshake path.
        let states = lock(&self.status).states.clone();
        let mut wake = false;
        {
            let mut guard = lock(&self.hosts);
            let registry = &mut *guard;
            for host in hosts {
                // The same test the requests file is read with, so the
                // registry never tracks a name its own next start would drop.
                let valid = normalize_host(host).is_ok_and(|normalized| normalized == *host)
                    && eligible(host, &self.config.domains);
                if !valid {
                    continue;
                }
                if let Some(entry) = registry.tracked.get_mut(host) {
                    entry.last_claimed = now;
                    let outdated = entry
                        .written
                        .is_none_or(|written| now.abs_diff(written) > CLAIM_REFRESH.as_secs());
                    // A name that is not served yet is written again, so that
                    // reconnecting makes the helper look at it again now.
                    let ready = states
                        .get(host)
                        .is_some_and(|(state, _)| *state == HostState::Ready);
                    if outdated || !ready {
                        registry.dirty = true;
                        wake = true;
                    }
                } else if registry.tracked.len() >= MAX_AUTO_HTTPS_HOSTS && !registry.make_room(now)
                {
                    if may_warn(&mut registry.full_warned, instant) {
                        warn!(
                            %host,
                            limit = MAX_AUTO_HTTPS_HOSTS,
                            "automatic HTTPS already tracks as many hostnames as it may, all of them in use; ignoring this one"
                        );
                    }
                } else {
                    info!(%host, "hostname claimed; requesting automatic HTTPS for it");
                    registry.tracked.insert(
                        host.clone(),
                        Tracked {
                            last_claimed: now,
                            written: None,
                        },
                    );
                    registry.dirty = true;
                    wake = true;
                }
            }
        }
        if wake {
            self.wake.notify_one();
        }
    }

    /// The state of every tracked hostname, for the server info block: what
    /// the status file says, or `Pending` for a name the helper has not
    /// reported on. Sorted by hostname.
    ///
    /// Reads the status file itself, at most once per [`STATUS_MAX_AGE`]: it
    /// is a small local file, and a handshake should report what the helper
    /// wrote a moment ago.
    pub fn statuses(&self) -> Vec<HostStatus> {
        self.statuses_at(Instant::now())
    }

    fn statuses_at(&self, now: Instant) -> Vec<HostStatus> {
        let states = self.states_at(now);
        lock(&self.hosts)
            .tracked
            .keys()
            .take(MAX_AUTO_HTTPS_HOSTS)
            .map(|host| {
                let (state, detail) = states
                    .get(host)
                    .cloned()
                    .unwrap_or((HostState::Pending, String::new()));
                HostStatus {
                    host: host.clone(),
                    state,
                    detail,
                }
            })
            .collect()
    }

    /// The status file's content, read again once the copy in memory is
    /// [`STATUS_MAX_AGE`] old. A failed read keeps the copy: the helper
    /// replaces the file while the server runs, and a read that runs into
    /// that must not turn every hostname back to `Pending`.
    fn states_at(&self, now: Instant) -> Arc<States> {
        {
            let mut cache = lock(&self.status);
            let fresh = cache
                .read_at
                .is_some_and(|at| now.saturating_duration_since(at) < STATUS_MAX_AGE);
            if fresh {
                return cache.states.clone();
            }
            // Taken before the lock is released, so handshakes that arrive
            // during the read use the copy at hand instead of reading too.
            cache.read_at = Some(now);
        }
        // The helper may replace the file in the middle of a read, which the
        // careful reader reports as an error; a second look then succeeds.
        let read = read_states(&self.config).or_else(|_| read_states(&self.config));
        let mut cache = lock(&self.status);
        match read {
            // Unless a later read began meanwhile, whose result is newer.
            Ok(states) if cache.read_at == Some(now) => cache.states = Arc::new(states),
            Ok(_) => {}
            Err(error) => {
                if may_warn(&mut cache.read_warned, now) {
                    warn!(
                        path = %self.config.status_path.display(),
                        %error,
                        "cannot read the automatic HTTPS status file; reporting the last known states"
                    );
                }
            }
        }
        cache.states.clone()
    }

    /// Persists changes until `cancel` fires, then once more so that claims
    /// of the last moments are not lost.
    pub async fn run(self: Arc<Self>, cancel: CancellationToken) {
        let timing = self.timing;
        let mut prune = interval(timing.prune_every);
        prune.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut last_write: Option<Instant> = None;
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = prune.tick() => {}
                _ = self.wake.notified() => {
                    let gap = last_write.map_or(Duration::ZERO, |at| {
                        timing.write_gap.saturating_sub(at.elapsed())
                    });
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = sleep(timing.debounce.max(gap)) => {}
                    }
                }
            }
            loop {
                match self.flush().await {
                    Ok(wrote) => {
                        if wrote {
                            last_write = Some(Instant::now());
                        }
                        break;
                    }
                    Err(error) => {
                        self.warn_unwritten(&error);
                        // Claims that arrive meanwhile wait for this retry,
                        // so a broken disk costs one attempt and one log line
                        // per interval however many clients connect.
                        tokio::select! {
                            _ = cancel.cancelled() => return,
                            _ = sleep(timing.write_retry) => {}
                        }
                    }
                }
            }
        }
        if let Err(error) = self.flush().await {
            self.warn_unwritten(&error);
        }
    }

    fn warn_unwritten(&self, error: &io::Error) {
        warn!(
            path = %self.config.requests_path.display(),
            %error,
            "cannot write the automatic HTTPS requests file"
        );
    }

    /// Drops expired hostnames and writes the requests file if it is behind
    /// memory. `Ok(true)` when it wrote.
    async fn flush(&self) -> io::Result<bool> {
        let Some(file) = self.take_changes(unix_now()) else {
            return Ok(false);
        };
        let path = self.config.requests_path.clone();
        let bytes = file.to_bytes();
        let written = tokio::task::spawn_blocking(move || write_state_file(&path, &bytes))
            .await
            .unwrap_or_else(|stopped| Err(io::Error::other(stopped)));
        let mut hosts = lock(&self.hosts);
        match written {
            Ok(()) => {
                for entry in file.hosts {
                    if let Some(tracked) = hosts.tracked.get_mut(&entry.host) {
                        tracked.written = Some(entry.last_claimed);
                    }
                }
                Ok(true)
            }
            Err(error) => {
                hosts.dirty = true;
                Err(error)
            }
        }
    }

    /// The requests file to write at `now`, if memory has changes the file
    /// does not show. Hostnames nobody claimed for [`RETENTION`] are dropped
    /// first, which is such a change.
    fn take_changes(&self, now: u64) -> Option<RequestsFile> {
        let mut hosts = lock(&self.hosts);
        let before = hosts.tracked.len();
        hosts
            .tracked
            .retain(|_, entry| now.saturating_sub(entry.last_claimed) <= RETENTION.as_secs());
        if hosts.tracked.len() < before {
            info!(
                expired = before - hosts.tracked.len(),
                "dropped hostnames nobody claimed for a long time from automatic HTTPS"
            );
            hosts.dirty = true;
        }
        if !std::mem::take(&mut hosts.dirty) {
            return None;
        }
        Some(RequestsFile::new(
            hosts
                .tracked
                .iter()
                .map(|(host, entry)| RequestedHost {
                    host: host.clone(),
                    last_claimed: entry.last_claimed,
                })
                .collect(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::{Path, PathBuf},
    };

    use super::*;

    const HOUR: u64 = 60 * 60;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "careless-tunnel-registry-{name}-{}-{:016x}",
                std::process::id(),
                rand::random::<u64>()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn config(&self) -> AutoHttpsConfig {
            AutoHttpsConfig {
                domains: vec!["friend.example".into(), "example.org".into()],
                addresses: Vec::new(),
                requests_path: self.0.join("requests.json"),
                status_path: self.0.join("status.json"),
            }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn fast() -> Timing {
        Timing {
            debounce: Duration::from_millis(20),
            write_gap: Duration::ZERO,
            write_retry: Duration::from_millis(50),
            prune_every: Duration::from_secs(HOUR),
        }
    }

    fn names(hosts: &[&str]) -> Vec<String> {
        hosts.iter().map(|host| (*host).to_owned()).collect()
    }

    fn requested(host: &str, last_claimed: u64) -> RequestedHost {
        RequestedHost {
            host: host.into(),
            last_claimed,
        }
    }

    fn status(host: &str, state: HostState, detail: &str) -> HostStatus {
        HostStatus {
            host: host.into(),
            state,
            detail: detail.into(),
        }
    }

    fn write_requests(config: &AutoHttpsConfig, hosts: Vec<RequestedHost>) {
        write_state_file(&config.requests_path, &RequestsFile::new(hosts).to_bytes()).unwrap();
    }

    fn write_statuses(config: &AutoHttpsConfig, statuses: &[HostStatus]) {
        write_state_file(
            &config.status_path,
            &StatusFile::from_statuses(statuses).to_bytes(),
        )
        .unwrap();
    }

    /// The requests file exactly as written, without the reader's filter.
    fn requests_on_disk(path: &Path) -> Option<RequestsFile> {
        let bytes = fs::read(path).ok()?;
        Some(serde_json::from_slice(&bytes).unwrap())
    }

    async fn eventually(what: &str, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !done() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            sleep(Duration::from_millis(10)).await;
        }
    }

    impl HostRegistry {
        fn tracked(&self) -> Vec<(String, u64)> {
            lock(&self.hosts)
                .tracked
                .iter()
                .map(|(host, entry)| (host.clone(), entry.last_claimed))
                .collect()
        }

        fn tracked_names(&self) -> Vec<String> {
            self.tracked().into_iter().map(|(host, _)| host).collect()
        }

        fn dirty(&self) -> bool {
            lock(&self.hosts).dirty
        }

        /// Claims at a chosen wall-clock time.
        fn claim_at(&self, hosts: &[&str], now: u64) {
            self.note_claimed_at(&names(hosts), now, Instant::now());
        }
    }

    #[test]
    fn load_keeps_fresh_approved_names_up_to_the_limit() {
        let temp = TempDir::new("load");
        let config = temp.config();
        let now = unix_now();
        let mut hosts = vec![
            requested("dnd.friend.example", now - 10),
            requested("old.friend.example", now - RETENTION.as_secs() - 60),
            requested("other.example.net", now - 10),
            requested("Shout.friend.example", now - 10),
        ];
        // More than the limit: the most recently claimed names stay.
        hosts.extend((0..MAX_AUTO_HTTPS_HOSTS + 4).map(|index| {
            requested(
                &format!("n{index:02}.example.org"),
                now - 100 - index as u64,
            )
        }));
        write_requests(&config, hosts);

        let registry = HostRegistry::load(config.clone());
        assert_eq!(registry.domains(), &config.domains[..]);
        let tracked = registry.tracked_names();
        assert_eq!(tracked.len(), MAX_AUTO_HTTPS_HOSTS);
        assert!(tracked.contains(&"dnd.friend.example".to_owned()));
        for dropped in [
            "old.friend.example",
            "other.example.net",
            "Shout.friend.example",
            "n31.example.org",
            "n35.example.org",
        ] {
            assert!(!tracked.contains(&dropped.to_owned()), "{dropped}");
        }
        assert!(tracked.contains(&"n30.example.org".to_owned()));
        // Loading alone changes nothing on disk.
        assert!(!registry.dirty());

        let statuses = registry.statuses();
        assert_eq!(statuses.len(), MAX_AUTO_HTTPS_HOSTS);
        assert!(statuses.windows(2).all(|pair| pair[0].host < pair[1].host));
        assert!(
            statuses
                .iter()
                .all(|status| status.state == HostState::Pending && status.detail.is_empty())
        );
    }

    #[test]
    fn load_starts_empty_when_the_file_is_missing_or_unusable() {
        let temp = TempDir::new("load-bad");
        let config = temp.config();
        assert!(HostRegistry::load(config.clone()).tracked().is_empty());

        for garbage in [
            &b"not json"[..],
            br#"{"version":2,"hosts":[{"host":"dnd.friend.example","last_claimed":1}]}"#,
            b"",
        ] {
            fs::write(&config.requests_path, garbage).unwrap();
            let registry = HostRegistry::load(config.clone());
            assert!(registry.tracked().is_empty());
            assert!(registry.statuses().is_empty());
        }

        // Not a regular file: reading it fails, starting does not.
        fs::remove_file(&config.requests_path).unwrap();
        fs::create_dir(&config.requests_path).unwrap();
        fs::create_dir(&config.status_path).unwrap();
        let registry = HostRegistry::load(config);
        assert!(registry.tracked().is_empty());
        assert!(registry.statuses().is_empty());
    }

    #[test]
    fn only_valid_names_under_an_approved_domain_are_tracked() {
        let temp = TempDir::new("eligible");
        let registry = HostRegistry::load(temp.config());
        registry.note_claimed(&names(&[
            "other.example.net",
            "friend.example.evil.test",
            "notfriend.example",
            "DND.friend.example",
            "dnd.friend.example.",
            "bad_name.friend.example",
            "",
        ]));
        assert!(registry.tracked().is_empty());
        assert!(!registry.dirty(), "an ignored claim must not cause a write");

        registry.note_claimed(&names(&[
            "maps.friend.example",
            "other.example.net",
            "example.org",
            "maps.friend.example",
        ]));
        assert_eq!(
            registry.tracked_names(),
            names(&["example.org", "maps.friend.example"])
        );
        assert!(registry.dirty());
    }

    #[tokio::test]
    async fn a_repeated_claim_is_written_only_when_it_matters() {
        let temp = TempDir::new("repeat");
        let config = temp.config();
        let now = unix_now();
        write_statuses(
            &config,
            &[
                status("dnd.friend.example", HostState::Ready, ""),
                status("maps.friend.example", HostState::Dns, "203.0.113.9"),
            ],
        );
        let registry = HostRegistry::load(config.clone());

        // A new name is always written.
        registry.claim_at(&["dnd.friend.example", "maps.friend.example"], now);
        assert!(registry.flush().await.unwrap());
        assert!(!registry.flush().await.unwrap(), "nothing changed since");

        // Served and written a moment ago: memory moves, the file stays.
        registry.claim_at(&["dnd.friend.example"], now + 60);
        registry.claim_at(&["dnd.friend.example"], now + HOUR);
        assert!(!registry.dirty());
        assert_eq!(
            registry.tracked(),
            vec![
                ("dnd.friend.example".to_owned(), now + HOUR),
                ("maps.friend.example".to_owned(), now),
            ]
        );
        assert!(!registry.flush().await.unwrap());
        // Many small steps still add up to a write, because the step is
        // measured against the file and not against the previous claim.
        registry.claim_at(&["dnd.friend.example"], now + HOUR + 1);
        assert!(registry.dirty());
        assert!(registry.flush().await.unwrap());
        assert_eq!(
            requests_on_disk(&config.requests_path).unwrap().hosts,
            vec![
                requested("dnd.friend.example", now + HOUR + 1),
                requested("maps.friend.example", now),
            ]
        );
        registry.claim_at(&["dnd.friend.example"], now + HOUR + 2);
        assert!(!registry.dirty());

        // Not served yet: every claim asks the helper to look again, however
        // recently the name was written.
        registry.claim_at(&["maps.friend.example"], now + HOUR + 3);
        assert!(registry.flush().await.unwrap());
        registry.claim_at(&["maps.friend.example"], now + HOUR + 4);
        assert!(registry.dirty());
        assert!(registry.flush().await.unwrap());
        // So does a name the helper has not reported on at all.
        registry.claim_at(&["example.org"], now + HOUR + 5);
        assert!(registry.flush().await.unwrap());
        registry.claim_at(&["example.org"], now + HOUR + 6);
        assert!(registry.dirty());
    }

    #[test]
    fn a_full_registry_ignores_new_names_but_keeps_refreshing_known_ones() {
        let temp = TempDir::new("full");
        let registry = HostRegistry::load(temp.config());
        let now = unix_now();
        let all: Vec<String> = (0..MAX_AUTO_HTTPS_HOSTS + 3)
            .map(|index| format!("n{index:02}.friend.example"))
            .collect();
        registry.note_claimed_at(&all, now, Instant::now());
        assert_eq!(registry.tracked_names(), all[..MAX_AUTO_HTTPS_HOSTS]);
        assert_eq!(registry.statuses().len(), MAX_AUTO_HTTPS_HOSTS);

        registry.claim_at(&["late.friend.example", "n00.friend.example"], now + 5);
        let tracked = registry.tracked();
        assert_eq!(tracked.len(), MAX_AUTO_HTTPS_HOSTS);
        assert_eq!(tracked[0], ("n00.friend.example".to_owned(), now + 5));
        assert!(
            tracked
                .iter()
                .all(|(host, _)| host != "late.friend.example")
        );

        // Half a day later nobody has claimed the other names again, so no
        // session holds them: the one claimed longest ago makes room.
        let later = now + UNHELD_AFTER.as_secs() + 60;
        registry.claim_at(&["late.friend.example"], later);
        let tracked = registry.tracked_names();
        assert_eq!(tracked.len(), MAX_AUTO_HTTPS_HOSTS);
        assert!(tracked.contains(&"late.friend.example".to_owned()));
        assert!(!tracked.contains(&"n01.friend.example".to_owned()));
        assert!(tracked.contains(&"n00.friend.example".to_owned()));
        assert!(registry.dirty());
        // Names claimed since then are in use and stay.
        let all_recent: Vec<&str> = tracked.iter().map(String::as_str).collect();
        registry.claim_at(&all_recent, later + 1);
        registry.claim_at(&["latest.friend.example"], later + 2);
        assert!(
            !registry
                .tracked_names()
                .contains(&"latest.friend.example".to_owned())
        );
    }

    #[tokio::test]
    async fn the_writer_persists_claims_and_drops_expired_names() {
        let temp = TempDir::new("writer");
        let config = temp.config();
        let now = unix_now();
        write_requests(
            &config,
            vec![
                requested("aging.friend.example", now - RETENTION.as_secs() + 60),
                requested("kept.friend.example", now - 30),
            ],
        );
        let registry = HostRegistry::load_with(config.clone(), fast());
        assert_eq!(
            registry.tracked_names(),
            names(&["aging.friend.example", "kept.friend.example"])
        );
        // The name was fresh enough to load and expires before the write.
        lock(&registry.hosts)
            .tracked
            .get_mut("aging.friend.example")
            .unwrap()
            .last_claimed = now - RETENTION.as_secs() - 5;

        let cancel = CancellationToken::new();
        let writer = tokio::spawn(registry.clone().run(cancel.clone()));
        let on_disk = || requests_on_disk(&config.requests_path).unwrap();
        // The first pass prunes without any claim.
        eventually("the expired name to leave the file", || {
            on_disk().hosts.len() == 1
        })
        .await;
        assert_eq!(
            on_disk().hosts,
            vec![requested("kept.friend.example", now - 30)]
        );

        registry.note_claimed(&names(&["dnd.friend.example", "other.example.net"]));
        eventually("the claim to reach the file", || on_disk().hosts.len() == 2).await;
        let file = on_disk();
        assert_eq!(file.version, FILE_VERSION);
        assert_eq!(file.hosts[0].host, "dnd.friend.example");
        assert!((now..=unix_now()).contains(&file.hosts[0].last_claimed));
        assert_eq!(file.hosts[1], requested("kept.friend.example", now - 30));
        // What the helper will read is exactly what the server tracks.
        assert_eq!(
            RequestsFile::parse_filtered(
                &fs::read(&config.requests_path).unwrap(),
                &config.domains,
                unix_now(),
                MAX_AUTO_HTTPS_HOSTS
            ),
            Some(file)
        );
        // Nothing but the file itself is left in the directory.
        assert_eq!(fs::read_dir(&temp.0).unwrap().count(), 1);

        // A claim right before shutdown is still written.
        registry.note_claimed(&names(&["example.org"]));
        cancel.cancel();
        writer.await.unwrap();
        assert_eq!(
            on_disk()
                .hosts
                .iter()
                .map(|entry| entry.host.as_str())
                .collect::<Vec<_>>(),
            ["dnd.friend.example", "example.org", "kept.friend.example"]
        );
        assert!(!registry.dirty());
    }

    #[tokio::test]
    async fn a_failed_write_is_retried() {
        let temp = TempDir::new("retry");
        let mut config = temp.config();
        let directory = temp.0.join("not-there-yet");
        config.requests_path = directory.join("requests.json");
        let registry = HostRegistry::load_with(config.clone(), fast());

        registry.note_claimed(&names(&["dnd.friend.example"]));
        assert!(registry.flush().await.is_err());
        assert!(registry.dirty(), "a failed write must stay pending");

        let cancel = CancellationToken::new();
        let writer = tokio::spawn(registry.clone().run(cancel.clone()));
        sleep(Duration::from_millis(120)).await;
        assert!(!config.requests_path.exists());
        fs::create_dir(&directory).unwrap();
        eventually("the retry to write the file", || {
            requests_on_disk(&config.requests_path).is_some()
        })
        .await;
        assert_eq!(
            requests_on_disk(&config.requests_path).unwrap().hosts[0].host,
            "dnd.friend.example"
        );
        cancel.cancel();
        writer.await.unwrap();
    }

    #[test]
    fn statuses_merge_the_status_file_and_follow_its_changes() {
        let temp = TempDir::new("status");
        let config = temp.config();
        let registry = HostRegistry::load(config.clone());
        registry.note_claimed(&names(&[
            "maps.friend.example",
            "dnd.friend.example",
            "new.friend.example",
        ]));
        let pending = |host: &str| status(host, HostState::Pending, "");
        let start = Instant::now() + STATUS_MAX_AGE;
        // No status file yet: the helper has not run.
        assert_eq!(
            registry.statuses_at(start),
            vec![
                pending("dnd.friend.example"),
                pending("maps.friend.example"),
                pending("new.friend.example"),
            ]
        );

        write_statuses(
            &config,
            &[
                status("dnd.friend.example", HostState::Ready, ""),
                status("maps.friend.example", HostState::Dns, "203.0.113.9"),
                // Not tracked by this server: never reported.
                status("gone.friend.example", HostState::Ready, ""),
            ],
        );
        // The copy in memory is used for a moment, then the file is read.
        assert_eq!(
            registry.statuses_at(start + STATUS_MAX_AGE / 2)[0],
            pending("dnd.friend.example")
        );
        let read = start + STATUS_MAX_AGE;
        let merged = vec![
            status("dnd.friend.example", HostState::Ready, ""),
            status("maps.friend.example", HostState::Dns, "203.0.113.9"),
            pending("new.friend.example"),
        ];
        assert_eq!(registry.statuses_at(read), merged);

        write_statuses(
            &config,
            &[status("dnd.friend.example", HostState::Failed, "certbot")],
        );
        assert_eq!(registry.statuses_at(read + STATUS_MAX_AGE / 2), merged);
        let read = read + STATUS_MAX_AGE;
        assert_eq!(
            registry.statuses_at(read),
            vec![
                status("dnd.friend.example", HostState::Failed, "certbot"),
                pending("maps.friend.example"),
                pending("new.friend.example"),
            ]
        );

        // A file that cannot be read keeps the last known states.
        fs::remove_file(&config.status_path).unwrap();
        fs::create_dir(&config.status_path).unwrap();
        let read = read + STATUS_MAX_AGE;
        assert_eq!(
            registry.statuses_at(read)[0],
            status("dnd.friend.example", HostState::Failed, "certbot")
        );
        // So does one that is not a status file: half written by something
        // else, or from a version this server does not know.
        fs::remove_dir(&config.status_path).unwrap();
        for garbage in [
            &b"{\"version\":1,\"hosts\":{\"dnd"[..],
            br#"{"version":2,"hosts":{}}"#,
        ] {
            fs::write(&config.status_path, garbage).unwrap();
            let read = read + STATUS_MAX_AGE;
            assert_eq!(
                registry.statuses_at(read)[0],
                status("dnd.friend.example", HostState::Failed, "certbot")
            );
        }
        // A missing file means the helper reports nothing.
        fs::remove_file(&config.status_path).unwrap();
        assert_eq!(
            registry.statuses_at(read + 2 * STATUS_MAX_AGE)[0],
            pending("dnd.friend.example")
        );
    }
}
