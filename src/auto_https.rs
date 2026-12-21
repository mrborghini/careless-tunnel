//! Automatic HTTPS for hostnames that owners claim.
//!
//! A server started with `--auto-https-domain` routes `http:` hostnames on a
//! loopback listener behind Nginx. It cannot request certificates or change
//! Nginx itself, because it runs unprivileged, so the work is split in two:
//!
//! - the server ([`registry`]) writes the hostnames owners claimed to a
//!   *requests file* and reads each hostname's state from a *status file*;
//! - `careless-tunnel auto-https-sync` ([`sync`]), started as root by systemd
//!   when the requests file changes, checks every name, obtains certificates
//!   with Certbot, writes the Nginx sites and records the outcome in the
//!   status file.
//!
//! The requests file is written by the network-facing server, so the helper
//! treats it as untrusted: it validates every name again and keeps its own
//! list of approved domains. The status file lives in a directory only root
//! can write, so the server can never redirect a root write.

pub mod registry;
pub mod sync;

use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read, Write},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};

use crate::{
    domain::normalize_host,
    protocol::{HostState, HostStatus, MAX_HOST_DETAIL},
};

/// A hostname nobody claimed for this long loses its site and certificate.
pub const RETENTION: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// Largest requests or status file either side reads.
pub const MAX_STATE_FILE_BYTES: u64 = 64 * 1024;
/// `version` of both file formats.
pub const FILE_VERSION: u32 = 1;
/// The [`HostState::Failed`] detail of a hostname that waits because the
/// server obtained as many certificates as it may in one week. The dashboard
/// knows it, to say that this is a matter of days and not of minutes.
pub const BUDGET_EXHAUSTED: &str = "too many certificate requests this week";

/// Automatic HTTPS settings of `serve`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoHttpsConfig {
    /// Approved domains, normalized (`--auto-https-domain`).
    pub domains: Vec<String>,
    /// Public addresses advertised to clients (`--auto-https-address`).
    pub addresses: Vec<IpAddr>,
    /// Requests file the server writes (`--auto-https-requests`).
    pub requests_path: PathBuf,
    /// Status file the helper writes (`--auto-https-status`).
    pub status_path: PathBuf,
}

/// Settings of `auto-https-sync`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncConfig {
    pub requests_path: PathBuf,
    pub status_path: PathBuf,
    /// Approved domains, normalized. The helper's own copy: it does not take
    /// the server's word for what is approved.
    pub domains: Vec<String>,
    /// Public addresses of this server; a hostname must resolve to these only.
    pub addresses: Vec<IpAddr>,
    /// The server's loopback `--http-bind`, which every site forwards to.
    pub upstream: SocketAddr,
    /// Nginx file the helper owns.
    pub nginx_conf: PathBuf,
    /// `client_max_body_size` value for every site, already validated.
    pub body_limit: Option<String>,
    /// Certbot's configuration directory (`/etc/letsencrypt`).
    pub letsencrypt_dir: PathBuf,
    /// Test hook: fixed answers for the DNS check, by hostname.
    pub resolve_overrides: Vec<(String, Vec<IpAddr>)>,
    /// How long a run pauses after each pass (`--min-interval`).
    pub min_interval: Duration,
    /// After this long a run starts no further certificate request, deletes
    /// no further certificate and begins no further pass (`--run-budget`).
    pub run_budget: Duration,
}

/// Whether `host` is one of the approved `domains` or below one of them.
/// Both sides must be normalized hostnames.
pub fn eligible(host: &str, domains: &[String]) -> bool {
    domains.iter().any(|domain| {
        host == domain
            || host
                .strip_suffix(domain.as_str())
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

/// Seconds since the Unix epoch, as stored in the requests file.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default()
}

/// The requests file: every hostname the server wants served, with the last
/// time an owner claimed it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestsFile {
    pub version: u32,
    pub hosts: Vec<RequestedHost>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestedHost {
    pub host: String,
    /// Unix seconds of the most recent claim.
    pub last_claimed: u64,
}

impl RequestsFile {
    pub fn new(hosts: Vec<RequestedHost>) -> Self {
        Self {
            version: FILE_VERSION,
            hosts,
        }
    }

    /// Parses a requests file and keeps only entries a careful reader accepts:
    /// a normalized hostname under an approved domain, claimed within
    /// [`RETENTION`] of `now`, each name once, at most `limit` of them (the
    /// most recently claimed win). Such entries are dropped without an error,
    /// because the writer is not trusted. A claim time in the future counts
    /// as `now`, so a wrong clock cannot keep a name for ever.
    ///
    /// `None` when the bytes are not a requests file of this version at all,
    /// which is not the same as a file that asks for nothing.
    pub fn parse_filtered(
        bytes: &[u8],
        domains: &[String],
        now: u64,
        limit: usize,
    ) -> Option<Self> {
        let file = serde_json::from_slice::<Self>(bytes).ok()?;
        if file.version != FILE_VERSION {
            return None;
        }
        let mut hosts: Vec<RequestedHost> = Vec::new();
        for mut entry in file.hosts {
            entry.last_claimed = entry.last_claimed.min(now);
            let valid = normalize_host(&entry.host).is_ok_and(|host| host == entry.host)
                && eligible(&entry.host, domains)
                && now.saturating_sub(entry.last_claimed) <= RETENTION.as_secs();
            if !valid {
                continue;
            }
            match hosts.iter_mut().find(|known| known.host == entry.host) {
                Some(known) => known.last_claimed = known.last_claimed.max(entry.last_claimed),
                None => hosts.push(entry),
            }
        }
        hosts.sort_by(|a, b| {
            b.last_claimed
                .cmp(&a.last_claimed)
                .then_with(|| a.host.cmp(&b.host))
        });
        hosts.truncate(limit);
        hosts.sort_by(|a, b| a.host.cmp(&b.host));
        Some(Self::new(hosts))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = serde_json::to_vec_pretty(self).unwrap_or_default();
        bytes.push(b'\n');
        bytes
    }
}

/// The status file: the helper's verdict per hostname.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusFile {
    pub version: u32,
    pub hosts: BTreeMap<String, StatusEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusEntry {
    /// [`HostState::as_str`].
    pub state: String,
    #[serde(default)]
    pub detail: String,
}

impl StatusFile {
    pub fn from_statuses(statuses: &[HostStatus]) -> Self {
        Self {
            version: FILE_VERSION,
            hosts: statuses
                .iter()
                .map(|status| {
                    (
                        status.host.clone(),
                        StatusEntry {
                            state: status.state.as_str().to_owned(),
                            detail: bounded_detail(&status.detail),
                        },
                    )
                })
                .collect(),
        }
    }

    /// Parses a status file into states the wire format accepts. Unknown
    /// states and hostnames that are not normalized are skipped; details are
    /// cut to [`MAX_HOST_DETAIL`] bytes.
    ///
    /// `None` when the bytes are not a status file of this version at all,
    /// which is not the same as a file without verdicts.
    pub fn parse_statuses(bytes: &[u8]) -> Option<Vec<HostStatus>> {
        let file = serde_json::from_slice::<Self>(bytes).ok()?;
        if file.version != FILE_VERSION {
            return None;
        }
        let statuses = file
            .hosts
            .into_iter()
            .filter_map(|(host, entry)| {
                let state = HostState::from_name(&entry.state)?;
                normalize_host(&host)
                    .is_ok_and(|normalized| normalized == host)
                    .then(|| HostStatus {
                        host,
                        state,
                        detail: bounded_detail(&entry.detail),
                    })
            })
            .collect();
        Some(statuses)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = serde_json::to_vec_pretty(self).unwrap_or_default();
        bytes.push(b'\n');
        bytes
    }
}

/// Cuts `detail` to [`MAX_HOST_DETAIL`] bytes on a character boundary and
/// replaces control characters, so it always fits the wire format and a log
/// line.
pub fn bounded_detail(detail: &str) -> String {
    let mut clean: String = detail
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if clean.len() > MAX_HOST_DETAIL {
        let mut end = MAX_HOST_DETAIL;
        while !clean.is_char_boundary(end) {
            end -= 1;
        }
        clean.truncate(end);
    }
    clean
}

/// Reads a requests or status file without trusting whoever wrote it:
/// `Ok(None)` when it does not exist, and an error for a symbolic link,
/// anything that is not a regular file, or more than
/// [`MAX_STATE_FILE_BYTES`].
///
/// Whoever owns the directory can replace the file with anything at any
/// moment, so nothing is decided by a look at the path before the open. The
/// open itself refuses a link and does not wait for the other end of a FIFO,
/// and every check after it is made on the opened file.
pub fn read_state_file(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let not_regular = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", path.display()),
        )
    };
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    // Without those flags the path is at least looked at first. Automatic
    // HTTPS has no privileged reader on such a system.
    #[cfg(not(unix))]
    match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.file_type().is_file() => return Err(not_regular()),
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        #[cfg(unix)]
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => return Err(not_regular()),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(not_regular());
    }
    if metadata.len() > MAX_STATE_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is too large", path.display()),
        ));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_STATE_FILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_STATE_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is too large", path.display()),
        ));
    }
    Ok(Some(bytes))
}

/// Replaces `path` atomically with `bytes` (temporary file in the same
/// directory, then rename), readable by everyone and writable by the owner
/// whatever the process's umask is: the server and Nginx read what the root
/// helper writes.
/// The directory must not be writable by anyone less trusted than the caller.
pub fn write_state_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let directory = path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "state file has no directory")
    })?;
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "state file has no name"))?;
    let mut temporary_name = std::ffi::OsString::from(".");
    temporary_name.push(name);
    temporary_name.push(format!(".tmp.{}", std::process::id()));
    let temporary = directory.join(temporary_name);
    // A leftover from a crashed run must not be followed or reused.
    let _ = fs::remove_file(&temporary);
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o644);
    }
    let written = options.open(&temporary).and_then(|mut file| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o644))?;
        }
        file.write_all(bytes)?;
        file.sync_all()
    });
    let result = written.and_then(|()| fs::rename(&temporary, path));
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn domains() -> Vec<String> {
        vec!["friend.example".into(), "example.org".into()]
    }

    #[test]
    fn eligible_means_the_domain_itself_or_a_name_below_it() {
        let domains = domains();
        for host in [
            "friend.example",
            "dnd.friend.example",
            "a.b.friend.example",
            "example.org",
        ] {
            assert!(eligible(host, &domains), "{host}");
        }
        for host in [
            "notfriend.example",
            "friend.example.evil.test",
            "example",
            "org",
            "xexample.org",
            "",
        ] {
            assert!(!eligible(host, &domains), "{host}");
        }
        assert!(!eligible("dnd.friend.example", &[]));
    }

    #[test]
    fn requests_file_round_trips_and_filters_untrusted_entries() {
        let now = 2_000_000_000;
        let file = RequestsFile::new(vec![
            RequestedHost {
                host: "dnd.friend.example".into(),
                last_claimed: now - 10,
            },
            RequestedHost {
                host: "maps.friend.example".into(),
                last_claimed: now - 20,
            },
        ]);
        let bytes = file.to_bytes();
        assert_eq!(
            RequestsFile::parse_filtered(&bytes, &domains(), now, 32),
            Some(file)
        );

        let untrusted = serde_json::json!({
            "version": 1,
            "hosts": [
                {"host": "dnd.friend.example", "last_claimed": now - 10},
                {"host": "dnd.friend.example", "last_claimed": now - 5},
                {"host": "DND.friend.example", "last_claimed": now},
                {"host": "other.example.net", "last_claimed": now},
                {"host": "old.friend.example", "last_claimed": now - RETENTION.as_secs() - 1},
                {"host": "$(reboot).friend.example", "last_claimed": now},
                {"host": "a.example.org", "last_claimed": now - 1},
                {"host": "b.example.org", "last_claimed": now - 2},
            ]
        });
        let parse = |limit| {
            RequestsFile::parse_filtered(untrusted.to_string().as_bytes(), &domains(), now, limit)
                .unwrap()
                .hosts
        };
        let entry = |host: &str, age: u64| RequestedHost {
            host: host.into(),
            last_claimed: now - age,
        };
        // Valid names survive in name order, the repeated one merged to its
        // latest claim.
        assert_eq!(
            parse(32),
            vec![
                entry("a.example.org", 1),
                entry("b.example.org", 2),
                entry("dnd.friend.example", 5),
            ]
        );
        // Over the limit, the most recently claimed names win.
        assert_eq!(
            parse(2),
            vec![entry("a.example.org", 1), entry("b.example.org", 2)]
        );
        // Not a requests file at all is told apart from one that asks for
        // nothing.
        for garbage in [&b"not json"[..], br#"{"version":2,"hosts":[]}"#, b""] {
            assert_eq!(
                RequestsFile::parse_filtered(garbage, &domains(), now, 32),
                None
            );
        }
        assert_eq!(
            RequestsFile::parse_filtered(br#"{"version":1,"hosts":[]}"#, &domains(), now, 32),
            Some(RequestsFile::new(Vec::new()))
        );
        // A claim from the future is one from now: it expires like any other.
        let ahead = serde_json::json!({
            "version": 1,
            "hosts": [{"host": "dnd.friend.example", "last_claimed": now + 86_400 * 365}]
        });
        assert_eq!(
            RequestsFile::parse_filtered(ahead.to_string().as_bytes(), &domains(), now, 32)
                .unwrap()
                .hosts,
            vec![entry("dnd.friend.example", 0)]
        );
    }

    #[test]
    fn status_file_round_trips_and_skips_what_the_wire_cannot_carry() {
        let statuses = vec![
            HostStatus {
                host: "dnd.friend.example".into(),
                state: HostState::Ready,
                detail: String::new(),
            },
            HostStatus {
                host: "maps.friend.example".into(),
                state: HostState::Dns,
                detail: "203.0.113.9".into(),
            },
        ];
        let bytes = StatusFile::from_statuses(&statuses).to_bytes();
        assert_eq!(StatusFile::parse_statuses(&bytes), Some(statuses.clone()));

        let odd = serde_json::json!({
            "version": 1,
            "hosts": {
                "dnd.friend.example": {"state": "ready"},
                "new.friend.example": {"state": "brand-new-state", "detail": ""},
                "Bad.friend.example": {"state": "ready", "detail": ""},
                "long.friend.example": {"state": "failed", "detail": "é".repeat(200)},
            }
        });
        let parsed = StatusFile::parse_statuses(odd.to_string().as_bytes()).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0], statuses[0]);
        assert_eq!(parsed[1].host, "long.friend.example");
        assert!(parsed[1].detail.len() <= MAX_HOST_DETAIL);
        assert!(parsed[1].detail.chars().all(|c| c == 'é'));
        // Not a status file at all is told apart from one without verdicts.
        for garbage in [&b"nope"[..], br#"{"version":2,"hosts":{}}"#, b""] {
            assert_eq!(StatusFile::parse_statuses(garbage), None);
        }
        assert_eq!(
            StatusFile::parse_statuses(br#"{"version":1,"hosts":{}}"#),
            Some(Vec::new())
        );
        assert_eq!(bounded_detail("line\nbreak\ttab"), "line break tab");
    }

    #[test]
    fn state_files_are_replaced_atomically_and_read_defensively() {
        let directory = std::env::temp_dir().join(format!(
            "careless-tunnel-state-{}-{}",
            std::process::id(),
            unix_now()
        ));
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("status.json");
        assert_eq!(read_state_file(&path).unwrap(), None);
        write_state_file(&path, b"one").unwrap();
        write_state_file(&path, b"two").unwrap();
        assert_eq!(
            read_state_file(&path).unwrap().as_deref(),
            Some(&b"two"[..])
        );
        // Nothing but the file itself is left behind.
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);

        assert!(read_state_file(&directory).is_err(), "a directory");
        write_state_file(&path, &vec![b'x'; MAX_STATE_FILE_BYTES as usize + 1]).unwrap();
        assert!(read_state_file(&path).is_err(), "too large");
        #[cfg(unix)]
        {
            let target = directory.join("target.json");
            fs::write(&target, b"secret").unwrap();
            let link = directory.join("link.json");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            assert!(read_state_file(&link).is_err(), "a symbolic link");

            // A FIFO nobody writes to: opening it must not wait for a writer.
            let fifo = directory.join("fifo.json");
            let made = std::process::Command::new("mkfifo").arg(&fifo).status();
            assert!(made.is_ok_and(|status| status.success()), "mkfifo");
            let (done, result) = std::sync::mpsc::channel();
            let reading = fifo.clone();
            std::thread::spawn(move || {
                let _ = done.send(read_state_file(&reading).is_err());
            });
            assert_eq!(
                result.recv_timeout(std::time::Duration::from_secs(10)),
                Ok(true),
                "a FIFO is refused without waiting"
            );

            // Readable by the server and Nginx whatever the umask.
            use std::os::unix::fs::PermissionsExt;
            write_state_file(&path, b"three").unwrap();
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o644
            );
        }
        fs::remove_dir_all(&directory).unwrap();
    }
}
