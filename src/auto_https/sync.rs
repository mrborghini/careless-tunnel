//! `careless-tunnel auto-https-sync`: the root helper that turns the requests
//! file into certificates and Nginx sites and records each hostname's state.
//!
//! systemd starts it as root when the requests file changes and every few
//! minutes; one invocation is one pass ([`run`]). A pass reads the requests,
//! decides per hostname what to do, obtains missing certificates with Certbot,
//! writes one Nginx site per hostname that has a certificate and records the
//! outcome in the status file.
//!
//! The requests file is written by the network-facing server, so everything in
//! it is treated as an attacker's input:
//!
//! - every name is validated again and must be under one of this command's own
//!   approved domains; no other name ever reaches a program or a file;
//! - programs are started with fixed argument lists, never through a shell;
//! - the number of names, of Certbot runs, of output bytes and of seconds
//!   spent waiting are all bounded;
//! - a certificate is only requested for a name that resolves to this server
//!   and that no other Nginx site uses, and not again right after a failure.
//!
//! The decisions are plain functions over what a pass found out
//! ([`plan_hosts`], [`other_sites`], [`decide`], [`render`]); the code that
//! starts programs and touches files is kept thin around them.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    net::IpAddr,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    process::Command,
    time::{Instant, sleep, timeout},
};
use tracing::{info, warn};

use super::{
    BUDGET_EXHAUSTED, MAX_STATE_FILE_BYTES, RETENTION, RequestedHost, RequestsFile, StatusFile,
    SyncConfig, bounded_detail, eligible, read_state_file, registry::HELD_HOSTS_REFRESH, unix_now,
    write_state_file,
};
use crate::{
    domain::normalize_host,
    error::{Error, Result},
    protocol::{HostState, HostStatus, MAX_AUTO_HTTPS_HOSTS, MAX_HOST_DETAIL},
};

/// The helper's own memory, kept next to the status file. That directory is
/// writable by root only, so unlike the requests file this one is the
/// helper's own word.
const STATE_FILE: &str = "sync-state.json";
const STATE_VERSION: u32 = 1;
/// Where the helper notes that Nginx may not have loaded its file as it is on
/// disk, next to the state.
const RELOAD_OWED_FILE: &str = "reload-owed";
/// Hostnames the helper remembers: the wanted ones and the given-up ones
/// whose certificate still waits to be deleted. Within a week those are at
/// most the names that were wanted a week ago plus a week's budget of new
/// certificates; room for twice the budget leaves some to spare.
const MAX_STATE_HOSTS: usize = MAX_AUTO_HTTPS_HOSTS + 2 * REQUEST_BUDGET;
/// Most certificates the helper holds at a time, those of given-up hostnames
/// that wait to be deleted included. A given-up name that is claimed again
/// starts its week anew when it is given up again, so the week's budget alone
/// does not bound how many wait. With this many, all of them and every
/// wanted name fit into the state: a certificate the helper forgot would
/// never be deleted.
const MAX_OWN_CERTIFICATES: usize = MAX_STATE_HOSTS - MAX_AUTO_HTTPS_HOSTS;

/// After a failed certificate request the name waits this long, and twice as
/// long after every further failure in a row, up to [`MAX_FAILURE_BACKOFF`].
/// Let's Encrypt allows five failed validations per hostname and hour; with a
/// pass every five minutes this comes to four requests an hour at most, and
/// to a handful a day for a name that keeps failing.
const FAILURE_BACKOFF: Duration = Duration::from_secs(15 * 60);
const MAX_FAILURE_BACKOFF: Duration = Duration::from_secs(6 * 60 * 60);
/// Most certificate requests in one pass; further names wait for the next.
const MAX_CERTBOT_RUNS: usize = 5;
/// Most passes of one run: a requests file that keeps changing must not keep
/// the helper running for ever; the timer and the next change carry on.
const MAX_PASSES: usize = 3;
/// Most certificates obtained within [`BUDGET_WINDOW`], whatever the requests
/// file asks for. Let's Encrypt issues 50 certificates per registered domain
/// and week; this stays below that for all approved domains together. A
/// request that ended without a certificate does not count: one name that
/// keeps failing must not use up what the others need.
const REQUEST_BUDGET: usize = 40;
const BUDGET_WINDOW: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// A certificate the helper requested outlives its hostname by this long. A
/// name that is given up and claimed again within that time gets its site
/// back without a new request, so claiming and abandoning names cannot be
/// used to request one certificate over and over.
const CERTIFICATE_GRACE: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// When the time of the last pass and the clock are further apart than this,
/// in either direction, the server was off or its clock was set. What the
/// helper remembers is then not judged by the clock for [`AGE_HOLD`]: nothing
/// is given up for its age, no certificate is deleted, nothing is forgotten,
/// and the saved times are left as they are. That is long enough for a clock
/// to be set right and for the server to note again every name that is in
/// use ([`HELD_HOSTS_REFRESH`]).
const LONG_PAUSE: Duration = Duration::from_secs(60 * 60);
/// The time of the last pass is written down this often, not on every pass:
/// a pass with nothing to do should not write any file.
const HEARTBEAT: Duration = Duration::from_secs(20 * 60);
const AGE_HOLD: Duration = Duration::from_secs(HELD_HOSTS_REFRESH.as_secs() + 60 * 60);
/// How long a program that ran out of time gets to end by itself after being
/// asked to, before it is killed. Certbot uses it to undo its changes.
const TERMINATE_GRACE: Duration = Duration::from_secs(10);

const CERTBOT_TIMEOUT: Duration = Duration::from_secs(300);
/// For the programs that only read or reload configuration.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(60);
const DNS_TIMEOUT: Duration = Duration::from_secs(10);
/// How long output is still collected after a program ended. Something it
/// started may keep the pipe open; that must not hold up the pass.
const DRAIN_GRACE: Duration = Duration::from_secs(2);

/// Most `nginx -T` output a pass reads. More is refused instead of cut,
/// because a cut dump would hide names other sites use.
const MAX_DUMP_BYTES: usize = 8 * 1024 * 1024;
/// Most output kept from any other program.
const MAX_OUTPUT_BYTES: usize = 64 * 1024;
/// Most of a program's output copied to the journal.
const MAX_LOGGED_BYTES: usize = 4 * 1024;

/// Details of [`HostState::Failed`]. Fixed texts: what Certbot or Nginx print
/// can contain text a stranger's server sent, which has no place in a
/// dashboard.
const CERTIFICATE_FAILED: &str = "certificate request failed";
const NGINX_REJECTED: &str = "nginx rejected the site configuration";
const RELOAD_FAILED: &str = "reloading nginx failed";
const WRITE_FAILED: &str = "writing the site configuration failed";
/// Detail of a conflict that is not about the hostname itself: no new name
/// can be set up next to a site whose names cannot be read.
const PATTERN_SITE: &str = "another site answers for a pattern of names";

const MANAGED_HEADER: &str = "# Managed by careless-tunnel auto-https-sync, do not edit: \
     this file is rewritten whenever the claimed hostnames change.\n";

/// Runs the helper: one synchronization pass, and another one when the
/// requests file changed in the meantime.
///
/// systemd does not start a oneshot unit again for a change that arrives
/// while it is still running, so a hostname claimed during a pass (a
/// certificate request can take a minute) would otherwise wait for the timer.
///
/// After each pass, a failed one too, the run pauses for `--min-interval`
/// before it looks at the requests file again or ends. Every write of that
/// file starts the helper, and the server that writes it is not trusted: the
/// pause bounds how often it can make root do a pass, without delaying the
/// work itself.
pub async fn run(config: SyncConfig) -> Result<()> {
    let state_path = check_config(&config)?;
    let started = Instant::now();
    for _ in 0..MAX_PASSES {
        let seen = read_state_file(&config.requests_path).ok().flatten();
        let outcome = pass(&config, &state_path, started).await;
        sleep(config.min_interval).await;
        outcome?;
        if started.elapsed() >= config.run_budget
            || read_state_file(&config.requests_path).ok().flatten() == seen
        {
            break;
        }
    }
    Ok(())
}

/// Runs one synchronization pass.
///
/// Fails without changing anything when its input cannot be trusted or read
/// (the requests file, its own state, `nginx -T`). Trouble with one hostname
/// is not a failure of the pass: it ends up in that name's status.
async fn pass(config: &SyncConfig, state_path: &Path, started: Instant) -> Result<()> {
    let now = unix_now();

    let requested = match read_state_file(&config.requests_path) {
        Ok(Some(bytes)) => {
            match RequestsFile::parse_filtered(&bytes, &config.domains, now, MAX_AUTO_HTTPS_HOSTS) {
                Some(file) => file.hosts,
                // Like a missing file: the names the helper remembers stay
                // served, and nothing new is taken from this one.
                None => {
                    warn!(
                        "{} is not a requests file; no hostname is taken from it",
                        config.requests_path.display()
                    );
                    Vec::new()
                }
            }
        }
        Ok(None) => Vec::new(),
        Err(error) => {
            return Err(Error::Other(format!(
                "cannot use the requests file {}: {error}",
                config.requests_path.display()
            )));
        }
    };
    let mut state = load_state(state_path)?;
    for host in state.hosts.keys() {
        if !eligible(host, &config.domains) {
            info!(
                %host,
                "no longer under an approved domain: its site is removed, its certificate is left alone"
            );
        }
    }
    let mut site_file = SiteFile::open(
        &config.nginx_conf,
        state_path.with_file_name(RELOAD_OWED_FILE),
    )?;
    let mut ledger = Ledger::begin(&mut state, now);
    if ledger.disturbed {
        info!(
            "the clock and the time of the last pass are more than an hour apart; for the next \
             {} hours no hostname is given up for its age and no certificate is deleted",
            AGE_HOLD.as_secs() / 3600
        );
    }
    let Plan {
        mut wanted,
        mut retired,
    } = plan_hosts(&requested, state, &config.domains, now, !ledger.holding);
    adopt_unseen_certificates(config, &mut wanted, &mut retired);
    if !ledger.holding {
        forget_settled(&mut retired, now);
    }

    // Nothing is served and nothing is asked for: no program needs to run.
    let deleting = !ledger.holding && certificate_due(&retired, now);
    if wanted.is_empty() && site_file.nothing_to_do() && !deleting {
        return record_outcome(config, state_path, &wanted, &retired, &ledger, Vec::new());
    }

    let dump = match nginx_dump().await {
        Ok(dump) => dump,
        Err(error) => match site_file.rebuild_if_broken().await {
            Some(dump) => dump,
            None => return Err(error),
        },
    };
    let others = other_sites(&dump, &config.nginx_conf)?;
    if others.opaque {
        warn!(
            "another Nginx site has a regular expression or a variable as its server name; \
             hostnames that are not served yet are refused, because it cannot be told which \
             names that site answers for"
        );
    }

    let mut facts: BTreeMap<String, HostFacts> = wanted
        .keys()
        .map(|host| {
            let facts = HostFacts {
                // Next to a site whose names cannot be read, only a hostname
                // that is served already is known not to take a name away.
                conflict: others.conflicts(host)
                    || (others.opaque && !site_file.served_before(host)),
                certificate: has_certificate(&config.letsencrypt_dir, host),
                resolved: Vec::new(),
            };
            (host.clone(), facts)
        })
        .collect();
    let unresolved = facts
        .iter()
        .filter(|(_, facts)| !facts.conflict && !facts.certificate)
        .map(|(host, _)| host.clone())
        .collect();
    for (host, addresses) in resolve_all(config, unresolved).await {
        if let Some(facts) = facts.get_mut(&host) {
            facts.resolved = addresses;
        }
    }

    let mut verdicts: BTreeMap<String, (HostState, String)> = BTreeMap::new();
    let mut serve = BTreeSet::new();
    let mut request = Vec::new();
    let held = wanted
        .values()
        .chain(retired.values())
        .filter(|record| record.issued_here)
        .count();
    let budget_left = REQUEST_BUDGET
        .saturating_sub(ledger.requests.len())
        .min(MAX_OWN_CERTIFICATES.saturating_sub(held));
    for (host, decision) in decide_all(&wanted, &facts, &config.addresses, now, budget_left) {
        match decision {
            Decision::Conflict => {
                let detail = if others.conflicts(&host) {
                    ""
                } else {
                    PATTERN_SITE
                };
                verdicts.insert(host, (HostState::Conflict, detail.into()));
            }
            Decision::Serve => {
                if let Some(record) = wanted.get_mut(&host) {
                    record.clear_failure();
                }
                serve.insert(host);
            }
            Decision::Dns(found) => {
                verdicts.insert(host, (HostState::Dns, found));
            }
            Decision::BackOff(detail) => {
                verdicts.insert(host, (HostState::Failed, detail));
            }
            Decision::Later => {
                verdicts.insert(host, (HostState::Pending, String::new()));
            }
            Decision::OverBudget => {
                verdicts.insert(host, (HostState::Failed, BUDGET_EXHAUSTED.into()));
            }
            Decision::Request => request.push(host),
        }
    }

    // First the names that have their certificate, so that Nginx serves
    // exactly those it accepts before any challenge server is added. From
    // here on a file Nginx refuses is the doing of the one name that was
    // added to it. `broken` is trouble that is not one name's: nothing more
    // is asked of Nginx in this pass then.
    let mut broken = settle(config, &mut site_file, &mut serve, &mut verdicts)
        .await
        .err();

    if broken.is_none() && !request.is_empty() {
        // No certificate is requested unless the attempt can be remembered:
        // without the backoff every pass would repeat a request that fails.
        write_state_file(state_path, &state_bytes(&wanted, &retired, &ledger)).map_err(
            |error| {
                Error::Other(format!(
                    "cannot write {}: {error}; no certificate was requested",
                    state_path.display()
                ))
            },
        )?;
    }
    for host in &request {
        if broken.is_some() || started.elapsed() >= config.run_budget {
            verdicts.insert(host.clone(), (HostState::Pending, String::new()));
            continue;
        }
        // Certbot's Nginx authenticator needs a port 80 server for the name it
        // validates. Until the certificate exists that server answers 404, so
        // nothing is ever proxied in plaintext. One name at a time: a name
        // Nginx refuses (one too long for its tables, say) must not stand in
        // the way of the others.
        let bootstrap = render(config, &serve, std::slice::from_ref(host));
        match site_file.apply(bootstrap.as_deref()).await {
            Ok(_) => {}
            Err(NGINX_REJECTED) => {
                warn!(%host, "{NGINX_REJECTED}; the hostname is tried again later");
                if let Some(record) = wanted.get_mut(host) {
                    record.fail(unix_now(), NGINX_REJECTED);
                }
                verdicts.insert(host.clone(), (HostState::Failed, NGINX_REJECTED.into()));
                if let Err(error) = save_state(state_path, &wanted, &retired, &ledger) {
                    warn!(%error, "cannot save {}", state_path.display());
                }
                continue;
            }
            Err(detail) => {
                broken = Some(detail);
                verdicts.insert(host.clone(), (HostState::Pending, String::new()));
                continue;
            }
        }
        // The attempt is on record before it starts: if this run is stopped
        // while Certbot works, the next one must neither repeat the request
        // at once nor take the certificate for someone else's.
        let began = unix_now();
        if let Some(record) = wanted.get_mut(host) {
            record.fail(began, CERTIFICATE_FAILED);
            record.requested = true;
        }
        ledger.requests.push(began);
        if let Err(error) = save_state(state_path, &wanted, &retired, &ledger) {
            // The challenge server goes again; nothing was asked for.
            let _ = site_file
                .apply(render(config, &serve, &[]).as_deref())
                .await;
            return Err(Error::Other(format!(
                "cannot write {}: {error}; no further certificate was requested",
                state_path.display()
            )));
        }
        let ended_well = request_certificate(host).await;
        // Certbot edits the file while it validates and puts it back when it
        // is done. If it could not, what is on disk now is what counts.
        site_file.reread();
        let issued = has_certificate(&config.letsencrypt_dir, host);
        if let Some(record) = wanted.get_mut(host) {
            record.requested = false;
            if issued {
                record.issued_here = true;
                record.clear_failure();
            }
        }
        if issued {
            if ended_well {
                info!(%host, "obtained a certificate");
            } else {
                warn!(%host, "Certbot did not end well, but the certificate is there and is used");
            }
            // The name goes live at once, and if Nginx refuses its site,
            // that is known to be this name's and not the next one's.
            let mut with_host = serve.clone();
            with_host.insert(host.clone());
            match site_file
                .apply(render(config, &with_host, &[]).as_deref())
                .await
            {
                Ok(_) => serve = with_host,
                Err(detail) => {
                    verdicts.insert(host.clone(), (HostState::Failed, detail.into()));
                    if detail != NGINX_REJECTED {
                        broken = Some(detail);
                    }
                }
            }
        } else {
            // A request that ended without a certificate does not count
            // against the week's budget; the name's own backoff bounds it.
            ledger.requests.pop();
            warn!(%host, "the certificate request failed; it is retried later");
            verdicts.insert(host.clone(), (HostState::Failed, CERTIFICATE_FAILED.into()));
        }
        if let Err(error) = save_state(state_path, &wanted, &retired, &ledger) {
            warn!(%error, "cannot save {}", state_path.display());
        }
    }

    // Takes out the challenge server of a request that failed.
    let applied = match broken {
        Some(detail) => Err(detail),
        None => {
            site_file
                .apply(render(config, &serve, &[]).as_deref())
                .await
        }
    };
    let loaded = site_file.finish().await;
    // After a refused change the file is back to what Nginx runs, so only
    // the names that were served before still are. And while Nginx has not
    // loaded the file, what it serves is not known.
    let live = site_file.current_text();
    for host in serve {
        let verdict = match applied {
            Err(detail) if !live.contains(&full_site(config, &host)) => {
                (HostState::Failed, detail.to_owned())
            }
            _ if !loaded => (HostState::Failed, RELOAD_FAILED.to_owned()),
            _ => (HostState::Ready, String::new()),
        };
        verdicts.insert(host, verdict);
    }

    // A certificate the helper obtained itself goes once its name has been
    // given up for [`CERTIFICATE_GRACE`], but never while a site still uses
    // it: Nginx would not start again without the file.
    for (host, record) in std::mem::take(&mut retired) {
        let waits = !record.issued_here
            || ledger.holding
            || !grace_is_over(&record, now)
            || live.contains(&certificate_marker(&host))
            || started.elapsed() >= config.run_budget;
        if waits {
            retired.insert(host, record);
        } else if others.text.contains(&certificate_marker(&host)) {
            info!(%host, "keeping the certificate: another Nginx site uses it");
        } else if has_certificate(&config.letsencrypt_dir, &host) {
            if delete_certificate(&host).await {
                info!(%host, "deleted the certificate of a hostname nobody claims any more");
            } else {
                // Certbot may only have been busy (renewing, say).
                warn!(
                    %host,
                    "cannot delete the certificate; the next run tries again. By hand: \
                     `certbot delete --cert-name {host}`"
                );
                retired.insert(host, record);
            }
        }
    }

    let statuses = wanted
        .keys()
        .map(|host| {
            let (state, detail) = verdicts
                .remove(host)
                .unwrap_or((HostState::Pending, String::new()));
            HostStatus {
                host: host.clone(),
                state,
                detail,
            }
        })
        .collect();
    record_outcome(config, state_path, &wanted, &retired, &ledger, statuses)
}

/// Makes Nginx serve the names in `serve`, all of which have a certificate.
///
/// If Nginx refuses the file, the names it did not serve before the pass are
/// tried one at a time on top of those it did; the ones it refuses are taken
/// out of `serve` and get their verdict. An error is trouble that is not one
/// new name's doing (the file is back to what Nginx runs then): Nginx cannot
/// be reloaded, the file cannot be written, or Nginx refuses a file with
/// nothing new in it.
async fn settle(
    config: &SyncConfig,
    site_file: &mut SiteFile<'_>,
    serve: &mut BTreeSet<String>,
    verdicts: &mut BTreeMap<String, (HostState, String)>,
) -> Result<(), &'static str> {
    match site_file.apply(render(config, serve, &[]).as_deref()).await {
        Ok(_) => return Ok(()),
        Err(NGINX_REJECTED) => {}
        Err(detail) => return Err(detail),
    }
    let (mut accepted, added): (BTreeSet<String>, BTreeSet<String>) = serve
        .iter()
        .cloned()
        .partition(|host| site_file.accepted_before(host));
    if added.is_empty()
        || !site_file
            .test(render(config, &accepted, &[]).as_deref())
            .await
    {
        return Err(NGINX_REJECTED);
    }
    for host in added {
        accepted.insert(host.clone());
        if !site_file
            .test(render(config, &accepted, &[]).as_deref())
            .await
        {
            accepted.remove(&host);
            warn!(%host, "Nginx refuses the site of this hostname; the others are set up without it");
            verdicts.insert(host, (HostState::Failed, NGINX_REJECTED.into()));
        }
    }
    *serve = accepted;
    site_file
        .apply(render(config, serve, &[]).as_deref())
        .await
        .map(|_| ())
}

/// Whether the certificate of a given-up hostname has waited long enough to
/// be deleted.
fn grace_is_over(record: &HostRecord, now: u64) -> bool {
    record
        .retired_at
        .is_some_and(|at| now.saturating_sub(at) >= CERTIFICATE_GRACE.as_secs())
}

/// Whether some given-up hostname has a certificate to delete in this pass.
fn certificate_due(retired: &BTreeMap<String, HostRecord>, now: u64) -> bool {
    retired
        .values()
        .any(|record| record.issued_here && grace_is_over(record, now))
}

/// Drops the given-up hostnames there is nothing left to remember about: no
/// certificate of the helper's, and no failed request that still counts.
fn forget_settled(retired: &mut BTreeMap<String, HostRecord>, now: u64) {
    retired.retain(|_, record| record.issued_here || record.backing_off(now));
}

/// A certificate that is there for a name whose request the helper began but
/// did not see end (the run was stopped while Certbot worked) is the
/// helper's own. Whatever that request was, it is over by the time a pass
/// starts: systemd runs one helper at a time and stops what it started.
fn adopt_unseen_certificates(
    config: &SyncConfig,
    wanted: &mut BTreeMap<String, HostRecord>,
    retired: &mut BTreeMap<String, HostRecord>,
) {
    for (host, record) in wanted.iter_mut().chain(retired.iter_mut()) {
        if std::mem::take(&mut record.requested) && has_certificate(&config.letsencrypt_dir, host) {
            info!(%host, "found the certificate of a request that was cut short");
            record.issued_here = true;
        }
    }
}

/// Refuses settings the helper cannot work with safely and returns the path
/// of its own state file.
fn check_config(config: &SyncConfig) -> Result<PathBuf> {
    // The directory is written into `ssl_certificate` lines, where a space, a
    // quote, `;` or `$` would mean something to Nginx.
    if letsencrypt_dir(config).is_none() {
        return Err(Error::Cli(
            "--letsencrypt-dir may only contain letters, digits and `/`, `.`, `_`, `-`, `+`".into(),
        ));
    }
    let state_path = config
        .status_path
        .parent()
        .map(|directory| directory.join(STATE_FILE))
        .ok_or_else(|| Error::Cli("--status must name a file in a directory".into()))?;
    for own in [
        state_path.clone(),
        state_path.with_file_name(RELOAD_OWED_FILE),
    ] {
        if own == config.status_path || own == config.requests_path || own == config.nginx_conf {
            return Err(Error::Cli(format!(
                "{} is where auto-https-sync keeps its own state; choose another file name",
                own.display()
            )));
        }
    }
    Ok(state_path)
}

/// Certbot's directory as text that is safe inside an Nginx directive.
fn letsencrypt_dir(config: &SyncConfig) -> Option<&str> {
    config.letsencrypt_dir.to_str().filter(|directory| {
        !directory.is_empty()
            && directory.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-' | b'+')
            })
    })
}

/// Writes the status file and the helper's state at the end of a pass.
fn record_outcome(
    config: &SyncConfig,
    state_path: &Path,
    wanted: &BTreeMap<String, HostRecord>,
    retired: &BTreeMap<String, HostRecord>,
    ledger: &Ledger,
    statuses: Vec<HostStatus>,
) -> Result<()> {
    let status = StatusFile::from_statuses(&statuses).to_bytes();
    write_if_changed(&config.status_path, &status).map_err(|error| {
        Error::Other(format!(
            "cannot write the status file {}: {error}",
            config.status_path.display()
        ))
    })?;
    save_state(state_path, wanted, retired, ledger)
        .map_err(|error| Error::Other(format!("cannot write {}: {error}", state_path.display())))
}

/// Replaces `path` unless it already holds `bytes`, so an uneventful pass
/// writes nothing and the server does not read the status again for nothing.
fn write_if_changed(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if fs::read(path).is_ok_and(|existing| existing == bytes) {
        return Ok(());
    }
    write_state_file(path, bytes)
}

// ---------------------------------------------------------------------------
// The helper's memory and which hostnames are wanted
// ---------------------------------------------------------------------------

/// What the helper remembers between passes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct SyncState {
    version: u32,
    hosts: BTreeMap<String, HostRecord>,
    /// Unix seconds of the certificate requests of the last [`BUDGET_WINDOW`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    requests: Vec<u64>,
    /// Unix seconds at which a pass last began, to within [`HEARTBEAT`]; 0
    /// before the first one.
    #[serde(default)]
    last_run: u64,
    /// Unix seconds before which no hostname is given up for its age.
    #[serde(default, skip_serializing_if = "is_zero")]
    hold_until: u64,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero(value: &u64) -> bool {
    *value == 0
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct HostRecord {
    /// Unix seconds of the newest claim a requests file ever showed. The
    /// helper keeps its own copy so that a missing or emptied requests file
    /// does not take a site away.
    last_claimed: u64,
    /// Unix seconds of the last failed certificate request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_failure: Option<u64>,
    /// The [`HostState::Failed`] detail reported while backing off.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    failure_detail: String,
    /// How many requests failed in a row; each one makes the name wait longer.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    failures: u32,
    /// The helper obtained this certificate itself, so it deletes it when the
    /// name is given up. A certificate that was already there is never
    /// deleted.
    #[serde(default)]
    issued_here: bool,
    /// A certificate request began and the helper has not seen it end. If the
    /// run was stopped right then, a certificate that turns up for the name
    /// is still the helper's own.
    #[serde(default, skip_serializing_if = "is_false")]
    requested: bool,
    /// Unix seconds since when the name is given up. Its certificate, if the
    /// helper requested it, is deleted [`CERTIFICATE_GRACE`] later.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retired_at: Option<u64>,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero_u32(value: &u32) -> bool {
    *value == 0
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(value: &bool) -> bool {
    !*value
}

impl HostRecord {
    fn clear_failure(&mut self) {
        self.last_failure = None;
        self.failure_detail.clear();
        self.failures = 0;
    }

    /// Notes a failed attempt at `now`, which makes the name wait.
    fn fail(&mut self, now: u64, detail: &str) {
        self.last_failure = Some(now);
        self.failure_detail = detail.into();
        self.failures = self.failures.saturating_add(1);
    }

    /// Whether the last failure still keeps the name from being tried.
    fn backing_off(&self, now: u64) -> bool {
        self.last_failure
            .is_some_and(|at| now.saturating_sub(at) < backoff(self.failures))
    }
}

/// Seconds a name waits after its `failures`th failure in a row.
fn backoff(failures: u32) -> u64 {
    let doublings = failures.saturating_sub(1).min(16);
    (FAILURE_BACKOFF.as_secs() << doublings).min(MAX_FAILURE_BACKOFF.as_secs())
}

impl SyncState {
    /// Parses a state file. `None` when it is not one this version wrote.
    ///
    /// The times in it are taken as they are, whatever the clock says now:
    /// [`Ledger::begin`] decides whether they can be judged by it.
    fn parse(bytes: &[u8]) -> Option<Self> {
        let file = serde_json::from_slice::<Self>(bytes).ok()?;
        if file.version != STATE_VERSION {
            return None;
        }
        let mut hosts: Vec<(String, HostRecord)> = file
            .hosts
            .into_iter()
            .filter(|(host, _)| normalize_host(host).is_ok_and(|normalized| normalized == *host))
            .map(|(host, record)| {
                let record = HostRecord {
                    failure_detail: bounded_detail(&record.failure_detail),
                    ..record
                };
                (host, record)
            })
            .collect();
        hosts.sort_by(newest_claim_first);
        hosts.truncate(MAX_STATE_HOSTS);
        let mut requests = file.requests;
        requests.sort_unstable();
        // Only the newest can still count; more than the budget never do.
        let surplus = requests.len().saturating_sub(2 * REQUEST_BUDGET);
        requests.drain(..surplus);
        Some(Self {
            version: STATE_VERSION,
            hosts: hosts.into_iter().collect(),
            requests,
            last_run: file.last_run,
            hold_until: file.hold_until,
        })
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = serde_json::to_vec_pretty(self).unwrap_or_default();
        bytes.push(b'\n');
        bytes
    }
}

fn newest_claim_first(a: &(String, HostRecord), b: &(String, HostRecord)) -> std::cmp::Ordering {
    b.1.last_claimed
        .cmp(&a.1.last_claimed)
        .then_with(|| a.0.cmp(&b.0))
}

/// Reads the helper's state. A missing file is an empty state, and so is one
/// with content this version cannot read (the next write replaces it). A file
/// that is a link, not a regular file or too large fails the pass: something
/// is wrong with a directory only root should write.
fn load_state(path: &Path) -> Result<SyncState> {
    match read_state_file(path) {
        Ok(None) => Ok(SyncState::default()),
        Ok(Some(bytes)) => Ok(SyncState::parse(&bytes).unwrap_or_else(|| {
            warn!("{} is not readable and is started afresh", path.display());
            SyncState::default()
        })),
        Err(error) => Err(Error::Other(format!(
            "cannot use the state file {}: {error}",
            path.display()
        ))),
    }
}

/// Saves the helper's state unless the file already holds it.
fn save_state(
    path: &Path,
    wanted: &BTreeMap<String, HostRecord>,
    retired: &BTreeMap<String, HostRecord>,
    ledger: &Ledger,
) -> io::Result<()> {
    write_if_changed(path, &state_bytes(wanted, retired, ledger))
}

/// The state file for these hostnames: every wanted one and, as far as there
/// is room, the given-up ones, those with a certificate of the helper's
/// first: forgetting one of them would leave its certificate behind. The
/// file never gets larger than the helper is willing to read back.
fn state_bytes(
    wanted: &BTreeMap<String, HostRecord>,
    retired: &BTreeMap<String, HostRecord>,
    ledger: &Ledger,
) -> Vec<u8> {
    let mut waiting: Vec<(String, HostRecord)> = retired
        .iter()
        .filter(|(host, _)| !wanted.contains_key(*host))
        .map(|(host, record)| (host.clone(), record.clone()))
        .collect();
    waiting.sort_by(|a, b| {
        b.1.issued_here
            .cmp(&a.1.issued_here)
            .then_with(|| newest_claim_first(a, b))
    });
    waiting.truncate(MAX_STATE_HOSTS.saturating_sub(wanted.len()));
    loop {
        let mut hosts = wanted.clone();
        hosts.extend(waiting.iter().cloned());
        let state = SyncState {
            version: STATE_VERSION,
            hosts,
            requests: ledger.requests.clone(),
            last_run: ledger.last_run,
            hold_until: ledger.hold_until,
        };
        let bytes = state.to_bytes();
        if bytes.len() as u64 <= MAX_STATE_FILE_BYTES || waiting.pop().is_none() {
            return bytes;
        }
    }
}

/// What a pass keeps count of besides the hostnames.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Ledger {
    /// Unix seconds of the certificate requests that count against
    /// [`REQUEST_BUDGET`].
    requests: Vec<u64>,
    /// Unix seconds at which a pass last began, to within [`HEARTBEAT`].
    last_run: u64,
    /// Unix seconds until which the clock is not trusted; 0 when it is.
    hold_until: u64,
    /// The clock is not trusted in this pass; see [`LONG_PAUSE`].
    holding: bool,
    /// This pass found the clock and the last pass too far apart.
    disturbed: bool,
}

impl Ledger {
    /// Starts the ledger of a pass that begins at `now` and decides whether
    /// the times in `state` can be judged by the clock.
    ///
    /// If they can, times that lie further in the future than makes sense
    /// are pulled back, so that what a clock that ran ahead left behind does
    /// not stay for ever, and requests older than the budget's window are
    /// dropped. If they cannot, `state` is left as it was saved: a pass that
    /// runs while the clock is wrong must not write that clock into
    /// everything the helper remembers. The one exception is what an earlier
    /// pass wrote down during a hold before the clock moved forward.
    fn begin(state: &mut SyncState, now: u64) -> Self {
        let last_run = state.last_run;
        let disturbed = last_run != 0 && now.abs_diff(last_run) > LONG_PAUSE.as_secs();
        let hold_until = if disturbed {
            now + AGE_HOLD.as_secs()
        } else {
            state.hold_until.min(now + AGE_HOLD.as_secs())
        };
        let holding = now < hold_until;
        if disturbed && state.hold_until != 0 && now > last_run {
            // The clock moved forward while it was not trusted. Whatever was
            // written down since that hold began may have been timed by the
            // clock as it was, and would look older now than it is: it counts
            // from now. After a pause with a right clock that only errs on
            // the late side.
            let since = state.hold_until.saturating_sub(AGE_HOLD.as_secs());
            let from_now = |at: &mut u64| {
                if (since..now).contains(at) {
                    *at = now;
                }
            };
            for record in state.hosts.values_mut() {
                record.retired_at.iter_mut().for_each(from_now);
                record.last_failure.iter_mut().for_each(from_now);
            }
            state.requests.iter_mut().for_each(from_now);
        }
        if !holding {
            let grace = CERTIFICATE_GRACE.as_secs();
            let window = BUDGET_WINDOW.as_secs();
            for record in state.hosts.values_mut() {
                record.last_claimed = record.last_claimed.min(now);
                record.last_failure = record.last_failure.map(|at| at.min(now));
                record.retired_at = record.retired_at.map(|at| at.min(now + grace));
            }
            for at in &mut state.requests {
                *at = (*at).min(now + window);
            }
            state.requests.retain(|at| now.saturating_sub(*at) < window);
        }
        Self {
            requests: state.requests.clone(),
            last_run: if disturbed || now.saturating_sub(last_run) >= HEARTBEAT.as_secs() {
                now
            } else {
                last_run
            },
            hold_until: if holding { hold_until } else { 0 },
            holding,
            disturbed,
        }
    }
}

/// The hostnames of one pass.
#[derive(Debug, Default, PartialEq, Eq)]
struct Plan {
    /// Hostnames to serve, with what the helper remembers about each.
    wanted: BTreeMap<String, HostRecord>,
    /// Approved hostnames that are given up: nobody claimed them for
    /// [`RETENTION`], or more recently claimed names took their place.
    retired: BTreeMap<String, HostRecord>,
}

/// Merges the requests with the helper's memory. A hostname stays wanted
/// until its newest claim is older than [`RETENTION`]; over
/// [`MAX_AUTO_HTTPS_HOSTS`] the most recently claimed names win, as in the
/// requests file. Without `retire_by_age` the clock is not trusted: no name
/// is given up for its age, and one that was given up before returns only
/// for a claim made since, because how old its last claim is cannot be told. Names that are no longer under an
/// approved domain are neither wanted nor retired, so that no program is ever
/// started for them.
///
/// A given-up name keeps its record: when it was given up, for the grace its
/// certificate gets, and its last failure, so that being claimed again does
/// not get it a certificate request sooner.
fn plan_hosts(
    requested: &[RequestedHost],
    state: SyncState,
    domains: &[String],
    now: u64,
    retire_by_age: bool,
) -> Plan {
    let mut records = state.hosts;
    for request in requested {
        let record = records.entry(request.host.clone()).or_default();
        record.last_claimed = record.last_claimed.max(request.last_claimed.min(now));
    }
    let mut known: Vec<(String, HostRecord)> = records
        .into_iter()
        .filter(|(host, _)| eligible(host, domains))
        .collect();
    known.sort_by(newest_claim_first);
    let mut plan = Plan::default();
    for (host, mut record) in known {
        let recent = now.saturating_sub(record.last_claimed) <= RETENTION.as_secs();
        let claimed_lately = match record.retired_at {
            Some(given_up) if !retire_by_age => record.last_claimed > given_up,
            Some(_) => recent,
            None => !retire_by_age || recent,
        };
        if claimed_lately && plan.wanted.len() < MAX_AUTO_HTTPS_HOSTS {
            record.retired_at = None;
            plan.wanted.insert(host, record);
        } else {
            record.retired_at.get_or_insert(now);
            plan.retired.insert(host, record);
        }
    }
    plan
}

// ---------------------------------------------------------------------------
// Names other Nginx sites use
// ---------------------------------------------------------------------------

/// What the Nginx files other than the helper's own say, as far as a pass
/// cares.
#[derive(Debug, Default, PartialEq, Eq)]
struct OtherSites {
    /// Plain `server_name` values, lowercase.
    exact: BTreeSet<String>,
    /// `.suffix` of every `*.suffix` and `.suffix` name: any name below.
    below: BTreeSet<String>,
    /// `prefix.` of every `prefix.*` name.
    above: BTreeSet<String>,
    /// The files' text, to see whether one of them uses a certificate.
    text: String,
    /// Some site has a name that cannot be compared with a hostname: a
    /// regular expression (`~...`) or a variable (`$hostname`). Which names
    /// such a site answers for is not known here.
    opaque: bool,
}

impl OtherSites {
    /// Whether another site already answers for `host`, a normalized
    /// hostname, by a name that can be compared. Regular expressions and
    /// variables are not evaluated; see [`Self::opaque`].
    fn conflicts(&self, host: &str) -> bool {
        self.exact.contains(host)
            || self
                .below
                .iter()
                .any(|suffix| host.len() > suffix.len() && host.ends_with(suffix.as_str()))
            || self
                .above
                .iter()
                .any(|prefix| host.len() > prefix.len() && host.starts_with(prefix.as_str()))
    }

    fn add_name(&mut self, raw: &str) {
        let name = raw.to_ascii_lowercase();
        if name.starts_with('~') || name.contains('$') {
            self.opaque = true;
            return;
        }
        if name.is_empty() || name == "_" {
            return;
        }
        if let Some(suffix) = name.strip_prefix("*.") {
            self.below.insert(format!(".{suffix}"));
        } else if let Some(suffix) = name.strip_prefix('.') {
            self.exact.insert(suffix.to_owned());
            self.below.insert(name);
        } else if let Some(prefix) = name.strip_suffix(".*") {
            self.above.insert(format!("{prefix}."));
        } else {
            self.exact.insert(name);
        }
    }

    fn add_names(&mut self, tokens: &[Token]) {
        let mut directive_starts = true;
        let mut tokens = tokens.iter();
        while let Some(token) = tokens.next() {
            match token {
                Token::Word(word) if directive_starts && word == "server_name" => {
                    for token in tokens.by_ref() {
                        match token {
                            Token::Word(name) => self.add_name(name),
                            Token::Mark => break,
                        }
                    }
                }
                Token::Word(_) => directive_starts = false,
                Token::Mark => directive_starts = true,
            }
        }
    }
}

/// Collects the `server_name` values of every file in `nginx -T` output
/// except `own`, the helper's file.
///
/// `nginx -T` prints each file after a `# configuration file <path>:` line.
/// A file that cannot be read to its end fails the pass: names in the unread
/// part could not be checked.
fn other_sites(dump: &str, own: &Path) -> Result<OtherSites> {
    let mut sites = OtherSites::default();
    let mut file = "";
    let mut text = String::new();
    // Nginx may list the helper's file under another spelling of its path
    // (through a link, or with `..` in an include).
    let own_resolved = fs::canonicalize(own).ok();
    let is_own = |file: &str| {
        Path::new(file) == own
            || (own_resolved.is_some() && fs::canonicalize(file).ok() == own_resolved)
    };
    let mut finish_file = |file: &str, text: &mut String| -> Result<()> {
        if !is_own(file) {
            let tokens = tokenize(text).ok_or_else(|| {
                Error::Other(format!(
                    "cannot read the Nginx configuration `{file}` (a quoted value does not end); \
                     nothing was changed"
                ))
            })?;
            sites.add_names(&tokens);
            sites.text.push_str(text);
        }
        text.clear();
        Ok(())
    };
    for line in dump.lines() {
        let marker = line
            .strip_prefix("# configuration file ")
            .and_then(|rest| rest.strip_suffix(':'));
        match marker {
            Some(path) => {
                finish_file(file, &mut text)?;
                file = path;
            }
            None => {
                text.push_str(line);
                text.push('\n');
            }
        }
    }
    finish_file(file, &mut text)?;
    Ok(sites)
}

/// A piece of Nginx configuration: a value, or one of `;`, `{` and `}`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word(String),
    Mark,
}

/// Splits Nginx configuration into tokens the way Nginx does, as far as
/// finding `server_name` values needs it: comments, quoted values and
/// backslash escapes are understood. `None` when a quoted value never ends.
///
/// Embedded code blocks (`*_by_lua_block`) are not understood; a quote in
/// such code can make the names after it in the same file unreadable.
fn tokenize(text: &str) -> Option<Vec<Token>> {
    let mut tokens = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(first) = chars.next() {
        match first {
            _ if first.is_whitespace() => {}
            '#' => {
                for skipped in chars.by_ref() {
                    if skipped == '\n' {
                        break;
                    }
                }
            }
            ';' | '{' | '}' => tokens.push(Token::Mark),
            '"' | '\'' => {
                let mut word = String::new();
                loop {
                    match chars.next()? {
                        '\\' => word.push(chars.next()?),
                        closing if closing == first => break,
                        other => word.push(other),
                    }
                }
                tokens.push(Token::Word(word));
            }
            _ => {
                let mut word = String::new();
                let mut current = first;
                loop {
                    if current == '\\' {
                        word.extend(chars.next());
                    } else {
                        word.push(current);
                    }
                    // `${name}` is a variable, not the start of a block.
                    let ends = match chars.peek() {
                        None => true,
                        Some(&next) => {
                            next.is_whitespace() || next == ';' || (next == '{' && current != '$')
                        }
                    };
                    if ends {
                        break;
                    }
                    current = chars.next()?;
                }
                tokens.push(Token::Word(word));
            }
        }
    }
    Some(tokens)
}

// ---------------------------------------------------------------------------
// What to do with each hostname
// ---------------------------------------------------------------------------

/// What a pass found out about one wanted hostname.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct HostFacts {
    /// Another Nginx site uses the name.
    conflict: bool,
    /// A certificate for the name is on disk.
    certificate: bool,
    /// The addresses the name resolves to; only looked up for a name that
    /// has neither a conflict nor a certificate.
    resolved: Vec<IpAddr>,
}

/// What a pass does with one wanted hostname.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Decision {
    /// Another site has the name: no site, no certificate.
    Conflict,
    /// It has a certificate: it gets its site.
    Serve,
    /// It does not resolve to this server; the text lists where it does.
    Dns(String),
    /// The last certificate request failed a moment ago; the text says how.
    BackOff(String),
    /// This pass already requests as many certificates as it may.
    Later,
    /// As many certificates were requested lately as the helper allows
    /// itself in [`BUDGET_WINDOW`].
    OverBudget,
    /// Request a certificate now.
    Request,
}

/// Decides in a fixed order, the cheapest and most definite reasons first. A
/// name that already has a certificate is served without a DNS check, so a
/// resolver hiccup never takes a working site down.
fn decide(
    facts: &HostFacts,
    record: &HostRecord,
    addresses: &[IpAddr],
    now: u64,
    requests_planned: usize,
    budget_left: usize,
) -> Decision {
    if facts.conflict {
        return Decision::Conflict;
    }
    if facts.certificate {
        return Decision::Serve;
    }
    if let Some(found) = dns_problem(&facts.resolved, addresses) {
        return Decision::Dns(found);
    }
    if record.backing_off(now) {
        let detail = if record.failure_detail.is_empty() {
            CERTIFICATE_FAILED.to_owned()
        } else {
            record.failure_detail.clone()
        };
        return Decision::BackOff(detail);
    }
    if requests_planned >= budget_left {
        return Decision::OverBudget;
    }
    if requests_planned >= MAX_CERTBOT_RUNS {
        return Decision::Later;
    }
    Decision::Request
}

/// Decides for every wanted hostname, in name order.
fn decide_all(
    wanted: &BTreeMap<String, HostRecord>,
    facts: &BTreeMap<String, HostFacts>,
    addresses: &[IpAddr],
    now: u64,
    budget_left: usize,
) -> Vec<(String, Decision)> {
    let unknown = HostFacts::default();
    let mut requests_planned = 0;
    wanted
        .iter()
        .map(|(host, record)| {
            let facts = facts.get(host).unwrap_or(&unknown);
            let decision = decide(facts, record, addresses, now, requests_planned, budget_left);
            if decision == Decision::Request {
                requests_planned += 1;
            }
            (host.clone(), decision)
        })
        .collect()
}

/// `None` when every address a name resolves to is one of this server's.
/// Otherwise what it resolves to, sorted and without repeats, as the detail
/// of [`HostState::Dns`]: empty when it does not resolve at all. One address
/// elsewhere is enough to refuse, because Let's Encrypt may pick that one.
fn dns_problem(resolved: &[IpAddr], addresses: &[IpAddr]) -> Option<String> {
    let found: BTreeSet<IpAddr> = resolved.iter().map(IpAddr::to_canonical).collect();
    let here = |address: &IpAddr| addresses.iter().any(|own| own.to_canonical() == *address);
    if !found.is_empty() && found.iter().all(here) {
        return None;
    }
    // Whole addresses only: a cut one would name a different place.
    let mut detail = String::new();
    for address in found {
        let address = address.to_string();
        let separator = if detail.is_empty() { "" } else { ", " };
        if detail.len() + separator.len() + address.len() > MAX_HOST_DETAIL {
            break;
        }
        detail.push_str(separator);
        detail.push_str(&address);
    }
    Some(bounded_detail(&detail))
}

/// Resolves every name at once, so that slow lookups cost one timeout and
/// not one each.
async fn resolve_all(config: &SyncConfig, hosts: Vec<String>) -> BTreeMap<String, Vec<IpAddr>> {
    let lookups: Vec<_> = hosts
        .into_iter()
        .map(|host| {
            let fixed = config
                .resolve_overrides
                .iter()
                .find(|(name, _)| *name == host)
                .map(|(_, addresses)| addresses.clone());
            let name = host.clone();
            let lookup = tokio::spawn(async move {
                match fixed {
                    Some(addresses) => addresses,
                    None => lookup(&name).await,
                }
            });
            (host, lookup)
        })
        .collect();
    let mut resolved = BTreeMap::new();
    for (host, lookup) in lookups {
        resolved.insert(host, lookup.await.unwrap_or_default());
    }
    resolved
}

/// The addresses `host` resolves to; none when the lookup fails or takes too
/// long.
async fn lookup(host: &str) -> Vec<IpAddr> {
    // The final dot makes the name absolute. Without it a resolver with a
    // search domain would also try `<host>.<search domain>`, and an answer
    // for that says nothing about where `host` points.
    let absolute = format!("{host}.");
    match timeout(
        DNS_TIMEOUT,
        tokio::net::lookup_host((absolute.as_str(), 443)),
    )
    .await
    {
        Ok(Ok(found)) => found.map(|address| address.ip()).collect(),
        _ => Vec::new(),
    }
}

/// Whether Certbot's certificate and key for `host` are on disk and not
/// empty, which is what Nginx needs to accept the site.
fn has_certificate(letsencrypt_dir: &Path, host: &str) -> bool {
    let live = letsencrypt_dir.join("live").join(host);
    ["fullchain.pem", "privkey.pem"].iter().all(|name| {
        fs::metadata(live.join(name)).is_ok_and(|file| file.is_file() && file.len() > 0)
    })
}

/// Text every Nginx file that uses `host`'s certificate contains.
fn certificate_marker(host: &str) -> String {
    format!("/live/{host}/")
}

// ---------------------------------------------------------------------------
// The Nginx file
// ---------------------------------------------------------------------------

/// Renders the helper's Nginx file: the final site for every name in `serve`
/// and a port 80 server that answers 404 for every name in `bootstrap` that
/// is not served yet. `None` when there is nothing to serve: then the file
/// should not exist.
///
/// Only hostnames that passed `normalize_host` and values the command line
/// validated are written, so nothing here needs quoting.
fn render(config: &SyncConfig, serve: &BTreeSet<String>, bootstrap: &[String]) -> Option<String> {
    let mut sites: BTreeMap<&str, bool> = bootstrap
        .iter()
        .map(|host| (host.as_str(), false))
        .collect();
    sites.extend(serve.iter().map(|host| (host.as_str(), true)));
    if sites.is_empty() {
        return None;
    }
    let mut text = String::from(MANAGED_HEADER);
    for (host, served) in sites {
        if served {
            text.push_str(&full_site(config, host));
        } else {
            text.push_str(&bootstrap_site(config, host));
        }
    }
    Some(text)
}

/// The `listen` lines of one server: IPv6 too when this server has a public
/// IPv6 address, because the name may then resolve to it.
fn listen(config: &SyncConfig, port: &str) -> String {
    let mut lines = format!("    listen {port};\n");
    if config
        .addresses
        .iter()
        .any(|address| address.to_canonical().is_ipv6())
    {
        lines.push_str(&format!("    listen [::]:{port};\n"));
    }
    lines
}

/// The site of a hostname with a certificate, as the installer writes it for
/// `--https-proxy`: port 80 redirects (inside `location /`, so Certbot's
/// challenge locations still win at renewal) and port 443 forwards to the
/// server's HTTP listener, which routes by `Host`.
fn full_site(config: &SyncConfig, host: &str) -> String {
    // `run` has refused any directory that is not plain text by now.
    let certificates = letsencrypt_dir(config).unwrap_or("/etc/letsencrypt");
    let body_limit = config
        .body_limit
        .as_deref()
        .map(|limit| format!("        client_max_body_size {limit};\n"))
        .unwrap_or_default();
    format!(
        concat!(
            "server {{\n",
            "{listen_http}",
            "    server_name {host};\n",
            "    location / {{\n",
            "        return 301 https://{host}$request_uri;\n",
            "    }}\n",
            "}}\n",
            "server {{\n",
            "{listen_https}",
            "    server_name {host};\n",
            "    ssl_certificate {certificates}/live/{host}/fullchain.pem;\n",
            "    ssl_certificate_key {certificates}/live/{host}/privkey.pem;\n",
            "    ssl_protocols TLSv1.2 TLSv1.3;\n",
            "    location / {{\n",
            "        proxy_pass http://{upstream};\n",
            "{body_limit}",
            "        proxy_http_version 1.1;\n",
            "        proxy_set_header Upgrade $http_upgrade;\n",
            "        proxy_set_header Connection \"upgrade\";\n",
            "        proxy_set_header Host $host;\n",
            "        proxy_set_header X-Real-IP $remote_addr;\n",
            "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n",
            "        proxy_set_header X-Forwarded-Proto $scheme;\n",
            "    }}\n",
            "}}\n",
        ),
        listen_http = listen(config, "80"),
        listen_https = listen(config, "443 ssl"),
        host = host,
        certificates = certificates.trim_end_matches('/'),
        upstream = config.upstream,
        body_limit = body_limit,
    )
}

/// The site of a hostname that waits for its certificate.
fn bootstrap_site(config: &SyncConfig, host: &str) -> String {
    format!(
        concat!(
            "server {{\n",
            "{listen_http}",
            "    server_name {host};\n",
            "    location / {{\n",
            "        return 404;\n",
            "    }}\n",
            "}}\n",
        ),
        listen_http = listen(config, "80"),
        host = host,
    )
}

/// The helper's Nginx file during one pass.
struct SiteFile<'a> {
    path: &'a Path,
    /// A note that exists while Nginx may not have loaded the file as it is
    /// on disk. It is written before the file is touched and removed once
    /// the two are known to agree, so a run that is stopped in between
    /// leaves it behind for the next one.
    owed: PathBuf,
    /// What Nginx runs: the file as the pass found it, or what Nginx loaded
    /// last since. A change that does not work out goes back to it.
    running: Option<Vec<u8>>,
    /// Its content now; `None` while it does not exist.
    current: Option<Vec<u8>>,
    /// Nginx is known to run `running`. Not so after a reload failed, and
    /// not while a reload is owed from an earlier run.
    certain: bool,
    /// A reload is owed from before this pass, or since the file was taken
    /// away without one. [`Self::finish`] makes up for it unless a change of
    /// this pass already did.
    stale: bool,
    /// The last content Nginx refused; it is not asked about it twice.
    refused: Option<Vec<u8>>,
    /// Nginx could not read the file the pass found, which was taken away.
    rebuilt: bool,
    /// Its text when the pass began, whatever became of the file since.
    at_start: String,
}

impl<'a> SiteFile<'a> {
    fn open(path: &'a Path, owed: PathBuf) -> Result<Self> {
        let running = match fs::read(path) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(Error::Other(format!(
                    "cannot read {}: {error}",
                    path.display()
                )));
            }
        };
        let stale = owed.exists();
        Ok(Self {
            path,
            owed,
            at_start: String::from_utf8_lossy(running.as_deref().unwrap_or_default()).into_owned(),
            current: running.clone(),
            running,
            certain: !stale,
            stale,
            refused: None,
            rebuilt: false,
        })
    }

    fn current_text(&self) -> String {
        String::from_utf8_lossy(self.current.as_deref().unwrap_or_default()).into_owned()
    }

    /// There is no file and Nginx knows: a pass without hostnames has no
    /// program to run.
    fn nothing_to_do(&self) -> bool {
        self.current.is_none() && !self.stale
    }

    /// Whether the file served `host` over HTTPS when the pass began. A
    /// challenge server an earlier run left behind does not count.
    fn served_before(&self, host: &str) -> bool {
        self.at_start.contains(&certificate_marker(host))
    }

    /// Whether Nginx is known to accept the site of `host`: it served it when
    /// the pass began. Not so when Nginx could not read the file the pass
    /// found; any of its names may be the reason.
    fn accepted_before(&self, host: &str) -> bool {
        !self.rebuilt && self.served_before(host)
    }

    /// Takes what is on disk for the current content, after a program other
    /// than the helper may have changed the file. If it did, what Nginx has
    /// loaded is not known any more: the program may have reloaded it.
    fn reread(&mut self) {
        let found = match fs::read(self.path) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => {
                // Left as it was: the next write replaces the file in any case.
                warn!(%error, "cannot read {}", self.path.display());
                return;
            }
        };
        if found == self.current {
            return;
        }
        self.current = found;
        self.certain = false;
        self.stale = true;
        if let Err(error) = self.note_owed() {
            warn!(%error, "cannot write {}", self.owed.display());
        }
    }

    /// Notes that file and Nginx are about to differ.
    fn note_owed(&self) -> io::Result<()> {
        if self.owed.exists() {
            return Ok(());
        }
        write_state_file(
            &self.owed,
            b"The Nginx site file was changed and Nginx may not have loaded it yet.\n",
        )
    }

    /// Nginx runs what is in the file: nothing is owed any more.
    fn in_line(&mut self) {
        self.certain = true;
        self.stale = false;
        match fs::remove_file(&self.owed) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                // The next pass reloads once more than it has to.
                warn!(%error, "cannot remove {}", self.owed.display());
            }
            _ => {}
        }
    }

    /// Makes Nginx serve `desired` (`None`: no file). `Ok(false)` when the
    /// file already says so, in which case nothing is written or reloaded.
    /// On an error, which is the detail to report, the file is back to what
    /// Nginx runs.
    async fn apply(&mut self, desired: Option<&str>) -> Result<bool, &'static str> {
        let desired = desired.map(str::as_bytes);
        if self.current.as_deref() == desired {
            return Ok(false);
        }
        if let Err(error) = self.note_owed() {
            warn!(%error, "cannot write {}", self.owed.display());
            return Err(WRITE_FAILED);
        }
        if let Err(error) = put(self.path, desired) {
            warn!(%error, "cannot write {}", self.path.display());
            self.put_back();
            return Err(WRITE_FAILED);
        }
        self.current = desired.map(<[u8]>::to_vec);
        let problem = if !nginx_accepts().await {
            self.refused.clone_from(&self.current);
            Some(NGINX_REJECTED)
        } else if !reload_nginx().await {
            // Whether Nginx took any of it is not known.
            self.certain = false;
            Some(RELOAD_FAILED)
        } else {
            None
        };
        match problem {
            None => {
                self.running.clone_from(&self.current);
                self.in_line();
                Ok(true)
            }
            Some(detail) => {
                warn!("{detail}; restoring the previous {}", self.path.display());
                self.put_back();
                Err(detail)
            }
        }
    }

    /// Whether Nginx accepts `desired`, without loading it. Afterwards the
    /// file is what it was.
    async fn test(&mut self, desired: Option<&str>) -> bool {
        let desired = desired.map(str::as_bytes);
        // What Nginx runs it has accepted: `nginx -T` read it in this pass.
        if self.running.as_deref() == desired {
            return true;
        }
        if desired.is_some() && self.refused.as_deref() == desired {
            return false;
        }
        if let Err(error) = self.note_owed().and_then(|()| put(self.path, desired)) {
            warn!(%error, "cannot write {}", self.path.display());
            self.put_back();
            return false;
        }
        self.current = desired.map(<[u8]>::to_vec);
        let accepted = nginx_accepts().await;
        if !accepted {
            self.refused.clone_from(&self.current);
        }
        self.put_back();
        accepted
    }

    /// Puts the file back to what Nginx runs. What is on disk otherwise was
    /// refused or never loaded: if the old content cannot be written back,
    /// the file is removed instead, because the next pass would take it for
    /// what Nginx serves and a refused file would keep Nginx from starting.
    fn put_back(&mut self) {
        if self.current != self.running {
            if let Err(error) = put(self.path, self.running.as_deref()) {
                warn!(%error, "cannot restore {}", self.path.display());
                if put(self.path, None).is_ok() {
                    self.current = None;
                }
                // File and Nginx differ; the note says so to the next pass.
                return;
            }
            self.current.clone_from(&self.running);
        }
        if self.certain {
            self.in_line();
        }
    }

    /// Makes up for a reload that is still owed when no change of this pass
    /// did: an earlier run was stopped between writing the file and
    /// reloading, or a reload failed. Until then Nginx serves something
    /// other than the file says. Returns whether that is settled.
    async fn finish(&mut self) -> bool {
        if !self.stale {
            return true;
        }
        if nginx_accepts().await && reload_nginx().await {
            info!(
                "reloaded Nginx, which had not loaded {} yet",
                self.path.display()
            );
            self.running.clone_from(&self.current);
            self.in_line();
            true
        } else {
            warn!("Nginx could not be reloaded; the next run tries again");
            false
        }
    }

    /// Called when Nginx cannot read its configuration. If that is this
    /// file's doing (someone deleted a certificate it names, say), every
    /// reload of the server fails for all of its sites until the file is
    /// gone. So the file is taken away, and when Nginx can read the rest, the
    /// pass builds it again from what it finds. Returns the configuration
    /// without the file; `None`, with the file back in place, when Nginx's
    /// trouble is somewhere else.
    ///
    /// Taking the file away reloads nothing: Nginx keeps serving what it
    /// loaded last until the pass has a file it accepts, or until its end.
    async fn rebuild_if_broken(&mut self) -> Option<String> {
        let before = self.current.clone()?;
        if let Err(error) = self.note_owed().and_then(|()| put(self.path, None)) {
            warn!(%error, "cannot remove {}", self.path.display());
            return None;
        }
        self.current = None;
        match nginx_dump().await {
            Ok(dump) => {
                warn!(
                    "Nginx cannot read its configuration with {}; the file is built again",
                    self.path.display()
                );
                // Nginx still runs the sites of the file that is gone now.
                self.running = None;
                self.certain = false;
                self.stale = true;
                self.rebuilt = true;
                Some(dump)
            }
            Err(_) => {
                match put(self.path, Some(&before)) {
                    Ok(()) => {
                        self.current = Some(before);
                        if self.certain {
                            self.in_line();
                        }
                    }
                    Err(error) => warn!(%error, "cannot put {} back", self.path.display()),
                }
                None
            }
        }
    }
}

/// Replaces the file with `content` atomically, readable by Nginx, or
/// removes it.
fn put(path: &Path, content: Option<&[u8]>) -> io::Result<()> {
    match content {
        Some(bytes) => write_state_file(path, bytes),
        None => match fs::remove_file(path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        },
    }
}

// ---------------------------------------------------------------------------
// Programs
// ---------------------------------------------------------------------------

/// The Nginx configuration as Nginx itself reads it, every included file.
async fn nginx_dump() -> Result<String> {
    let outcome = execute("nginx", &["-T"], COMMAND_TIMEOUT, MAX_DUMP_BYTES).await;
    if !outcome.success {
        log_output("nginx -T", &outcome);
        return Err(Error::Other(format!(
            "nginx -T {}; nothing was changed, because the names other sites use cannot be \
             checked",
            outcome.ending
        )));
    }
    if outcome.stdout.truncated {
        return Err(Error::Other(format!(
            "what nginx -T printed could not be read to its end (it is more than \
             {MAX_DUMP_BYTES} bytes, or something kept its output open); nothing was changed, \
             because the names other sites use cannot be checked"
        )));
    }
    Ok(String::from_utf8_lossy(&outcome.stdout.bytes).into_owned())
}

async fn nginx_accepts() -> bool {
    succeeded("nginx", &["-t"], COMMAND_TIMEOUT, false).await
}

/// Reloads only: a restart would interrupt every other site of the server.
async fn reload_nginx() -> bool {
    succeeded("systemctl", &["reload", "nginx"], COMMAND_TIMEOUT, false).await
}

/// `host` is a validated hostname, which cannot start with `-`, so it cannot
/// be taken for an option. What Certbot prints goes to the journal either
/// way: after a success it says where the certificate is and when it expires.
async fn request_certificate(host: &str) -> bool {
    let arguments = [
        "certonly",
        "--nginx",
        "--non-interactive",
        "--agree-tos",
        "--register-unsafely-without-email",
        "--cert-name",
        host,
        "-d",
        host,
    ];
    succeeded("certbot", &arguments, CERTBOT_TIMEOUT, true).await
}

async fn delete_certificate(host: &str) -> bool {
    let arguments = ["delete", "--non-interactive", "--cert-name", host];
    succeeded("certbot", &arguments, COMMAND_TIMEOUT, false).await
}

/// Runs a program and says whether it succeeded. What a failed one printed
/// goes to the journal; with `verbose`, what a successful one printed too.
async fn succeeded(program: &str, arguments: &[&str], limit: Duration, verbose: bool) -> bool {
    let outcome = execute(program, arguments, limit, MAX_OUTPUT_BYTES).await;
    let label = format!(
        "{program} {}",
        arguments.first().copied().unwrap_or_default()
    );
    if !outcome.success {
        warn!("{label} {}", outcome.ending);
    }
    if verbose || !outcome.success {
        log_output(&label, &outcome);
    }
    outcome.success
}

/// Copies the end of what a program printed to standard error, for the
/// journal.
fn log_output(label: &str, outcome: &Outcome) {
    for output in [&outcome.stdout, &outcome.stderr] {
        for line in printable_tail(&output.bytes, MAX_LOGGED_BYTES) {
            eprintln!("{label}: {line}");
        }
    }
}

/// The last `limit` bytes of `output` as lines that are safe to print:
/// Certbot repeats what a stranger's server answered, so control characters
/// are replaced.
fn printable_tail(output: &[u8], limit: usize) -> Vec<String> {
    let text = String::from_utf8_lossy(&output[output.len().saturating_sub(limit)..]);
    text.lines()
        .map(|line| {
            line.chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect::<String>()
        })
        .filter(|line| !line.trim().is_empty())
        .collect()
}

/// Output kept from a program, up to a limit.
#[derive(Debug, Default)]
struct Kept {
    bytes: Vec<u8>,
    /// The program printed more than was kept.
    truncated: bool,
}

impl Kept {
    fn push(&mut self, chunk: &[u8], limit: usize) {
        let room = limit.saturating_sub(self.bytes.len());
        self.bytes
            .extend_from_slice(&chunk[..chunk.len().min(room)]);
        self.truncated |= chunk.len() > room;
    }
}

/// How a program ended.
#[derive(Debug, Default)]
struct Outcome {
    /// It ran to its end and exited with status 0.
    success: bool,
    /// How it ended, for messages: "ended with exit status: 1".
    ending: String,
    stdout: Kept,
    stderr: Kept,
}

/// Starts `program` with exactly `arguments` (no shell), waits at most
/// `limit` for it and keeps at most `keep` bytes of each output stream. A
/// program that takes longer is stopped. Output beyond `keep` is read and
/// dropped, so the program never blocks on a full pipe.
async fn execute(program: &str, arguments: &[&str], limit: Duration, keep: usize) -> Outcome {
    let mut outcome = Outcome::default();
    let spawned = Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn();
    let mut child = match spawned {
        Ok(child) => child,
        Err(error) => {
            outcome.ending = format!("could not be started: {error}");
            return outcome;
        }
    };
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let mut stdout_chunk = [0_u8; 4096];
    let mut stderr_chunk = [0_u8; 4096];
    let mut exit = None;
    // Out of time, the program was asked to end.
    let mut asked = false;
    let deadline = sleep(limit);
    tokio::pin!(deadline);
    while exit.is_none() || stdout.is_some() || stderr.is_some() {
        tokio::select! {
            read = read_chunk(&mut stdout, &mut stdout_chunk), if stdout.is_some() => {
                match read {
                    0 => stdout = None,
                    read => outcome.stdout.push(&stdout_chunk[..read], keep),
                }
            }
            read = read_chunk(&mut stderr, &mut stderr_chunk), if stderr.is_some() => {
                match read {
                    0 => stderr = None,
                    read => outcome.stderr.push(&stderr_chunk[..read], keep),
                }
            }
            status = child.wait(), if exit.is_none() => {
                exit = Some(status);
                deadline.as_mut().reset(Instant::now() + DRAIN_GRACE);
            }
            () = &mut deadline => {
                // It gets a moment to clean up after itself (Certbot takes
                // its changes to the Nginx configuration back), during
                // which its output is still read, and is killed after that.
                if exit.is_none() && !asked && ask_to_end(&child).await {
                    asked = true;
                    deadline.as_mut().reset(Instant::now() + TERMINATE_GRACE);
                    continue;
                }
                break;
            }
        }
    }
    let out_of_time = format!(
        "did not finish within {} seconds and was stopped",
        limit.as_secs()
    );
    match exit {
        Some(Ok(_)) if asked => outcome.ending = out_of_time,
        Some(Ok(status)) => {
            outcome.success = status.success();
            outcome.ending = format!("ended with {status}");
        }
        Some(Err(error)) => outcome.ending = format!("could not be waited for: {error}"),
        None => {
            let _ = child.kill().await;
            outcome.ending = out_of_time;
        }
    }
    // Whatever still holds the pipe open may have had more to say.
    outcome.stdout.truncated |= stdout.is_some();
    outcome.stderr.truncated |= stderr.is_some();
    outcome
}

/// Asks a running program to end (SIGTERM). Whether it could be asked.
async fn ask_to_end(child: &tokio::process::Child) -> bool {
    let Some(pid) = child.id() else {
        return false;
    };
    Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|status| status.success())
}

/// Reads the next piece of a program's output; 0 at its end or on an error.
async fn read_chunk<R: AsyncRead + Unpin>(reader: &mut Option<R>, chunk: &mut [u8]) -> usize {
    match reader {
        Some(reader) => reader.read(chunk).await.unwrap_or(0),
        None => 0,
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    use super::*;

    const NOW: u64 = 2_000_000_000;

    fn config() -> SyncConfig {
        SyncConfig {
            requests_path: "/var/lib/careless-tunnel-server/auto-https-requests.json".into(),
            status_path: "/var/lib/careless-tunnel-auto-https/status.json".into(),
            domains: vec!["friend.example".into()],
            addresses: vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))],
            upstream: SocketAddr::from(([127, 0, 0, 1], 9080)),
            nginx_conf: "/etc/nginx/conf.d/careless-tunnel-hosts.conf".into(),
            body_limit: None,
            letsencrypt_dir: "/etc/letsencrypt".into(),
            resolve_overrides: Vec::new(),
            min_interval: Duration::ZERO,
            run_budget: Duration::from_secs(900),
        }
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn claimed(age: u64) -> HostRecord {
        HostRecord {
            last_claimed: NOW - age,
            ..HostRecord::default()
        }
    }

    fn requested(host: &str, last_claimed: u64) -> RequestedHost {
        RequestedHost {
            host: host.into(),
            last_claimed,
        }
    }

    fn state(hosts: &[(&str, HostRecord)]) -> SyncState {
        SyncState {
            version: STATE_VERSION,
            hosts: hosts
                .iter()
                .map(|(host, record)| ((*host).to_owned(), record.clone()))
                .collect(),
            ..SyncState::default()
        }
    }

    fn names(plan: &BTreeMap<String, HostRecord>) -> Vec<&str> {
        plan.keys().map(String::as_str).collect()
    }

    #[test]
    fn a_name_stays_wanted_until_its_newest_claim_is_too_old() {
        let domains = vec!["friend.example".to_owned()];
        let retention = RETENTION.as_secs();
        let remembered = state(&[
            // Not in the requests any more, but claimed within retention.
            ("kept.friend.example", claimed(retention)),
            // One second too old.
            (
                "old.friend.example",
                HostRecord {
                    issued_here: true,
                    last_failure: Some(NOW - 5),
                    failure_detail: CERTIFICATE_FAILED.into(),
                    ..claimed(retention + 1)
                },
            ),
            // Old in the state, claimed again since.
            ("back.friend.example", claimed(retention + 500)),
            // Its domain is not approved any more.
            ("dnd.gone.example", claimed(10)),
        ]);
        let requests = [
            requested("back.friend.example", NOW - 30),
            requested("new.friend.example", NOW - 20),
            // An older claim never replaces a newer one.
            requested("kept.friend.example", NOW - 2 * retention),
            // A claim from the future counts as made now.
            requested("future.friend.example", NOW + 9_999_999),
        ];
        let plan = plan_hosts(&requests, remembered.clone(), &domains, NOW, true);
        assert_eq!(
            names(&plan.wanted),
            [
                "back.friend.example",
                "future.friend.example",
                "kept.friend.example",
                "new.friend.example",
            ]
        );
        assert_eq!(plan.wanted["back.friend.example"].last_claimed, NOW - 30);
        assert_eq!(plan.wanted["future.friend.example"].last_claimed, NOW);
        assert_eq!(
            plan.wanted["kept.friend.example"].last_claimed,
            NOW - retention
        );
        // The given-up name keeps its record, with the moment it was given
        // up and its last failure; the unapproved one is gone altogether.
        assert_eq!(names(&plan.retired), ["old.friend.example"]);
        let given_up = HostRecord {
            issued_here: true,
            last_failure: Some(NOW - 5),
            failure_detail: CERTIFICATE_FAILED.into(),
            retired_at: Some(NOW),
            ..claimed(retention + 1)
        };
        assert_eq!(plan.retired["old.friend.example"], given_up);

        // Given up before: the moment stays the first one. Claimed again: it
        // is wanted like any other name, failure and all.
        let later = NOW + 600;
        let again = state(&[("old.friend.example", given_up.clone())]);
        let plan = plan_hosts(&[], again.clone(), &domains, later, true);
        assert_eq!(plan.retired["old.friend.example"].retired_at, Some(NOW));
        let claim = [requested("old.friend.example", later)];
        let plan = plan_hosts(&claim, again, &domains, later, true);
        assert_eq!(
            plan.wanted["old.friend.example"],
            HostRecord {
                last_claimed: later,
                retired_at: None,
                ..given_up.clone()
            }
        );

        // While the clock is not trusted, age alone gives no name up.
        let plan = plan_hosts(&[], remembered, &domains, NOW, false);
        assert!(plan.wanted.contains_key("old.friend.example"));
        assert!(plan.retired.is_empty());
        // A name that was given up before is not taken back for that: its
        // site would return and its certificate's week would start again.
        let gone = state(&[("old.friend.example", given_up.clone())]);
        let plan = plan_hosts(&[], gone.clone(), &domains, NOW + 600, false);
        assert!(plan.wanted.is_empty());
        assert_eq!(plan.retired["old.friend.example"], given_up);
        // Nor because a clock that was set back makes its last claim look
        // recent: only a claim made after it was given up brings it back.
        let recent_looking = state(&[(
            "old.friend.example",
            HostRecord {
                last_claimed: NOW - 60,
                ..given_up.clone()
            },
        )]);
        let plan = plan_hosts(&[], recent_looking, &domains, NOW - 30, false);
        assert!(plan.wanted.is_empty());
        let claim = [requested("old.friend.example", NOW + 500)];
        let plan = plan_hosts(&claim, gone, &domains, NOW + 600, false);
        assert_eq!(plan.wanted["old.friend.example"].retired_at, None);
        assert!(plan.retired.is_empty());

        // Without any requests the remembered names stay.
        let plan = plan_hosts(
            &[],
            state(&[("kept.friend.example", claimed(5))]),
            &domains,
            NOW,
            true,
        );
        assert_eq!(names(&plan.wanted), ["kept.friend.example"]);
    }

    #[test]
    fn over_the_limit_the_most_recently_claimed_names_win() {
        let domains = vec!["friend.example".to_owned()];
        let remembered: Vec<(String, HostRecord)> = (0..MAX_AUTO_HTTPS_HOSTS as u64)
            .map(|index| {
                (
                    format!("old{index:02}.friend.example"),
                    claimed(100 + index),
                )
            })
            .collect();
        let remembered = SyncState {
            version: STATE_VERSION,
            hosts: remembered.into_iter().collect(),
            ..SyncState::default()
        };
        let requests = [
            requested("new-a.friend.example", NOW - 1),
            requested("new-b.friend.example", NOW - 2),
        ];
        let plan = plan_hosts(&requests, remembered, &domains, NOW, true);
        assert_eq!(plan.wanted.len(), MAX_AUTO_HTTPS_HOSTS);
        assert!(plan.wanted.contains_key("new-a.friend.example"));
        assert!(plan.wanted.contains_key("new-b.friend.example"));
        // The two claimed longest ago made room.
        assert_eq!(
            names(&plan.retired),
            ["old30.friend.example", "old31.friend.example"]
        );
    }

    #[test]
    fn state_file_round_trips_and_is_read_carefully() {
        let written = state(&[
            (
                "dnd.friend.example",
                HostRecord {
                    issued_here: true,
                    ..claimed(10)
                },
            ),
            (
                "maps.friend.example",
                HostRecord {
                    last_failure: Some(NOW - 60),
                    failure_detail: CERTIFICATE_FAILED.into(),
                    failures: 3,
                    requested: true,
                    retired_at: Some(NOW - 5),
                    ..claimed(20)
                },
            ),
        ]);
        assert_eq!(SyncState::parse(&written.to_bytes()), Some(written.clone()));

        let odd = serde_json::json!({
            "version": 1,
            "hosts": {
                "dnd.friend.example": {"last_claimed": NOW + 500, "last_failure": NOW + 900},
                "Bad.friend.example": {"last_claimed": NOW, "issued_here": true},
                "-rf.friend.example": {"last_claimed": NOW, "issued_here": true},
                "long.friend.example": {"last_claimed": 5, "failure_detail": "x".repeat(500)},
            }
        });
        let parsed = SyncState::parse(odd.to_string().as_bytes()).unwrap();
        assert_eq!(
            names(&parsed.hosts),
            ["dnd.friend.example", "long.friend.example"]
        );
        // Times are read as they were saved, whatever the clock says.
        let dnd = &parsed.hosts["dnd.friend.example"];
        assert_eq!(
            (dnd.last_claimed, dnd.last_failure),
            (NOW + 500, Some(NOW + 900))
        );
        assert!(!dnd.issued_here);
        assert_eq!(
            parsed.hosts["long.friend.example"].failure_detail.len(),
            MAX_HOST_DETAIL
        );

        for unreadable in [&b"not json"[..], br#"{"version":2,"hosts":{}}"#, b""] {
            assert_eq!(SyncState::parse(unreadable), None);
        }

        // More names than the helper ever keeps: the newest claims stay.
        let crowded: BTreeMap<String, HostRecord> = (0..MAX_STATE_HOSTS as u64 + 5)
            .map(|index| (format!("h{index:03}.friend.example"), claimed(index)))
            .collect();
        let crowded = SyncState {
            version: STATE_VERSION,
            hosts: crowded,
            // Far more requests than can still count.
            requests: (0..200).map(|index| NOW - 1000 + index * 10).collect(),
            last_run: NOW + 77,
            hold_until: u64::MAX,
        };
        let parsed = SyncState::parse(&crowded.to_bytes()).unwrap();
        assert_eq!(parsed.hosts.len(), MAX_STATE_HOSTS);
        assert!(parsed.hosts.contains_key("h000.friend.example"));
        assert!(
            !parsed
                .hosts
                .contains_key(&format!("h{:03}.friend.example", MAX_STATE_HOSTS))
        );
        assert_eq!(parsed.requests.len(), 2 * REQUEST_BUDGET);
        assert_eq!(parsed.requests.last(), Some(&(NOW + 990)));
        assert_eq!((parsed.last_run, parsed.hold_until), (NOW + 77, u64::MAX));
    }

    /// A state as a pass finds it, with one given-up name.
    fn remembered_at(last_run: u64, hold_until: u64) -> SyncState {
        SyncState {
            version: STATE_VERSION,
            hosts: [(
                "dnd.friend.example".to_owned(),
                HostRecord {
                    last_claimed: NOW + 50,
                    last_failure: Some(NOW + 60),
                    retired_at: Some(NOW + 3 * CERTIFICATE_GRACE.as_secs()),
                    ..HostRecord::default()
                },
            )]
            .into_iter()
            .collect(),
            requests: vec![
                NOW - BUDGET_WINDOW.as_secs() - 1,
                NOW - BUDGET_WINDOW.as_secs() + 1,
                NOW - 5,
                NOW + 3 * BUDGET_WINDOW.as_secs(),
            ],
            last_run,
            hold_until,
        }
    }

    #[test]
    fn with_a_clock_it_can_trust_a_pass_tidies_the_times_it_remembers() {
        let week = BUDGET_WINDOW.as_secs();
        let mut state = remembered_at(NOW - 300, 0);
        let ledger = Ledger::begin(&mut state, NOW);
        assert_eq!(
            ledger,
            Ledger {
                // The one from more than a week ago no longer counts; the one
                // from a future that never came counts for a week from now.
                requests: vec![NOW - week + 1, NOW - 5, NOW + week],
                last_run: NOW - 300,
                hold_until: 0,
                holding: false,
                disturbed: false,
            }
        );
        assert_eq!(state.requests, ledger.requests);
        // Claims and failures cannot be newer than now; a name cannot have
        // been given up later than a week from now.
        assert_eq!(
            state.hosts["dnd.friend.example"],
            HostRecord {
                last_claimed: NOW,
                last_failure: Some(NOW),
                retired_at: Some(NOW + CERTIFICATE_GRACE.as_secs()),
                ..HostRecord::default()
            }
        );

        // The time of the last pass moves on in steps.
        let last_run = |last_run| Ledger::begin(&mut remembered_at(last_run, 0), NOW).last_run;
        let beat = HEARTBEAT.as_secs();
        assert_eq!(last_run(NOW - beat + 1), NOW - beat + 1);
        assert_eq!(last_run(NOW - beat), NOW);
        assert_eq!(last_run(0), NOW);
        // A hold that is over is not kept.
        assert_eq!(
            Ledger::begin(&mut remembered_at(NOW - 300, NOW - 1), NOW).hold_until,
            0
        );
    }

    #[test]
    fn with_a_clock_it_cannot_trust_a_pass_leaves_the_times_alone() {
        let pause = LONG_PAUSE.as_secs();
        let hold = AGE_HOLD.as_secs();
        // The server was off, the clock was set forward, or it was set back:
        // either way the last pass and the clock are too far apart.
        for last_run in [NOW - pause - 1, NOW + pause + 1, NOW + 40 * 365 * 86400] {
            let before = remembered_at(last_run, 0);
            let mut state = before.clone();
            let ledger = Ledger::begin(&mut state, NOW);
            assert!(ledger.disturbed && ledger.holding, "{last_run}");
            assert_eq!(ledger.hold_until, NOW + hold);
            assert_eq!(ledger.last_run, NOW);
            // Nothing is pulled back and nothing is dropped, so every
            // request on record keeps counting.
            assert_eq!(state.hosts, before.hosts, "{last_run}");
            assert_eq!(state.requests, before.requests);
            assert_eq!(ledger.requests, before.requests);
        }
        // Within the hour nothing is wrong.
        for last_run in [NOW - pause, NOW + pause, 0] {
            let ledger = Ledger::begin(&mut remembered_at(last_run, 0), NOW);
            assert!(!ledger.disturbed && !ledger.holding, "{last_run}");
        }

        // The hold lasts across passes, with the state still left alone ...
        let before = remembered_at(NOW - 300, NOW + 4000);
        let mut state = before.clone();
        let ledger = Ledger::begin(&mut state, NOW);
        assert!(ledger.holding && !ledger.disturbed);
        assert_eq!(
            (ledger.hold_until, ledger.last_run),
            (NOW + 4000, NOW - 300)
        );
        assert_eq!(state, before);
        // ... but never longer than a hold is, whatever was saved.
        let ledger = Ledger::begin(&mut remembered_at(NOW - 300, u64::MAX), NOW);
        assert_eq!(ledger.hold_until, NOW + hold);
    }

    #[test]
    fn what_was_noted_during_a_hold_counts_from_now_once_the_clock_moved_forward() {
        let hold = AGE_HOLD.as_secs();
        let eight_days = 8 * 24 * 60 * 60;
        // A hold began at `began` by the clock of that time. A pass in it
        // noted a request, a failure and a name it gave up at `at`.
        let noted = |began: u64, at: u64| SyncState {
            version: STATE_VERSION,
            hosts: [(
                "dnd.friend.example".to_owned(),
                HostRecord {
                    last_claimed: began - 50,
                    last_failure: Some(at),
                    retired_at: Some(at),
                    ..HostRecord::default()
                },
            )]
            .into_iter()
            .collect(),
            requests: vec![began - 100, at, at + eight_days + 5],
            last_run: began + 10,
            hold_until: began + hold,
        };

        // The clock was eight days behind then and is right now. What was
        // noted would look eight days old; it counts from now instead. What
        // is older than that hold, or ahead of the clock, is left alone.
        let began = NOW - eight_days;
        let mut state = noted(began, began + 20);
        let ledger = Ledger::begin(&mut state, NOW);
        assert!(ledger.disturbed && ledger.holding);
        assert_eq!(state.requests, [began - 100, NOW, NOW + 25]);
        assert_eq!(ledger.requests, state.requests);
        assert_eq!(
            state.hosts["dnd.friend.example"],
            HostRecord {
                last_claimed: began - 50,
                last_failure: Some(NOW),
                retired_at: Some(NOW),
                ..HostRecord::default()
            }
        );

        // A clock that moved back: what was noted lies ahead, which only
        // makes it count for longer. Nothing is touched.
        let before = noted(NOW + eight_days, NOW + eight_days + 20);
        let mut state = before.clone();
        assert!(Ledger::begin(&mut state, NOW).disturbed);
        assert_eq!(state, before);
        // Nor without a hold that was on: those times were not in doubt.
        let before = SyncState {
            hold_until: 0,
            ..noted(began, began + 20)
        };
        let mut state = before.clone();
        assert!(Ledger::begin(&mut state, NOW).disturbed);
        assert_eq!(state, before);
    }

    #[test]
    fn a_name_waits_longer_after_each_failure_in_a_row() {
        let quarter = FAILURE_BACKOFF.as_secs();
        assert_eq!(backoff(0), quarter);
        assert_eq!(backoff(1), quarter);
        assert_eq!(backoff(2), 2 * quarter);
        assert_eq!(backoff(3), 4 * quarter);
        assert_eq!(backoff(5), 16 * quarter);
        assert_eq!(backoff(6), MAX_FAILURE_BACKOFF.as_secs());
        assert_eq!(backoff(u32::MAX), MAX_FAILURE_BACKOFF.as_secs());

        let mut record = claimed(10);
        assert!(!record.backing_off(NOW));
        record.fail(NOW - quarter, CERTIFICATE_FAILED);
        assert_eq!(record.failures, 1);
        assert!(!record.backing_off(NOW));
        assert!(record.backing_off(NOW - 1));
        record.fail(NOW - quarter, NGINX_REJECTED);
        assert_eq!(
            (record.failures, record.failure_detail.as_str()),
            (2, NGINX_REJECTED)
        );
        assert!(record.backing_off(NOW));
        assert!(!record.backing_off(NOW + quarter));
        // A success starts the count again.
        record.clear_failure();
        assert_eq!(record, claimed(10));
    }

    #[test]
    fn given_up_names_are_remembered_only_as_long_as_it_matters() {
        let backoff = FAILURE_BACKOFF.as_secs();
        let grace = CERTIFICATE_GRACE.as_secs();
        let given_up = |issued_here, failed_ago: Option<u64>, retired_ago| HostRecord {
            issued_here,
            last_failure: failed_ago.map(|ago| NOW - ago),
            failures: u32::from(failed_ago.is_some()),
            retired_at: Some(NOW - retired_ago),
            ..claimed(RETENTION.as_secs() + 1)
        };
        let mut retired: BTreeMap<String, HostRecord> = [
            ("plain.friend.example", given_up(false, None, 5)),
            (
                "failed.friend.example",
                given_up(false, Some(backoff - 1), 5),
            ),
            ("waited.friend.example", given_up(false, Some(backoff), 5)),
            ("fresh.friend.example", given_up(true, None, grace - 1)),
            ("due.friend.example", given_up(true, None, grace)),
        ]
        .into_iter()
        .map(|(host, record)| (host.to_owned(), record))
        .collect();
        forget_settled(&mut retired, NOW);
        assert_eq!(
            names(&retired),
            [
                "due.friend.example",
                "failed.friend.example",
                "fresh.friend.example",
            ]
        );
        assert!(certificate_due(&retired, NOW));
        retired.remove("due.friend.example");
        assert!(!certificate_due(&retired, NOW));
    }

    #[test]
    fn the_state_has_room_for_every_certificate_that_waits_to_be_deleted() {
        let wanted: BTreeMap<String, HostRecord> = (0..MAX_AUTO_HTTPS_HOSTS as u64)
            .map(|index| (format!("w{index:02}.friend.example"), claimed(index)))
            .collect();
        let given_up = |issued_here, age| HostRecord {
            issued_here,
            retired_at: Some(NOW - 5),
            last_failure: Some(NOW - 5),
            failures: 1,
            ..claimed(age)
        };
        // Every name that was wanted a week ago was pushed out, and a whole
        // week's budget of certificates was obtained and given up since.
        let with_certificate = MAX_AUTO_HTTPS_HOSTS + REQUEST_BUDGET;
        let mut retired: BTreeMap<String, HostRecord> = (0..with_certificate as u64)
            .map(|index| {
                (
                    format!("c{index:02}.friend.example"),
                    given_up(true, 500 + index),
                )
            })
            .collect();
        // Names that only have a failure to remember are claimed more
        // recently than all of them.
        retired.extend((0..20).map(|index| {
            (
                format!("f{index:02}.friend.example"),
                given_up(false, index),
            )
        }));
        let kept = SyncState::parse(&state_bytes(&wanted, &retired, &Ledger::default())).unwrap();
        assert_eq!(kept.hosts.len(), MAX_STATE_HOSTS);
        let kept_with_certificate = kept
            .hosts
            .values()
            .filter(|record| record.retired_at.is_some() && record.issued_here)
            .count();
        assert_eq!(kept_with_certificate, with_certificate);
        assert!(wanted.keys().all(|host| kept.hosts.contains_key(host)));

        // However long the names are, the file stays one the helper reads
        // back, and the wanted names are all in it.
        let long = |prefix: &str, index: usize| {
            let label = format!("{prefix}{index:03}{}", "x".repeat(54));
            format!("{label}.{label}.{label}.{label}.friend.example")
        };
        let wanted: BTreeMap<String, HostRecord> = (0..MAX_AUTO_HTTPS_HOSTS)
            .map(|index| (long("w", index), given_up(true, 5)))
            .collect();
        let retired: BTreeMap<String, HostRecord> = (0..2 * REQUEST_BUDGET)
            .map(|index| {
                let record = HostRecord {
                    failure_detail: "x".repeat(MAX_HOST_DETAIL),
                    ..given_up(true, 500)
                };
                (long("c", index), record)
            })
            .collect();
        let ledger = Ledger {
            requests: vec![NOW; 2 * REQUEST_BUDGET],
            ..Ledger::default()
        };
        let bytes = state_bytes(&wanted, &retired, &ledger);
        assert!(
            bytes.len() as u64 <= MAX_STATE_FILE_BYTES,
            "{}",
            bytes.len()
        );
        let kept = SyncState::parse(&bytes).unwrap();
        assert!(wanted.keys().all(|host| kept.hosts.contains_key(host)));
        assert!(kept.hosts.len() > wanted.len());
    }

    const DUMP: &str = r#"# configuration file /etc/nginx/nginx.conf:
user www-data;
http {
    # server_name commented.example;
    map $host $backend { server_name.example 1; }
    include /etc/nginx/conf.d/*.conf;
    server {
        listen 80 default_server;
        server_name _ "" ~^(?<sub>.+)\.regex\.example$;
        return 444;
    }
}

# configuration file /etc/nginx/conf.d/blog.conf:
server {
    listen 443 ssl;
    server_name Blog.Example.org
                www.example.org   # trailing comment; not.a.name.example
                "quoted.example.org";
    ssl_certificate /etc/letsencrypt/live/blog.example.org/fullchain.pem;
    location / { return 200 'server_name in.a.string.example;'; }
}
server { server_name *.wild.example.org .dot.example.org mail.*; add_header X-Brace "${host}"; }
server{server_name tight.example.org;}

# configuration file /etc/nginx/conf.d/careless-tunnel-hosts.conf:
server {
    listen 80;
    server_name dnd.friend.example;
}

# configuration file /etc/nginx/conf.d/zz-last.conf:
server { server_name last.example.org; }
"#;

    fn own() -> PathBuf {
        PathBuf::from("/etc/nginx/conf.d/careless-tunnel-hosts.conf")
    }

    #[test]
    fn names_of_other_sites_are_collected_from_the_dump() {
        let sites = other_sites(DUMP, &own()).unwrap();
        let exact: Vec<&str> = sites.exact.iter().map(String::as_str).collect();
        assert_eq!(
            exact,
            [
                "blog.example.org",
                "dot.example.org",
                "last.example.org",
                "quoted.example.org",
                "tight.example.org",
                "www.example.org",
            ]
        );
        let below: Vec<&str> = sites.below.iter().map(String::as_str).collect();
        assert_eq!(below, [".dot.example.org", ".wild.example.org"]);
        let above: Vec<&str> = sites.above.iter().map(String::as_str).collect();
        assert_eq!(above, ["mail."]);
        // The helper's own file is left out, names and text.
        assert!(!sites.text.contains("dnd.friend.example"));
        assert!(sites.text.contains("/live/blog.example.org/"));

        // With another own file, the same dump makes that name a conflict.
        let sites = other_sites(DUMP, Path::new("/etc/nginx/conf.d/other.conf")).unwrap();
        assert!(sites.conflicts("dnd.friend.example"));
    }

    #[test]
    fn a_name_conflicts_with_exact_wildcard_and_leading_dot_names() {
        let sites = other_sites(DUMP, &own()).unwrap();
        for taken in [
            "blog.example.org",
            "quoted.example.org",
            "tight.example.org",
            "last.example.org",
            // *.wild.example.org: anything below, at any depth.
            "a.wild.example.org",
            "a.b.wild.example.org",
            // .dot.example.org: the name itself and anything below.
            "dot.example.org",
            "a.dot.example.org",
            // mail.*: anything after the prefix.
            "mail.friend.example",
        ] {
            assert!(sites.conflicts(taken), "{taken}");
        }
        for free in [
            "dnd.friend.example",
            // A wildcard does not cover its own suffix.
            "wild.example.org",
            "notwild.example.org",
            "xdot.example.org",
            "example.org",
            "webmail.friend.example",
            // Comments, strings, map entries and regular expressions are not names.
            "commented.example",
            "not.a.name.example",
            "in.a.string.example",
            "server_name.example",
            "sub.regex.example",
        ] {
            assert!(!sites.conflicts(free), "{free}");
        }
    }

    #[test]
    fn a_file_that_cannot_be_read_to_its_end_fails_the_check() {
        let dump = "# configuration file /etc/nginx/conf.d/odd.conf:\n\
                    server { add_header X \"never closed; }\n\
                    server { server_name hidden.example.org; }\n";
        let error = other_sites(dump, &own()).unwrap_err().to_string();
        assert!(error.contains("/etc/nginx/conf.d/odd.conf"), "{error}");
        // An escaped quote does not end the value.
        let tokens = tokenize(r#"a "b \" c" 'd \' e' f\ g;"#).unwrap();
        assert_eq!(
            tokens,
            [
                Token::Word("a".into()),
                Token::Word("b \" c".into()),
                Token::Word("d ' e".into()),
                Token::Word("f g".into()),
                Token::Mark,
            ]
        );
        assert_eq!(tokenize("'open"), None);
    }

    fn facts(conflict: bool, certificate: bool, resolved: &[&str]) -> HostFacts {
        HostFacts {
            conflict,
            certificate,
            resolved: resolved.iter().map(|address| ip(address)).collect(),
        }
    }

    #[test]
    fn decisions_follow_a_fixed_order() {
        let here = [ip("203.0.113.7")];
        let fresh = claimed(10);
        let failed = |seconds_ago| HostRecord {
            last_failure: Some(NOW - seconds_ago),
            failure_detail: CERTIFICATE_FAILED.into(),
            ..claimed(10)
        };
        let within = |budget_left| {
            move |facts: &HostFacts, record: &HostRecord, planned| {
                decide(facts, record, &here, NOW, planned, budget_left)
            }
        };
        let decide = within(usize::MAX);

        // A conflict beats everything, even an existing certificate.
        assert_eq!(
            decide(&facts(true, true, &["203.0.113.7"]), &fresh, 0),
            Decision::Conflict
        );
        // A certificate is served without looking at DNS, failures or the budget.
        assert_eq!(
            decide(&facts(false, true, &[]), &failed(1), MAX_CERTBOT_RUNS),
            Decision::Serve
        );
        // DNS comes before the backoff and the budget.
        assert_eq!(
            decide(&facts(false, false, &[]), &failed(1), MAX_CERTBOT_RUNS),
            Decision::Dns(String::new())
        );
        assert_eq!(
            decide(&facts(false, false, &["198.51.100.9"]), &fresh, 0),
            Decision::Dns("198.51.100.9".into())
        );
        // A recent failure waits; an old one does not.
        let resolves = facts(false, false, &["203.0.113.7"]);
        let backoff = FAILURE_BACKOFF.as_secs();
        assert_eq!(
            decide(&resolves, &failed(backoff - 1), 0),
            Decision::BackOff(CERTIFICATE_FAILED.into())
        );
        assert_eq!(decide(&resolves, &failed(backoff), 0), Decision::Request);
        // The budget of one pass.
        assert_eq!(
            decide(&resolves, &fresh, MAX_CERTBOT_RUNS - 1),
            Decision::Request
        );
        assert_eq!(decide(&resolves, &fresh, MAX_CERTBOT_RUNS), Decision::Later);
        // The budget of the week: what is left of it is all a pass may use.
        assert_eq!(within(2)(&resolves, &fresh, 1), Decision::Request);
        assert_eq!(within(2)(&resolves, &fresh, 2), Decision::OverBudget);
        assert_eq!(within(0)(&resolves, &fresh, 0), Decision::OverBudget);
        // It does not touch a name that needs no request.
        assert_eq!(
            within(0)(&facts(false, true, &[]), &fresh, 0),
            Decision::Serve
        );
    }

    #[test]
    fn one_pass_requests_a_limited_number_of_certificates_in_name_order() {
        let here = [ip("203.0.113.7")];
        let wanted: BTreeMap<String, HostRecord> = (0..8)
            .map(|index| (format!("h{index}.friend.example"), claimed(10)))
            .collect();
        let mut known: BTreeMap<String, HostFacts> = wanted
            .keys()
            .map(|host| (host.clone(), facts(false, false, &["203.0.113.7"])))
            .collect();
        // One that needs no request does not use up the budget.
        known.insert("h1.friend.example".into(), facts(false, true, &[]));
        let decisions = decide_all(&wanted, &known, &here, NOW, usize::MAX);
        let of = |wanted: Decision| -> Vec<&str> {
            decisions
                .iter()
                .filter(|(_, decision)| *decision == wanted)
                .map(|(host, _)| host.as_str())
                .collect()
        };
        assert_eq!(of(Decision::Serve), ["h1.friend.example"]);
        assert_eq!(
            of(Decision::Request),
            [
                "h0.friend.example",
                "h2.friend.example",
                "h3.friend.example",
                "h4.friend.example",
                "h5.friend.example",
            ]
        );
        assert_eq!(
            of(Decision::Later),
            ["h6.friend.example", "h7.friend.example"]
        );
    }

    #[test]
    fn the_dns_check_accepts_only_this_servers_addresses() {
        let here = [ip("203.0.113.7"), ip("2001:db8::7")];
        assert_eq!(dns_problem(&[ip("203.0.113.7")], &here), None);
        assert_eq!(
            dns_problem(&[ip("2001:db8::7"), ip("203.0.113.7")], &here),
            None
        );
        // An IPv4 address in its IPv6 form is the same address.
        assert_eq!(dns_problem(&[ip("::ffff:203.0.113.7")], &here), None);
        assert_eq!(dns_problem(&[], &here), Some(String::new()));
        // One address elsewhere is enough; the detail lists all of them,
        // sorted and once each.
        assert_eq!(
            dns_problem(
                &[
                    ip("2001:db8::99"),
                    ip("203.0.113.7"),
                    ip("198.51.100.9"),
                    ip("198.51.100.9"),
                ],
                &here
            ),
            Some("198.51.100.9, 203.0.113.7, 2001:db8::99".into())
        );
        // Too many to fit: whole addresses only.
        let many: Vec<IpAddr> = (0..40)
            .map(|index| IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 2, 3, 4, 5, 0x1000 + index)))
            .collect();
        let detail = dns_problem(&many, &here).unwrap();
        assert!(detail.len() <= MAX_HOST_DETAIL, "{detail}");
        assert!(
            detail
                .split(", ")
                .all(|address| address.parse::<IpAddr>().is_ok()),
            "{detail}"
        );
    }

    const FULL_SITE: &str = r#"server {
    listen 80;
    server_name dnd.friend.example;
    location / {
        return 301 https://dnd.friend.example$request_uri;
    }
}
server {
    listen 443 ssl;
    server_name dnd.friend.example;
    ssl_certificate /etc/letsencrypt/live/dnd.friend.example/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/dnd.friend.example/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    location / {
        proxy_pass http://127.0.0.1:9080;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
"#;

    const BOOTSTRAP_SITE: &str = r#"server {
    listen 80;
    server_name new.friend.example;
    location / {
        return 404;
    }
}
"#;

    fn hosts(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    #[test]
    fn sites_are_rendered_like_the_installers() {
        let config = config();
        assert_eq!(render(&config, &BTreeSet::new(), &[]), None);

        let rendered = render(&config, &hosts(&["dnd.friend.example"]), &[]).unwrap();
        assert_eq!(rendered, format!("{MANAGED_HEADER}{FULL_SITE}"));
        assert!(rendered.starts_with("# Managed by careless-tunnel auto-https-sync, do not edit"));
        assert_eq!(MANAGED_HEADER.lines().count(), 1);

        // While a certificate is requested: the names that have one keep
        // their site, the others answer 404 on port 80 only. Name order.
        let rendered = render(
            &config,
            &hosts(&["dnd.friend.example"]),
            &["new.friend.example".into(), "dnd.friend.example".into()],
        )
        .unwrap();
        assert_eq!(
            rendered,
            format!("{MANAGED_HEADER}{FULL_SITE}{BOOTSTRAP_SITE}")
        );
        assert!(!BOOTSTRAP_SITE.contains("proxy_pass"));

        // What the reader of a rendered file sees is what the name check
        // would see: exactly the hostnames, nothing else.
        let sites = other_sites(&rendered, Path::new("/elsewhere.conf")).unwrap();
        assert_eq!(
            sites.exact,
            hosts(&["dnd.friend.example", "new.friend.example"])
        );
        assert!(sites.below.is_empty() && sites.above.is_empty());
    }

    #[test]
    fn rendering_follows_the_settings() {
        let mut config = config();
        config.body_limit = Some("256m".into());
        config.upstream = "[::1]:9080".parse().unwrap();
        config.addresses.push(ip("2001:db8::7"));
        config.letsencrypt_dir = "/srv/letsencrypt/".into();
        let site = full_site(&config, "dnd.friend.example");
        assert!(site.contains(
            "        proxy_pass http://[::1]:9080;\n        client_max_body_size 256m;\n"
        ));
        assert!(site.contains("    listen 80;\n    listen [::]:80;\n    server_name"));
        assert!(site.contains("    listen 443 ssl;\n    listen [::]:443 ssl;\n    server_name"));
        assert!(site.contains(
            "    ssl_certificate /srv/letsencrypt/live/dnd.friend.example/fullchain.pem;\n"
        ));
        assert!(site.contains(&certificate_marker("dnd.friend.example")));
        assert!(
            bootstrap_site(&config, "new.friend.example")
                .contains("    listen 80;\n    listen [::]:80;\n")
        );
        // Without a limit or an IPv6 address neither line appears.
        let plain = full_site(&self::config(), "dnd.friend.example");
        assert!(!plain.contains("client_max_body_size") && !plain.contains("[::]"));
    }

    #[test]
    fn settings_that_would_change_the_meaning_of_the_file_are_refused() {
        assert_eq!(
            check_config(&config()).unwrap(),
            PathBuf::from("/var/lib/careless-tunnel-auto-https").join(STATE_FILE)
        );
        for directory in [
            "/etc/lets encrypt",
            "/etc/letsencrypt;",
            "/etc/$letsencrypt",
            "/etc/\"letsencrypt\"",
            "/etc/letsencrypt\n",
            "",
        ] {
            let mut config = config();
            config.letsencrypt_dir = directory.into();
            assert!(check_config(&config).is_err(), "{directory:?}");
        }
        // The helper's own state file is not available as --status or --requests.
        let mut config = config();
        config.status_path = config.status_path.with_file_name(STATE_FILE);
        assert!(check_config(&config).is_err());
        let mut config = self::config();
        config.requests_path = config.status_path.with_file_name(STATE_FILE);
        assert!(check_config(&config).is_err());
    }

    #[test]
    fn program_output_is_made_safe_for_the_journal() {
        let output = b"first line\n\x1b[31mred\x1b[0m\ttab\r\n\n   \nlast \xff line\n";
        assert_eq!(
            printable_tail(output, 1024),
            ["first line", " [31mred [0m tab", "last \u{fffd} line"]
        );
        // Only the end is kept.
        assert_eq!(printable_tail(b"one\ntwo\nthree\n", 6), ["three"]);
        assert!(printable_tail(b"", 16).is_empty());

        let mut kept = Kept::default();
        kept.push(b"abcd", 6);
        assert!(!kept.truncated);
        kept.push(b"efgh", 6);
        kept.push(b"ijkl", 6);
        assert_eq!(kept.bytes, b"abcdef");
        assert!(kept.truncated);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn programs_are_run_without_a_shell_within_limits() {
        let second = Duration::from_secs(20);
        // Arguments arrive as they are: nothing interprets them.
        let outcome = execute("printf", &["%s", "$(id); `id` | x"], second, 1024).await;
        assert!(outcome.success, "{}", outcome.ending);
        assert_eq!(outcome.stdout.bytes, b"$(id); `id` | x");

        let outcome = execute(
            "sh",
            &["-c", "echo out; echo err >&2; exit 3"],
            second,
            1024,
        )
        .await;
        assert!(!outcome.success);
        assert!(outcome.ending.contains('3'), "{}", outcome.ending);
        assert_eq!(outcome.stdout.bytes, b"out\n");
        assert_eq!(outcome.stderr.bytes, b"err\n");

        // More output than is kept neither blocks the program nor fails it.
        let flood = "i=0; while [ $i -lt 20000 ]; do echo 0123456789; i=$((i+1)); done";
        let outcome = execute("sh", &["-c", flood], second, 1000).await;
        assert!(outcome.success, "{}", outcome.ending);
        assert_eq!(outcome.stdout.bytes.len(), 1000);
        assert!(outcome.stdout.truncated);

        // A program that takes too long is stopped.
        let started = std::time::Instant::now();
        let outcome = execute("sleep", &["30"], Duration::from_millis(200), 1024).await;
        assert!(!outcome.success);
        assert!(
            outcome.ending.contains("did not finish"),
            "{}",
            outcome.ending
        );
        assert!(started.elapsed() < Duration::from_secs(10));

        // It is asked to end before it is killed, so that it can clean up.
        let marker = std::env::temp_dir().join(format!(
            "careless-tunnel-sync-cleaned-up-{}",
            std::process::id()
        ));
        let _ = fs::remove_file(&marker);
        // What it says while it does so is still heard.
        let cleans_up = r#"trap 'kill $!; touch "$0"; echo tidied up; exit 0' TERM
            sleep 30 >/dev/null 2>&1 &
            wait"#;
        let outcome = execute(
            "sh",
            &["-c", cleans_up, marker.to_str().unwrap()],
            Duration::from_secs(1),
            1024,
        )
        .await;
        assert!(!outcome.success);
        assert!(marker.exists(), "{}", outcome.ending);
        assert_eq!(outcome.stdout.bytes, b"tidied up\n");
        assert!(
            outcome.ending.contains("did not finish"),
            "{}",
            outcome.ending
        );
        let _ = fs::remove_file(&marker);

        // Something left behind that keeps the output open does not hold up
        // the caller for long after the program itself ended. What was read
        // counts as incomplete: more could have followed.
        let started = std::time::Instant::now();
        let outcome = execute("sh", &["-c", "sleep 4 & echo done"], second, 1024).await;
        assert!(outcome.success, "{}", outcome.ending);
        assert_eq!(outcome.stdout.bytes, b"done\n");
        assert!(outcome.stdout.truncated);
        assert!(started.elapsed() < Duration::from_secs(10));

        let outcome = execute("careless-tunnel-no-such-program", &[], second, 1024).await;
        assert!(!outcome.success);
        assert!(outcome.ending.contains("could not be started"));
    }
}
