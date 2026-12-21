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
    fs::{self, File},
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
    /// most recently claimed win). Anything else is dropped without an error,
    /// because the writer is not trusted.
    pub fn parse_filtered(bytes: &[u8], domains: &[String], now: u64, limit: usize) -> Self {
        let Ok(file) = serde_json::from_slice::<Self>(bytes) else {
            return Self::new(Vec::new());
        };
        if file.version != FILE_VERSION {
            return Self::new(Vec::new());
        }
        let mut hosts: Vec<RequestedHost> = Vec::new();
        for entry in file.hosts {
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
        Self::new(hosts)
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
    /// states, hostnames that are not normalized and an unknown file version
    /// are skipped; details are cut to [`MAX_HOST_DETAIL`] bytes.
    pub fn parse_statuses(bytes: &[u8]) -> Vec<HostStatus> {
        let Ok(file) = serde_json::from_slice::<Self>(bytes) else {
            return Vec::new();
        };
        if file.version != FILE_VERSION {
            return Vec::new();
        }
        file.hosts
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
            .collect()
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
pub fn read_state_file(path: &Path) -> io::Result<Option<Vec<u8>>> {
    // Both files are replaced by renaming a new one into place, so the path
    // can change between the look and the open. That is the writer at work,
    // not an attack: look again a few times before giving up.
    let mut attempts = 0;
    loop {
        attempts += 1;
        match read_state_file_once(path) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted && attempts < 4 => continue,
            result => return result,
        }
    }
}

/// One attempt; `Interrupted` means the path was replaced while it was read.
fn read_state_file_once(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let link = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !link.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", path.display()),
        ));
    }
    let replaced = || {
        io::Error::new(
            io::ErrorKind::Interrupted,
            format!("{} changed while it was being opened", path.display()),
        )
    };
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Err(replaced()),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    // The opened file must be the regular file that was checked, not
    // something swapped in between the two looks.
    if !metadata.is_file() || !same_file(&link, &metadata) {
        return Err(replaced());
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

#[cfg(unix)]
fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
fn same_file(_: &fs::Metadata, _: &fs::Metadata) -> bool {
    true
}

/// Replaces `path` atomically with `bytes` (temporary file in the same
/// directory, then rename), readable by everyone and writable by the owner.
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
            file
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
        for garbage in [&b"not json"[..], br#"{"version":2,"hosts":[]}"#, b""] {
            assert!(
                RequestsFile::parse_filtered(garbage, &domains(), now, 32)
                    .hosts
                    .is_empty()
            );
        }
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
        assert_eq!(StatusFile::parse_statuses(&bytes), statuses);

        let odd = serde_json::json!({
            "version": 1,
            "hosts": {
                "dnd.friend.example": {"state": "ready"},
                "new.friend.example": {"state": "brand-new-state", "detail": ""},
                "Bad.friend.example": {"state": "ready", "detail": ""},
                "long.friend.example": {"state": "failed", "detail": "é".repeat(200)},
            }
        });
        let parsed = StatusFile::parse_statuses(odd.to_string().as_bytes());
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0], statuses[0]);
        assert_eq!(parsed[1].host, "long.friend.example");
        assert!(parsed[1].detail.len() <= MAX_HOST_DETAIL);
        assert!(parsed[1].detail.chars().all(|c| c == 'é'));
        assert!(StatusFile::parse_statuses(b"nope").is_empty());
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
        }
        fs::remove_dir_all(&directory).unwrap();
    }
}
