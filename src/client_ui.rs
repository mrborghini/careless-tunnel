//! Local client dashboard for owner mode.
//!
//! Serves a small embedded web UI on a loopback address (default
//! `http://127.0.0.1:24532`) that shows the live tunnel state, probes whether
//! each local app is listening, and lets the owner add, edit, or remove
//! mappings. Edits are validated with the command-line parser, optionally
//! persisted to `--config`, and pushed to the owner loop through an
//! [`OwnerLink`], which renegotiates the session with the server.
//!
//! The dashboard never sees the tunnel token. Requests must carry a loopback
//! `Host` with the dashboard's exact port (DNS-rebinding protection), and
//! every state change needs an `Origin` naming that same host and port plus a
//! per-process CSRF token. Mappings can never forward traffic to the
//! dashboard itself or to the shutdown-inhibitor API ([`ReservedSockets`]).

mod bounded;
mod security;
mod spec;
mod store;

use std::{
    collections::{HashMap, HashSet},
    io::Write,
    net::{IpAddr, SocketAddr},
    path::{Path as FsPath, PathBuf},
    sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Request, State, rejection::JsonRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::{
    net::TcpStream,
    sync::{Mutex as AsyncMutex, Semaphore, watch},
    task::JoinHandle,
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

pub use security::{CONTENT_SECURITY_POLICY, CSRF_HEADER};
pub use spec::{
    MAX_LABEL_CHARS, OwnerSpec, RESERVED_DASHBOARD, RESERVED_INHIBIT_API, ReservedSockets,
};

use crate::{
    auto_https::BUDGET_EXHAUSTED,
    cli::OwnerConfig,
    domain::DomainSpec,
    error::{Error, Result},
    protocol::{HostState, MAX_AUTO_HTTPS_HOSTS, PortProtocol, PortSpec, ServerInfo},
    tunnel,
};
use bounded::BoundedListener;
use security::LocalOrigin;
use store::{LabeledSpec, MappingStore};

/// Default dashboard address: loopback and an uncommon port.
pub const DEFAULT_UI_BIND: &str = "127.0.0.1:24532";
/// The dashboard URL for [`DEFAULT_UI_BIND`], as installers and `invite` print it.
pub const DEFAULT_UI_URL: &str = "http://127.0.0.1:24532";
/// How long the local port health probe waits for a TCP connect.
pub const PROBE_TIMEOUT: Duration = Duration::from_millis(250);
/// Probe results are reused for this long, so frequent status polls (or
/// several open tabs) do not turn into a stream of local connects.
pub const PROBE_CACHE_TTL: Duration = Duration::from_secs(1);
/// File written next to `--config` once owner mode knows whether the
/// dashboard runs: the dashboard URL plus a newline, or `headless\n`.
pub const READY_FILE_NAME: &str = "dashboard.url";
/// [`READY_FILE_NAME`] content when no dashboard is running.
pub const READY_HEADLESS: &str = "headless\n";
const MAX_CONCURRENT_PROBES: usize = 64;
const MAX_BODY_BYTES: usize = 16 * 1024;
const MAX_REPLACE_MAPPINGS: usize = 256;
const MAX_ERROR_CHARS: usize = 300;
const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

const INDEX_HTML: &str = include_str!("client_ui/index.html");
const APP_JS: &str = include_str!("client_ui/app.js");
const STYLES_CSS: &str = include_str!("client_ui/styles.css");

/// Dashboard options parsed from the owner command line.
#[derive(Debug, Clone, Default)]
pub struct ClientUiOptions {
    /// Loopback address to serve on; `None` disables the dashboard.
    pub bind: Option<SocketAddr>,
    /// JSON file that stores mappings edited in the dashboard.
    pub config_path: Option<PathBuf>,
}

/// Refuses dashboard addresses that other machines could reach.
pub fn ensure_loopback(bind: SocketAddr) -> Result<()> {
    if bind.ip().is_loopback() {
        return Ok(());
    }
    Err(Error::Cli(format!(
        "--ui-bind {bind} is not a loopback address: the client dashboard manages local \
         forwarding, so it must stay on this computer (for example 127.0.0.1:24532 or \
         [::1]:24532); use --no-ui to disable it"
    )))
}

/// Live owner tunnel state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    Connecting,
    Connected,
    Reconnecting,
    Error,
    /// No mappings: the owner stays offline until one is added.
    Paused,
}

impl ConnectionState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Connecting => "connecting",
            Self::Connected => "connected",
            Self::Reconnecting => "reconnecting",
            Self::Error => "error",
            Self::Paused => "paused",
        }
    }
}

/// One mapping as shown and edited in the dashboard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapping {
    pub spec: OwnerSpec,
    /// User-set friendly name; `None` uses the automatic name.
    pub label: Option<String>,
    /// Also given on the command line, so it returns after a restart.
    pub from_command_line: bool,
}

impl Mapping {
    pub fn new(spec: OwnerSpec) -> Self {
        Self {
            spec,
            label: None,
            from_command_line: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClientUiState {
    pub connection: ConnectionState,
    /// Human-friendly description of the last connection failure.
    pub last_error: Option<String>,
    pub connected_since: Option<SystemTime>,
    pub ever_connected: bool,
    pub mappings: Vec<Mapping>,
    /// Incremented on every mapping change (optimistic concurrency for PUT).
    pub revision: u64,
    /// What the server last said about itself. Kept across disconnects.
    pub server_info: Option<ServerInfo>,
    /// The address the server was last reached at. Kept across disconnects.
    /// It is what a DNS record for an automatic HTTPS name has to point to.
    pub server_ip: Option<IpAddr>,
    /// The mapping the server refused when it last rejected the session.
    pub refused: Option<OwnerSpec>,
}

struct Shared {
    state: Arc<RwLock<ClientUiState>>,
    reload: watch::Sender<Vec<OwnerSpec>>,
    /// Serializes mapping edits across validation, saving, and publishing.
    edits: AsyncMutex<()>,
    store: Option<MappingStore>,
    server: String,
    public_host: String,
    target_ip: IpAddr,
    /// The dashboard's own socket and the inhibitor API (with poweroff).
    reserved: ReservedSockets,
    /// Mappings from the command line, which come back after a restart.
    command_line: Vec<OwnerSpec>,
    prober: Prober,
}

impl Shared {
    fn read(&self) -> RwLockReadGuard<'_, ClientUiState> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, ClientUiState> {
        self.state.write().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The owner loop's side of the dashboard: current mappings, change
/// notifications (edits and reconnect requests), and status reporting.
pub struct OwnerLink {
    shared: Arc<Shared>,
    reload: watch::Receiver<Vec<OwnerSpec>>,
}

impl OwnerLink {
    /// Current mappings as wire-level routes; marks them as seen.
    pub fn mappings(&mut self) -> (Vec<PortSpec>, Vec<DomainSpec>) {
        spec::expand(&self.reload.borrow_and_update())
    }

    /// Current mappings; marks them as seen.
    pub fn specs(&mut self) -> Vec<OwnerSpec> {
        self.reload.borrow_and_update().clone()
    }

    /// Resolves when mappings change or a reconnect is requested. Label-only
    /// edits do not count: they never need a new session.
    pub async fn changed(&mut self) {
        if self.reload.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }

    /// Whether a change is waiting that [`Self::mappings`] has not seen yet.
    pub fn has_pending_change(&self) -> bool {
        self.reload.has_changed().unwrap_or(false)
    }

    /// Loopback sockets that forwarded traffic must never reach.
    pub fn reserved(&self) -> &ReservedSockets {
        &self.shared.reserved
    }

    /// A snapshot of the shared dashboard state.
    pub fn state(&self) -> ClientUiState {
        self.shared.read().clone()
    }

    pub fn report_paused(&self) {
        let mut state = self.shared.write();
        state.connection = ConnectionState::Paused;
        state.connected_since = None;
        state.last_error = None;
        state.refused = None;
    }

    /// Whether the server has already described itself.
    pub fn knows_server(&self) -> bool {
        self.shared.read().server_info.is_some()
    }

    /// Stores what the server said about itself outside of a session.
    pub fn report_server_info(&self, info: ServerInfo) {
        self.shared.write().server_info = Some(info);
    }

    /// Stores the address the server was just reached at.
    pub fn report_server_address(&self, address: IpAddr) {
        self.shared.write().server_ip = Some(address.to_canonical());
    }

    /// A handle for following the server's automatic HTTPS setup from a
    /// task next to the session.
    pub fn setup_watch(&self) -> SetupWatch {
        SetupWatch {
            shared: self.shared.clone(),
        }
    }

    pub fn report_connecting(&self) {
        let mut state = self.shared.write();
        state.connection = if state.ever_connected {
            ConnectionState::Reconnecting
        } else {
            ConnectionState::Connecting
        };
        state.connected_since = None;
    }

    /// `info` is what the server said about itself in the acknowledgement.
    pub fn report_connected(&self, info: Option<ServerInfo>) {
        let mut state = self.shared.write();
        state.connection = ConnectionState::Connected;
        state.connected_since = Some(SystemTime::now());
        state.ever_connected = true;
        state.last_error = None;
        state.refused = None;
        if info.is_some() {
            state.server_info = info;
        }
    }

    /// Records a failed or lost connection; the owner keeps retrying.
    pub fn report_error(&self, message: &str) {
        let mut state = self.shared.write();
        state.connection = ConnectionState::Error;
        state.connected_since = None;
        state.last_error = Some(friendly_error(message));
        state.refused = None;
    }

    /// Like [`Self::report_error`], and when the server refused the session
    /// also remembers which mapping it objected to.
    pub fn report_failure(&self, error: &Error) {
        let message = error.to_string();
        let mut state = self.shared.write();
        state.refused = match error {
            Error::Rejected { spec, message, .. } => {
                refused_mapping(&state.mappings, *spec, message)
            }
            _ => None,
        };
        state.connection = ConnectionState::Error;
        state.connected_since = None;
        let mut text = friendly_error(&message);
        if state.refused.is_some() && state.mappings.len() > 1 {
            text.push_str(
                " Your other services stay offline until that one is changed or removed.",
            );
        }
        state.last_error = Some(text);
    }
}

/// The part of an [`OwnerLink`] that follows the server's automatic HTTPS
/// setup while a session runs. Unlike the link, which stays with the owner
/// loop, it can be moved into a task of its own.
#[derive(Clone)]
pub struct SetupWatch {
    shared: Arc<Shared>,
}

impl SetupWatch {
    /// Whether the server is still setting up HTTPS for one of the current
    /// mappings, or reported a problem with one. Its progress is then worth
    /// asking for again; once every name is ready there is no more news.
    pub fn awaits_https_setup(&self) -> bool {
        let state = self.shared.read();
        let Some(info) = &state.server_info else {
            return false;
        };
        state.mappings.iter().any(|mapping| {
            mapping
                .spec
                .https_setup(info)
                .is_some_and(|(state, _)| state != HostState::Ready)
        })
    }

    /// Stores a newer answer, like [`OwnerLink::report_server_info`].
    pub fn report_server_info(&self, info: ServerInfo) {
        self.shared.write().server_info = Some(info);
    }
}

/// Finds the mapping a signed server error is about. Port errors name the
/// port; domain errors only mention the hostname in their text, so the longest
/// hostname found there wins.
fn refused_mapping(
    mappings: &[Mapping],
    spec: Option<PortSpec>,
    message: &str,
) -> Option<OwnerSpec> {
    if let Some(port) = spec {
        return mappings
            .iter()
            .map(|mapping| &mapping.spec)
            .find(|candidate| match candidate {
                OwnerSpec::Tcp(number) => {
                    port.protocol == PortProtocol::Tcp && *number == port.port
                }
                OwnerSpec::Udp(number) => {
                    port.protocol == PortProtocol::Udp && *number == port.port
                }
                _ => false,
            })
            .cloned();
    }
    let lower = message.to_ascii_lowercase();
    mappings
        .iter()
        .map(|mapping| &mapping.spec)
        .filter(|candidate| candidate.host().is_some_and(|host| lower.contains(host)))
        .max_by_key(|candidate| candidate.host().map_or(0, str::len))
        .cloned()
}

/// Adds a plain-language hint to common connection errors.
fn friendly_error(message: &str) -> String {
    let message: String = message
        .chars()
        .filter(|character| !character.is_control())
        .take(MAX_ERROR_CHARS)
        .collect();
    let lower = message.to_ascii_lowercase();
    let hint = if lower.contains("authentication failed") {
        "The server did not accept this computer's tunnel token. Ask the server admin for the current token."
    } else if lower.contains("cannot resolve") || lower.contains("resolved to no addresses") {
        "The server name could not be found. Check the internet connection and the --server address."
    } else if lower.contains("timed out") {
        "The server did not answer. It may be offline, or a firewall may be blocking UDP traffic to it."
    } else if lower.contains("already has an active owner") || lower.contains("already in use") {
        "Something else is already using one of these ports or domains. Remove it there, or choose a different one."
    } else if lower.contains("privileged ports")
        || lower.contains("permission denied while binding")
    {
        "This server does not allow that port (ports below 1024 are usually refused). Change the app to a port of 1024 or higher, for example 8443, and share that one."
    } else if lower.contains("standby monitor") {
        "Another standby monitor already watches one of these ports or domains."
    } else if lower.contains("unsupported protocol version") || lower.contains("connection lost") {
        "The server closed the connection during setup. It may be running an older careless-tunnel than this computer; ask the server admin to update it."
    } else if lower.contains("domain routing is disabled") {
        "The server is not set up for web domains. Ask the server admin to enable --http-bind / --tls-bind, or use a TCP port instead."
    } else {
        return message;
    };
    format!("{hint} (Details: {message})")
}

/// Everything needed to start the dashboard. Deliberately has no token.
#[derive(Debug, Clone)]
pub struct ClientUiSettings {
    pub bind: SocketAddr,
    /// Normalized tunnel server address (`host:port`).
    pub server: String,
    pub target_ip: IpAddr,
    pub mappings: Vec<Mapping>,
    /// The mappings given on the command line (they return after a restart).
    pub command_line: Vec<OwnerSpec>,
    pub config_path: Option<PathBuf>,
    /// Other loopback sockets mappings must not forward to (the inhibitor
    /// API with `--poweroff-after`). The dashboard adds its own socket.
    pub reserved: ReservedSockets,
}

/// A running dashboard server. Dropping it stops the server.
pub struct ClientUi {
    addr: SocketAddr,
    cancel: CancellationToken,
    task: Option<JoinHandle<()>>,
}

impl ClientUi {
    /// Binds the dashboard and returns it with the link for the owner loop.
    pub async fn start(settings: ClientUiSettings) -> Result<(Self, OwnerLink)> {
        ensure_loopback(settings.bind)?;
        let specs: Vec<OwnerSpec> = settings.mappings.iter().map(|m| m.spec.clone()).collect();
        spec::validate(&specs)?;
        // Check against the requested address before binding (an explicit
        // port) and again against the bound one (port 0 picks a port).
        let planned = settings
            .reserved
            .clone()
            .with(settings.bind, RESERVED_DASHBOARD);
        planned.check(settings.target_ip, &specs)?;
        // Exclusive on Windows: no other local process may bind it too.
        let listener = crate::socket::bind_tcp_addr(settings.bind).map_err(|error| {
            Error::Other(format!(
                "cannot start the client dashboard on {}: {error}",
                settings.bind
            ))
        })?;
        let addr = listener.local_addr()?;
        let reserved = settings.reserved.with(addr, RESERVED_DASHBOARD);
        reserved.check(settings.target_ip, &specs)?;

        let (reload, receiver) = watch::channel(specs);
        let shared = Arc::new(Shared {
            state: Arc::new(RwLock::new(ClientUiState {
                connection: ConnectionState::Connecting,
                last_error: None,
                connected_since: None,
                ever_connected: false,
                mappings: settings.mappings,
                revision: 1,
                server_info: None,
                server_ip: None,
                refused: None,
            })),
            reload,
            edits: AsyncMutex::new(()),
            store: settings.config_path.map(MappingStore::new),
            public_host: public_host(&settings.server),
            server: settings.server,
            target_ip: settings.target_ip,
            reserved,
            command_line: settings.command_line,
            prober: Prober::new(PROBE_CACHE_TTL),
        });
        let mut csrf = [0_u8; 32];
        rand::rng().fill_bytes(&mut csrf);
        let app = Arc::new(App {
            shared: shared.clone(),
            csrf_token: hex::encode(csrf),
            origin: LocalOrigin::new(addr),
        });

        let cancel = CancellationToken::new();
        let shutdown = cancel.clone();
        let listener = BoundedListener::new(
            listener,
            bounded::MAX_CONNECTIONS,
            bounded::CONNECTION_LIFETIME,
        );
        let task = tokio::spawn(async move {
            if let Err(error) = axum::serve(listener, router(app))
                .with_graceful_shutdown(shutdown.cancelled_owned())
                .await
            {
                warn!(%error, "client dashboard stopped");
            }
        });
        let link = OwnerLink {
            shared,
            reload: receiver,
        };
        Ok((
            Self {
                addr,
                cancel,
                task: Some(task),
            },
            link,
        ))
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        if let Some(mut task) = self.task.take() {
            if timeout(SHUTDOWN_GRACE, &mut task).await.is_err() {
                task.abort();
                let _ = task.await;
            }
        }
    }
}

impl Drop for ClientUi {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

/// Owner mode entry point: loads `--config`, starts the dashboard (unless
/// disabled), and runs the owner loop linked to it.
pub async fn run_owner(mut config: OwnerConfig, options: ClientUiOptions) -> Result<()> {
    let store = options.config_path.clone().map(MappingStore::new);
    let ready_file = options.config_path.as_deref().map(ReadyFile::for_config);
    if let Some(file) = &ready_file {
        // A file left by a previous run that was killed must not be mistaken
        // for this run's answer.
        file.remove();
    }
    let saved = match &store {
        Some(store) => store.load()?,
        None => None,
    };
    let command_line = spec::from_routes(&config.ports, &config.domains);

    // The inhibitor API and the planned dashboard socket must never be
    // mapping targets; refuse before anything is bound.
    let mut reserved = ReservedSockets::default();
    if config.poweroff_after.is_some() {
        reserved.insert(config.inhibit_api, RESERVED_INHIBIT_API);
    }
    let mut planned = reserved.clone();
    if let Some(bind) = options.bind {
        planned.insert(bind, RESERVED_DASHBOARD);
    }
    planned.check(config.target_ip, &command_line)?;
    if let (Some(store), Some(saved)) = (&store, &saved) {
        let specs: Vec<OwnerSpec> = saved.iter().map(|(spec, _)| spec.clone()).collect();
        planned.check(config.target_ip, &specs).map_err(|error| {
            Error::Cli(format!(
                "saved mapping in {} is not allowed: {error}",
                store.path().display()
            ))
        })?;
    }

    let mappings = merge_mappings(saved, &command_line);
    let specs: Vec<OwnerSpec> = mappings.iter().map(|m| m.spec.clone()).collect();
    (config.ports, config.domains) = spec::validate(&specs).map_err(|error| match &store {
        Some(store) => Error::Cli(format!(
            "saved mappings in {} conflict with the command line: {error}",
            store.path().display()
        )),
        None => error,
    })?;

    let headless_reason = match options.bind {
        None => "--no-ui was given".to_owned(),
        Some(bind) => {
            let settings = ClientUiSettings {
                bind,
                server: config.server.clone(),
                target_ip: config.target_ip,
                mappings,
                command_line,
                config_path: options.config_path.clone(),
                reserved,
            };
            match ClientUi::start(settings).await {
                Ok((ui, link)) => {
                    let url = ui.url();
                    if let Some(file) = &ready_file {
                        file.write(&format!("{url}\n"));
                    }
                    print_banner(&url);
                    info!(url = %url, config = ?options.config_path, "client dashboard ready");
                    let result = tunnel::run_owner_linked(config, Some(link)).await;
                    ui.shutdown().await;
                    if let Some(file) = &ready_file {
                        file.remove();
                    }
                    return result;
                }
                Err(error) => {
                    warn!(
                        %error,
                        "client dashboard disabled; pick another port with --ui-bind or pass --no-ui"
                    );
                    error.to_string()
                }
            }
        }
    };

    if config.ports.is_empty() && config.domains.is_empty() {
        return Err(Error::Cli(match &store {
            Some(store) => format!(
                "no mappings to share: {} has none and none were given on the command line",
                store.path().display()
            ),
            None => "at least one port or domain specification is required".into(),
        }));
    }
    if let Some(file) = &ready_file {
        file.write(READY_HEADLESS);
    }
    print_headless_banner(&headless_reason);
    let result = tunnel::run_owner(config).await;
    if let Some(file) = &ready_file {
        file.remove();
    }
    result
}

/// `dashboard.url` next to the `--config` file. It tells installers and
/// scripts where the dashboard really runs (or that it does not), instead of
/// them assuming the default address.
struct ReadyFile {
    path: PathBuf,
}

impl ReadyFile {
    fn for_config(config: &FsPath) -> Self {
        let dir = config
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| FsPath::new("."));
        Self {
            path: dir.join(READY_FILE_NAME),
        }
    }

    /// Best effort: the tunnel works without it, so failures only warn.
    fn write(&self, content: &str) {
        if let Err(error) = store::write_atomic(&self.path, content.as_bytes()) {
            warn!(path = %self.path.display(), %error, "cannot write the dashboard address file");
        }
    }

    fn remove(&self) {
        match std::fs::remove_file(&self.path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                warn!(path = %self.path.display(), %error, "cannot remove the dashboard address file");
            }
        }
    }
}

/// Saved mappings first (with their names), then command-line mappings that
/// no saved mapping covers yet.
///
/// The saved file is authoritative for a route it already has: when the
/// dashboard changed `domain:dnd.example.com:30000` (from the command line)
/// to local port 30001, the restart keeps 30001 instead of adding the
/// command-line version back next to it (which would be a conflict).
/// Mappings that match a command-line route are flagged because removing them
/// in the dashboard only lasts until the next restart.
fn merge_mappings(saved: Option<Vec<LabeledSpec>>, command_line: &[OwnerSpec]) -> Vec<Mapping> {
    let mut mappings: Vec<Mapping> = saved
        .unwrap_or_default()
        .into_iter()
        .map(|(spec, label)| Mapping {
            spec,
            label,
            from_command_line: false,
        })
        .collect();
    let saved_count = mappings.len();
    for spec in command_line {
        let mut covered = false;
        for existing in &mut mappings[..saved_count] {
            if spec::same_route(&existing.spec, spec) {
                existing.from_command_line = true;
                covered = true;
            }
        }
        if !covered {
            mappings.push(Mapping {
                spec: spec.clone(),
                label: None,
                from_command_line: true,
            });
        }
    }
    mappings
}

fn print_banner(url: &str) {
    let rule = "=".repeat(64);
    let mut stdout = std::io::stdout().lock();
    let _ = writeln!(
        stdout,
        "\n{rule}\n  careless-tunnel client dashboard:\n    {url}\n{rule}\n"
    );
    let _ = stdout.flush();
}

/// Says plainly that no dashboard is running, so nobody waits for one.
fn print_headless_banner(reason: &str) {
    let rule = "=".repeat(64);
    let mut stdout = std::io::stdout().lock();
    let _ = writeln!(
        stdout,
        "\n{rule}\n  careless-tunnel client dashboard: NOT running\n    reason: {reason}\n    \
         The tunnel still runs with the mappings it was started with.\n{rule}\n"
    );
    let _ = stdout.flush();
}

/// `host:port` -> `host` (IPv6 keeps its brackets).
fn public_host(server: &str) -> String {
    match server.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            host.to_owned()
        }
        _ => server.to_owned(),
    }
}

fn unix_seconds(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

/// Whether something accepts TCP connections at `address` right now.
pub async fn probe_local_port(address: SocketAddr) -> bool {
    matches!(
        timeout(PROBE_TIMEOUT, TcpStream::connect(address)).await,
        Ok(Ok(_))
    )
}

/// Local port probes shared by all dashboard requests: results are cached for
/// a short time, concurrent requests wait for one round of probes instead of
/// starting their own, and at most [`MAX_CONCURRENT_PROBES`] connects run at
/// once.
struct Prober {
    ttl: Duration,
    cache: AsyncMutex<HashMap<SocketAddr, (Instant, bool)>>,
    limit: Arc<Semaphore>,
}

impl Prober {
    fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            cache: AsyncMutex::new(HashMap::new()),
            limit: Arc::new(Semaphore::new(MAX_CONCURRENT_PROBES)),
        }
    }

    async fn probe(&self, addresses: HashSet<SocketAddr>) -> HashMap<SocketAddr, bool> {
        let mut cache = self.cache.lock().await;
        let now = Instant::now();
        let ttl = self.ttl;
        cache.retain(|_, (checked, _)| now.duration_since(*checked) < ttl);
        let probes: Vec<_> = addresses
            .iter()
            .filter(|address| !cache.contains_key(address))
            .map(|&address| {
                let limit = self.limit.clone();
                let probe = tokio::spawn(async move {
                    let _permit = limit.acquire_owned().await.ok();
                    probe_local_port(address).await
                });
                (address, probe)
            })
            .collect();
        for (address, probe) in probes {
            let reachable = probe.await.unwrap_or(false);
            cache.insert(address, (Instant::now(), reachable));
        }
        addresses
            .into_iter()
            .map(|address| {
                let reachable = cache.get(&address).is_some_and(|(_, reachable)| *reachable);
                (address, reachable)
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------
// HTTP layer

struct App {
    shared: Arc<Shared>,
    csrf_token: String,
    origin: LocalOrigin,
}

fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/app.js", get(app_js))
        .route("/styles.css", get(styles_css))
        .route("/api/status", get(status))
        .route("/api/mappings", post(add_mapping).put(replace_mappings))
        .route(
            "/api/mappings/{target}",
            put(update_mapping).delete(remove_mapping),
        )
        .route("/api/reconnect", post(reconnect))
        .fallback(not_found)
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(middleware::from_fn_with_state(app.clone(), guard))
        .with_state(app)
}

/// Host/Origin/CSRF checks before routing, strict headers after.
async fn guard(State(app): State<Arc<App>>, request: Request, next: Next) -> Response {
    let api = request.uri().path().starts_with("/api/");
    let checked = security::check_request(
        &app.origin,
        &app.csrf_token,
        request.method(),
        request.uri().path(),
        request.headers(),
    );
    let mut response = match checked {
        Ok(()) => next.run(request).await,
        Err(rejection) => {
            debug!(?rejection, "client dashboard request refused");
            ApiError::new(StatusCode::FORBIDDEN, rejection.message()).into_response()
        }
    };
    security::apply_headers(response.headers_mut(), api);
    response
}

fn asset(content_type: &'static str, body: &'static str) -> Response {
    (
        [(header::CONTENT_TYPE, HeaderValue::from_static(content_type))],
        body,
    )
        .into_response()
}

async fn index() -> Response {
    asset("text/html; charset=utf-8", INDEX_HTML)
}

async fn app_js() -> Response {
    asset("application/javascript; charset=utf-8", APP_JS)
}

async fn styles_css() -> Response {
    asset("text/css; charset=utf-8", STYLES_CSS)
}

async fn not_found() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "not found")
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    fn bad_request(error: Error) -> Self {
        Self::new(StatusCode::BAD_REQUEST, error.to_string())
    }

    fn conflict() -> Self {
        Self::new(
            StatusCode::CONFLICT,
            "the services changed in the meantime; review them and try again",
        )
    }

    fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "no such mapping")
    }
}

impl From<JsonRejection> for ApiError {
    fn from(rejection: JsonRejection) -> Self {
        Self::new(rejection.status(), rejection.body_text())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        #[derive(Serialize)]
        struct Body {
            error: String,
        }
        (
            self.status,
            Json(Body {
                error: self.message,
            }),
        )
            .into_response()
    }
}

#[derive(Debug, Serialize)]
struct StatusBody {
    version: &'static str,
    connected: bool,
    state: &'static str,
    server: String,
    public_host: String,
    target_ip: String,
    /// The address the server was last reached at; `null` until then.
    server_ip: Option<String>,
    connected_since: Option<u64>,
    persisted: bool,
    config_path: Option<String>,
    last_error: Option<String>,
    revision: u64,
    mappings: Vec<MappingView>,
    server_info: ServerInfoView,
    csrf_token: String,
}

/// What the server offers, so the form can explain it before a mapping is
/// requested. Everything is permissive until `known`.
#[derive(Debug, Serialize)]
struct ServerInfoView {
    known: bool,
    http: bool,
    tls: bool,
    domains: Vec<String>,
    proxies: Vec<ProxyView>,
    auto_https: AutoHttpsView,
}

#[derive(Debug, Serialize)]
struct ProxyView {
    host: String,
    port: u16,
}

/// Automatic HTTPS as the server offers it.
#[derive(Debug, Default, Serialize)]
struct AutoHttpsView {
    /// Approved domains; empty when the server does not do this.
    domains: Vec<String>,
}

impl ServerInfoView {
    fn new(info: Option<&ServerInfo>) -> Self {
        match info {
            Some(info) => Self {
                known: true,
                http: info.http_enabled,
                tls: info.tls_enabled,
                domains: info.domains.clone(),
                proxies: info
                    .proxies
                    .iter()
                    .map(|proxy| ProxyView {
                        host: proxy.host.clone(),
                        port: proxy.port,
                    })
                    .collect(),
                auto_https: AutoHttpsView {
                    domains: info.auto_https_domains.clone(),
                },
            },
            None => Self {
                known: false,
                http: true,
                tls: true,
                domains: Vec::new(),
                proxies: Vec::new(),
                auto_https: AutoHttpsView::default(),
            },
        }
    }
}

#[derive(Debug, Serialize)]
struct MappingView {
    id: String,
    spec: String,
    kind: &'static str,
    domain: Option<String>,
    public_port: Option<u16>,
    local_port: u16,
    target_ip: String,
    label: String,
    custom_label: bool,
    from_command_line: bool,
    public_address: String,
    /// Live TCP probe of `target_ip:local_port`; `null` for UDP.
    local_reachable: Option<bool>,
    /// Set when the server refused this mapping, or is known not to offer it.
    problem: Option<String>,
    /// Automatic HTTPS progress; `null` when that does not apply.
    setup: Option<SetupView>,
}

/// How far the server is with serving `https://<host>` for a mapping, in
/// words for the card.
#[derive(Debug, PartialEq, Eq, Serialize)]
struct SetupView {
    /// [`HostState::as_str`].
    state: &'static str,
    /// What is going on and what to do about it; empty once ready.
    text: String,
}

/// After this long a pending name is no longer said to take "about a minute".
const SETUP_OVERDUE: Duration = Duration::from_secs(5 * 60);
/// How long after connecting a name may be missing from the server's list
/// before that is taken to mean the list has no room for it.
const UNTRACKED_GRACE: Duration = Duration::from_secs(10);

impl SetupView {
    /// `None` for a mapping the server does not set up HTTPS for.
    /// `connected_for` is how long the tunnel has been up, `None` while it is
    /// not.
    ///
    /// The server is only asked for news while the tunnel is connected. What
    /// it said before may be long out of date, so without a connection none
    /// of it is repeated: a name that was not ready just waits. One that was
    /// ready stays so, because its certificate outlasts a dropped tunnel.
    fn new(
        spec: &OwnerSpec,
        info: Option<&ServerInfo>,
        connected_for: Option<Duration>,
        server_ip: Option<IpAddr>,
    ) -> Option<Self> {
        let info = info?;
        let (state, detail) = spec.https_setup(info)?;
        let Some(connected_for) = connected_for else {
            return Some(if state == HostState::Ready {
                Self {
                    state: state.as_str(),
                    text: String::new(),
                }
            } else {
                Self {
                    state: HostState::Pending.as_str(),
                    text: "Waiting for the tunnel to connect. The secure address is set up \
                           after that."
                        .into(),
                }
            });
        };
        if state == HostState::Pending {
            if let Some(overdue) = Self::overdue(spec, info, connected_for) {
                return Some(overdue);
            }
        }
        Some(Self {
            state: state.as_str(),
            text: setup_text(state, detail, server_ip, &info.auto_https_addresses),
        })
    }

    /// What to say about a pending name that will not be ready in "about a
    /// minute", if this is one.
    fn overdue(spec: &OwnerSpec, info: &ServerInfo, connected_for: Duration) -> Option<Self> {
        // The server lists every hostname it looks after. One that is missing
        // from a full list was not taken on.
        let listed = spec
            .host()
            .is_some_and(|host| info.host_status(host).is_some());
        if !listed
            && info.auto_https_hosts.len() >= MAX_AUTO_HTTPS_HOSTS
            && connected_for >= UNTRACKED_GRACE
        {
            return Some(Self {
                state: HostState::Failed.as_str(),
                text: "The server already looks after as many hostnames as it can, so it has \
                       not started on this one. Ask the server admin to make room, then press \
                       \"Reconnect now\"."
                    .into(),
            });
        }
        (connected_for >= SETUP_OVERDUE).then(|| Self {
            state: HostState::Pending.as_str(),
            text: "Still setting up the secure address. This is taking longer than usual; the \
                   server keeps trying. If it stays like this, ask the server admin to look at \
                   the server."
                .into(),
        })
    }
}

/// Explains an automatic HTTPS state to someone who has never set up a
/// website. `detail` comes from the server: it is only ever quoted, with
/// control characters removed.
fn setup_text(
    state: HostState,
    detail: &str,
    server_ip: Option<IpAddr>,
    advertised: &[IpAddr],
) -> String {
    // Plain ASCII only: nothing that could reorder or disguise the text.
    let detail: String = detail
        .chars()
        .filter(|character| character.is_ascii_graphic() || *character == ' ')
        .collect();
    let detail = detail.trim();
    match state {
        HostState::Ready => String::new(),
        HostState::Pending => {
            "Setting up the secure address. This usually takes about a minute.".into()
        }
        HostState::Dns => dns_text(detail, server_ip, advertised),
        HostState::Conflict if detail.is_empty() => {
            "This name is already used by another website on the server. Pick a different name."
                .into()
        }
        // Not about this name: the server cannot tell which names are free.
        HostState::Conflict => {
            "The server cannot set up new names by itself at the moment: another website on it \
             answers for a whole pattern of names. Ask the server admin to look at it."
                .into()
        }
        HostState::Failed if detail == BUDGET_EXHAUSTED => {
            "The server has set up as many new names as it may in one week. It sets this one up \
             by itself as soon as there is room again, which can take a few days."
                .into()
        }
        HostState::Failed => {
            let mut text = "The server could not set up the secure address for this name yet. \
                            It keeps trying by itself and waits a little longer after each \
                            failed attempt."
                .to_owned();
            if !detail.is_empty() {
                text.push_str(&format!(" (Details: {detail})"));
            }
            text
        }
    }
}

/// The DNS record type that holds `address`.
fn record_type(address: IpAddr) -> &'static str {
    match address {
        IpAddr::V4(_) => "A",
        IpAddr::V6(_) => "AAAA",
    }
}

/// The address a DNS record for a new hostname should point at: what the
/// server says its public address is, an IPv4 one for preference (a name with
/// only an IPv6 record is out of reach for visitors without IPv6), otherwise
/// the address this client reached the server at. The two differ when the
/// client comes in over IPv6, a VPN or the server's own network.
fn dns_target(info: Option<&ServerInfo>, reached_at: Option<IpAddr>) -> Option<IpAddr> {
    let advertised = info.map(|info| info.auto_https_addresses.as_slice());
    advertised
        .and_then(|addresses| {
            // Nobody else can reach an address like these, whatever a server
            // says.
            let mut usable = addresses
                .iter()
                .filter(|address| !address.is_loopback() && !address.is_unspecified());
            usable
                .clone()
                .find(|address| address.is_ipv4())
                .or_else(|| usable.next())
        })
        .copied()
        .or(reached_at)
}

/// What is wrong with a name's DNS record. `found` lists the addresses the
/// server saw the name resolve to, comma separated; empty means none at all.
/// `server_ip` is the address a record should point at and `advertised` every
/// address the server says is its own, so that none of those is called wrong.
fn dns_text(found: &str, server_ip: Option<IpAddr>, advertised: &[IpAddr]) -> String {
    const PROXY_OFF: &str = "switch off any proxy (\"DNS only\" in Cloudflare)";
    // Only addresses are repeated: the text comes from the server, and
    // anything else in it has no business in a sentence shown here.
    let found: Vec<IpAddr> = found
        .split(',')
        .filter_map(|address| address.trim().parse::<IpAddr>().ok())
        .map(|address| address.to_canonical())
        .collect();
    let list = |addresses: &[IpAddr]| {
        addresses
            .iter()
            .map(IpAddr::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let Some(server) = server_ip else {
        return if found.is_empty() {
            "This name does not exist in DNS yet. Create a DNS record for it that points to \
             this server."
                .into()
        } else {
            format!(
                "This name points to {} instead of this server. Change the DNS record to this \
                 server's address and {PROXY_OFF}.",
                list(&found)
            )
        };
    };
    if found.is_empty() {
        return format!(
            "This name does not exist in DNS yet. Create an {} record for it that points to \
             {server}.",
            record_type(server)
        );
    }
    let others: Vec<IpAddr> = found
        .iter()
        .copied()
        .filter(|address| *address != server && !advertised.contains(address))
        .collect();
    if others.is_empty() {
        // The record matches every address known here, yet the server's own
        // check expects another one. Only its admin knows which.
        return format!(
            "This name points to {}, but the server expects a different address. Ask the \
             server admin which address the DNS record has to point to.",
            list(&found)
        );
    }
    if others.len() < found.len() {
        return format!(
            "This name also points to {}, not only to this server ({server}). Remove the other \
             DNS records and {PROXY_OFF}.",
            list(&others)
        );
    }
    format!(
        "This name points to {} instead of this server ({server}). Change the DNS record to \
         {server} and {PROXY_OFF}.",
        list(&others)
    )
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MappingInput {
    spec: String,
    #[serde(default)]
    label: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplaceInput {
    #[serde(default)]
    revision: Option<u64>,
    mappings: Vec<MappingInput>,
}

/// `PUT /api/mappings/{id}`: replaces one mapping if nothing changed since
/// `revision`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateInput {
    revision: u64,
    spec: String,
    #[serde(default)]
    label: Option<String>,
}

impl App {
    async fn snapshot(&self) -> StatusBody {
        let shared = &self.shared;
        let state = shared.read().clone();
        let target_ip = shared.target_ip;
        let addresses: HashSet<SocketAddr> = state
            .mappings
            .iter()
            .filter(|mapping| !mapping.spec.is_udp())
            .map(|mapping| SocketAddr::new(target_ip, mapping.spec.local_port()))
            .collect();
        let probes = shared.prober.probe(addresses).await;
        let target_text = target_ip.to_string();
        let connected = state.connection == ConnectionState::Connected;
        let dns_target = dns_target(state.server_info.as_ref(), state.server_ip);
        let connected_for = connected.then(|| {
            state
                .connected_since
                .and_then(|since| since.elapsed().ok())
                .unwrap_or_default()
        });
        let mappings = state
            .mappings
            .iter()
            .map(|mapping| {
                let spec = &mapping.spec;
                let canonical = spec.to_string();
                let address = SocketAddr::new(target_ip, spec.local_port());
                MappingView {
                    id: canonical.clone(),
                    spec: canonical,
                    kind: spec.kind(),
                    domain: spec.host().map(str::to_owned),
                    public_port: spec.public_port(),
                    local_port: spec.local_port(),
                    target_ip: target_text.clone(),
                    label: mapping
                        .label
                        .clone()
                        .unwrap_or_else(|| spec.auto_label().to_owned()),
                    custom_label: mapping.label.is_some(),
                    from_command_line: mapping.from_command_line,
                    public_address: spec
                        .public_address(&shared.public_host, state.server_info.as_ref()),
                    local_reachable: (!spec.is_udp())
                        .then(|| probes.get(&address).copied().unwrap_or(false)),
                    problem: if state.refused.as_ref() == Some(spec) {
                        Some(
                            "The server refused this service. Change or remove it to bring the \
                             tunnel back online."
                                .into(),
                        )
                    } else {
                        state
                            .server_info
                            .as_ref()
                            .and_then(|info| spec.server_objection(info))
                    },
                    setup: SetupView::new(
                        spec,
                        state.server_info.as_ref(),
                        connected_for,
                        dns_target,
                    ),
                }
            })
            .collect();
        StatusBody {
            version: env!("CARGO_PKG_VERSION"),
            connected,
            state: state.connection.as_str(),
            server: shared.server.clone(),
            public_host: shared.public_host.clone(),
            target_ip: target_text,
            server_ip: dns_target.map(|address| address.to_string()),
            connected_since: state.connected_since.map(unix_seconds),
            persisted: shared.store.is_some(),
            config_path: shared
                .store
                .as_ref()
                .map(|store| store.path().display().to_string()),
            last_error: state.last_error,
            revision: state.revision,
            mappings,
            server_info: ServerInfoView::new(state.server_info.as_ref()),
            csrf_token: self.csrf_token.clone(),
        }
    }

    /// Validates, persists, publishes, and hot-reloads a mapping edit.
    ///
    /// The edit runs in its own task. If the browser disconnects mid-request,
    /// axum drops this handler, but the edit still finishes (or fails) as a
    /// whole, so the saved file, the dashboard state, and the owner never
    /// disagree.
    async fn edit<F>(&self, change: F) -> Result<(), ApiError>
    where
        F: FnOnce(&ClientUiState) -> Result<Vec<Mapping>, ApiError> + Send + 'static,
    {
        let shared = self.shared.clone();
        tokio::spawn(async move { apply_edit(&shared, change).await })
            .await
            .unwrap_or_else(|error| {
                Err(ApiError::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("mapping edit failed: {error}"),
                ))
            })
    }

    async fn respond(&self, status: StatusCode) -> Response {
        (status, Json(self.snapshot().await)).into_response()
    }
}

async fn apply_edit<F>(shared: &Shared, change: F) -> Result<(), ApiError>
where
    F: FnOnce(&ClientUiState) -> Result<Vec<Mapping>, ApiError>,
{
    let _edit = shared.edits.lock().await;
    let current = shared.read().clone();
    let mut next = change(&current)?;
    for mapping in &mut next {
        mapping.from_command_line = shared
            .command_line
            .iter()
            .any(|spec| spec::same_route(spec, &mapping.spec));
    }
    let specs: Vec<OwnerSpec> = next.iter().map(|mapping| mapping.spec.clone()).collect();
    spec::validate(&specs).map_err(ApiError::bad_request)?;
    // Refuse what the server already said it cannot serve. Only new or changed
    // mappings are checked, so an existing one never blocks unrelated edits.
    if let Some(info) = &current.server_info {
        let objection = specs
            .iter()
            .filter(|spec| !current.mappings.iter().any(|old| &old.spec == *spec))
            .find_map(|spec| spec.server_objection(info));
        if let Some(objection) = objection {
            return Err(ApiError::new(StatusCode::BAD_REQUEST, objection));
        }
    }
    shared
        .reserved
        .check(shared.target_ip, &specs)
        .map_err(ApiError::bad_request)?;
    if let Some(store) = shared.store.clone() {
        let labeled: Vec<LabeledSpec> = next
            .iter()
            .map(|mapping| (mapping.spec.clone(), mapping.label.clone()))
            .collect();
        tokio::task::spawn_blocking(move || store.save(&labeled))
            .await
            .map_err(|error| Error::Other(format!("config save task failed: {error}")))
            .and_then(|saved| saved)
            .map_err(|error| {
                warn!(%error, "could not save dashboard mappings");
                ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, error.to_string())
            })?;
    }
    {
        let mut state = shared.write();
        state.mappings = next;
        state.revision += 1;
        if state
            .refused
            .as_ref()
            .is_some_and(|refused| !specs.contains(refused))
        {
            state.refused = None;
        }
    }
    // Only a different mapping list needs a new session; renaming a mapping
    // must not drop players or visitors.
    let published = shared.reload.send_if_modified(|current| {
        if *current == specs {
            return false;
        }
        current.clone_from(&specs);
        true
    });
    if published {
        info!(
            mappings = ?specs.iter().map(ToString::to_string).collect::<Vec<_>>(),
            "dashboard updated owner mappings"
        );
    } else {
        debug!("dashboard updated mapping names only; the tunnel stays connected");
    }
    Ok(())
}

fn parse_input(input: MappingInput) -> Result<(OwnerSpec, Option<String>), ApiError> {
    let spec = OwnerSpec::parse(&input.spec).map_err(ApiError::bad_request)?;
    let label = spec::normalize_label(input.label.as_deref()).map_err(ApiError::bad_request)?;
    Ok((spec, label))
}

/// Refuses a request body on routes that take none. Bodies are never read
/// there, so this only makes misuse visible instead of silently ignoring it.
fn reject_body(headers: &HeaderMap) -> Result<(), ApiError> {
    let declared_length = headers
        .get_all(header::CONTENT_LENGTH)
        .iter()
        .any(|value| value.to_str().ok().map(str::trim) != Some("0"));
    if declared_length || headers.contains_key(header::TRANSFER_ENCODING) {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "this request does not take a body",
        ));
    }
    Ok(())
}

/// Selects one mapping by list index (`0`) or by its spec (`tcp:25565`,
/// matched canonically).
#[derive(Debug, Clone)]
enum Locator {
    Index(usize),
    Spec(OwnerSpec),
}

impl Locator {
    fn parse(target: &str) -> Result<Self, ApiError> {
        if !target.is_empty() && target.bytes().all(|byte| byte.is_ascii_digit()) {
            return target
                .parse()
                .map(Self::Index)
                .map_err(|_| ApiError::not_found());
        }
        OwnerSpec::parse(target)
            .map(Self::Spec)
            .map_err(ApiError::bad_request)
    }

    fn find(&self, mappings: &[Mapping]) -> Result<usize, ApiError> {
        match self {
            Self::Index(index) => Some(*index).filter(|index| *index < mappings.len()),
            Self::Spec(spec) => mappings.iter().position(|mapping| &mapping.spec == spec),
        }
        .ok_or_else(ApiError::not_found)
    }
}

async fn status(State(app): State<Arc<App>>) -> Response {
    app.respond(StatusCode::OK).await
}

async fn add_mapping(
    State(app): State<Arc<App>>,
    payload: Result<Json<MappingInput>, JsonRejection>,
) -> Result<Response, ApiError> {
    let Json(input) = payload?;
    let (spec, label) = parse_input(input)?;
    app.edit(move |state| {
        if state.mappings.iter().any(|mapping| mapping.spec == spec) {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("duplicate tunnel specification `{spec}`: it is already shared"),
            ));
        }
        let mut next = state.mappings.clone();
        next.push(Mapping {
            spec,
            label,
            from_command_line: false,
        });
        Ok(next)
    })
    .await?;
    Ok(app.respond(StatusCode::CREATED).await)
}

async fn replace_mappings(
    State(app): State<Arc<App>>,
    payload: Result<Json<ReplaceInput>, JsonRejection>,
) -> Result<Response, ApiError> {
    let Json(input) = payload?;
    if input.mappings.len() > MAX_REPLACE_MAPPINGS {
        return Err(ApiError::new(StatusCode::BAD_REQUEST, "too many mappings"));
    }
    let parsed = input
        .mappings
        .into_iter()
        .map(parse_input)
        .collect::<Result<Vec<_>, _>>()?;
    let revision = input.revision;
    app.edit(move |state| {
        if revision.is_some_and(|revision| revision != state.revision) {
            return Err(ApiError::conflict());
        }
        Ok(parsed
            .into_iter()
            .map(|(spec, label)| Mapping {
                spec,
                label,
                from_command_line: false,
            })
            .collect())
    })
    .await?;
    Ok(app.respond(StatusCode::OK).await)
}

/// Edits one mapping. Unlike replacing the whole list, a concurrent change to
/// another mapping is still detected (by `revision`) instead of being
/// overwritten by a stale copy of the list.
async fn update_mapping(
    State(app): State<Arc<App>>,
    Path(target): Path<String>,
    payload: Result<Json<UpdateInput>, JsonRejection>,
) -> Result<Response, ApiError> {
    let locator = Locator::parse(&target)?;
    let Json(input) = payload?;
    let revision = input.revision;
    let (spec, label) = parse_input(MappingInput {
        spec: input.spec,
        label: input.label,
    })?;
    app.edit(move |state| {
        if state.revision != revision {
            return Err(ApiError::conflict());
        }
        let index = locator.find(&state.mappings)?;
        let duplicate = state
            .mappings
            .iter()
            .enumerate()
            .any(|(other, mapping)| other != index && mapping.spec == spec);
        if duplicate {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                format!("duplicate tunnel specification `{spec}`: it is already shared"),
            ));
        }
        let mut next = state.mappings.clone();
        next[index] = Mapping {
            spec,
            label,
            from_command_line: false,
        };
        Ok(next)
    })
    .await?;
    Ok(app.respond(StatusCode::OK).await)
}

async fn remove_mapping(
    State(app): State<Arc<App>>,
    Path(target): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    reject_body(&headers)?;
    let locator = Locator::parse(&target)?;
    app.edit(move |state| {
        let index = locator.find(&state.mappings)?;
        let mut next = state.mappings.clone();
        next.remove(index);
        Ok(next)
    })
    .await?;
    Ok(app.respond(StatusCode::OK).await)
}

async fn reconnect(State(app): State<Arc<App>>, headers: HeaderMap) -> Result<Response, ApiError> {
    reject_body(&headers)?;
    info!("dashboard requested a reconnect");
    app.shared.reload.send_modify(|_| {});
    Ok(app.respond(StatusCode::ACCEPTED).await)
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    fn parse(value: &str) -> OwnerSpec {
        OwnerSpec::parse(value).unwrap()
    }

    fn settings(bind: &str, mappings: Vec<Mapping>) -> ClientUiSettings {
        ClientUiSettings {
            bind: bind.parse().unwrap(),
            server: "tunnel.example.com:9000".into(),
            target_ip: IpAddr::from([127, 0, 0, 1]),
            mappings,
            command_line: vec![],
            config_path: None,
            reserved: ReservedSockets::default(),
        }
    }

    #[test]
    fn ui_bind_must_be_loopback() {
        assert!(ensure_loopback("127.0.0.1:24532".parse().unwrap()).is_ok());
        assert!(ensure_loopback("[::1]:24532".parse().unwrap()).is_ok());
        for address in [
            "0.0.0.0:24532",
            "[::]:24532",
            "192.168.1.10:24532",
            "[::ffff:127.0.0.1]:24532",
        ] {
            let error = ensure_loopback(address.parse().unwrap())
                .unwrap_err()
                .to_string();
            assert!(error.contains("not a loopback address"), "{error}");
        }
    }

    #[tokio::test]
    async fn start_refuses_non_loopback_bind() {
        assert!(
            ClientUi::start(settings("0.0.0.0:0", vec![]))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn start_refuses_mappings_to_reserved_sockets() {
        // The requested dashboard port itself.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let bind = format!("127.0.0.1:{port}");
        let error = ClientUi::start(settings(
            &bind,
            vec![Mapping::new(parse(&format!("tcp:{port}")))],
        ))
        .await
        .err()
        .expect("a mapping to the dashboard port must be refused");
        assert!(error.to_string().contains(RESERVED_DASHBOARD), "{error}");

        // The inhibitor API passed in by the owner.
        let mut with_inhibit = settings(
            "127.0.0.1:0",
            vec![Mapping::new(parse("domain:app.example.com:9909"))],
        );
        with_inhibit.reserved = ReservedSockets::default()
            .with("127.0.0.1:9909".parse().unwrap(), RESERVED_INHIBIT_API);
        let error = ClientUi::start(with_inhibit)
            .await
            .err()
            .expect("a mapping to the inhibitor API must be refused");
        assert!(error.to_string().contains("inhibit"), "{error}");
    }

    #[test]
    fn default_bind_is_loopback_on_the_rare_port() {
        let bind: SocketAddr = DEFAULT_UI_BIND.parse().unwrap();
        assert!(bind.ip().is_loopback());
        assert_eq!(bind.port(), 24532);
        assert_eq!(DEFAULT_UI_URL, format!("http://{DEFAULT_UI_BIND}"));
    }

    #[test]
    fn public_host_strips_the_port() {
        assert_eq!(public_host("tunnel.example.com:9000"), "tunnel.example.com");
        assert_eq!(public_host("[2001:db8::1]:9000"), "[2001:db8::1]");
        assert_eq!(public_host("tunnel.example.com"), "tunnel.example.com");
    }

    #[test]
    fn merge_keeps_saved_names_and_flags_command_line_mappings() {
        let saved = vec![
            (parse("tcp:25565"), Some("Survival".to_owned())),
            (parse("udp:19132"), None),
        ];
        let merged = merge_mappings(Some(saved), &[parse("tcp:25565"), parse("tcp:7777")]);
        assert_eq!(
            merged,
            vec![
                Mapping {
                    spec: parse("tcp:25565"),
                    label: Some("Survival".into()),
                    from_command_line: true,
                },
                Mapping::new(parse("udp:19132")),
                Mapping {
                    spec: parse("tcp:7777"),
                    label: None,
                    from_command_line: true,
                },
            ]
        );
        assert_eq!(merge_mappings(None, &[]), vec![]);
    }

    /// A command-line mapping edited in the dashboard (new local port, or
    /// narrowed to `tls:`) must not come back next to the saved version
    /// after a restart; that combination would not even validate.
    #[test]
    fn merge_lets_saved_mappings_override_the_same_route() {
        let saved = vec![
            (
                parse("domain:dnd.example.com:30001"),
                Some("D&D".to_owned()),
            ),
            (parse("tls:app.example.com:8443"), None),
        ];
        let command_line = [
            parse("domain:dnd.example.com:30000"),
            parse("domain:app.example.com:8080"),
            parse("tcp:25565"),
        ];
        let merged = merge_mappings(Some(saved), &command_line);
        let specs: Vec<String> = merged.iter().map(|m| m.spec.to_string()).collect();
        assert_eq!(
            specs,
            [
                "domain:dnd.example.com:30001",
                "tls:app.example.com:8443",
                "tcp:25565"
            ]
        );
        assert!(merged.iter().all(|mapping| mapping.from_command_line));
        assert_eq!(merged[0].label.as_deref(), Some("D&D"));
        let specs: Vec<OwnerSpec> = merged.into_iter().map(|m| m.spec).collect();
        assert!(spec::validate(&specs).is_ok());
    }

    #[test]
    fn ready_file_lives_next_to_the_config_file() {
        assert_eq!(
            ReadyFile::for_config(FsPath::new("/var/lib/careless-tunnel/mappings.json")).path,
            FsPath::new("/var/lib/careless-tunnel").join(READY_FILE_NAME)
        );
        assert_eq!(
            ReadyFile::for_config(FsPath::new("mappings.json")).path,
            FsPath::new(".").join(READY_FILE_NAME)
        );
    }

    #[test]
    fn bodies_are_refused_where_none_is_expected() {
        let headers = |pairs: &[(&'static str, &'static str)]| {
            let mut map = HeaderMap::new();
            for (name, value) in pairs {
                map.append(*name, HeaderValue::from_static(value));
            }
            map
        };
        assert!(reject_body(&headers(&[])).is_ok());
        assert!(reject_body(&headers(&[("content-length", "0")])).is_ok());
        for refused in [
            headers(&[("content-length", "1")]),
            headers(&[("content-length", "abc")]),
            headers(&[("transfer-encoding", "chunked")]),
        ] {
            assert_eq!(
                reject_body(&refused).unwrap_err().status,
                StatusCode::PAYLOAD_TOO_LARGE
            );
        }
    }

    #[test]
    fn friendly_errors_explain_common_failures() {
        let auth = friendly_error("authentication failed");
        assert!(auth.contains("tunnel token"), "{auth}");
        let conflict = friendly_error("Port 25565 is already in use by another process");
        assert!(conflict.contains("already using"), "{conflict}");
        assert_eq!(friendly_error("plain\nmessage"), "plainmessage");
        let low = friendly_error("Privileged ports (<1024) require root capabilities");
        assert!(low.contains("1024 or higher"), "{low}");
        let old = friendly_error("connection failed: connection lost");
        assert!(old.contains("older careless-tunnel"), "{old}");
        assert!(friendly_error(&"x".repeat(1000)).len() <= MAX_ERROR_CHARS);
    }

    #[test]
    fn a_pending_name_is_not_promised_a_minute_for_ever() {
        let spec = parse("http:new.friend.example:30000");
        let view = |info: &ServerInfo, connected_for: u64| {
            SetupView::new(
                &spec,
                Some(info),
                Some(Duration::from_secs(connected_for)),
                Some(SERVER_IP),
            )
            .unwrap()
        };
        let reported = automatic_server(&[("new.friend.example", HostState::Pending, "")]);
        assert!(view(&reported, 299).text.contains("about a minute"));
        let slow = view(&reported, 300);
        assert_eq!(slow.state, "pending");
        assert!(
            slow.text.contains("taking longer than usual") && slow.text.contains("server admin"),
            "{}",
            slow.text
        );

        // The server lists every name it looks after. Missing from a full
        // list means it never took this one on.
        let others: Vec<String> = (0..MAX_AUTO_HTTPS_HOSTS)
            .map(|index| format!("n{index:02}.friend.example"))
            .collect();
        let others: Vec<(&str, HostState, &str)> = others
            .iter()
            .map(|host| (host.as_str(), HostState::Ready, ""))
            .collect();
        let full = automatic_server(&others);
        // Right after connecting the list may predate the claim.
        assert_eq!(view(&full, 9).state, "pending");
        let refused = view(&full, 10);
        assert_eq!(refused.state, "failed");
        assert!(
            refused.text.contains("as many hostnames as it can")
                && refused.text.contains("Reconnect now"),
            "{}",
            refused.text
        );
        // With room left, a missing name has simply not been reported yet.
        let roomy = automatic_server(&others[1..]);
        assert_eq!(view(&roomy, 10).state, "pending");
    }

    #[test]
    fn only_addresses_and_plain_text_are_repeated_from_the_server() {
        // Words in the DNS detail are dropped; an address written the long
        // way is shown the usual way.
        let text = dns_text(
            "the admin. Open evil.example/renew, 203.0.113.9, ::ffff:203.0.113.10",
            Some(SERVER_IP),
            &[],
        );
        assert!(
            text.starts_with(
                "This name points to 203.0.113.9, 203.0.113.10 instead of this server"
            ) && !text.contains("evil"),
            "{text}"
        );
        // Nothing but words: the same as no answer at all.
        assert!(
            dns_text("see evil.example", Some(SERVER_IP), &[]).contains("does not exist in DNS")
        );
        // A reason for a failure keeps its plain characters only.
        let reason = setup_text(
            HostState::Failed,
            "ok\u{202e}gnp.exe caf\u{e9}\u{7}",
            Some(SERVER_IP),
            &[],
        );
        assert!(reason.ends_with("(Details: okgnp.exe caf)"), "{reason}");
        // A server cannot send people to an address only it can reach.
        let info = ServerInfo {
            auto_https_addresses: vec!["127.0.0.1".parse().unwrap(), "::".parse().unwrap()],
            ..ServerInfo::default()
        };
        assert_eq!(dns_target(Some(&info), Some(SERVER_IP)), Some(SERVER_IP));
    }

    #[test]
    fn dns_text_knows_every_address_the_server_advertises() {
        let v4: IpAddr = "203.0.113.7".parse().unwrap();
        let v6: IpAddr = "2001:db8::7".parse().unwrap();
        // The server's own IPv6 address is not a wrong record: only the
        // stranger's address is named.
        let text = dns_text("2001:db8::7, 198.51.100.99", Some(v4), &[v4, v6]);
        assert!(
            text.contains("also points to 198.51.100.99")
                && text.contains("(203.0.113.7)")
                && !text.contains("2001:db8::7"),
            "{text}"
        );
        // Without the advertised list the same answer blames both.
        let text = dns_text("2001:db8::7, 198.51.100.99", Some(v4), &[]);
        assert!(
            text.contains("points to 2001:db8::7, 198.51.100.99 instead"),
            "{text}"
        );
        // Everything found is the server's, yet it said no: ask the admin.
        let text = dns_text("2001:db8::7", Some(v4), &[v4, v6]);
        assert!(
            text.contains("points to 2001:db8::7, but the server expects a different address"),
            "{text}"
        );
    }

    #[test]
    fn dns_target_prefers_what_the_server_advertises() {
        let reached: IpAddr = "2001:db8::99".parse().unwrap();
        let info = |addresses: &[&str]| ServerInfo {
            auto_https_addresses: addresses
                .iter()
                .map(|address| address.parse().unwrap())
                .collect(),
            ..ServerInfo::default()
        };
        // Nothing advertised, or nothing known: the address the client used.
        assert_eq!(dns_target(None, Some(reached)), Some(reached));
        assert_eq!(dns_target(Some(&info(&[])), Some(reached)), Some(reached));
        assert_eq!(dns_target(Some(&info(&[])), None), None);
        // Advertised addresses win, IPv4 first whatever their order.
        assert_eq!(
            dns_target(Some(&info(&["2001:db8::7", "203.0.113.7"])), Some(reached)),
            Some("203.0.113.7".parse().unwrap())
        );
        assert_eq!(
            dns_target(Some(&info(&["2001:db8::7"])), None),
            Some("2001:db8::7".parse().unwrap())
        );
    }

    #[tokio::test]
    async fn link_remembers_the_refused_mapping_and_the_server_info() {
        let (ui, link) = ClientUi::start(settings(
            "127.0.0.1:0",
            vec![
                Mapping::new(parse("tcp:80")),
                Mapping::new(parse("udp:80")),
                Mapping::new(parse("domain:dnd.example.com:30000")),
                Mapping::new(parse("http:long.dnd.example.com:30001")),
            ],
        ))
        .await
        .unwrap();
        let rejected = |spec, message: &str| Error::Rejected {
            status: crate::protocol::StatusCode::PermissionDenied,
            spec,
            message: message.to_owned(),
        };

        // A port error names the port and its protocol.
        link.report_failure(&rejected(
            Some(PortSpec {
                protocol: PortProtocol::Udp,
                port: 80,
            }),
            "Privileged ports (<1024) require root capabilities",
        ));
        let state = link.state();
        assert_eq!(state.connection, ConnectionState::Error);
        assert_eq!(state.refused, Some(parse("udp:80")));
        let text = state.last_error.unwrap();
        assert!(
            text.contains("1024 or higher") && text.contains("other services"),
            "{text}"
        );

        // A domain error only mentions the hostname; the longest match wins.
        link.report_failure(&rejected(
            None,
            "HTTP domain routing is disabled on server (enable --http-bind) for long.dnd.example.com",
        ));
        assert_eq!(
            link.state().refused,
            Some(parse("http:long.dnd.example.com:30001"))
        );
        link.report_failure(&rejected(
            None,
            "request contains a duplicate port or domain route",
        ));
        assert_eq!(link.state().refused, None);

        // Any other failure, and a successful connection, clear the marker.
        link.report_failure(&rejected(None, "for dnd.example.com"));
        assert!(link.state().refused.is_some());
        link.report_failure(&Error::Connection("QUIC connection timed out".into()));
        assert_eq!(link.state().refused, None);

        assert!(!link.knows_server());
        let info = ServerInfo {
            tls_enabled: true,
            ..ServerInfo::default()
        };
        link.report_connected(Some(info.clone()));
        assert!(link.knows_server());
        // A legacy acknowledgement without info keeps what was learned.
        link.report_error("the tunnel connection was lost");
        link.report_connected(None);
        assert_eq!(link.state().server_info, Some(info));
        ui.shutdown().await;
    }

    /// A server that sets up HTTPS under `friend.example` and has reported
    /// `statuses` so far.
    fn automatic_server(statuses: &[(&str, HostState, &str)]) -> ServerInfo {
        ServerInfo {
            http_enabled: true,
            auto_https_domains: vec!["friend.example".into()],
            auto_https_hosts: statuses
                .iter()
                .map(|(host, state, detail)| crate::protocol::HostStatus {
                    host: (*host).to_owned(),
                    state: *state,
                    detail: (*detail).to_owned(),
                })
                .collect(),
            ..ServerInfo::default()
        }
    }

    const SERVER_IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 7));

    /// The `setup` of `http:dnd.friend.example` on a connected dashboard
    /// when the server reports `state` with `detail` for it.
    fn setup_for(state: HostState, detail: &str) -> SetupView {
        let info = automatic_server(&[("dnd.friend.example", state, detail)]);
        SetupView::new(
            &parse("http:dnd.friend.example:30000"),
            Some(&info),
            Some(Duration::ZERO),
            Some(SERVER_IP),
        )
        .expect("a covered name always has a setup")
    }

    #[test]
    fn setup_view_explains_every_state_in_plain_words() {
        let pending = setup_for(HostState::Pending, "");
        assert_eq!(pending.state, "pending");
        assert_eq!(
            pending.text,
            "Setting up the secure address. This usually takes about a minute."
        );

        // Ready needs no words: the card looks like any other service.
        assert_eq!(
            setup_for(HostState::Ready, ""),
            SetupView {
                state: "ready",
                text: String::new(),
            }
        );

        let wrong = setup_for(HostState::Dns, "203.0.113.9");
        assert_eq!(wrong.state, "dns");
        assert_eq!(
            wrong.text,
            "This name points to 203.0.113.9 instead of this server (198.51.100.7). Change the \
             DNS record to 198.51.100.7 and switch off any proxy (\"DNS only\" in Cloudflare)."
        );
        let missing = setup_for(HostState::Dns, "");
        assert_eq!(missing.state, "dns");
        assert_eq!(
            missing.text,
            "This name does not exist in DNS yet. Create an A record for it that points to \
             198.51.100.7."
        );

        let conflict = setup_for(HostState::Conflict, "");
        assert_eq!(conflict.state, "conflict");
        assert_eq!(
            conflict.text,
            "This name is already used by another website on the server. Pick a different name."
        );
        // With a detail the trouble is not this name, so no other name helps.
        let pattern = setup_for(
            HostState::Conflict,
            "another site answers for a pattern of names",
        );
        assert_eq!(pattern.state, "conflict");
        assert!(
            pattern
                .text
                .starts_with("The server cannot set up new names by itself"),
            "{}",
            pattern.text
        );
        assert!(!pattern.text.contains("Pick a different name"));

        let failed = setup_for(HostState::Failed, "");
        assert_eq!(failed.state, "failed");
        assert_eq!(
            failed.text,
            "The server could not set up the secure address for this name yet. It keeps trying \
             by itself and waits a little longer after each failed attempt."
        );
        // Out of certificates for the week is a wait of days, said as such.
        let rationed = setup_for(HostState::Failed, "too many certificate requests this week");
        assert_eq!(rationed.state, "failed");
        assert!(
            rationed.text.ends_with("which can take a few days."),
            "{}",
            rationed.text
        );
        // The server's own reason is quoted after the explanation, never
        // with control characters.
        let reason = setup_for(HostState::Failed, "certbot: too many\nrequests\u{1b}[0m");
        assert!(
            reason
                .text
                .ends_with("failed attempt. (Details: certbot: too manyrequests[0m)"),
            "{}",
            reason.text
        );
    }

    #[test]
    fn setup_view_names_what_is_wrong_with_the_dns_record() {
        let text = |detail: &str| setup_for(HostState::Dns, detail).text;
        // Several wrong addresses, such as a proxy in front of the name.
        let proxied = text("104.21.5.1, 2606:4700::6810:501");
        assert!(
            proxied.starts_with(
                "This name points to 104.21.5.1, 2606:4700::6810:501 instead of this server"
            ),
            "{proxied}"
        );
        // Right record plus a stray one: only the stray one is named.
        let stray = text("198.51.100.7,2001:db8::9");
        assert!(
            stray.starts_with(
                "This name also points to 2001:db8::9, not only to this server (198.51.100.7)."
            ) && stray.contains("Remove the other DNS records"),
            "{stray}"
        );
        // The record already is what this computer knows the server as:
        // repeating "change it to 198.51.100.7" would send people in circles.
        let same = text("198.51.100.7");
        assert!(
            same.contains("expects a different address") && same.contains("server admin"),
            "{same}"
        );

        // An IPv6 server needs the other record type.
        let info = automatic_server(&[("dnd.friend.example", HostState::Dns, "")]);
        let spec = parse("http:dnd.friend.example:30000");
        let now = Some(Duration::ZERO);
        let v6 = SetupView::new(&spec, Some(&info), now, "2001:db8::1".parse().ok()).unwrap();
        assert!(
            v6.text.contains("Create an AAAA record") && v6.text.contains("2001:db8::1"),
            "{}",
            v6.text
        );
        // The server's address is unknown: still say what to do.
        let unknown = SetupView::new(&spec, Some(&info), now, None).unwrap();
        assert!(
            unknown.text.contains("points to this server"),
            "{}",
            unknown.text
        );
        let info = automatic_server(&[("dnd.friend.example", HostState::Dns, "203.0.113.9")]);
        let unknown = SetupView::new(&spec, Some(&info), now, None).unwrap();
        assert!(
            unknown
                .text
                .starts_with("This name points to 203.0.113.9 instead of this server."),
            "{}",
            unknown.text
        );
    }

    #[test]
    fn setup_view_covers_approved_names_and_repeats_nothing_stale() {
        let info = automatic_server(&[("dnd.friend.example", HostState::Dns, "203.0.113.9")]);
        let view = |spec: &str, info: Option<&ServerInfo>, connected: bool| {
            let connected_for = connected.then_some(Duration::ZERO);
            SetupView::new(&parse(spec), info, connected_for, Some(SERVER_IP))
        };
        // Covered, but the server has not reported on it yet: it has only
        // just been claimed.
        let unreported = view("http:new.friend.example:30000", Some(&info), true).unwrap();
        assert_eq!(unreported.state, "pending");
        assert!(
            unreported.text.contains("about a minute"),
            "{}",
            unreported.text
        );

        // Not connected: the last answer may be long out of date, so the
        // DNS problem from before is not repeated as if it were news.
        for spec in [
            "http:dnd.friend.example:30000",
            "http:new.friend.example:30000",
        ] {
            let waiting = view(spec, Some(&info), false).unwrap();
            assert_eq!(waiting.state, "pending", "{spec}");
            assert_eq!(
                waiting.text,
                "Waiting for the tunnel to connect. The secure address is set up after that.",
                "{spec}"
            );
        }
        // A name that was ready keeps its certificate through a dropped
        // tunnel: its card stays like any other service's.
        let ready = automatic_server(&[("dnd.friend.example", HostState::Ready, "")]);
        assert_eq!(
            view("http:dnd.friend.example:30000", Some(&ready), false),
            Some(SetupView {
                state: "ready",
                text: String::new(),
            })
        );

        // Mappings the server does not set up HTTPS for.
        for spec in [
            "http:other.example.net:30000",
            "domain:dnd.friend.example:30000",
            "tls:dnd.friend.example:30000",
            "tcp:30000",
            "udp:30000",
        ] {
            assert_eq!(view(spec, Some(&info), true), None, "{spec}");
        }
        // A server that does not do this, or has not described itself.
        let plain = ServerInfo {
            http_enabled: true,
            ..ServerInfo::default()
        };
        for connected in [true, false] {
            assert_eq!(
                view("http:dnd.friend.example:30000", Some(&plain), connected),
                None
            );
            assert_eq!(view("http:dnd.friend.example:30000", None, connected), None);
            assert_eq!(view("tcp:30000", Some(&info), connected), None);
        }
    }

    #[test]
    fn server_info_view_lists_the_approved_domains() {
        let view = ServerInfoView::new(Some(&automatic_server(&[])));
        assert_eq!(view.auto_https.domains, ["friend.example"]);
        // Unknown and older servers: the field is there and empty.
        assert!(ServerInfoView::new(None).auto_https.domains.is_empty());
        let plain = ServerInfoView::new(Some(&ServerInfo::default()));
        assert!(plain.auto_https.domains.is_empty());
    }

    #[tokio::test]
    async fn link_knows_when_https_setup_is_still_worth_asking_about() {
        let (ui, link) = ClientUi::start(settings(
            "127.0.0.1:0",
            vec![
                Mapping::new(parse("tcp:25565")),
                Mapping::new(parse("http:dnd.friend.example:30000")),
                Mapping::new(parse("http:other.example.net:30001")),
            ],
        ))
        .await
        .unwrap();
        let watch = link.setup_watch();
        // Nothing known about the server yet.
        assert!(!watch.awaits_https_setup());
        // Covered but not reported yet counts as under way.
        link.report_server_info(automatic_server(&[]));
        assert!(watch.awaits_https_setup());
        for unfinished in [
            HostState::Pending,
            HostState::Dns,
            HostState::Conflict,
            HostState::Failed,
        ] {
            watch.report_server_info(automatic_server(&[("dnd.friend.example", unfinished, "")]));
            assert!(watch.awaits_https_setup(), "{unfinished:?}");
        }
        // Ready, and names of other owners do not count. What the watch
        // stores is what the link and the dashboard see.
        let ready = automatic_server(&[
            ("dnd.friend.example", HostState::Ready, ""),
            ("someone-else.friend.example", HostState::Pending, ""),
        ]);
        watch.report_server_info(ready.clone());
        assert!(!watch.awaits_https_setup());
        assert_eq!(link.state().server_info, Some(ready));
        // A server without approved domains never has anything to report.
        link.report_server_info(ServerInfo {
            http_enabled: true,
            ..ServerInfo::default()
        });
        assert!(!watch.awaits_https_setup());

        // The address is remembered in its plain form, across disconnects.
        assert_eq!(link.state().server_ip, None);
        link.report_server_address("::ffff:198.51.100.7".parse().unwrap());
        assert_eq!(link.state().server_ip, Some(SERVER_IP));
        link.report_error("the tunnel connection was lost");
        assert_eq!(link.state().server_ip, Some(SERVER_IP));
        ui.shutdown().await;
    }

    #[tokio::test]
    async fn link_reports_state_transitions() {
        let (ui, mut link) = ClientUi::start(settings(
            "127.0.0.1:0",
            vec![Mapping::new(parse("tcp:25565"))],
        ))
        .await
        .unwrap();
        let (ports, domains) = link.mappings();
        assert_eq!((ports.len(), domains.len()), (1, 0));
        assert!(!link.has_pending_change());
        assert!(link.reserved().blocking(ui.local_addr()).is_some());
        assert_eq!(link.state().connection, ConnectionState::Connecting);
        link.report_error("authentication failed");
        assert_eq!(link.state().connection, ConnectionState::Error);
        assert!(link.state().last_error.unwrap().contains("token"));
        link.report_connected(None);
        let state = link.state();
        assert_eq!(state.connection, ConnectionState::Connected);
        assert!(state.connected_since.is_some() && state.last_error.is_none());
        link.report_connecting();
        assert_eq!(link.state().connection, ConnectionState::Reconnecting);
        link.report_paused();
        assert_eq!(link.state().connection, ConnectionState::Paused);
        ui.shutdown().await;
    }

    #[tokio::test]
    async fn probe_detects_listening_and_closed_ports() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        assert!(probe_local_port(address).await);
        drop(listener);
        assert!(!probe_local_port(address).await);
    }

    #[tokio::test]
    async fn prober_caches_results_for_its_ttl() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let prober = Prober::new(Duration::from_millis(300));
        let once = || prober.probe(HashSet::from([address]));
        assert!(once().await[&address]);
        drop(listener);
        // Still cached: no new connect within the TTL.
        assert!(once().await[&address]);
        tokio::time::sleep(Duration::from_millis(350)).await;
        assert!(!once().await[&address]);
    }

    /// axum drops a handler when its client disconnects. An edit that has
    /// started must still finish as a whole (validate, save, update state,
    /// publish) instead of stopping halfway, for example after saving the
    /// file but before the owner hears about it.
    #[tokio::test]
    async fn edits_finish_even_when_the_request_is_dropped() {
        let (ui, mut link) = ClientUi::start(settings(
            "127.0.0.1:0",
            vec![Mapping::new(parse("tcp:25565"))],
        ))
        .await
        .unwrap();
        link.specs();
        let app = App {
            shared: link.shared.clone(),
            csrf_token: String::new(),
            origin: LocalOrigin::new(ui.local_addr()),
        };
        // Hold the edit lock so the edit is still pending when dropped.
        let blocker = link.shared.edits.lock().await;
        let mut request = Box::pin(app.edit(|state| {
            let mut next = state.mappings.clone();
            next.push(Mapping::new(parse("tcp:7777")));
            Ok(next)
        }));
        assert!(
            timeout(Duration::from_millis(50), &mut request)
                .await
                .is_err()
        );
        drop(request);
        drop(blocker);

        timeout(Duration::from_secs(1), link.changed())
            .await
            .expect("the edit must still be published");
        assert_eq!(link.specs(), [parse("tcp:25565"), parse("tcp:7777")]);
        assert_eq!(link.state().revision, 2);
        ui.shutdown().await;
    }

    /// A mistyped element id in `app.js` would only show up in a browser,
    /// as an error in the middle of rendering.
    #[test]
    fn script_only_looks_up_elements_the_page_has() {
        let ids: Vec<&str> = APP_JS
            .split("$('")
            .skip(1)
            .filter_map(|rest| rest.split_once("')").map(|(id, _)| id))
            .collect();
        assert!(ids.contains(&"steps-domain") && ids.contains(&"hint-domain"));
        for id in ids {
            assert!(INDEX_HTML.contains(&format!("id=\"{id}\"")), "{id}");
        }
    }

    #[test]
    fn embedded_assets_avoid_inline_code_and_innerhtml() {
        assert!(!APP_JS.contains("innerHTML"));
        assert!(!APP_JS.contains("outerHTML"));
        assert!(!APP_JS.contains("insertAdjacentHTML"));
        assert!(!APP_JS.contains("eval("));
        assert!(!INDEX_HTML.contains("<script>"));
        assert!(!INDEX_HTML.contains("style="));
        assert!(!INDEX_HTML.contains("http://") && !INDEX_HTML.contains("https://"));
        assert!(!STYLES_CSS.contains("@import") && !STYLES_CSS.contains("url("));
    }
}
