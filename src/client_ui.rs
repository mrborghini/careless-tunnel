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
//! `Host` (DNS-rebinding protection), and every state change needs a
//! same-origin `Origin` (when present) plus a per-process CSRF token.

mod security;
mod spec;
mod store;

use std::{
    collections::{HashMap, HashSet},
    io::Write,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Request, State, rejection::JsonRejection},
    http::{HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Mutex as AsyncMutex, watch},
    task::JoinHandle,
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

pub use security::{CONTENT_SECURITY_POLICY, CSRF_HEADER};
pub use spec::{MAX_LABEL_CHARS, OwnerSpec};

use crate::{
    cli::OwnerConfig,
    domain::DomainSpec,
    error::{Error, Result},
    protocol::PortSpec,
    tunnel,
};
use security::LocalOrigin;
use store::{LabeledSpec, MappingStore};

/// Default dashboard address: loopback and an uncommon port.
pub const DEFAULT_UI_BIND: &str = "127.0.0.1:24532";
/// The dashboard URL for [`DEFAULT_UI_BIND`], as installers and `invite` print it.
pub const DEFAULT_UI_URL: &str = "http://127.0.0.1:24532";
/// How long the local port health probe waits for a TCP connect.
pub const PROBE_TIMEOUT: Duration = Duration::from_millis(250);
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

    /// Resolves when mappings change or a reconnect is requested.
    pub async fn changed(&mut self) {
        if self.reload.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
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

    pub fn report_connected(&self) {
        let mut state = self.shared.write();
        state.connection = ConnectionState::Connected;
        state.connected_since = Some(SystemTime::now());
        state.ever_connected = true;
        state.last_error = None;
    }

    /// Records a failed or lost connection; the owner keeps retrying.
    pub fn report_error(&self, message: &str) {
        let mut state = self.shared.write();
        state.connection = ConnectionState::Error;
        state.connected_since = None;
        state.last_error = Some(friendly_error(message));
    }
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
    pub config_path: Option<PathBuf>,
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
        let listener = TcpListener::bind(settings.bind).await.map_err(|error| {
            Error::Other(format!(
                "cannot start the client dashboard on {}: {error}",
                settings.bind
            ))
        })?;
        let addr = listener.local_addr()?;

        let (reload, receiver) = watch::channel(specs);
        let shared = Arc::new(Shared {
            state: Arc::new(RwLock::new(ClientUiState {
                connection: ConnectionState::Connecting,
                last_error: None,
                connected_since: None,
                ever_connected: false,
                mappings: settings.mappings,
                revision: 1,
            })),
            reload,
            edits: AsyncMutex::new(()),
            store: settings.config_path.map(MappingStore::new),
            public_host: public_host(&settings.server),
            server: settings.server,
            target_ip: settings.target_ip,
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
    let saved = match &store {
        Some(store) => store.load()?,
        None => None,
    };
    let command_line = spec::from_routes(&config.ports, &config.domains);
    let mappings = merge_mappings(saved, &command_line);
    let specs: Vec<OwnerSpec> = mappings.iter().map(|m| m.spec.clone()).collect();
    (config.ports, config.domains) = spec::validate(&specs).map_err(|error| match &store {
        Some(store) => Error::Cli(format!(
            "saved mappings in {} conflict with the command line: {error}",
            store.path().display()
        )),
        None => error,
    })?;

    if let Some(bind) = options.bind {
        let settings = ClientUiSettings {
            bind,
            server: config.server.clone(),
            target_ip: config.target_ip,
            mappings,
            config_path: options.config_path.clone(),
        };
        match ClientUi::start(settings).await {
            Ok((ui, link)) => {
                print_banner(&ui.url());
                info!(
                    url = %ui.url(),
                    config = ?options.config_path,
                    "client dashboard ready"
                );
                let result = tunnel::run_owner_linked(config, Some(link)).await;
                ui.shutdown().await;
                return result;
            }
            Err(error) => warn!(
                %error,
                "client dashboard disabled; pick another port with --ui-bind or pass --no-ui"
            ),
        }
    }

    if config.ports.is_empty() && config.domains.is_empty() {
        return Err(Error::Cli(match &store {
            Some(store) => format!(
                "no mappings to share: {} has none and none were given on the command line",
                store.path().display()
            ),
            None => "at least one port or domain specification is required".into(),
        }));
    }
    tunnel::run_owner(config).await
}

/// Saved mappings first (with their names), then command-line mappings that
/// are not saved yet. Command-line mappings are flagged because removing them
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
    for spec in command_line {
        match mappings.iter_mut().find(|mapping| &mapping.spec == spec) {
            Some(existing) => existing.from_command_line = true,
            None => mappings.push(Mapping {
                spec: spec.clone(),
                label: None,
                from_command_line: true,
            }),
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
        .route("/api/mappings/{target}", delete(remove_mapping))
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
    connected_since: Option<u64>,
    persisted: bool,
    config_path: Option<String>,
    last_error: Option<String>,
    revision: u64,
    mappings: Vec<MappingView>,
    csrf_token: String,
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

impl App {
    async fn snapshot(&self) -> StatusBody {
        let shared = &self.shared;
        let state = shared.read().clone();
        let probes = probe_ports(shared.target_ip, &state.mappings).await;
        let target_ip = shared.target_ip.to_string();
        let mappings = state
            .mappings
            .iter()
            .map(|mapping| {
                let spec = &mapping.spec;
                let canonical = spec.to_string();
                MappingView {
                    id: canonical.clone(),
                    spec: canonical,
                    kind: spec.kind(),
                    domain: spec.host().map(str::to_owned),
                    public_port: spec.public_port(),
                    local_port: spec.local_port(),
                    target_ip: target_ip.clone(),
                    label: mapping
                        .label
                        .clone()
                        .unwrap_or_else(|| spec.auto_label().to_owned()),
                    custom_label: mapping.label.is_some(),
                    from_command_line: mapping.from_command_line,
                    public_address: spec.public_address(&shared.public_host),
                    local_reachable: (!spec.is_udp())
                        .then(|| probes.get(&spec.local_port()).copied().unwrap_or(false)),
                }
            })
            .collect();
        StatusBody {
            version: env!("CARGO_PKG_VERSION"),
            connected: state.connection == ConnectionState::Connected,
            state: state.connection.as_str(),
            server: shared.server.clone(),
            public_host: shared.public_host.clone(),
            target_ip,
            connected_since: state.connected_since.map(unix_seconds),
            persisted: shared.store.is_some(),
            config_path: shared
                .store
                .as_ref()
                .map(|store| store.path().display().to_string()),
            last_error: state.last_error,
            revision: state.revision,
            mappings,
            csrf_token: self.csrf_token.clone(),
        }
    }

    /// Validates, persists, publishes, and hot-reloads a mapping edit.
    async fn edit<F>(&self, change: F) -> Result<(), ApiError>
    where
        F: FnOnce(&ClientUiState) -> Result<Vec<Mapping>, ApiError>,
    {
        let shared = &self.shared;
        let _edit = shared.edits.lock().await;
        let current = shared.read().clone();
        let next = change(&current)?;
        let specs: Vec<OwnerSpec> = next.iter().map(|mapping| mapping.spec.clone()).collect();
        spec::validate(&specs).map_err(ApiError::bad_request)?;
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
        }
        info!(mappings = ?specs.iter().map(ToString::to_string).collect::<Vec<_>>(), "dashboard updated owner mappings");
        shared.reload.send_replace(specs);
        Ok(())
    }

    async fn respond(&self, status: StatusCode) -> Response {
        (status, Json(self.snapshot().await)).into_response()
    }
}

async fn probe_ports(target_ip: IpAddr, mappings: &[Mapping]) -> HashMap<u16, bool> {
    let ports: HashSet<u16> = mappings
        .iter()
        .filter(|mapping| !mapping.spec.is_udp())
        .map(|mapping| mapping.spec.local_port())
        .collect();
    let probes: Vec<_> = ports
        .into_iter()
        .map(|port| {
            (
                port,
                tokio::spawn(probe_local_port(SocketAddr::new(target_ip, port))),
            )
        })
        .collect();
    let mut results = HashMap::new();
    for (port, probe) in probes {
        results.insert(port, probe.await.unwrap_or(false));
    }
    results
}

fn parse_input(input: MappingInput) -> Result<(OwnerSpec, Option<String>), ApiError> {
    let spec = OwnerSpec::parse(&input.spec).map_err(ApiError::bad_request)?;
    let label = spec::normalize_label(input.label.as_deref()).map_err(ApiError::bad_request)?;
    Ok((spec, label))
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
    app.edit(|state| {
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
    app.edit(|state| {
        if input
            .revision
            .is_some_and(|revision| revision != state.revision)
        {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "the services changed in the meantime; review them and try again",
            ));
        }
        Ok(parsed
            .into_iter()
            .map(|(spec, label)| {
                let from_command_line = state
                    .mappings
                    .iter()
                    .any(|mapping| mapping.spec == spec && mapping.from_command_line);
                Mapping {
                    spec,
                    label,
                    from_command_line,
                }
            })
            .collect())
    })
    .await?;
    Ok(app.respond(StatusCode::OK).await)
}

async fn remove_mapping(
    State(app): State<Arc<App>>,
    Path(target): Path<String>,
) -> Result<Response, ApiError> {
    let by_index = target
        .parse::<usize>()
        .ok()
        .filter(|_| target.bytes().all(|byte| byte.is_ascii_digit()));
    let by_spec = match by_index {
        Some(_) => None,
        None => Some(OwnerSpec::parse(&target).map_err(ApiError::bad_request)?),
    };
    app.edit(|state| {
        let position = match &by_spec {
            Some(spec) => state
                .mappings
                .iter()
                .position(|mapping| &mapping.spec == spec),
            None => by_index.filter(|index| *index < state.mappings.len()),
        };
        let index =
            position.ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "no such mapping"))?;
        let mut next = state.mappings.clone();
        next.remove(index);
        Ok(next)
    })
    .await?;
    Ok(app.respond(StatusCode::OK).await)
}

async fn reconnect(State(app): State<Arc<App>>) -> Response {
    info!("dashboard requested a reconnect");
    app.shared.reload.send_modify(|_| {});
    app.respond(StatusCode::ACCEPTED).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(value: &str) -> OwnerSpec {
        OwnerSpec::parse(value).unwrap()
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
        let result = ClientUi::start(ClientUiSettings {
            bind: "0.0.0.0:0".parse().unwrap(),
            server: "tunnel.example.com:9000".into(),
            target_ip: IpAddr::from([127, 0, 0, 1]),
            mappings: vec![],
            config_path: None,
        })
        .await;
        assert!(result.is_err());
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

    #[test]
    fn friendly_errors_explain_common_failures() {
        let auth = friendly_error("authentication failed");
        assert!(auth.contains("tunnel token"), "{auth}");
        let conflict = friendly_error("Port 25565 is already in use by another process");
        assert!(conflict.contains("already using"), "{conflict}");
        assert_eq!(friendly_error("plain\nmessage"), "plainmessage");
        assert!(friendly_error(&"x".repeat(1000)).len() <= MAX_ERROR_CHARS);
    }

    #[tokio::test]
    async fn link_reports_state_transitions() {
        let (ui, mut link) = ClientUi::start(ClientUiSettings {
            bind: "127.0.0.1:0".parse().unwrap(),
            server: "tunnel.example.com:9000".into(),
            target_ip: IpAddr::from([127, 0, 0, 1]),
            mappings: vec![Mapping::new(parse("tcp:25565"))],
            config_path: None,
        })
        .await
        .unwrap();
        let (ports, domains) = link.mappings();
        assert_eq!((ports.len(), domains.len()), (1, 0));
        assert_eq!(link.state().connection, ConnectionState::Connecting);
        link.report_error("authentication failed");
        assert_eq!(link.state().connection, ConnectionState::Error);
        assert!(link.state().last_error.unwrap().contains("token"));
        link.report_connected();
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
