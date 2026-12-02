use std::{
    collections::HashMap,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use axum::{
    Json, Router,
    extract::{Path as AxumPath, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::{
    net::TcpListener,
    process::Command,
    sync::{Mutex as AsyncMutex, mpsc},
    task::JoinHandle,
    time::{interval, sleep, timeout},
};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::{
    error::{Error, Result},
    protocol::{ControlMessage, bounded_message},
    session::ControlWriter,
};

const MAX_INHIBITORS: usize = 128;
const MAX_LEASE: Duration = Duration::from_secs(24 * 60 * 60);
const SERVER_RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub struct Activity {
    last: Mutex<Instant>,
    active_tcp: AtomicUsize,
}

impl Activity {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            last: Mutex::new(Instant::now()),
            active_tcp: AtomicUsize::new(0),
        })
    }

    pub fn touch(&self) {
        if let Ok(mut last) = self.last.lock() {
            *last = Instant::now();
        }
    }

    pub fn tcp(self: &Arc<Self>) -> ActivityGuard {
        self.active_tcp.fetch_add(1, Ordering::AcqRel);
        self.touch();
        ActivityGuard(self.clone())
    }

    pub fn active_tcp(&self) -> usize {
        self.active_tcp.load(Ordering::Acquire)
    }

    pub fn idle_for(&self) -> Duration {
        self.last
            .lock()
            .map_or(Duration::ZERO, |last| last.elapsed())
    }
}

pub struct ActivityGuard(Arc<Activity>);

impl Drop for ActivityGuard {
    fn drop(&mut self) {
        self.0.active_tcp.fetch_sub(1, Ordering::AcqRel);
        self.0.touch();
    }
}

struct Inhibitor {
    reason: String,
    expires: Instant,
    expires_unix: u64,
}

struct PowerState {
    activity: Arc<Activity>,
    threshold: Duration,
    inhibitors: AsyncMutex<HashMap<String, Inhibitor>>,
    powering_off: AtomicBool,
    standby_covered: AtomicBool,
}

/// How long a stopping inhibitor API may take to finish in-flight requests
/// before its connections are dropped.
const API_STOP_GRACE: Duration = Duration::from_secs(2);

/// The poweroff manager and its loopback inhibitor API for one owner session.
///
/// Call [`PowerRuntime::stop`] when the session ends: it waits until the API
/// has released its socket, so the next session (for example after a dashboard
/// edit) can bind `--inhibit-api` again. Dropping the runtime instead only
/// signals the tasks to stop.
pub struct PowerRuntime {
    pub events: mpsc::Sender<ControlMessage>,
    cancel: CancellationToken,
    api: Option<JoinHandle<()>>,
    manager: Option<JoinHandle<Result<()>>>,
}

impl PowerRuntime {
    pub async fn start(
        threshold: Duration,
        bind: SocketAddr,
        activity: Arc<Activity>,
        control: Arc<ControlWriter>,
    ) -> Result<Self> {
        if !bind.ip().is_loopback() {
            return Err(Error::Cli(
                "shutdown-inhibitor API must bind to loopback".into(),
            ));
        }
        validate_poweroff_command()?;
        // Exclusive on Windows: no other local process may bind it too.
        let listener = crate::socket::bind_tcp_addr(bind).map_err(|error| {
            Error::Other(format!("cannot bind inhibitor API at {bind}: {error}"))
        })?;
        let state = Arc::new(PowerState {
            activity,
            threshold,
            inhibitors: AsyncMutex::new(HashMap::new()),
            powering_off: AtomicBool::new(false),
            standby_covered: AtomicBool::new(false),
        });
        let cancel = CancellationToken::new();
        let api = spawn_api(listener, state.clone(), cancel.clone());
        info!(%bind, idle = ?threshold, "automatic poweroff enabled");

        let (events, receiver) = mpsc::channel(16);
        let manager = tokio::spawn(run_power_manager(state, control, receiver, cancel.clone()));
        Ok(Self {
            events,
            cancel,
            api: Some(api),
            manager: Some(manager),
        })
    }

    /// Stops the manager and the inhibitor API and waits until the API's
    /// listener is closed. In-flight API requests get [`API_STOP_GRACE`] to
    /// finish before their connections are dropped.
    pub async fn stop(mut self) {
        self.cancel.cancel();
        if let Some(manager) = self.manager.take() {
            manager.abort();
            let _ = manager.await;
        }
        if let Some(mut api) = self.api.take() {
            if timeout(API_STOP_GRACE, &mut api).await.is_err() {
                api.abort();
                let _ = api.await;
            }
        }
    }
}

impl Drop for PowerRuntime {
    fn drop(&mut self) {
        self.cancel.cancel();
        if let Some(manager) = &self.manager {
            manager.abort();
        }
        if let Some(api) = &self.api {
            api.abort();
        }
    }
}

/// Serves the inhibitor API on `listener` until `cancel` fires.
fn spawn_api(
    listener: TcpListener,
    state: Arc<PowerState>,
    cancel: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let router = Router::new()
            .route("/v1/power", get(power_status))
            .route("/v1/power/inhibitors", post(create_inhibitor))
            .route(
                "/v1/power/inhibitors/{id}",
                put(renew_inhibitor).delete(delete_inhibitor),
            )
            .with_state(state);
        if let Err(error) = axum::serve(listener, router)
            .with_graceful_shutdown(cancel.cancelled_owned())
            .await
        {
            warn!(%error, "inhibitor API stopped");
        }
    })
}

#[derive(Debug, Serialize)]
struct PowerStatus {
    enabled: bool,
    state: &'static str,
    idle_seconds: u64,
    poweroff_after_seconds: u64,
    active_tcp: usize,
    standby_covered: bool,
    next_eligible_in_seconds: u64,
    inhibitors: Vec<InhibitorStatus>,
}

#[derive(Debug, Serialize)]
struct InhibitorStatus {
    id: String,
    reason: String,
    expires_unix: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LeaseRequest {
    ttl_seconds: u64,
    reason: String,
}

#[derive(Debug, Serialize)]
struct LeaseResponse {
    id: String,
    expires_unix: u64,
}

#[derive(Debug, Serialize)]
struct ApiError {
    error: String,
}

async fn power_status(State(state): State<Arc<PowerState>>) -> Json<PowerStatus> {
    expire_inhibitors(&state).await;
    let inhibitors = state.inhibitors.lock().await;
    let idle = state.activity.idle_for();
    Json(PowerStatus {
        enabled: true,
        state: if state.powering_off.load(Ordering::Acquire) {
            "poweroff_in_progress"
        } else if !inhibitors.is_empty() {
            "inhibited"
        } else if state.activity.active_tcp() > 0 {
            "active"
        } else {
            "idle"
        },
        idle_seconds: idle.as_secs(),
        poweroff_after_seconds: state.threshold.as_secs(),
        active_tcp: state.activity.active_tcp(),
        standby_covered: state.standby_covered.load(Ordering::Acquire),
        next_eligible_in_seconds: state.threshold.saturating_sub(idle).as_secs(),
        inhibitors: inhibitors
            .iter()
            .map(|(id, value)| InhibitorStatus {
                id: id.clone(),
                reason: value.reason.clone(),
                expires_unix: value.expires_unix,
            })
            .collect(),
    })
}

async fn create_inhibitor(
    State(state): State<Arc<PowerState>>,
    headers: HeaderMap,
    Json(request): Json<LeaseRequest>,
) -> Response {
    if let Err((status, message)) = mutation_allowed(&state, &headers) {
        return api_error(status, message);
    }
    let (duration, expires_unix) = match validate_lease(&request) {
        Ok(value) => value,
        Err((status, message)) => return api_error(status, message),
    };
    let mut inhibitors = state.inhibitors.lock().await;
    if inhibitors.len() >= MAX_INHIBITORS {
        return api_error(StatusCode::TOO_MANY_REQUESTS, "inhibitor limit reached");
    }
    let mut id = [0_u8; 16];
    rand::rng().fill_bytes(&mut id);
    let id = hex::encode(id);
    inhibitors.insert(
        id.clone(),
        Inhibitor {
            reason: request.reason,
            expires: Instant::now() + duration,
            expires_unix,
        },
    );
    (
        StatusCode::CREATED,
        Json(LeaseResponse { id, expires_unix }),
    )
        .into_response()
}

async fn renew_inhibitor(
    State(state): State<Arc<PowerState>>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(request): Json<LeaseRequest>,
) -> Response {
    if let Err((status, message)) = mutation_allowed(&state, &headers) {
        return api_error(status, message);
    }
    let (duration, expires_unix) = match validate_lease(&request) {
        Ok(value) => value,
        Err((status, message)) => return api_error(status, message),
    };
    let mut inhibitors = state.inhibitors.lock().await;
    let Some(inhibitor) = inhibitors.get_mut(&id) else {
        return api_error(StatusCode::NOT_FOUND, "unknown inhibitor");
    };
    inhibitor.reason = request.reason;
    inhibitor.expires = Instant::now() + duration;
    inhibitor.expires_unix = expires_unix;
    Json(LeaseResponse { id, expires_unix }).into_response()
}

async fn delete_inhibitor(
    State(state): State<Arc<PowerState>>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    if let Err((status, message)) = mutation_allowed(&state, &headers) {
        return api_error(status, message);
    }
    let mut inhibitors = state.inhibitors.lock().await;
    if inhibitors.remove(&id).is_none() {
        return api_error(StatusCode::NOT_FOUND, "unknown inhibitor");
    }
    if inhibitors.is_empty() {
        state.activity.touch();
    }
    StatusCode::NO_CONTENT.into_response()
}

type ApiValidation<T> = std::result::Result<T, (StatusCode, &'static str)>;

fn mutation_allowed(state: &PowerState, headers: &HeaderMap) -> ApiValidation<()> {
    if headers.contains_key(http::header::ORIGIN) {
        return Err((
            StatusCode::FORBIDDEN,
            "browser Origin requests are not accepted",
        ));
    }
    if state.powering_off.load(Ordering::Acquire) {
        return Err((StatusCode::CONFLICT, "poweroff_in_progress"));
    }
    Ok(())
}

fn validate_lease(request: &LeaseRequest) -> ApiValidation<(Duration, u64)> {
    if request.reason.len() > 128 {
        return Err((StatusCode::BAD_REQUEST, "reason exceeds 128 bytes"));
    }
    let duration = Duration::from_secs(request.ttl_seconds);
    if duration.is_zero() || duration > MAX_LEASE {
        return Err((
            StatusCode::BAD_REQUEST,
            "ttl_seconds must be between 1 and 86400",
        ));
    }
    let expires_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .saturating_add(request.ttl_seconds);
    Ok((duration, expires_unix))
}

fn api_error(status: StatusCode, message: &str) -> Response {
    (
        status,
        Json(ApiError {
            error: message.into(),
        }),
    )
        .into_response()
}

async fn expire_inhibitors(state: &PowerState) {
    let mut inhibitors = state.inhibitors.lock().await;
    let had_any = !inhibitors.is_empty();
    let now = Instant::now();
    inhibitors.retain(|_, value| value.expires > now);
    if had_any && inhibitors.is_empty() {
        state.activity.touch();
    }
}

async fn poweroff_eligible(state: &PowerState) -> bool {
    state.activity.active_tcp() == 0
        && state.activity.idle_for() >= state.threshold
        && state.inhibitors.lock().await.is_empty()
}

async fn run_power_manager(
    state: Arc<PowerState>,
    control: Arc<ControlWriter>,
    mut events: mpsc::Receiver<ControlMessage>,
    cancel: CancellationToken,
) -> Result<()> {
    let requests = AtomicU64::new(1);
    let mut ticker = interval(Duration::from_secs(1));
    let mut deferred_until = Instant::now();
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            _ = ticker.tick() => {}
        }
        expire_inhibitors(&state).await;
        if Instant::now() < deferred_until || !poweroff_eligible(&state).await {
            continue;
        }
        let request_id = requests.fetch_add(1, Ordering::Relaxed);
        control
            .send(&ControlMessage::PreparePowerOff { request_id })
            .await?;
        let response = timeout(SERVER_RESPONSE_TIMEOUT, async {
            loop {
                match events.recv().await {
                    Some(message @ ControlMessage::PowerOffApproved { request_id: id })
                    | Some(message @ ControlMessage::PowerOffDeferred { request_id: id, .. })
                        if id == request_id =>
                    {
                        return Some(message);
                    }
                    Some(_) => continue,
                    None => return None,
                }
            }
        })
        .await;
        match response {
            Ok(Some(ControlMessage::PowerOffApproved { .. })) => {
                state.standby_covered.store(true, Ordering::Release);
                expire_inhibitors(&state).await;
                if !poweroff_eligible(&state).await {
                    control
                        .send(&ControlMessage::PowerOffFailed {
                            request_id,
                            message: "activity or inhibitor appeared before poweroff".into(),
                        })
                        .await?;
                    state.activity.touch();
                    continue;
                }
                state.powering_off.store(true, Ordering::Release);
                info!("idle threshold reached; requesting full system poweroff");
                if let Err(error) = invoke_poweroff().await {
                    state.powering_off.store(false, Ordering::Release);
                    control
                        .send(&ControlMessage::PowerOffFailed {
                            request_id,
                            message: bounded_message(error.to_string()),
                        })
                        .await?;
                    state.activity.touch();
                    continue;
                }
                sleep(Duration::from_secs(30)).await;
                state.powering_off.store(false, Ordering::Release);
                control
                    .send(&ControlMessage::PowerOffFailed {
                        request_id,
                        message: "platform accepted poweroff but the process remained online"
                            .into(),
                    })
                    .await?;
                state.activity.touch();
            }
            Ok(Some(ControlMessage::PowerOffDeferred { message, .. })) => {
                state.standby_covered.store(false, Ordering::Release);
                warn!(%message, "automatic poweroff deferred");
                deferred_until = Instant::now() + Duration::from_secs(60);
            }
            Ok(_) | Err(_) => {
                deferred_until = Instant::now() + Duration::from_secs(60);
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct CommandSpec {
    executable: PathBuf,
    arguments: Vec<&'static str>,
}

fn command_spec() -> Result<CommandSpec> {
    #[cfg(target_os = "linux")]
    {
        let executable = [
            std::path::Path::new("/usr/bin/systemctl"),
            std::path::Path::new("/bin/systemctl"),
        ]
        .into_iter()
        .find(|path| path.is_file())
        .ok_or_else(|| Error::Other("automatic poweroff requires systemctl".into()))?;
        return Ok(CommandSpec {
            executable: executable.into(),
            arguments: vec!["poweroff"],
        });
    }
    #[cfg(target_os = "macos")]
    {
        return Ok(CommandSpec {
            executable: PathBuf::from("/sbin/shutdown"),
            arguments: vec!["-h", "now"],
        });
    }
    #[cfg(windows)]
    {
        let root = std::env::var_os("SystemRoot")
            .ok_or_else(|| Error::Other("SystemRoot is not defined".into()))?;
        return Ok(CommandSpec {
            executable: PathBuf::from(root).join("System32").join("shutdown.exe"),
            arguments: vec![
                "/s",
                "/t",
                "0",
                "/d",
                "p:0:0",
                "/c",
                "careless-tunnel idle poweroff",
            ],
        });
    }
    #[allow(unreachable_code)]
    Err(Error::Other(
        "automatic poweroff is supported on Linux, macOS, and Windows".into(),
    ))
}

fn validate_poweroff_command() -> Result<()> {
    let spec = command_spec()?;
    if !spec.executable.is_file() {
        return Err(Error::Other(format!(
            "poweroff executable does not exist: {}",
            spec.executable.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if spec.executable.metadata()?.uid() != 0 {
            return Err(Error::Other(format!(
                "poweroff executable is not owned by root: {}",
                spec.executable.display()
            )));
        }
    }
    Ok(())
}

async fn invoke_poweroff() -> Result<()> {
    let spec = command_spec()?;
    let status = Command::new(&spec.executable)
        .args(&spec.arguments)
        .status()
        .await?;
    if status.success() {
        Ok(())
    } else {
        Err(Error::Other(format!(
            "{} exited with {status}",
            spec.executable.display()
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn activity_guard_blocks_and_resets_idle() {
        let activity = Activity::new();
        let guard = activity.tcp();
        assert_eq!(activity.active_tcp(), 1);
        drop(guard);
        assert_eq!(activity.active_tcp(), 0);
        assert!(activity.idle_for() < Duration::from_secs(1));
    }

    #[test]
    fn platform_command_has_no_shell() {
        let spec = command_spec().unwrap();
        assert!(spec.executable.is_absolute());
        #[cfg(target_os = "macos")]
        assert_eq!(spec.arguments, ["-h", "now"]);
        #[cfg(target_os = "linux")]
        assert_eq!(spec.arguments, ["poweroff"]);
    }

    #[tokio::test]
    async fn poweroff_eligibility_is_rechecked_after_activity() {
        let activity = Activity::new();
        let state = PowerState {
            activity: activity.clone(),
            threshold: Duration::from_secs(60),
            inhibitors: AsyncMutex::new(HashMap::new()),
            powering_off: AtomicBool::new(false),
            standby_covered: AtomicBool::new(false),
        };

        *activity.last.lock().unwrap() = Instant::now() - Duration::from_secs(61);
        assert!(poweroff_eligible(&state).await);

        activity.touch();
        assert!(!poweroff_eligible(&state).await);

        *activity.last.lock().unwrap() = Instant::now() - Duration::from_secs(61);
        let guard = activity.tcp();
        assert!(!poweroff_eligible(&state).await);
        drop(guard);

        *activity.last.lock().unwrap() = Instant::now() - Duration::from_secs(61);
        state.inhibitors.lock().await.insert(
            "test".into(),
            Inhibitor {
                reason: "test".into(),
                expires: Instant::now() + Duration::from_secs(60),
                expires_unix: 0,
            },
        );
        assert!(!poweroff_eligible(&state).await);
    }

    fn test_state() -> Arc<PowerState> {
        Arc::new(PowerState {
            activity: Activity::new(),
            threshold: Duration::from_secs(60),
            inhibitors: AsyncMutex::new(HashMap::new()),
            powering_off: AtomicBool::new(false),
            standby_covered: AtomicBool::new(false),
        })
    }

    /// Starts the real inhibitor API with a stand-in manager task.
    fn test_runtime(listener: TcpListener) -> PowerRuntime {
        let cancel = CancellationToken::new();
        let api = spawn_api(listener, test_state(), cancel.clone());
        let manager_cancel = cancel.clone();
        let manager = tokio::spawn(async move {
            manager_cancel.cancelled().await;
            Ok(())
        });
        let (events, _receiver) = mpsc::channel(1);
        PowerRuntime {
            events,
            cancel,
            api: Some(api),
            manager: Some(manager),
        }
    }

    async fn keep_alive_request(addr: SocketAddr) -> tokio::net::TcpStream {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /v1/power HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .await
            .unwrap();
        let mut buffer = [0_u8; 1024];
        let read = stream.read(&mut buffer).await.unwrap();
        assert!(
            String::from_utf8_lossy(&buffer[..read]).starts_with("HTTP/1.1 200"),
            "the inhibitor API must answer before it is stopped"
        );
        stream
    }

    /// A dashboard edit ends the owner session and starts a new one right
    /// away; the new session must be able to bind the same --inhibit-api
    /// address even while a client still holds a keep-alive connection.
    #[tokio::test]
    async fn stop_releases_the_inhibitor_api_socket_for_the_next_session() {
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = first.local_addr().unwrap();
        let mut first = Some(first);
        for round in 0..3 {
            // Every round after the first proves the previous stop() released
            // the address.
            let listener = match first.take() {
                Some(listener) => listener,
                None => TcpListener::bind(addr).await.unwrap_or_else(|error| {
                    panic!("round {round}: cannot rebind {addr} after stop(): {error}")
                }),
            };
            let runtime = test_runtime(listener);
            let _client = keep_alive_request(addr).await;
            timeout(Duration::from_secs(5), runtime.stop())
                .await
                .expect("stop must finish within its grace period");
        }
    }
}
