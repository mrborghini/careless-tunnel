//! HTTP endpoints for invites.
//!
//! * `--status-bind` (loopback only) serves `GET /status` and the bearer-token
//!   protected admin API: `POST/GET /admin/invites`, `DELETE /admin/invites/{id}`.
//! * `--invite-bind` serves nothing but `GET /_ct/install/{token}` and
//!   `GET /_ct/install/{token}.ps1`. Every miss (unknown, used, expired or
//!   malformed token, other paths, other methods) gets the same 404.
//!
//! Both listeners admit a bounded number of connections, cap every connection
//! at a fixed lifetime, and stop with the server's cancellation token.

use std::{
    future::{Future, IntoFuture},
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
    middleware::map_response,
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use bytes::Bytes;
use secrecy::{ExposeSecret, SecretString};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore},
    task::JoinHandle,
    time::{Sleep, sleep},
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use super::{
    AdminConfig, ApiError, CreateError, CreateInviteRequest, CreateInviteResponse,
    DEFAULT_INVITE_TTL, DEFAULT_REPO, DEFAULT_VERSION, INSTALL_PATH, InviteList, InviteSpec,
    InviteStore, MAX_PENDING_INVITES, PublicUrl, ScriptOs, render_script, unix_command,
    validate_embeddable_token, validate_ttl, windows_command,
};
use crate::{
    crypto::sha256,
    error::{Error, Result},
    socket::bind_tcp_addr,
};

const MAX_HTTP_CONNECTIONS: usize = 64;
const HTTP_CONNECTION_LIFETIME: Duration = Duration::from_secs(30);
const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);
const MAX_ADMIN_BODY: usize = 16 * 1024;
const NOT_FOUND_BODY: &str = "not found\n";

/// User agents of chat/link-preview crawlers. They get the uniform 404 and
/// never consume an invite, so pasting a link into a chat does not burn it.
const PREVIEW_AGENTS: &[&str] = &[
    "slackbot",
    "discordbot",
    "facebookexternalhit",
    "facebookcatalog",
    "twitterbot",
    "telegrambot",
    "whatsapp",
    "linkedinbot",
    "skypeuripreview",
    "microsoftpreview",
    "mattermost",
    "rocket.chat",
    "iframely",
    "embedly",
    "redditbot",
    "pinterestbot",
    "googlebot",
    "bingbot",
    "applebot",
    "bitlybot",
    "vkshare",
    "zoominfobot",
];

struct InviteState {
    store: InviteStore,
    admin_digest: [u8; 32],
    /// The tunnel token, present only when the install endpoint is enabled.
    tunnel_token: Option<SecretString>,
    public_url: Option<PublicUrl>,
    quic_port: u16,
}

/// Listeners bound during server startup, before anything is spawned, so a
/// bind failure aborts startup without leaving tasks behind.
pub(crate) struct BoundInviteServers {
    state: Arc<InviteState>,
    status: TcpListener,
    invite: Option<TcpListener>,
    pub(crate) status_addr: SocketAddr,
    pub(crate) invite_addr: Option<SocketAddr>,
}

/// Validates the configuration and binds the listeners. Returns `None` when
/// `--status-bind` is not configured.
pub(crate) fn bind(
    config: &AdminConfig,
    token: &SecretString,
    quic_port: u16,
) -> Result<Option<BoundInviteServers>> {
    let Some(status_bind) = config.status_bind else {
        if config.invite_bind.is_some() {
            return Err(Error::Cli(
                "--invite-bind requires --status-bind (invites are created through the admin API)"
                    .into(),
            ));
        }
        return Ok(None);
    };
    if !status_bind.ip().is_loopback() {
        return Err(Error::Cli(
            "--status-bind must be a loopback address: the admin API authenticates with the tunnel token"
                .into(),
        ));
    }
    if config.invite_public_url.is_some() && config.invite_bind.is_none() {
        return Err(Error::Cli(
            "--invite-public-url requires --invite-bind".into(),
        ));
    }
    let tunnel_token = match config.invite_bind {
        Some(_) => {
            validate_embeddable_token(token.expose_secret())?;
            Some(SecretString::from(token.expose_secret().to_owned()))
        }
        None => None,
    };
    let status = bind_tcp_addr(status_bind).map_err(|error| {
        Error::Other(format!("cannot bind --status-bind {status_bind}: {error}"))
    })?;
    let invite = config
        .invite_bind
        .map(|addr| {
            bind_tcp_addr(addr)
                .map_err(|error| Error::Other(format!("cannot bind --invite-bind {addr}: {error}")))
        })
        .transpose()?;
    let status_addr = status.local_addr()?;
    let invite_addr = invite.as_ref().map(TcpListener::local_addr).transpose()?;
    let state = Arc::new(InviteState {
        store: InviteStore::default(),
        admin_digest: sha256(token.expose_secret().as_bytes()),
        tunnel_token,
        public_url: config.invite_public_url.clone(),
        quic_port,
    });
    Ok(Some(BoundInviteServers {
        state,
        status,
        invite,
        status_addr,
        invite_addr,
    }))
}

impl BoundInviteServers {
    pub(crate) fn spawn(self, cancel: &CancellationToken) -> Vec<JoinHandle<()>> {
        info!(
            status_bind = %self.status_addr,
            invite_bind = ?self.invite_addr,
            "invite admin API listening"
        );
        let mut tasks = vec![spawn_http(
            "status API",
            self.status,
            admin_router(self.state.clone()),
            cancel.clone(),
        )];
        if let Some(listener) = self.invite {
            if let Some(addr) = self.invite_addr {
                if !addr.ip().is_loopback() {
                    warn!(
                        %addr,
                        "--invite-bind serves plaintext HTTP on a non-loopback address; put it behind an HTTPS reverse proxy"
                    );
                }
            }
            tasks.push(spawn_http(
                "invite endpoint",
                listener,
                invite_router(self.state),
                cancel.clone(),
            ));
        }
        tasks
    }
}

fn spawn_http(
    name: &'static str,
    listener: TcpListener,
    router: Router,
    cancel: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let listener =
            BoundedListener::new(listener, MAX_HTTP_CONNECTIONS, HTTP_CONNECTION_LIFETIME);
        let shutdown = cancel.clone();
        let serve = axum::serve(listener, router)
            .with_graceful_shutdown(async move { shutdown.cancelled().await })
            .into_future();
        tokio::select! {
            result = serve => {
                if let Err(error) = result {
                    warn!(%error, "{name} stopped");
                }
            }
            () = async {
                cancel.cancelled().await;
                sleep(SHUTDOWN_GRACE).await;
            } => debug!("{name} did not drain within the shutdown grace period"),
        }
    })
}

fn admin_router(state: Arc<InviteState>) -> Router {
    Router::new()
        .route("/status", get(status))
        .route("/admin/invites", post(create_invite).get(list_invites))
        .route("/admin/invites/{id}", delete(revoke_invite))
        .fallback(admin_not_found)
        .layer(DefaultBodyLimit::max(MAX_ADMIN_BODY))
        .layer(map_response(harden_headers))
        .with_state(state)
}

/// Mounts nothing but the install-script route: `/admin/*`, `/status` and
/// every other path fall through to the uniform 404.
fn invite_router(state: Arc<InviteState>) -> Router {
    Router::new()
        .route(
            "/_ct/install/{file}",
            get(install_script).fallback(uniform_not_found),
        )
        .fallback(uniform_not_found)
        .layer(map_response(harden_headers))
        .with_state(state)
}

async fn harden_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

fn api_error(status: StatusCode, message: impl Into<String>) -> Response {
    (
        status,
        Json(ApiError {
            error: message.into(),
        }),
    )
        .into_response()
}

fn unauthorized() -> Response {
    let mut response = api_error(
        StatusCode::UNAUTHORIZED,
        "missing or invalid bearer token (use the server's tunnel token)",
    );
    response.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer realm=\"careless-tunnel\""),
    );
    response
}

/// Requires `Authorization: Bearer <tunnel token>`, compared as SHA-256
/// digests in constant time. Browser requests (with `Origin`) are refused.
/// Returns the rejection response, or `None` when the request is authorized.
fn reject_unauthorized(state: &InviteState, headers: &HeaderMap) -> Option<Response> {
    if headers.contains_key(header::ORIGIN) {
        return Some(api_error(
            StatusCode::FORBIDDEN,
            "browser Origin requests are not accepted",
        ));
    }
    let presented = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, token)| token.trim());
    let Some(presented) = presented else {
        return Some(unauthorized());
    };
    let digest = sha256(presented.as_bytes());
    if bool::from(digest[..].ct_eq(&state.admin_digest[..])) {
        None
    } else {
        Some(unauthorized())
    }
}

async fn status(State(state): State<Arc<InviteState>>) -> Response {
    Json(serde_json::json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "invites_enabled": state.tunnel_token.is_some(),
    }))
    .into_response()
}

async fn admin_not_found() -> Response {
    api_error(StatusCode::NOT_FOUND, "not found")
}

struct PreparedInvite {
    spec: InviteSpec,
    ttl: Duration,
    public_url: PublicUrl,
}

fn prepare_invite(
    state: &InviteState,
    tunnel_token: &SecretString,
    request: CreateInviteRequest,
) -> Result<PreparedInvite> {
    let public_url = match request.public_url.as_deref() {
        Some(raw) => PublicUrl::parse(raw, request.allow_insecure_http, "--allow-insecure-http")?,
        None => state.public_url.clone().ok_or_else(|| {
            Error::Cli(
                "no public URL for the invite link: pass --public-url or start the server with --invite-public-url"
                    .into(),
            )
        })?,
    };
    let server = match request.server {
        Some(server) => server,
        None => public_url.derived_server(state.quic_port),
    };
    let target_ip = request
        .target_ip
        .as_deref()
        .map(|raw| {
            raw.parse::<IpAddr>()
                .map_err(|_| Error::Cli(format!("invalid --target-ip `{raw}`")))
        })
        .transpose()?;
    let ttl = validate_ttl(Duration::from_secs(
        request.ttl_secs.unwrap_or(DEFAULT_INVITE_TTL.as_secs()),
    ))?;
    let spec = InviteSpec::new(
        &server,
        &request.expose,
        target_ip,
        request.repo.as_deref().unwrap_or(DEFAULT_REPO),
        request.version.as_deref().unwrap_or(DEFAULT_VERSION),
    )?;
    // Render both scripts now, so an invite that is later consumed (and thereby
    // burned) can never fail to render.
    render_script(ScriptOs::Unix, &spec, tunnel_token)?;
    render_script(ScriptOs::Windows, &spec, tunnel_token)?;
    Ok(PreparedInvite {
        spec,
        ttl,
        public_url,
    })
}

async fn create_invite(
    State(state): State<Arc<InviteState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Some(response) = reject_unauthorized(&state, &headers) {
        return response;
    }
    let Some(tunnel_token) = state.tunnel_token.as_ref() else {
        return api_error(
            StatusCode::CONFLICT,
            "the install endpoint is disabled; start the server with --invite-bind",
        );
    };
    let request: CreateInviteRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(error) => {
            return api_error(StatusCode::BAD_REQUEST, format!("invalid request: {error}"));
        }
    };
    let prepared = match prepare_invite(&state, tunnel_token, request) {
        Ok(prepared) => prepared,
        Err(error) => return api_error(StatusCode::BAD_REQUEST, error.to_string()),
    };
    let created = match state.store.create(prepared.spec.clone(), prepared.ttl) {
        Ok(created) => created,
        Err(CreateError::Full) => {
            return api_error(
                StatusCode::TOO_MANY_REQUESTS,
                format!(
                    "at most {MAX_PENDING_INVITES} invites may be pending; revoke one or wait for one to expire"
                ),
            );
        }
        Err(CreateError::InvalidTtl) => {
            return api_error(StatusCode::BAD_REQUEST, "invalid invite lifetime");
        }
    };
    let token = created.token.expose_secret();
    let unix_url = prepared.public_url.install_url(token, ScriptOs::Unix);
    let windows_url = prepared.public_url.install_url(token, ScriptOs::Windows);
    info!(
        id = %created.id,
        expose = %prepared.spec.expose().join(" "),
        server = %prepared.spec.server(),
        expires_in = ?created.expires_in,
        "invite created"
    );
    (
        StatusCode::CREATED,
        Json(CreateInviteResponse {
            id: created.id,
            token: token.to_owned(),
            expires_at: created.expires_unix,
            expires_in_secs: created.expires_in.as_secs(),
            server: prepared.spec.server().to_owned(),
            expose: prepared.spec.expose().to_vec(),
            unix_command: unix_command(&unix_url),
            windows_command: windows_command(&windows_url),
            unix_url,
            windows_url,
        }),
    )
        .into_response()
}

async fn list_invites(State(state): State<Arc<InviteState>>, headers: HeaderMap) -> Response {
    if let Some(response) = reject_unauthorized(&state, &headers) {
        return response;
    }
    Json(InviteList {
        invites: state.store.list(),
    })
    .into_response()
}

async fn revoke_invite(
    State(state): State<Arc<InviteState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Some(response) = reject_unauthorized(&state, &headers) {
        return response;
    }
    if state.store.revoke(&id) {
        info!(%id, "invite revoked");
        StatusCode::NO_CONTENT.into_response()
    } else {
        api_error(
            StatusCode::NOT_FOUND,
            "no pending invite with that id (it may have been used, expired or revoked)",
        )
    }
}

fn not_found_response() -> Response {
    (
        StatusCode::NOT_FOUND,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        NOT_FOUND_BODY,
    )
        .into_response()
}

async fn uniform_not_found() -> Response {
    not_found_response()
}

fn is_link_preview(headers: &HeaderMap) -> bool {
    let prefetch = [
        header::HeaderName::from_static("purpose"),
        header::HeaderName::from_static("sec-purpose"),
        header::HeaderName::from_static("x-purpose"),
        header::HeaderName::from_static("x-moz"),
    ]
    .iter()
    .filter_map(|name| headers.get(name))
    .filter_map(|value| value.to_str().ok())
    .any(|value| {
        let value = value.to_ascii_lowercase();
        value.contains("prefetch") || value.contains("preview")
    });
    let agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    prefetch || PREVIEW_AGENTS.iter().any(|bot| agent.contains(bot))
}

/// `GET /_ct/install/{token}` and `GET /_ct/install/{token}.ps1`. The invite
/// is removed from the store before the script is rendered, so concurrent
/// fetches of one link can never both succeed. HEAD requests and link-preview
/// crawlers get the uniform 404 without consuming anything.
async fn install_script(
    State(state): State<Arc<InviteState>>,
    method: Method,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    if method != Method::GET || is_link_preview(&headers) {
        return not_found_response();
    }
    let Some(file) = uri.path().strip_prefix(INSTALL_PATH) else {
        return not_found_response();
    };
    let (token, os) = match file.strip_suffix(".ps1") {
        Some(token) => (token, ScriptOs::Windows),
        None => (file, ScriptOs::Unix),
    };
    let Some(tunnel_token) = state.tunnel_token.as_ref() else {
        return not_found_response();
    };
    let Some((id, spec)) = state.store.consume(token) else {
        return not_found_response();
    };
    match render_script(os, &spec, tunnel_token) {
        Ok(script) => {
            info!(%id, os = os.label(), "invite consumed");
            let content_type = match os {
                ScriptOs::Unix => "text/x-shellscript; charset=utf-8",
                ScriptOs::Windows => "text/plain; charset=utf-8",
            };
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, content_type)],
                script,
            )
                .into_response()
        }
        Err(error) => {
            warn!(%id, %error, "invite consumed but its script could not be rendered");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// A TCP listener that admits at most `permits` connections at once and
/// closes every connection after `lifetime`, so idle or slow clients cannot
/// pin the endpoint or delay shutdown indefinitely.
struct BoundedListener {
    inner: TcpListener,
    permits: Arc<Semaphore>,
    lifetime: Duration,
}

impl BoundedListener {
    fn new(inner: TcpListener, permits: usize, lifetime: Duration) -> Self {
        Self {
            inner,
            permits: Arc::new(Semaphore::new(permits)),
            lifetime,
        }
    }
}

impl axum::serve::Listener for BoundedListener {
    type Io = BoundedStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let permit = match self.permits.clone().acquire_owned().await {
            Ok(permit) => permit,
            // The semaphore is owned here and never closed.
            Err(_) => std::future::pending().await,
        };
        loop {
            match self.inner.accept().await {
                Ok((stream, addr)) => {
                    return (
                        BoundedStream {
                            stream,
                            _permit: permit,
                            deadline: Box::pin(sleep(self.lifetime)),
                        },
                        addr,
                    );
                }
                Err(error) => {
                    debug!(%error, "HTTP accept failed");
                    sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

struct BoundedStream {
    stream: TcpStream,
    _permit: OwnedSemaphorePermit,
    deadline: Pin<Box<Sleep>>,
}

impl BoundedStream {
    fn expired(&mut self, cx: &mut Context<'_>) -> bool {
        self.deadline.as_mut().poll(cx).is_ready()
    }
}

fn lifetime_exceeded() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "HTTP connection lifetime exceeded")
}

impl AsyncRead for BoundedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.expired(cx) {
            return Poll::Ready(Err(lifetime_exceeded()));
        }
        Pin::new(&mut this.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for BoundedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.expired(cx) {
            return Poll::Ready(Err(lifetime_exceeded()));
        }
        Pin::new(&mut this.stream).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_crawlers_and_prefetches_are_detected() {
        let mut headers = HeaderMap::new();
        assert!(!is_link_preview(&headers));
        headers.insert(header::USER_AGENT, HeaderValue::from_static("curl/8.7.1"));
        assert!(!is_link_preview(&headers));
        headers.insert(
            header::USER_AGENT,
            HeaderValue::from_static(
                "Mozilla/5.0 (Windows NT; Windows NT 10.0) WindowsPowerShell/5.1",
            ),
        );
        assert!(!is_link_preview(&headers));
        headers.insert(
            header::USER_AGENT,
            HeaderValue::from_static(
                "Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)",
            ),
        );
        assert!(is_link_preview(&headers));
        let mut headers = HeaderMap::new();
        headers.insert(
            header::USER_AGENT,
            HeaderValue::from_static("Slackbot-LinkExpanding 1.0"),
        );
        assert!(is_link_preview(&headers));
        let mut headers = HeaderMap::new();
        headers.insert(
            "sec-purpose",
            HeaderValue::from_static("prefetch;prerender"),
        );
        assert!(is_link_preview(&headers));
    }
}
