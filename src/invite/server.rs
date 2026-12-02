//! HTTP endpoints for invites.
//!
//! * `--status-bind` (loopback only) serves `GET /status` and the
//!   authenticated admin API: `POST/GET /admin/invites`,
//!   `DELETE /admin/invites/{id}`. Requests must name the listener in a
//!   loopback `Host`, must not carry `Origin` (no browser can drive it), and
//!   must carry exactly one `Authorization` header: the CLI's `CT-HMAC`
//!   signature (see [`super::auth`]; the token itself never crosses the
//!   socket and every response is signed) or, for manual use with curl,
//!   `Bearer <tunnel token>`.
//! * `--invite-bind` serves nothing but the static, secret-free bootstrap
//!   installers (`GET /_ct/bootstrap.sh`, `GET /_ct/bootstrap.ps1`) and the
//!   one-time redemption `POST /_ct/redeem`, whose code travels in the
//!   `X-Careless-Invite` header. Every miss (unknown, used, expired or
//!   malformed code, other paths, other methods) gets the same 404.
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
    body::{Body, to_bytes},
    extract::{DefaultBodyLimit, Path, Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    middleware::{self, Next, map_response},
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
    AdminConfig, ApiError, BOOTSTRAP_PS1_PATH, BOOTSTRAP_SH_PATH, CreateError, CreateInviteRequest,
    CreateInviteResponse, DEFAULT_INVITE_TTL, DEFAULT_REPO, DEFAULT_VERSION, INVITE_HEADER,
    InviteList, InviteSpec, InviteStore, MAX_PENDING_INVITES, PublicUrl, REDEEM_PATH,
    RedeemResponse, ScriptOs,
    auth::{self, AdminKey, Refusal, SignedRequest, Verifier},
    render_bootstrap, render_script, validate_embeddable_token, validate_ttl,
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
const MAX_ADMIN_RESPONSE: usize = 1024 * 1024;
/// The redemption request carries no meaningful body.
const MAX_REDEEM_BODY: usize = 1024;
const NOT_FOUND_BODY: &str = "not found\n";

struct InviteState {
    store: InviteStore,
    admin_digest: [u8; 32],
    verifier: Verifier,
    /// The tunnel token, present only when the invite endpoint is enabled.
    tunnel_token: Option<SecretString>,
    public_url: Option<PublicUrl>,
    quic_port: u16,
    /// Port of the admin listener, for the `Host` check.
    status_port: u16,
    bootstrap_sh: String,
    bootstrap_ps1: String,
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
    if let Some(invite_bind) = config.invite_bind {
        if !invite_bind.ip().is_loopback() && !config.allow_insecure_http {
            return Err(Error::Cli(
                "--invite-bind serves plaintext HTTP and redeems invite codes for the tunnel token: \
                 bind it to loopback behind an HTTPS reverse proxy (for example 127.0.0.1:9002), or \
                 pass --allow-insecure-http-invite to expose it on purpose"
                    .into(),
            ));
        }
    }
    let tunnel_token = match config.invite_bind {
        Some(_) => {
            validate_embeddable_token(token.expose_secret())?;
            Some(SecretString::from(token.expose_secret().to_owned()))
        }
        None => None,
    };
    let bootstrap_sh = render_bootstrap(ScriptOs::Unix)?;
    let bootstrap_ps1 = render_bootstrap(ScriptOs::Windows)?;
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
        verifier: Verifier::new(AdminKey::derive(token)),
        tunnel_token,
        public_url: config.invite_public_url.clone(),
        quic_port,
        status_port: status_addr.port(),
        bootstrap_sh,
        bootstrap_ps1,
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
                        "--invite-bind serves plaintext HTTP on a non-loopback address (--allow-insecure-http-invite)"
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
    let admin = Router::new()
        .route("/admin/invites", post(create_invite).get(list_invites))
        .route("/admin/invites/{id}", delete(revoke_invite))
        .route_layer(middleware::from_fn_with_state(state.clone(), authenticate));
    Router::new()
        .route("/status", get(status))
        .merge(admin)
        .fallback(admin_not_found)
        .layer(DefaultBodyLimit::max(MAX_ADMIN_BODY))
        .layer(middleware::from_fn_with_state(state.clone(), admin_guard))
        .layer(map_response(harden_headers))
        .with_state(state)
}

/// Mounts nothing but the bootstrap installers and the redemption endpoint:
/// `/admin/*`, `/status` and every other path fall through to the uniform 404.
fn invite_router(state: Arc<InviteState>) -> Router {
    Router::new()
        .route(
            BOOTSTRAP_SH_PATH,
            get(bootstrap_sh).fallback(uniform_not_found),
        )
        .route(
            BOOTSTRAP_PS1_PATH,
            get(bootstrap_ps1).fallback(uniform_not_found),
        )
        .route(REDEEM_PATH, post(redeem).fallback(uniform_not_found))
        .fallback(uniform_not_found)
        .layer(DefaultBodyLimit::max(MAX_REDEEM_BODY))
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
        "missing or invalid credentials (sign with the server's tunnel token)",
    );
    response.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer realm=\"careless-tunnel\""),
    );
    response
}

/// The value of a header that must appear exactly once.
fn single_header<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a HeaderValue> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?;
    values.next().is_none().then_some(first)
}

/// `localhost`, a loopback IPv4 literal or a bracketed loopback IPv6 literal,
/// with exactly the admin listener's port.
fn is_loopback_authority(authority: &str, port: u16) -> bool {
    let Some((host, given)) = authority.rsplit_once(':') else {
        return false;
    };
    if given.is_empty()
        || given.len() > 5
        || !given.bytes().all(|b| b.is_ascii_digit())
        || given.parse::<u16>().ok() != Some(port)
    {
        return false;
    }
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let ip = match host.strip_prefix('[').and_then(|v6| v6.strip_suffix(']')) {
        Some(v6) => v6.parse::<std::net::Ipv6Addr>().ok().map(IpAddr::V6),
        None => host.parse::<std::net::Ipv4Addr>().ok().map(IpAddr::V4),
    };
    ip.is_some_and(|ip| ip.is_loopback())
}

/// DNS-rebinding and browser guard for every admin route, `/status` included:
/// a loopback `Host` naming this listener, and no `Origin` at all.
async fn admin_guard(
    State(state): State<Arc<InviteState>>,
    request: Request,
    next: Next,
) -> Response {
    let headers = request.headers();
    let host_ok = single_header(headers, &header::HOST)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|host| is_loopback_authority(host, state.status_port));
    if !host_ok {
        return api_error(
            StatusCode::FORBIDDEN,
            "the admin API only answers requests addressed to its loopback address",
        );
    }
    if headers.contains_key(header::ORIGIN) {
        return api_error(
            StatusCode::FORBIDDEN,
            "browser Origin requests are not accepted",
        );
    }
    next.run(request).await
}

/// Requires exactly one `Authorization` header: a valid `CT-HMAC` signature
/// (the response is then signed too) or `Bearer <tunnel token>`, compared as
/// SHA-256 digests in constant time.
async fn authenticate(
    State(state): State<Arc<InviteState>>,
    request: Request,
    next: Next,
) -> Response {
    let Some(value) = single_header(request.headers(), &header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
    else {
        return unauthorized();
    };
    let Some((scheme, params)) = value.split_once(' ') else {
        return unauthorized();
    };
    if scheme.eq_ignore_ascii_case("bearer") {
        let digest = sha256(params.trim().as_bytes());
        if bool::from(digest[..].ct_eq(&state.admin_digest[..])) {
            return next.run(request).await;
        }
        return unauthorized();
    }
    if !scheme.eq_ignore_ascii_case(auth::SCHEME) {
        return unauthorized();
    }
    let Some(signed) = SignedRequest::parse(params) else {
        return unauthorized();
    };
    let (parts, body) = request.into_parts();
    let Ok(body) = to_bytes(body, MAX_ADMIN_BODY).await else {
        return api_error(StatusCode::PAYLOAD_TOO_LARGE, "request body is too large");
    };
    let path = parts
        .uri
        .path_and_query()
        .map_or_else(|| parts.uri.path(), |path| path.as_str());
    match state
        .verifier
        .verify(&signed, parts.method.as_str(), path, &body)
    {
        Ok(()) => {}
        Err(Refusal::Busy) => {
            return api_error(StatusCode::SERVICE_UNAVAILABLE, "too many recent requests");
        }
        Err(refusal) => {
            debug!(?refusal, "admin request signature refused");
            return unauthorized();
        }
    }
    let response = next.run(Request::from_parts(parts, Body::from(body))).await;
    sign_response(state.verifier.key(), &signed.nonce, response).await
}

async fn sign_response(key: &AdminKey, nonce: &str, response: Response) -> Response {
    let (mut parts, body) = response.into_parts();
    let Ok(body) = to_bytes(body, MAX_ADMIN_RESPONSE).await else {
        return api_error(StatusCode::INTERNAL_SERVER_ERROR, "response too large");
    };
    let signature = key.sign_response(nonce, parts.status.as_u16(), &body);
    if let Ok(value) = HeaderValue::from_str(&signature) {
        parts
            .headers
            .insert(HeaderName::from_static(auth::RESPONSE_HEADER), value);
    }
    Response::from_parts(parts, Body::from(body))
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
                "no public URL for the invite command: pass --public-url or start the server with --invite-public-url"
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
                .map_err(|_| Error::Cli("invalid --target-ip: expected an IP address".into()))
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
    // Check now that the redemption payload and the equivalent offline script
    // can be produced, so an invite that is later redeemed (and thereby
    // burned) never fails.
    render_script(ScriptOs::Unix, &spec, tunnel_token)?;
    render_script(ScriptOs::Windows, &spec, tunnel_token)?;
    Ok(PreparedInvite {
        spec,
        ttl,
        public_url,
    })
}

/// A JSON parse error without any fragment of the rejected input.
fn describe_json_error(error: &serde_json::Error) -> String {
    let kind = match error.classify() {
        serde_json::error::Category::Io => "unreadable",
        serde_json::error::Category::Syntax => "malformed JSON",
        serde_json::error::Category::Data => "unexpected fields or values",
        serde_json::error::Category::Eof => "truncated JSON",
    };
    format!(
        "invalid request: {kind} at line {} column {}",
        error.line(),
        error.column()
    )
}

async fn create_invite(State(state): State<Arc<InviteState>>, body: Bytes) -> Response {
    let Some(tunnel_token) = state.tunnel_token.as_ref() else {
        return api_error(
            StatusCode::CONFLICT,
            "the invite endpoint is disabled; start the server with --invite-bind",
        );
    };
    let request: CreateInviteRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(error) => return api_error(StatusCode::BAD_REQUEST, describe_json_error(&error)),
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
            token: created.token.expose_secret().to_owned(),
            expires_at: created.expires_unix,
            expires_in_secs: created.expires_in.as_secs(),
            server: prepared.spec.server().to_owned(),
            expose: prepared.spec.expose().to_vec(),
            public_url: prepared.public_url.as_str().to_owned(),
        }),
    )
        .into_response()
}

async fn list_invites(State(state): State<Arc<InviteState>>) -> Response {
    Json(InviteList {
        invites: state.store.list(),
    })
    .into_response()
}

async fn revoke_invite(State(state): State<Arc<InviteState>>, Path(id): Path<String>) -> Response {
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

/// `GET /_ct/bootstrap.sh`: the same secret-free bytes for every request, so
/// link previews, scanners and caches are harmless.
async fn bootstrap_sh(State(state): State<Arc<InviteState>>) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/x-shellscript; charset=utf-8")],
        state.bootstrap_sh.clone(),
    )
        .into_response()
}

/// `GET /_ct/bootstrap.ps1`: the secret-free Windows bootstrap.
async fn bootstrap_ps1(State(state): State<Arc<InviteState>>) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        state.bootstrap_ps1.clone(),
    )
        .into_response()
}

/// `POST /_ct/redeem` with the one-time code in exactly one
/// `X-Careless-Invite` header. The invite is removed from the store before the
/// response is built, so concurrent redemptions can never both succeed. The
/// code never appears in a URL, so proxy access and error logs cannot record
/// it. Browser requests (`Origin`) and every failure get the uniform 404.
async fn redeem(
    State(state): State<Arc<InviteState>>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    if method != Method::POST || headers.contains_key(header::ORIGIN) {
        return not_found_response();
    }
    let Some(code) = single_header(&headers, &HeaderName::from_static(INVITE_HEADER))
        .and_then(|value| value.to_str().ok())
    else {
        return not_found_response();
    };
    let Some(tunnel_token) = state.tunnel_token.as_ref() else {
        return not_found_response();
    };
    let Some((id, spec)) = state.store.consume(code.trim()) else {
        return not_found_response();
    };
    info!(%id, "invite redeemed");
    (
        StatusCode::OK,
        Json(RedeemResponse {
            tunnel_token: tunnel_token.expose_secret().to_owned(),
            server: spec.server().to_owned(),
            expose: spec.expose().to_vec(),
            target_ip: spec.target_ip().map(|ip| ip.to_string()),
            repo: spec.repo().to_owned(),
            version: spec.version().to_owned(),
        }),
    )
        .into_response()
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
    fn admin_host_must_be_loopback_with_the_listener_port() {
        for allowed in [
            "127.0.0.1:9001",
            "127.0.0.2:9001",
            "localhost:9001",
            "LOCALHOST:9001",
            "[::1]:9001",
        ] {
            assert!(is_loopback_authority(allowed, 9001), "{allowed}");
        }
        for denied in [
            "127.0.0.1",
            "127.0.0.1:9002",
            "evil.example:9001",
            "127.0.0.1.evil.example:9001",
            "[::1]",
            "::1:9001",
            "203.0.113.1:9001",
            "127.0.0.1:+9001",
            "",
        ] {
            assert!(!is_loopback_authority(denied, 9001), "{denied}");
        }
    }

    #[test]
    fn json_errors_never_echo_the_input() {
        let error =
            serde_json::from_slice::<CreateInviteRequest>(br#"{"expose":"SENTINEL-secret"}"#)
                .unwrap_err();
        let message = describe_json_error(&error);
        assert!(!message.contains("SENTINEL"), "{message}");
        assert!(message.contains("line 1"), "{message}");
    }
}
