use std::{
    collections::{HashMap, HashSet, VecDeque},
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use quinn::{Connection, Endpoint, Incoming};
use secrecy::SecretString;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{
        TcpListener, TcpStream, UdpSocket,
        tcp::{OwnedReadHalf, OwnedWriteHalf},
    },
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, mpsc::error::TrySendError, watch},
    task::JoinHandle,
    time::{sleep, timeout, timeout_at},
};
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};
use tracing::{debug, info, warn};

use crate::{
    Result,
    auto_https::registry::{HELD_HOSTS_REFRESH, HostRegistry},
    cli::{OwnerConfig, ServerConfig},
    client_ui::{OwnerLink, RESERVED_INHIBIT_API, ReservedSockets, SetupWatch},
    crypto::SessionCrypto,
    domain::{
        DomainRouteKind, DomainSpec, MAX_PEEK_BYTES, PeekResult, extract_http_host, extract_tls_sni,
    },
    error::Error,
    invite,
    power::{Activity, PowerRuntime},
    protocol::{
        ControlMessage, DomainMappingAck, HandshakeError, KIND_TCP_DATA, KIND_TCP_OPEN,
        KIND_TCP_OPEN_RESULT, KIND_UDP_FRAGMENT, MAX_TCP_DATA_RECORD, MappingAck, MonitorPolicy,
        PortProtocol, PortSpec, ServerInfo, SessionRole, StatusCode, TcpOpen, TriggerMode,
        bind_error, bounded_message, decode_tcp_open, encode_tcp_open,
    },
    session::{
        ClientSession, ControlWriter, HANDSHAKE_TIMEOUT, ServerSession, accept_server_hello,
        answer_info_request, connect_client, fetch_server_info, fetch_server_info_and_address,
        open_bi_with_timeout, read_encrypted_record, receive_server_hello, reject_server_hello,
        write_encrypted_record,
    },
    socket::{BoundSocket, bind_public, bind_status, bind_tcp_addr},
    transport,
};

/// Unauthenticated QUIC connections allowed to be mid-handshake at once.
/// Excess attempts are refused before any per-connection task is spawned.
const MAX_CONCURRENT_HANDSHAKES: usize = 64;
const HANDSHAKE_LOG_INTERVAL: Duration = Duration::from_secs(1);
const POWER_OFF_PENDING_TIMEOUT: Duration = Duration::from_secs(30);
const POWER_OFF_GRACE: Duration = Duration::from_secs(15);
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const TCP_TRIGGER_TIMEOUT: Duration = Duration::from_secs(10);
const DOMAIN_PEEK_TIMEOUT: Duration = Duration::from_secs(5);
const DOMAIN_LISTENER_CONNECTIONS: usize = 2048;
/// Connections per domain listener that may still be in the Host/SNI peek, so
/// slow or idle clients cannot starve connections that are already routed.
const DOMAIN_CLASSIFYING_CONNECTIONS: usize = 512;
const ACTIVE_TCP_PER_ROUTE: usize = 1024;
const STANDBY_TCP_PER_ROUTE: usize = 64;
const STANDBY_UDP_DATAGRAMS: usize = 256;
const STANDBY_UDP_BYTES: usize = 1024 * 1024;
const TCP_CHUNK: usize = MAX_TCP_DATA_RECORD;
const UDP_REASSEMBLY_TIMEOUT: Duration = Duration::from_secs(2);
const UDP_REASSEMBLY_LIMIT: usize = 8 * 1024 * 1024;
const UDP_REASSEMBLY_ASSEMBLY_LIMIT: usize = 4096;
const UDP_ASSOCIATION_TIMEOUT: Duration = Duration::from_secs(120);
const UDP_MAX_PAYLOAD: usize = 65_507;
const UDP_HEADER_LEN: usize = 26;
const UDP_CRYPTO_OVERHEAD: usize = 24;

type UdpAssociationMap = Arc<tokio::sync::Mutex<HashMap<(u16, u32), mpsc::Sender<Vec<u8>>>>>;
type DomainKey = (DomainRouteKind, String);
type SessionId = u64;

// Registry locks never guard an `.await`, and every critical section leaves
// the state consistent, so a poisoned lock is recovered rather than
// propagated as a panic on the data path.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn read_lock<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(PoisonError::into_inner)
}

fn write_lock<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(PoisonError::into_inner)
}

/// Aborts a background task when the owning scope ends, on every exit path.
struct AbortOnDrop<T>(JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Allows one log line per interval and counts what it suppressed, so an
/// unauthenticated peer cannot flood the logs with handshake failures.
struct LogLimiter {
    interval: Duration,
    state: Mutex<(Option<Instant>, u64)>,
}

impl LogLimiter {
    const fn new(interval: Duration) -> Self {
        Self {
            interval,
            state: Mutex::new((None, 0)),
        }
    }

    /// Returns the number of suppressed messages when a line may be logged now.
    fn allow(&self) -> Option<u64> {
        let mut state = lock(&self.state);
        let now = Instant::now();
        match state.0 {
            Some(last) if now.duration_since(last) < self.interval => {
                state.1 += 1;
                None
            }
            _ => {
                state.0 = Some(now);
                Some(std::mem::take(&mut state.1))
            }
        }
    }
}

#[derive(Clone)]
struct LocalUdpContext {
    connection: Connection,
    crypto: SessionCrypto,
    packet_id: Arc<AtomicU64>,
    activity: Arc<Activity>,
}

#[derive(Clone)]
struct OwnerHandle {
    id: SessionId,
    connection: Connection,
    crypto: SessionCrypto,
    control: Arc<ControlWriter>,
    pending_poweroff: Arc<AtomicBool>,
    next_flow_id: Arc<AtomicU64>,
}

#[derive(Clone)]
struct DomainOwner {
    handle: OwnerHandle,
    local_port: u16,
}

/// Gives shared route code access to the session behind either owner kind.
trait RouteOwner: Clone {
    fn handle(&self) -> &OwnerHandle;
}

impl RouteOwner for OwnerHandle {
    fn handle(&self) -> &OwnerHandle {
        self
    }
}

impl RouteOwner for DomainOwner {
    fn handle(&self) -> &OwnerHandle {
        &self.handle
    }
}

#[derive(Clone)]
struct MonitorHandle {
    id: SessionId,
    control: Arc<ControlWriter>,
    policy: MonitorPolicy,
    wake: Arc<Mutex<WakeState>>,
}

#[derive(Default)]
struct WakeState {
    last_attempt: Option<Instant>,
    next_id: u64,
}

impl MonitorHandle {
    async fn trigger(&self) -> Result<u64> {
        let attempt = {
            let mut wake = lock(&self.wake);
            if let Some(last) = wake.last_attempt {
                if last.elapsed() < self.policy.wake_timeout {
                    return Ok(wake.next_id.saturating_sub(1));
                }
            }
            let id = wake.next_id;
            wake.next_id = wake.next_id.wrapping_add(1);
            wake.last_attempt = Some(Instant::now());
            id
        };
        self.control
            .send(&ControlMessage::WakeRequest {
                attempt_id: attempt,
            })
            .await?;
        Ok(attempt)
    }
}

/// Lifecycle of one role (owner or monitor) on a route.
///
/// A handshake moves a role from `Vacant` to `Reserved`, a completed handshake
/// from `Reserved` to `Active`, and a rollback or disconnect back to `Vacant`.
/// Every transition happens under the registry mutex and names the session it
/// applies to, so a competing or stale session can never overwrite another
/// session's reservation or handle.
enum RoleState<H> {
    Vacant,
    Reserved(SessionId),
    Active(SessionId, H),
}

impl<H> RoleState<H> {
    fn is_vacant(&self) -> bool {
        matches!(self, Self::Vacant)
    }

    fn session(&self) -> Option<SessionId> {
        match self {
            Self::Vacant => None,
            Self::Reserved(id) | Self::Active(id, _) => Some(*id),
        }
    }

    fn is_reserved_by(&self, session: SessionId) -> bool {
        matches!(self, Self::Reserved(id) if *id == session)
    }

    fn active(&self) -> Option<&H> {
        match self {
            Self::Active(_, handle) => Some(handle),
            Self::Vacant | Self::Reserved(_) => None,
        }
    }

    /// `Vacant -> Reserved(session)`; refuses any other starting state.
    fn reserve(&mut self, session: SessionId) -> bool {
        if !self.is_vacant() {
            return false;
        }
        *self = Self::Reserved(session);
        true
    }

    /// `Reserved(session) -> Active(session, handle)`; refuses anything else.
    fn activate(&mut self, session: SessionId, handle: H) -> bool {
        if !self.is_reserved_by(session) {
            return false;
        }
        *self = Self::Active(session, handle);
        true
    }

    /// `Reserved(session) | Active(session, _) -> Vacant`; another session's
    /// state is left untouched.
    fn vacate(&mut self, session: SessionId) -> bool {
        if self.session() != Some(session) {
            return false;
        }
        *self = Self::Vacant;
        true
    }
}

struct RouteRoles<O> {
    owner: RoleState<O>,
    monitor: RoleState<MonitorHandle>,
}

impl<O> RouteRoles<O> {
    fn is_vacant(&self, role: SessionRole) -> bool {
        match role {
            SessionRole::Owner => self.owner.is_vacant(),
            SessionRole::Monitor => self.monitor.is_vacant(),
        }
    }

    fn is_reserved_by(&self, role: SessionRole, session: SessionId) -> bool {
        match role {
            SessionRole::Owner => self.owner.is_reserved_by(session),
            SessionRole::Monitor => self.monitor.is_reserved_by(session),
        }
    }

    fn reserve(&mut self, role: SessionRole, session: SessionId) -> bool {
        match role {
            SessionRole::Owner => self.owner.reserve(session),
            SessionRole::Monitor => self.monitor.reserve(session),
        }
    }

    fn vacate(&mut self, role: SessionRole, session: SessionId) -> bool {
        match role {
            SessionRole::Owner => self.owner.vacate(session),
            SessionRole::Monitor => self.monitor.vacate(session),
        }
    }

    fn is_idle(&self) -> bool {
        self.owner.is_vacant() && self.monitor.is_vacant()
    }
}

/// State shared by raw port slots and domain slots: the two roles, the owner
/// change signal used by held standby flows, and the per-route limits.
struct Route<O> {
    roles: RwLock<RouteRoles<O>>,
    /// Bumped whenever an owner becomes available. Standby flows subscribe
    /// before checking for an owner, so an arrival is never missed.
    owner_signal: watch::Sender<u64>,
    /// Fired when the route is retired; ends listeners and held flows.
    cancel: CancellationToken,
    active_tcp: Arc<Semaphore>,
    standby_tcp: Arc<Semaphore>,
}

impl<O: RouteOwner> Route<O> {
    fn new() -> Self {
        Self {
            roles: RwLock::new(RouteRoles {
                owner: RoleState::Vacant,
                monitor: RoleState::Vacant,
            }),
            owner_signal: watch::Sender::new(0),
            cancel: CancellationToken::new(),
            active_tcp: Arc::new(Semaphore::new(ACTIVE_TCP_PER_ROUTE)),
            standby_tcp: Arc::new(Semaphore::new(STANDBY_TCP_PER_ROUTE)),
        }
    }

    /// The active owner, unless it has been approved to power off.
    fn owner(&self) -> Option<O> {
        read_lock(&self.roles)
            .owner
            .active()
            .filter(|owner| !owner.handle().pending_poweroff.load(Ordering::Acquire))
            .cloned()
    }

    fn owner_pending_poweroff(&self) -> bool {
        read_lock(&self.roles)
            .owner
            .active()
            .is_some_and(|owner| owner.handle().pending_poweroff.load(Ordering::Acquire))
    }

    fn monitor(&self) -> Option<MonitorHandle> {
        read_lock(&self.roles).monitor.active().cloned()
    }

    fn signal_owner(&self) {
        self.owner_signal
            .send_modify(|generation| *generation = generation.wrapping_add(1));
    }

    async fn wait_for_owner(&self, deadline: Instant) -> Result<O> {
        wait_for_signal(&self.owner_signal, deadline, || self.owner()).await
    }
}

/// Waits until `current` yields a value, re-checking whenever `signal` changes.
///
/// The receiver subscribes before the first check, so a change published
/// between a check and the wait still wakes the waiter (no lost wakeup).
async fn wait_for_signal<T>(
    signal: &watch::Sender<u64>,
    deadline: Instant,
    mut current: impl FnMut() -> Option<T>,
) -> Result<T> {
    let mut changes = signal.subscribe();
    loop {
        if let Some(value) = current() {
            return Ok(value);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        match timeout(remaining, changes.changed()).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) | Err(_) => {
                return Err(Error::Other(
                    "owner did not reconnect before wake timeout".into(),
                ));
            }
        }
    }
}

struct BufferedUdp {
    peer: SocketAddr,
    payload: Vec<u8>,
    received: Instant,
}

#[derive(Default)]
struct UdpState {
    peer_to_id: HashMap<SocketAddr, (u32, Instant)>,
    id_to_peer: HashMap<u32, SocketAddr>,
    next_association: u32,
    buffered: VecDeque<BufferedUdp>,
    buffered_bytes: usize,
}

/// Where a datagram that arrived without a visible owner should go.
enum StandbyDatagram {
    /// An owner became available while the buffer lock was being taken.
    Forward(OwnerHandle, Vec<u8>),
    /// Held for the owner; the monitor should wake it.
    Buffered(MonitorHandle),
    /// Neither an owner nor a monitor is attached.
    Dropped,
}

struct MappingSlot {
    spec: PortSpec,
    /// The public UDP socket, shared with the reply path. A TCP listener is
    /// owned by its accept task alone, so retiring the slot frees the port as
    /// soon as that task observes the cancellation.
    udp_socket: Option<Arc<UdpSocket>>,
    route: Route<OwnerHandle>,
    packet_id: AtomicU64,
    udp: Mutex<UdpState>,
}

impl MappingSlot {
    fn start(spec: PortSpec, socket: BoundSocket) -> Arc<Self> {
        let (listener, udp_socket) = match socket {
            BoundSocket::Tcp(listener) => (Some(listener), None),
            BoundSocket::Udp(socket) => (None, Some(Arc::new(socket))),
        };
        let slot = Arc::new(Self {
            spec,
            udp_socket: udp_socket.clone(),
            route: Route::new(),
            packet_id: AtomicU64::new(1),
            udp: Mutex::new(UdpState::default()),
        });
        if let Some(listener) = listener {
            tokio::spawn(run_tcp_listener(slot.clone(), listener));
        }
        if let Some(socket) = udp_socket {
            tokio::spawn(run_udp_listener(slot.clone(), socket));
        }
        slot
    }

    fn association_for(&self, peer: SocketAddr) -> Option<u32> {
        let mut state = lock(&self.udp);
        if let Some((id, last_seen)) = state.peer_to_id.get_mut(&peer) {
            *last_seen = Instant::now();
            return Some(*id);
        }
        let expired = state
            .peer_to_id
            .iter()
            .filter_map(|(peer, (id, last_seen))| {
                (last_seen.elapsed() >= UDP_ASSOCIATION_TIMEOUT).then_some((*peer, *id))
            })
            .collect::<Vec<_>>();
        for (peer, id) in expired {
            state.peer_to_id.remove(&peer);
            state.id_to_peer.remove(&id);
        }
        if state.peer_to_id.len() >= 4096 {
            return None;
        }
        let mut id = state.next_association;
        loop {
            state.next_association = state.next_association.wrapping_add(1);
            if !state.id_to_peer.contains_key(&id) {
                break;
            }
            id = state.next_association;
        }
        state.peer_to_id.insert(peer, (id, Instant::now()));
        state.id_to_peer.insert(id, peer);
        Some(id)
    }

    fn peer_for(&self, association: u32) -> Option<SocketAddr> {
        let mut state = lock(&self.udp);
        let peer = state.id_to_peer.get(&association).copied()?;
        if let Some((_, last_seen)) = state.peer_to_id.get_mut(&peer) {
            *last_seen = Instant::now();
        }
        Some(peer)
    }

    /// Buffers a datagram for an absent owner.
    ///
    /// The owner is re-checked while the buffer lock is held. An owner is
    /// always published before the buffer is drained under this same lock, so
    /// a datagram is either forwarded directly or drained by that flush; it is
    /// never stranded in the buffer.
    fn buffer_for_owner(&self, peer: SocketAddr, payload: Vec<u8>) -> StandbyDatagram {
        let mut state = lock(&self.udp);
        if let Some(owner) = self.route.owner() {
            return StandbyDatagram::Forward(owner, payload);
        }
        let Some(monitor) = self.route.monitor() else {
            return StandbyDatagram::Dropped;
        };
        while state.buffered.len() >= STANDBY_UDP_DATAGRAMS
            || state.buffered_bytes.saturating_add(payload.len()) > STANDBY_UDP_BYTES
        {
            let Some(oldest) = state.buffered.pop_front() else {
                break;
            };
            state.buffered_bytes = state.buffered_bytes.saturating_sub(oldest.payload.len());
        }
        state.buffered_bytes += payload.len();
        state.buffered.push_back(BufferedUdp {
            peer,
            payload,
            received: Instant::now(),
        });
        StandbyDatagram::Buffered(monitor)
    }
}

struct DomainSlot {
    key: DomainKey,
    route: Route<DomainOwner>,
}

impl DomainSlot {
    fn new(key: DomainKey) -> Arc<Self> {
        Arc::new(Self {
            key,
            route: Route::new(),
        })
    }
}

#[derive(Default)]
struct Registry {
    ports: HashMap<PortSpec, Arc<MappingSlot>>,
    domains: HashMap<DomainKey, Arc<DomainSlot>>,
}

#[derive(Debug, Clone, Copy)]
struct ServerLimits {
    max_handshakes: usize,
    handshake_deadline: Duration,
}

impl Default for ServerLimits {
    fn default() -> Self {
        Self {
            max_handshakes: MAX_CONCURRENT_HANDSHAKES,
            handshake_deadline: HANDSHAKE_TIMEOUT,
        }
    }
}

struct ServerState {
    bind_ip: IpAddr,
    token: Arc<SecretString>,
    http_enabled: bool,
    tls_enabled: bool,
    /// What the server offers, as far as it never changes while the server
    /// runs. Clients are sent [`ServerState::current_info`].
    info: ServerInfo,
    /// Hostnames that get automatic HTTPS (`--auto-https-domain`).
    auto_https: Option<Arc<HostRegistry>>,
    /// The one lock that serializes every claim, attach, rollback, and release
    /// across both raw port slots and domain slots.
    registry: Mutex<Registry>,
    next_session: AtomicU64,
    handshakes: Arc<Semaphore>,
    limits: ServerLimits,
    handshake_log: LogLimiter,
}

/// The reservation a handshake holds on its routes. Dropping it releases every
/// route that still belongs to the session, so any error, timeout, or
/// cancellation rolls back immediately.
struct Claim {
    state: Arc<ServerState>,
    id: SessionId,
    role: SessionRole,
    ports: Vec<Arc<MappingSlot>>,
    domains: Vec<(Arc<DomainSlot>, u16)>,
}

impl Drop for Claim {
    fn drop(&mut self) {
        self.state.release(self);
    }
}

fn handshake_error(status: StatusCode, spec: Option<PortSpec>, message: String) -> HandshakeError {
    HandshakeError {
        server_nonce: [0; 12],
        status,
        spec,
        message,
        mac: [0; 32],
    }
}

fn conflict_status(role: SessionRole) -> StatusCode {
    match role {
        SessionRole::Owner => StatusCode::AddrInUse,
        SessionRole::Monitor => StatusCode::MonitorConflict,
    }
}

fn conflict_holder(role: SessionRole) -> &'static str {
    match role {
        SessionRole::Owner => "an active owner",
        SessionRole::Monitor => "a standby monitor",
    }
}

impl ServerState {
    /// A server without automatic HTTPS.
    #[cfg(test)]
    fn new(
        bind_ip: IpAddr,
        token: SecretString,
        info: ServerInfo,
        limits: ServerLimits,
    ) -> Arc<Self> {
        Self::with_auto_https(bind_ip, token, info, limits, None)
    }

    fn with_auto_https(
        bind_ip: IpAddr,
        token: SecretString,
        info: ServerInfo,
        limits: ServerLimits,
        auto_https: Option<Arc<HostRegistry>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            bind_ip,
            token: Arc::new(token),
            http_enabled: info.http_enabled,
            tls_enabled: info.tls_enabled,
            info,
            auto_https,
            registry: Mutex::new(Registry::default()),
            next_session: AtomicU64::new(1),
            handshakes: Arc::new(Semaphore::new(limits.max_handshakes)),
            limits,
            handshake_log: LogLimiter::new(HANDSHAKE_LOG_INTERVAL),
        })
    }

    /// What an authenticated client is told right now: the static info plus
    /// how far automatic HTTPS is for every hostname the server tracks.
    fn current_info(&self) -> ServerInfo {
        let mut info = self.info.clone();
        if let Some(hosts) = &self.auto_https {
            info.auto_https_hosts = hosts.statuses();
        }
        info
    }

    /// Tells automatic HTTPS which `http:` hostnames a session just claimed.
    /// A name outside the approved domains is not refused here: it is routed
    /// like any other and merely gets no certificate.
    fn note_claimed(&self, domains: &[DomainSpec]) {
        let Some(hosts) = &self.auto_https else {
            return;
        };
        // A `domain:` mapping claims the name for TLS passthrough as well:
        // the owner brings its own certificate, so the server sets none up.
        let passes_tls = |host: &str| {
            domains
                .iter()
                .any(|spec| spec.kind == DomainRouteKind::Tls && spec.host == host)
        };
        let claimed: Vec<String> = domains
            .iter()
            .filter(|spec| spec.kind == DomainRouteKind::Http && !passes_tls(&spec.host))
            .map(|spec| spec.host.clone())
            .collect();
        if !claimed.is_empty() {
            hosts.note_claimed(&claimed);
        }
    }

    /// `http:` hostnames that some session holds right now, without those
    /// that are also passed through as TLS (see [`Self::note_claimed`]). A
    /// domain route is published only while a session reserves or serves it.
    fn held_http_hosts(&self) -> Vec<String> {
        let registry = lock(&self.registry);
        registry
            .domains
            .keys()
            .filter(|(kind, host)| {
                *kind == DomainRouteKind::Http
                    && !registry
                        .domains
                        .contains_key(&(DomainRouteKind::Tls, host.clone()))
            })
            .map(|(_, host)| host.clone())
            .collect()
    }

    fn lookup_domain(&self, kind: DomainRouteKind, host: &str) -> Option<Arc<DomainSlot>> {
        lock(&self.registry)
            .domains
            .get(&(kind, host.to_owned()))
            .cloned()
    }

    fn validate_request(
        &self,
        ports: &[PortSpec],
        domains: &[DomainSpec],
    ) -> std::result::Result<(), HandshakeError> {
        for spec in domains {
            let (enabled, flag) = match spec.kind {
                DomainRouteKind::Http => (self.http_enabled, "--http-bind"),
                DomainRouteKind::Tls => (self.tls_enabled, "--tls-bind"),
            };
            if !enabled {
                return Err(handshake_error(
                    StatusCode::InvalidRequest,
                    None,
                    format!(
                        "{} domain routing is disabled on server (enable {flag}) for {}",
                        spec.kind.to_string().to_uppercase(),
                        spec.host
                    ),
                ));
            }
        }
        let unique_ports = ports.iter().collect::<HashSet<_>>().len() == ports.len();
        let unique_domains = domains
            .iter()
            .map(DomainSpec::key)
            .collect::<HashSet<_>>()
            .len()
            == domains.len();
        if !unique_ports || !unique_domains {
            return Err(handshake_error(
                StatusCode::InvalidRequest,
                None,
                "request contains a duplicate port or domain route".into(),
            ));
        }
        Ok(())
    }

    /// Atomically reserves every requested route for one new session.
    ///
    /// Runs entirely under the registry mutex in three phases: detect
    /// conflicts without side effects, bind every missing public socket, then
    /// publish the new slots and move each route's role from `Vacant` to
    /// `Reserved`. A failure in the first two phases leaves the registry
    /// untouched (sockets bound so far are closed when dropped), so a partial
    /// allocation is never visible to another session.
    fn claim(
        self: &Arc<Self>,
        role: SessionRole,
        ports: &[PortSpec],
        domains: &[DomainSpec],
    ) -> std::result::Result<Claim, HandshakeError> {
        self.validate_request(ports, domains)?;
        let id = self.next_session.fetch_add(1, Ordering::Relaxed);
        let mut registry = lock(&self.registry);

        for spec in ports {
            if registry
                .ports
                .get(spec)
                .is_some_and(|slot| !read_lock(&slot.route.roles).is_vacant(role))
            {
                return Err(handshake_error(
                    conflict_status(role),
                    Some(*spec),
                    format!(
                        "Port {} ({}) already has {}",
                        spec.port,
                        spec.protocol,
                        conflict_holder(role)
                    ),
                ));
            }
        }
        for spec in domains {
            if registry
                .domains
                .get(&spec.key())
                .is_some_and(|slot| !read_lock(&slot.route.roles).is_vacant(role))
            {
                // The hostname goes last so a long name cannot push the reason
                // past the signed message limit.
                return Err(handshake_error(
                    conflict_status(role),
                    None,
                    format!(
                        "Domain route already has {}: {} ({})",
                        conflict_holder(role),
                        spec.host,
                        spec.kind
                    ),
                ));
            }
        }

        let mut bound = Vec::new();
        for spec in ports {
            if !registry.ports.contains_key(spec) {
                let socket = bind_public(self.bind_ip, *spec)
                    .map_err(|error| bind_error(bind_status(&error), *spec, &error))?;
                bound.push((*spec, socket));
            }
        }

        for (spec, socket) in bound {
            registry
                .ports
                .insert(spec, MappingSlot::start(spec, socket));
        }
        let mut claimed_ports = Vec::with_capacity(ports.len());
        for spec in ports {
            if let Some(slot) = registry.ports.get(spec) {
                let reserved = write_lock(&slot.route.roles).reserve(role, id);
                debug_assert!(reserved, "conflicts were checked under the same lock");
                claimed_ports.push(slot.clone());
            }
        }
        let mut claimed_domains = Vec::with_capacity(domains.len());
        for spec in domains {
            let slot = registry
                .domains
                .entry(spec.key())
                .or_insert_with(|| DomainSlot::new(spec.key()))
                .clone();
            let reserved = write_lock(&slot.route.roles).reserve(role, id);
            debug_assert!(reserved, "conflicts were checked under the same lock");
            claimed_domains.push((slot, spec.local_port));
        }
        drop(registry);

        Ok(Claim {
            state: self.clone(),
            id,
            role,
            ports: claimed_ports,
            domains: claimed_domains,
        })
    }

    /// Whether every route of `claim` is still published in the registry and
    /// still reserved by exactly this session.
    fn holds_reservation(registry: &Registry, claim: &Claim) -> bool {
        claim.ports.iter().all(|slot| {
            registry
                .ports
                .get(&slot.spec)
                .is_some_and(|current| Arc::ptr_eq(current, slot))
                && read_lock(&slot.route.roles).is_reserved_by(claim.role, claim.id)
        }) && claim.domains.iter().all(|(slot, _)| {
            registry
                .domains
                .get(&slot.key)
                .is_some_and(|current| Arc::ptr_eq(current, slot))
                && read_lock(&slot.route.roles).is_reserved_by(claim.role, claim.id)
        })
    }

    /// `Reserved -> Active` for every route of an owner claim, atomically.
    fn attach_owner(&self, claim: &Claim, owner: &OwnerHandle) -> Result<()> {
        let registry = lock(&self.registry);
        if claim.role != SessionRole::Owner || !Self::holds_reservation(&registry, claim) {
            return Err(Error::Other(
                "owner reservation was lost before attach".into(),
            ));
        }
        for slot in &claim.ports {
            write_lock(&slot.route.roles)
                .owner
                .activate(claim.id, owner.clone());
        }
        for (slot, local_port) in &claim.domains {
            write_lock(&slot.route.roles).owner.activate(
                claim.id,
                DomainOwner {
                    handle: owner.clone(),
                    local_port: *local_port,
                },
            );
        }
        drop(registry);
        // Publish first, then wake held flows and drain standby datagrams.
        resume_owner_routes(&claim.ports, claim.domains.iter().map(|(slot, _)| slot));
        Ok(())
    }

    /// `Reserved -> Active` for every route of a monitor claim, atomically.
    fn attach_monitor(&self, claim: &Claim, monitor: &MonitorHandle) -> Result<()> {
        let registry = lock(&self.registry);
        if claim.role != SessionRole::Monitor || !Self::holds_reservation(&registry, claim) {
            return Err(Error::Other(
                "monitor reservation was lost before attach".into(),
            ));
        }
        for slot in &claim.ports {
            write_lock(&slot.route.roles)
                .monitor
                .activate(claim.id, monitor.clone());
        }
        for (slot, _) in &claim.domains {
            write_lock(&slot.route.roles)
                .monitor
                .activate(claim.id, monitor.clone());
        }
        Ok(())
    }

    /// Rollback and release are the same transition: every route the session
    /// still holds goes back to `Vacant`, and every touched route that is now
    /// completely idle is unpublished (if the registry still maps to this very
    /// slot) and retired, which closes its listener and cancels held flows.
    fn release(&self, claim: &Claim) {
        let mut registry = lock(&self.registry);
        for slot in &claim.ports {
            let idle = {
                let mut roles = write_lock(&slot.route.roles);
                roles.vacate(claim.role, claim.id);
                roles.is_idle()
            };
            if idle {
                if registry
                    .ports
                    .get(&slot.spec)
                    .is_some_and(|current| Arc::ptr_eq(current, slot))
                {
                    registry.ports.remove(&slot.spec);
                }
                slot.route.cancel.cancel();
            }
        }
        for (slot, _) in &claim.domains {
            let idle = {
                let mut roles = write_lock(&slot.route.roles);
                roles.vacate(claim.role, claim.id);
                roles.is_idle()
            };
            if idle {
                if registry
                    .domains
                    .get(&slot.key)
                    .is_some_and(|current| Arc::ptr_eq(current, slot))
                {
                    registry.domains.remove(&slot.key);
                }
                slot.route.cancel.cancel();
            }
        }
    }

    fn standby_covered(&self, claim: &Claim) -> bool {
        claim
            .ports
            .iter()
            .all(|slot| slot.route.monitor().is_some())
            && claim
                .domains
                .iter()
                .all(|(slot, _)| slot.route.monitor().is_some())
    }
}

/// Wakes flows held for these routes and forwards datagrams buffered while
/// their owner was away. Callers publish the owner before calling this.
fn resume_owner_routes<'a>(
    ports: &[Arc<MappingSlot>],
    domains: impl IntoIterator<Item = &'a Arc<DomainSlot>>,
) {
    for slot in ports {
        slot.route.signal_owner();
        if let Some(owner) = slot.route.owner() {
            flush_buffered_udp(slot, &owner);
        }
    }
    for slot in domains {
        slot.route.signal_owner();
    }
}

pub struct RunningServer {
    quic_addr: SocketAddr,
    http_addr: Option<SocketAddr>,
    tls_addr: Option<SocketAddr>,
    status_addr: Option<SocketAddr>,
    invite_addr: Option<SocketAddr>,
    endpoint: Endpoint,
    cancel: CancellationToken,
    tasks: Vec<JoinHandle<()>>,
}

impl RunningServer {
    pub fn quic_addr(&self) -> SocketAddr {
        self.quic_addr
    }

    pub fn http_addr(&self) -> Option<SocketAddr> {
        self.http_addr
    }

    pub fn tls_addr(&self) -> Option<SocketAddr> {
        self.tls_addr
    }

    /// Bound address of the status/admin API (`--status-bind`).
    pub fn status_addr(&self) -> Option<SocketAddr> {
        self.status_addr
    }

    /// Bound address of the one-time install endpoint (`--invite-bind`).
    pub fn invite_addr(&self) -> Option<SocketAddr> {
        self.invite_addr
    }

    pub async fn shutdown(self) {
        self.cancel.cancel();
        self.endpoint.close(0_u32.into(), b"server shutdown");
        for task in self.tasks {
            let _ = task.await;
        }
        timeout(Duration::from_secs(1), self.endpoint.wait_idle())
            .await
            .ok();
    }

    pub async fn run_until_shutdown(self) -> Result<()> {
        shutdown_signal().await;
        info!("shutdown requested");
        self.shutdown().await;
        Ok(())
    }
}

pub async fn start_server(config: ServerConfig) -> Result<RunningServer> {
    start_server_with_limits(config, ServerLimits::default()).await
}

async fn start_server_with_limits(
    config: ServerConfig,
    limits: ServerLimits,
) -> Result<RunningServer> {
    // Refuse advertised details a client would reject in the acknowledgement,
    // before anything is bound.
    let info = ServerInfo {
        http_enabled: config.http_bind.is_some(),
        tls_enabled: config.tls_bind.is_some(),
        domains: config.domains,
        proxies: config.proxies,
        auto_https_domains: config
            .auto_https
            .as_ref()
            .map(|auto| auto.domains.clone())
            .unwrap_or_default(),
        auto_https_addresses: config
            .auto_https
            .as_ref()
            .map(|auto| auto.addresses.clone())
            .unwrap_or_default(),
        auto_https_hosts: Vec::new(),
    }
    .validated()?;
    let endpoint = transport::server_endpoint(config.bind)?;
    let quic_addr = endpoint.local_addr()?;

    let http_listener = match config.http_bind {
        Some(addr) => {
            let listener = bind_tcp_addr(addr)?;
            Some((listener.local_addr()?, listener))
        }
        None => None,
    };
    let tls_listener = match config.tls_bind {
        Some(addr) => {
            let listener = bind_tcp_addr(addr)?;
            Some((listener.local_addr()?, listener))
        }
        None => None,
    };

    let http_addr = http_listener.as_ref().map(|(addr, _)| *addr);
    let tls_addr = tls_listener.as_ref().map(|(addr, _)| *addr);

    // Bind (but do not start) the invite listeners while startup can still fail
    // without leaving tasks behind.
    let invite_servers = invite::server::bind(&config.admin, &config.token, quic_addr.port())?;
    let status_addr = invite_servers.as_ref().map(|servers| servers.status_addr);
    let invite_addr = invite_servers
        .as_ref()
        .and_then(|servers| servers.invite_addr);

    let auto_https = config.auto_https.map(HostRegistry::load);
    let state = ServerState::with_auto_https(
        config.bind.ip(),
        config.token,
        info,
        limits,
        auto_https.clone(),
    );

    info!(
        address = %quic_addr,
        http_bind = ?http_addr,
        tls_bind = ?tls_addr,
        "public tunnel server listening"
    );

    let cancel = CancellationToken::new();
    let mut tasks = Vec::new();

    if let Some((_, listener)) = http_listener {
        tasks.push(tokio::spawn(run_domain_listener(
            state.clone(),
            DomainRouteKind::Http,
            listener,
            cancel.clone(),
        )));
    }
    if let Some((_, listener)) = tls_listener {
        tasks.push(tokio::spawn(run_domain_listener(
            state.clone(),
            DomainRouteKind::Tls,
            listener,
            cancel.clone(),
        )));
    }

    if let Some(hosts) = auto_https {
        tasks.push(tokio::spawn(hosts.clone().run(cancel.clone())));
        tasks.push(tokio::spawn(refresh_held_hosts(
            state.clone(),
            hosts,
            HELD_HOSTS_REFRESH,
            cancel.clone(),
        )));
    }

    tasks.push(tokio::spawn(run_quic_acceptor(
        state,
        endpoint.clone(),
        cancel.clone(),
    )));
    if let Some(servers) = invite_servers {
        tasks.extend(servers.spawn(&cancel));
    }

    Ok(RunningServer {
        quic_addr,
        http_addr,
        tls_addr,
        status_addr,
        invite_addr,
        endpoint,
        cancel,
        tasks,
    })
}

pub async fn run_server(config: ServerConfig) -> Result<()> {
    start_server(config).await?.run_until_shutdown().await
}

/// Notes the hostnames of live sessions as claimed once per `every`
/// ([`HELD_HOSTS_REFRESH`]), so that automatic HTTPS never expires a hostname
/// that is in use.
async fn refresh_held_hosts(
    state: Arc<ServerState>,
    hosts: Arc<HostRegistry>,
    every: Duration,
    cancel: CancellationToken,
) {
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = sleep(every) => {}
        }
        hosts.note_claimed(&state.held_http_hosts());
    }
}

/// Admits QUIC connection attempts. A bounded handshake permit is taken before
/// any per-connection task exists; attempts beyond the limit are refused
/// immediately with a QUIC `CONNECTION_REFUSED`.
async fn run_quic_acceptor(state: Arc<ServerState>, endpoint: Endpoint, cancel: CancellationToken) {
    loop {
        let incoming = tokio::select! {
            _ = cancel.cancelled() => break,
            incoming = endpoint.accept() => incoming,
        };
        let Some(incoming) = incoming else { break };
        let Ok(permit) = state.handshakes.clone().try_acquire_owned() else {
            if let Some(suppressed) = state.handshake_log.allow() {
                warn!(
                    remote = %incoming.remote_address(),
                    limit = state.limits.max_handshakes,
                    suppressed,
                    "refusing QUIC connection: too many concurrent handshakes"
                );
            }
            incoming.refuse();
            continue;
        };
        tokio::spawn(handle_incoming(state.clone(), incoming, permit));
    }
}

async fn handle_incoming(
    state: Arc<ServerState>,
    incoming: Incoming,
    permit: OwnedSemaphorePermit,
) {
    let remote = incoming.remote_address();
    let deadline = tokio::time::Instant::now() + state.limits.handshake_deadline;
    let established = establish_session(&state, incoming, deadline).await;
    drop(permit);
    match established {
        Ok(Some(session)) => {
            if let Err(error) = run_session(&state, session).await {
                warn!(%remote, %error, "session ended");
            }
        }
        Ok(None) => {}
        Err(error) => {
            if let Some(suppressed) = state.handshake_log.allow() {
                warn!(%remote, %error, suppressed, "handshake failed");
            }
        }
    }
}

/// How often a paused owner asks again what the server offers.
const SERVER_INFO_RETRY: Duration = Duration::from_secs(30);

struct EstablishedSession {
    claim: Claim,
    session: ServerSession,
    policy: Option<MonitorPolicy>,
}

/// Runs the whole handshake — QUIC, Init, authentication, claim, signed
/// response, and `Ready` — under one `deadline`. Returns `None` after a signed
/// rejection. On any error the claim is dropped, releasing its reservations.
async fn establish_session(
    state: &Arc<ServerState>,
    incoming: Incoming,
    deadline: tokio::time::Instant,
) -> Result<Option<EstablishedSession>> {
    let connection = timeout_at(deadline, incoming.accept()?)
        .await
        .map_err(|_| Error::Connection("QUIC handshake timed out".into()))??;
    let hello = receive_server_hello(connection, &state.token, deadline).await?;
    let role = hello.init.role;
    let policy = hello.init.monitor.clone();
    let ports = hello.init.ports.clone();
    let domains = hello.init.domains.clone();
    if ports.is_empty() && domains.is_empty() {
        // Only a version 3 owner Init may be empty: it asks what this server
        // offers and claims nothing.
        answer_info_request(hello, &state.token, &state.current_info(), deadline).await?;
        return Ok(None);
    }
    let claim = match state.claim(role, &ports, &domains) {
        Ok(claim) => claim,
        Err(error) => {
            reject_server_hello(hello, &state.token, error, deadline).await?;
            return Ok(None);
        }
    };
    // Before the acknowledgement is built, so that it already reports the
    // hostnames this session brings.
    state.note_claimed(&domains);
    let mappings = ports
        .iter()
        .enumerate()
        .map(|(index, spec)| MappingAck {
            id: (index + 1) as u16,
            spec: *spec,
        })
        .collect();
    let domain_mappings = domains
        .iter()
        .enumerate()
        .map(|(index, spec)| DomainMappingAck {
            id: (index + 1) as u16,
            spec: spec.clone(),
        })
        .collect();
    let session = accept_server_hello(
        hello,
        &state.token,
        mappings,
        domain_mappings,
        &state.current_info(),
        deadline,
    )
    .await?;
    Ok(Some(EstablishedSession {
        claim,
        session,
        policy,
    }))
}

async fn run_session(state: &ServerState, established: EstablishedSession) -> Result<()> {
    let EstablishedSession {
        claim,
        session,
        policy,
    } = established;
    match claim.role {
        SessionRole::Owner => run_server_owner(state, &claim, session).await,
        SessionRole::Monitor => {
            let policy = policy.ok_or_else(|| Error::Protocol("missing monitor policy".into()))?;
            run_server_monitor(state, &claim, session, policy).await
        }
    }
    // `claim` drops here and releases every route of this session.
}

async fn run_server_owner(
    state: &ServerState,
    claim: &Claim,
    mut session: ServerSession,
) -> Result<()> {
    let owner = OwnerHandle {
        id: claim.id,
        connection: session.connection.clone(),
        crypto: session.crypto.clone(),
        control: session.control.clone(),
        pending_poweroff: Arc::new(AtomicBool::new(false)),
        next_flow_id: Arc::new(AtomicU64::new(1)),
    };
    state.attach_owner(claim, &owner)?;
    info!(
        session = owner.id,
        ports = ?claim.ports.iter().map(|slot| slot.spec).collect::<Vec<_>>(),
        domains = ?claim
            .domains
            .iter()
            .map(|(slot, local_port)| format!("{}:{}:{}", slot.key.0, slot.key.1, local_port))
            .collect::<Vec<_>>(),
        "owner attached"
    );

    let _datagrams = AbortOnDrop(tokio::spawn(run_server_datagram_receiver(
        owner.clone(),
        claim.ports.clone(),
    )));

    loop {
        match session.reader.receive().await? {
            ControlMessage::PreparePowerOff { request_id } => {
                if state.standby_covered(claim) {
                    owner.pending_poweroff.store(true, Ordering::Release);
                    owner
                        .control
                        .send(&ControlMessage::PowerOffApproved { request_id })
                        .await?;
                    // Weak references: the timer must not keep retired routes
                    // (and their sockets) alive after the session ends.
                    let pending = owner.pending_poweroff.clone();
                    let ports: Vec<Weak<MappingSlot>> =
                        claim.ports.iter().map(Arc::downgrade).collect();
                    let domains: Vec<Weak<DomainSlot>> = claim
                        .domains
                        .iter()
                        .map(|(slot, _)| Arc::downgrade(slot))
                        .collect();
                    tokio::spawn(async move {
                        sleep(POWER_OFF_PENDING_TIMEOUT).await;
                        pending.store(false, Ordering::Release);
                        let ports: Vec<_> = ports.iter().filter_map(Weak::upgrade).collect();
                        let domains: Vec<_> = domains.iter().filter_map(Weak::upgrade).collect();
                        resume_owner_routes(&ports, &domains);
                    });
                } else {
                    owner
                        .control
                        .send(&ControlMessage::PowerOffDeferred {
                            request_id,
                            message: "not every owned mapping has an online standby monitor".into(),
                        })
                        .await?;
                }
            }
            ControlMessage::PowerOffFailed {
                request_id,
                message,
            } => {
                warn!(session = owner.id, request_id, %message, "owner poweroff failed");
                owner.pending_poweroff.store(false, Ordering::Release);
                resume_owner_routes(&claim.ports, claim.domains.iter().map(|(slot, _)| slot));
            }
            message => debug!(session = owner.id, ?message, "owner control message"),
        }
    }
}

async fn run_server_monitor(
    state: &ServerState,
    claim: &Claim,
    mut session: ServerSession,
    policy: MonitorPolicy,
) -> Result<()> {
    let monitor = MonitorHandle {
        id: claim.id,
        control: session.control.clone(),
        policy,
        wake: Arc::new(Mutex::new(WakeState::default())),
    };
    state.attach_monitor(claim, &monitor)?;
    info!(
        session = monitor.id,
        ports = ?claim.ports.iter().map(|slot| slot.spec).collect::<Vec<_>>(),
        domains = ?claim
            .domains
            .iter()
            .map(|(slot, _)| format!("{}:{}", slot.key.0, slot.key.1))
            .collect::<Vec<_>>(),
        "standby monitor attached"
    );
    loop {
        match session.reader.receive().await? {
            ControlMessage::WakeDispatched { attempt_id } => {
                info!(session = monitor.id, attempt_id, "Wake-on-LAN dispatched");
            }
            ControlMessage::WakeFailed {
                attempt_id,
                message,
            } => {
                warn!(session = monitor.id, attempt_id, %message, "Wake-on-LAN failed");
                let mut wake = lock(&monitor.wake);
                if wake.next_id.saturating_sub(1) == attempt_id {
                    wake.last_attempt = None;
                }
            }
            message => debug!(session = monitor.id, ?message, "monitor control message"),
        }
    }
}

async fn run_domain_listener(
    state: Arc<ServerState>,
    kind: DomainRouteKind,
    listener: TcpListener,
    cancel: CancellationToken,
) {
    let connections = Arc::new(Semaphore::new(DOMAIN_LISTENER_CONNECTIONS));
    let classifying = Arc::new(Semaphore::new(DOMAIN_CLASSIFYING_CONNECTIONS));
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return,
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        let (Ok(permit), Ok(classify)) = (
                            connections.clone().try_acquire_owned(),
                            classifying.clone().try_acquire_owned(),
                        ) else {
                            debug!(%kind, %peer, "domain listener connection limit reached");
                            drop(stream);
                            continue;
                        };
                        let state = state.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(error) = handle_domain_connection(state, kind, stream, peer, classify).await {
                                debug!(%kind, %peer, %error, "public domain flow ended");
                            }
                        });
                    }
                    Err(error) => {
                        warn!(%kind, %error, "domain TCP accept failed");
                        sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        }
    }
}

async fn write_http_status(stream: &mut TcpStream, status_line: &str) {
    let response =
        format!("HTTP/1.1 {status_line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let _ = timeout(
        Duration::from_secs(1),
        stream.write_all(response.as_bytes()),
    )
    .await;
    let _ = stream.shutdown().await;
}

async fn handle_domain_connection(
    state: Arc<ServerState>,
    kind: DomainRouteKind,
    mut stream: TcpStream,
    peer: SocketAddr,
    classify: OwnedSemaphorePermit,
) -> Result<()> {
    stream.set_nodelay(true)?;
    let mut peeked = Vec::with_capacity(1024);
    let mut chunk = [0_u8; 2048];
    let deadline = Instant::now() + DOMAIN_PEEK_TIMEOUT;

    let host = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            debug!(%kind, %peer, "domain peek timed out");
            return Ok(());
        }
        let available = MAX_PEEK_BYTES.saturating_sub(peeked.len());
        if available == 0 {
            if kind == DomainRouteKind::Http {
                write_http_status(&mut stream, "400 Bad Request").await;
            }
            return Ok(());
        }
        let read_len = available.min(chunk.len());
        let count = match timeout(remaining, stream.read(&mut chunk[..read_len])).await {
            Ok(Ok(0)) => return Ok(()),
            Ok(Ok(count)) => count,
            Ok(Err(error)) => return Err(Error::Io(error)),
            Err(_) => {
                debug!(%kind, %peer, "domain peek timed out");
                return Ok(());
            }
        };
        peeked.extend_from_slice(&chunk[..count]);
        let extracted = match kind {
            DomainRouteKind::Http => extract_http_host(&peeked),
            DomainRouteKind::Tls => extract_tls_sni(&peeked),
        };
        match extracted {
            PeekResult::Found(host) => {
                drop(classify);
                break host;
            }
            PeekResult::NeedMore => continue,
            PeekResult::Invalid => {
                if kind == DomainRouteKind::Http {
                    write_http_status(&mut stream, "400 Bad Request").await;
                }
                return Ok(());
            }
        }
    };

    let Some(slot) = state.lookup_domain(kind, &host) else {
        debug!(%kind, %host, %peer, "unknown domain host");
        if kind == DomainRouteKind::Http {
            write_http_status(&mut stream, "404 Not Found").await;
        }
        return Ok(());
    };

    let owner = match slot.route.owner() {
        Some(owner) => owner,
        None => slot
            .route
            .cancel
            .run_until_cancelled(standby_domain_owner(&slot, kind, &mut stream))
            .await
            .ok_or_else(|| {
                Error::Other("domain route was retired while waiting for its owner".into())
            })??,
    };

    let _permit = slot
        .route
        .active_tcp
        .clone()
        .try_acquire_owned()
        .map_err(|_| Error::Other("active TCP connection limit reached".into()))?;

    forward_domain_tcp(owner, kind, host, stream, peer, &peeked).await
}

/// Holds a domain connection while the monitor wakes the owner.
async fn standby_domain_owner(
    slot: &DomainSlot,
    kind: DomainRouteKind,
    stream: &mut TcpStream,
) -> Result<DomainOwner> {
    let monitor = slot.route.monitor();
    let standby = slot.route.standby_tcp.clone().try_acquire_owned();
    let (Some(monitor), Ok(_standby)) = (monitor, standby) else {
        if kind == DomainRouteKind::Http {
            write_http_status(stream, "503 Service Unavailable").await;
        }
        return Err(Error::Other(
            "domain owner is offline and cannot be held".into(),
        ));
    };
    if slot.route.owner_pending_poweroff() {
        sleep(POWER_OFF_GRACE).await;
    }
    monitor.trigger().await?;
    slot.route
        .wait_for_owner(Instant::now() + monitor.policy.wake_timeout)
        .await
}

async fn forward_domain_tcp(
    owner: DomainOwner,
    kind: DomainRouteKind,
    host: String,
    stream: TcpStream,
    peer: SocketAddr,
    peeked: &[u8],
) -> Result<()> {
    let flow_id = owner.handle.next_flow_id.fetch_add(1, Ordering::Relaxed);
    let (mut send, mut recv) = open_bi_with_timeout(
        &owner.handle.connection,
        TCP_CONNECT_TIMEOUT,
        "opening owner domain TCP stream timed out",
    )
    .await?;
    send.write_all(&flow_id.to_be_bytes()).await?;
    let open = encode_tcp_open(&TcpOpen::Domain {
        kind,
        host,
        local_port: owner.local_port,
        peer,
    })?;
    write_encrypted_record(
        &mut send,
        &owner.handle.crypto,
        KIND_TCP_OPEN,
        flow_id,
        &open,
    )
    .await?;
    let response = timeout(
        TCP_CONNECT_TIMEOUT,
        read_encrypted_record(
            &mut recv,
            &owner.handle.crypto,
            KIND_TCP_OPEN_RESULT,
            flow_id,
        ),
    )
    .await
    .map_err(|_| Error::Connection("owner TCP open acknowledgement timed out".into()))??;
    if response.first() != Some(&0) {
        let message = String::from_utf8_lossy(response.get(1..).unwrap_or_default());
        return Err(Error::Connection(format!(
            "owner could not connect target: {message}"
        )));
    }
    for part in peeked.chunks(TCP_CHUNK) {
        write_encrypted_record(
            &mut send,
            &owner.handle.crypto,
            KIND_TCP_DATA,
            flow_id,
            part,
        )
        .await?;
    }
    let (read, write) = stream.into_split();
    tokio::try_join!(
        pump_tcp_to_quic(read, send, owner.handle.crypto.clone(), flow_id, None),
        pump_quic_to_tcp(recv, write, owner.handle.crypto.clone(), flow_id, None),
    )?;
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = terminate.recv() => {},
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await.ok();
}

pub async fn run_owner(config: OwnerConfig) -> Result<()> {
    run_owner_linked(config, None).await
}

/// The owner's own loopback management sockets, which forwarded TCP traffic
/// must never reach: the dashboard (from `link`) and, with `--poweroff-after`,
/// the shutdown-inhibitor API.
fn owner_reserved_sockets(config: &OwnerConfig, link: Option<&OwnerLink>) -> ReservedSockets {
    let mut reserved = link.map(|link| link.reserved().clone()).unwrap_or_default();
    if config.poweroff_after.is_some() {
        reserved.insert(config.inhibit_api, RESERVED_INHIBIT_API);
    }
    reserved
}

/// Runs the owner reconnect loop. With a dashboard `link`, mappings are read
/// from the link before every attempt, a mapping change or reconnect request
/// renegotiates the session at once (even while a connection attempt is still
/// in progress), an empty mapping list pauses the owner, and connection errors
/// are reported and retried instead of being returned.
pub async fn run_owner_linked(mut config: OwnerConfig, mut link: Option<OwnerLink>) -> Result<()> {
    let reserved = Arc::new(owner_reserved_sockets(&config, link.as_ref()));
    if link.is_none() {
        // Dashboard mappings are checked on every edit; these come straight
        // from the command line.
        reserved.check_routes(config.target_ip, &config.ports, &config.domains)?;
    }
    let mut established = false;
    let mut delay = Duration::from_secs(1);
    loop {
        if let Some(link) = link.as_mut() {
            (config.ports, config.domains) = link.mappings();
            if config.ports.is_empty() && config.domains.is_empty() {
                link.report_paused();
                info!("no mappings configured; owner paused until one is added");
                if !link.knows_server() {
                    // Learn what the server offers so the dashboard's form can
                    // explain it before the first service is added. A server
                    // that is offline right now is asked again later.
                    tokio::select! {
                        answer = await_server_info(&config) => report_server(link, answer),
                        _ = link.changed() => continue,
                        _ = shutdown_signal() => return Ok(()),
                    }
                }
                tokio::select! {
                    _ = link.changed() => continue,
                    _ = shutdown_signal() => return Ok(()),
                }
            }
            link.report_connecting();
        }
        // A handshake can take up to HANDSHAKE_TIMEOUT against an unreachable
        // server. Abandon it as soon as the mappings change or a reconnect is
        // requested, instead of finishing a session for an outdated list.
        let attempt = tokio::select! {
            attempt = connect_client(
                &config.server,
                SessionRole::Owner,
                config.ports.clone(),
                config.domains.clone(),
                None,
                &config.token,
            ) => attempt,
            _ = owner_link_changed(link.as_mut()) => {
                info!("owner mappings changed while connecting; starting over");
                delay = Duration::from_secs(1);
                continue;
            }
            _ = shutdown_signal() => return Ok(()),
        };
        match attempt {
            Ok(session) => {
                if link.as_ref().is_some_and(OwnerLink::has_pending_change) {
                    // Changed in the same instant the handshake finished.
                    info!("owner mappings changed during the handshake; renegotiating");
                    close_owner_session(&session, b"owner mappings changed").await;
                    delay = Duration::from_secs(1);
                    continue;
                }
                established = true;
                delay = Duration::from_secs(1);
                if let Some(link) = &link {
                    link.report_server_address(session.connection.remote_address().ip());
                    link.report_connected(session.server_info.clone());
                }
                info!(
                    server = %config.server,
                    target = %config.target_ip,
                    ports = ?config.ports,
                    domains = ?config.domains,
                    "owner tunnel established"
                );
                match run_owner_session(&config, session, link.as_mut(), reserved.clone()).await {
                    Ok(OwnerExit::Shutdown) => return Ok(()),
                    Ok(OwnerExit::Reload) => {
                        info!("owner mappings changed; renegotiating with the server");
                        continue;
                    }
                    Ok(OwnerExit::Disconnected) => {
                        warn!("tunnel disconnected; reconnecting");
                        if let Some(link) = &link {
                            link.report_error("the tunnel connection was lost");
                        }
                    }
                    Err(error) => {
                        warn!(%error, "tunnel failed; reconnecting");
                        if let Some(link) = &link {
                            link.report_error(&error.to_string());
                        }
                    }
                }
            }
            Err(error) if !established && link.is_none() => return Err(error),
            Err(error) => {
                warn!(%error, "connection attempt failed; retrying");
                if let Some(link) = &link {
                    link.report_failure(&error);
                    if matches!(error, Error::Rejected { .. }) && !link.knows_server() {
                        // The server is reachable but refused the request: ask
                        // what it does offer so the dashboard can say so.
                        if let Some(answer) = learn_server_info(&config).await {
                            report_server(link, answer);
                        }
                    }
                }
            }
        }
        let jitter = 0.8 + rand::random::<f64>() * 0.4;
        let wait = delay.mul_f64(jitter);
        tokio::select! {
            _ = sleep(wait) => {},
            _ = owner_link_changed(link.as_mut()) => {
                delay = Duration::from_secs(1);
                continue;
            }
            _ = shutdown_signal() => return Ok(()),
        }
        delay = (delay * 2).min(Duration::from_secs(30));
    }
}

enum OwnerExit {
    Shutdown,
    Disconnected,
    /// The dashboard changed the mappings or asked for a reconnect.
    Reload,
}

/// Resolves when the dashboard link reports a change; never without a link.
async fn owner_link_changed(link: Option<&mut OwnerLink>) {
    match link {
        Some(link) => link.changed().await,
        None => std::future::pending().await,
    }
}

/// Asks the server what it offers and notes where it answered. Best effort:
/// an older server, or one that is offline, simply leaves the dashboard
/// without server details.
async fn learn_server_info(config: &OwnerConfig) -> Option<(ServerInfo, IpAddr)> {
    match fetch_server_info_and_address(&config.server, &config.token).await {
        Ok((info, address)) => {
            debug!(?info, %address, "server described itself");
            Some((info, address.ip()))
        }
        Err(error) => {
            debug!(%error, "could not ask the server what it offers");
            None
        }
    }
}

/// Asks until the server answers. Only used while the owner is paused, so an
/// older server that cannot answer costs one short connection per interval.
async fn await_server_info(config: &OwnerConfig) -> (ServerInfo, IpAddr) {
    loop {
        if let Some(answer) = learn_server_info(config).await {
            return answer;
        }
        sleep(SERVER_INFO_RETRY).await;
    }
}

/// Passes on what the server said about itself and where it answered.
fn report_server(link: &OwnerLink, (info, address): (ServerInfo, IpAddr)) {
    link.report_server_address(address);
    link.report_server_info(info);
}

/// How often a connected owner asks how far the server is with setting up
/// HTTPS for its hostnames. A certificate normally arrives within a minute,
/// so the first minutes are watched closely.
const SETUP_POLL_FAST: Duration = Duration::from_secs(5);
/// How long after connecting [`SETUP_POLL_FAST`] applies.
const SETUP_POLL_FAST_FOR: Duration = Duration::from_secs(180);
/// The interval after that: what is still not ready then waits for a person
/// (a DNS record, another name) or for one of the server's own retries.
const SETUP_POLL_SLOW: Duration = Duration::from_secs(30);

/// Keeps the dashboard's picture of the automatic HTTPS setup current while
/// the server is still working on one of this owner's hostnames, and returns
/// once all of them are ready. A question that fails is skipped: what the
/// server said last stays.
///
/// It asks over short connections of its own and runs as a task of its own.
/// As one more branch of the session loop it would cut off a control message
/// that loop is in the middle of reading every time an answer came in.
async fn watch_https_setup(server: String, token: SecretString, watch: SetupWatch) {
    let connected_at = Instant::now();
    while watch.awaits_https_setup() {
        sleep(if connected_at.elapsed() < SETUP_POLL_FAST_FOR {
            SETUP_POLL_FAST
        } else {
            SETUP_POLL_SLOW
        })
        .await;
        match fetch_server_info(&server, &token).await {
            Ok(info) => {
                debug!(hosts = ?info.auto_https_hosts, "server reported on the HTTPS setup");
                watch.report_server_info(info);
            }
            Err(error) => debug!(%error, "could not ask the server about the HTTPS setup"),
        }
    }
}

/// Closes an owner session politely and waits briefly for the close to reach
/// the server, so it releases the claims before the next session asks again.
async fn close_owner_session(session: &ClientSession, reason: &[u8]) {
    session.connection.close(0_u32.into(), reason);
    timeout(Duration::from_secs(1), session.endpoint.wait_idle())
        .await
        .ok();
}

async fn run_owner_session(
    config: &OwnerConfig,
    mut session: ClientSession,
    mut link: Option<&mut OwnerLink>,
    reserved: Arc<ReservedSockets>,
) -> Result<OwnerExit> {
    let activity = Activity::new();
    // Start the inhibitor API before any worker: if it cannot bind, the
    // session fails here without leaving forwarding tasks behind.
    let power = match config.poweroff_after {
        Some(threshold) => {
            match PowerRuntime::start(
                threshold,
                config.inhibit_api,
                activity.clone(),
                session.control.clone(),
            )
            .await
            {
                Ok(power) => Some(power),
                Err(error) => {
                    close_owner_session(&session, b"owner power setup failed").await;
                    return Err(error);
                }
            }
        }
        None => None,
    };
    let power_events = power.as_ref().map(|power| power.events.clone());

    let cancel = CancellationToken::new();
    let tcp_cancel = cancel.clone();
    let connection = session.connection.clone();
    let crypto = session.crypto.clone();
    let target_ip = config.target_ip;
    let allowed_ports = config.ports.clone();
    let allowed_domains = config.domains.clone();
    let tcp_activity = activity.clone();
    // Both workers are aborted when these handles drop, on every exit path.
    let tcp_task = AbortOnDropHandle::new(tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = tcp_cancel.cancelled() => return Ok::<(), Error>(()),
                stream = connection.accept_bi() => {
                    let (send, recv) = stream?;
                    let crypto = crypto.clone();
                    let allowed_ports = allowed_ports.clone();
                    let allowed_domains = allowed_domains.clone();
                    let activity = tcp_activity.clone();
                    let reserved = reserved.clone();
                    tokio::spawn(async move {
                        if let Err(error) = handle_owner_tcp(
                            send,
                            recv,
                            crypto,
                            OwnerTargets {
                                ip: target_ip,
                                ports: &allowed_ports,
                                domains: &allowed_domains,
                                reserved: &reserved,
                            },
                            activity,
                        ).await {
                            debug!(%error, "TCP flow ended");
                        }
                    });
                }
            }
        }
    }));

    let udp_task = AbortOnDropHandle::new(tokio::spawn(run_owner_datagram_receiver(
        session.connection.clone(),
        session.crypto.clone(),
        config.target_ip,
        config.ports.clone(),
        cancel.clone(),
        activity.clone(),
    )));
    let _cancel_on_exit = cancel.clone().drop_guard();

    // Only a dashboard shows how far the server is with HTTPS for this
    // owner's hostnames. Aborted with the session, like the workers above.
    let setup_task = link.as_deref().map(|link| {
        AbortOnDropHandle::new(tokio::spawn(watch_https_setup(
            config.server.clone(),
            config.token.clone(),
            link.setup_watch(),
        )))
    });

    let result = loop {
        tokio::select! {
            _ = shutdown_signal() => break OwnerExit::Shutdown,
            _ = owner_link_changed(link.as_deref_mut()) => break OwnerExit::Reload,
            error = session.connection.closed() => {
                debug!(%error, "QUIC owner connection closed");
                break OwnerExit::Disconnected;
            }
            message = session.reader.receive() => {
                match message {
                    Ok(message @ ControlMessage::PowerOffApproved { .. })
                    | Ok(message @ ControlMessage::PowerOffDeferred { .. }) => {
                        if let Some(events) = &power_events {
                            let _ = events.send(message).await;
                        }
                    }
                    Ok(message) => debug!(?message, "owner control event"),
                    Err(_) => break OwnerExit::Disconnected,
                }
            }
        }
    };
    cancel.cancel();
    drop(tcp_task);
    drop(udp_task);
    drop(setup_task);
    if let Some(power) = power {
        // Waits until the inhibitor API released its socket, so the next
        // session can bind it again right away.
        power.stop().await;
    }
    let close_reason: Option<&[u8]> = match result {
        OwnerExit::Shutdown => Some(b"client shutdown"),
        // Closing (and draining) first lets the server release the old claims
        // before the new session asks for the updated mappings.
        OwnerExit::Reload => Some(b"owner mappings changed"),
        OwnerExit::Disconnected => None,
    };
    if let Some(reason) = close_reason {
        close_owner_session(&session, reason).await;
    }
    Ok(result)
}

/// What an owner may connect to for the server: the registered routes on
/// `ip`, never one of its own `reserved` management sockets.
struct OwnerTargets<'a> {
    ip: IpAddr,
    ports: &'a [PortSpec],
    domains: &'a [DomainSpec],
    reserved: &'a ReservedSockets,
}

/// Accepts public TCP connections for one slot. The listener is owned by this
/// task alone and is closed as soon as the slot is retired.
async fn run_tcp_listener(slot: Arc<MappingSlot>, listener: TcpListener) {
    loop {
        tokio::select! {
            _ = slot.route.cancel.cancelled() => return,
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        let slot = slot.clone();
                        tokio::spawn(async move {
                            if let Err(error) = handle_public_tcp(slot, stream, peer).await {
                                debug!(%peer, %error, "public TCP flow ended");
                            }
                        });
                    }
                    Err(error) => {
                        warn!(port = slot.spec.port, %error, "TCP accept failed");
                        sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        }
    }
}

async fn handle_public_tcp(
    slot: Arc<MappingSlot>,
    stream: TcpStream,
    peer: SocketAddr,
) -> Result<()> {
    stream.set_nodelay(true)?;
    let owner = match slot.route.owner() {
        Some(owner) => owner,
        None => {
            let held = slot
                .route
                .cancel
                .run_until_cancelled(standby_port_owner(&slot, &stream))
                .await
                .ok_or_else(|| {
                    Error::Other("port route was retired while waiting for its owner".into())
                })??;
            let Some(owner) = held else {
                return Ok(());
            };
            owner
        }
    };

    let _permit = slot
        .route
        .active_tcp
        .clone()
        .try_acquire_owned()
        .map_err(|_| Error::Other("active TCP connection limit reached".into()))?;
    forward_public_tcp(owner, &slot, stream, peer).await
}

/// Holds a public TCP connection while the monitor wakes the owner. Returns
/// `None` when the client closed before sending its wake-triggering data.
async fn standby_port_owner(slot: &MappingSlot, stream: &TcpStream) -> Result<Option<OwnerHandle>> {
    let _standby = slot
        .route
        .standby_tcp
        .clone()
        .try_acquire_owned()
        .map_err(|_| Error::Other("standby TCP queue is full".into()))?;
    let monitor = slot
        .route
        .monitor()
        .ok_or_else(|| Error::Other("port owner is offline".into()))?;
    if slot.route.owner_pending_poweroff() {
        sleep(POWER_OFF_GRACE).await;
    }
    if monitor.policy.trigger == TriggerMode::Data {
        let mut byte = [0_u8; 1];
        let count = timeout(TCP_TRIGGER_TIMEOUT, stream.peek(&mut byte))
            .await
            .map_err(|_| Error::Other("TCP client sent no wake-triggering data".into()))??;
        if count == 0 {
            return Ok(None);
        }
    }
    monitor.trigger().await?;
    slot.route
        .wait_for_owner(Instant::now() + monitor.policy.wake_timeout)
        .await
        .map(Some)
}

async fn forward_public_tcp(
    owner: OwnerHandle,
    slot: &MappingSlot,
    stream: TcpStream,
    peer: SocketAddr,
) -> Result<()> {
    let flow_id = owner.next_flow_id.fetch_add(1, Ordering::Relaxed);
    let (mut send, mut recv) = open_bi_with_timeout(
        &owner.connection,
        TCP_CONNECT_TIMEOUT,
        "opening owner TCP stream timed out",
    )
    .await?;
    send.write_all(&flow_id.to_be_bytes()).await?;
    let open = encode_tcp_open(&TcpOpen::Port {
        port: slot.spec.port,
        peer,
    })?;
    write_encrypted_record(&mut send, &owner.crypto, KIND_TCP_OPEN, flow_id, &open).await?;
    let response = timeout(
        TCP_CONNECT_TIMEOUT,
        read_encrypted_record(&mut recv, &owner.crypto, KIND_TCP_OPEN_RESULT, flow_id),
    )
    .await
    .map_err(|_| Error::Connection("owner TCP open acknowledgement timed out".into()))??;
    if response.first() != Some(&0) {
        let message = String::from_utf8_lossy(response.get(1..).unwrap_or_default());
        return Err(Error::Connection(format!(
            "owner could not connect target: {message}"
        )));
    }
    let (read, write) = stream.into_split();
    tokio::try_join!(
        pump_tcp_to_quic(read, send, owner.crypto.clone(), flow_id, None),
        pump_quic_to_tcp(recv, write, owner.crypto.clone(), flow_id, None),
    )?;
    Ok(())
}

async fn handle_owner_tcp(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    crypto: SessionCrypto,
    targets: OwnerTargets<'_>,
    activity: Arc<Activity>,
) -> Result<()> {
    let OwnerTargets {
        ip: target_ip,
        ports: allowed_ports,
        domains: allowed_domains,
        reserved,
    } = targets;
    let _activity_guard = activity.tcp();
    let mut flow = [0_u8; 8];
    recv.read_exact(&mut flow).await?;
    let flow_id = u64::from_be_bytes(flow);
    let open_bytes = read_encrypted_record(&mut recv, &crypto, KIND_TCP_OPEN, flow_id).await?;
    let open = decode_tcp_open(&open_bytes)?;
    let port = match open {
        TcpOpen::Port { port, .. } => {
            if !allowed_ports
                .iter()
                .any(|spec| spec.protocol == PortProtocol::Tcp && spec.port == port)
            {
                write_encrypted_record(
                    &mut send,
                    &crypto,
                    KIND_TCP_OPEN_RESULT,
                    flow_id,
                    b"\x01unrequested target port",
                )
                .await?;
                return Err(Error::Protocol(format!(
                    "server requested unregistered TCP port {port}"
                )));
            }
            port
        }
        TcpOpen::Domain {
            kind,
            host,
            local_port,
            ..
        } => {
            if !allowed_domains
                .iter()
                .any(|spec| spec.kind == kind && spec.host == host && spec.local_port == local_port)
            {
                write_encrypted_record(
                    &mut send,
                    &crypto,
                    KIND_TCP_OPEN_RESULT,
                    flow_id,
                    b"\x01unrequested domain target",
                )
                .await?;
                return Err(Error::Protocol(format!(
                    "server requested unregistered domain {kind}:{host}:{local_port}"
                )));
            }
            local_port
        }
    };
    let target = SocketAddr::new(target_ip, port);
    // Mappings that reach a reserved socket are refused on load and on every
    // edit; this last check holds even if one slipped through (for example
    // a mapping saved before the dashboard moved to its port).
    if let Some((reserved_addr, what)) = reserved.blocking(target) {
        warn!(%target, reserved = %reserved_addr, "refusing to forward a tunnel connection to {what}");
        write_encrypted_record(
            &mut send,
            &crypto,
            KIND_TCP_OPEN_RESULT,
            flow_id,
            b"\x01target port is reserved on the owner",
        )
        .await?;
        return Err(Error::Protocol(format!(
            "refused to forward to {target}: it is {what}"
        )));
    }
    let stream = match timeout(TCP_CONNECT_TIMEOUT, TcpStream::connect(target)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => {
            warn!(%target, %error, "target TCP connect failed");
            let mut message = vec![1];
            message.extend_from_slice(bounded_message(error.to_string()).as_bytes());
            write_encrypted_record(&mut send, &crypto, KIND_TCP_OPEN_RESULT, flow_id, &message)
                .await?;
            return Err(Error::Io(error));
        }
        Err(_) => {
            warn!(%target, "target TCP connect timed out");
            write_encrypted_record(
                &mut send,
                &crypto,
                KIND_TCP_OPEN_RESULT,
                flow_id,
                b"\x01target connect timed out",
            )
            .await?;
            return Err(Error::Connection("target TCP connect timed out".into()));
        }
    };
    stream.set_nodelay(true)?;
    write_encrypted_record(&mut send, &crypto, KIND_TCP_OPEN_RESULT, flow_id, &[0]).await?;
    let (read, write) = stream.into_split();
    tokio::try_join!(
        pump_tcp_to_quic(read, send, crypto.clone(), flow_id, Some(activity.clone())),
        pump_quic_to_tcp(recv, write, crypto, flow_id, Some(activity)),
    )?;
    Ok(())
}

async fn pump_tcp_to_quic(
    mut read: OwnedReadHalf,
    mut send: quinn::SendStream,
    crypto: SessionCrypto,
    flow_id: u64,
    activity: Option<Arc<Activity>>,
) -> Result<()> {
    let mut buffer = vec![0_u8; TCP_CHUNK];
    loop {
        let count = read.read(&mut buffer).await?;
        if count != 0 {
            if let Some(activity) = &activity {
                activity.touch();
            }
        }
        write_encrypted_record(&mut send, &crypto, KIND_TCP_DATA, flow_id, &buffer[..count])
            .await?;
        if count == 0 {
            send.finish()
                .map_err(|error| Error::Connection(error.to_string()))?;
            return Ok(());
        }
    }
}

async fn pump_quic_to_tcp(
    mut recv: quinn::RecvStream,
    mut write: OwnedWriteHalf,
    crypto: SessionCrypto,
    flow_id: u64,
    activity: Option<Arc<Activity>>,
) -> Result<()> {
    loop {
        let plaintext = read_encrypted_record(&mut recv, &crypto, KIND_TCP_DATA, flow_id).await?;
        if plaintext.is_empty() {
            write.shutdown().await?;
            return Ok(());
        }
        if let Some(activity) = &activity {
            activity.touch();
        }
        write.write_all(&plaintext).await?;
    }
}

async fn run_udp_listener(slot: Arc<MappingSlot>, socket: Arc<UdpSocket>) {
    let mut buffer = vec![0_u8; 65_535];
    loop {
        let received = tokio::select! {
            _ = slot.route.cancel.cancelled() => return,
            received = socket.recv_from(&mut buffer) => received,
        };
        let (length, peer) = match received {
            Ok(value) => value,
            Err(error) => {
                warn!(port = slot.spec.port, %error, "public UDP receive failed");
                sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        if length > UDP_MAX_PAYLOAD {
            warn!(
                port = slot.spec.port,
                length, "dropping oversized UDP packet"
            );
            continue;
        }
        let payload = buffer[..length].to_vec();
        let (owner, payload) = match slot.route.owner() {
            Some(owner) => (owner, payload),
            None => match slot.buffer_for_owner(peer, payload) {
                StandbyDatagram::Forward(owner, payload) => (owner, payload),
                StandbyDatagram::Buffered(monitor) => {
                    if let Err(error) = monitor.trigger().await {
                        debug!(port = slot.spec.port, %error, "failed to trigger UDP wake attempt");
                    }
                    continue;
                }
                StandbyDatagram::Dropped => continue,
            },
        };
        forward_public_datagram(&slot, &owner, peer, &payload).await;
    }
}

async fn forward_public_datagram(
    slot: &MappingSlot,
    owner: &OwnerHandle,
    peer: SocketAddr,
    payload: &[u8],
) {
    let Some(association) = slot.association_for(peer) else {
        warn!(port = slot.spec.port, "UDP association limit reached");
        return;
    };
    let packet = slot.packet_id.fetch_add(1, Ordering::Relaxed);
    if let Err(error) = send_udp_fragments(
        &owner.connection,
        &owner.crypto,
        0,
        slot.spec.port,
        association,
        packet,
        payload,
    )
    .await
    {
        debug!(port = slot.spec.port, %error, "UDP forwarding failed");
    }
}

/// Drains datagrams buffered while the owner was away. Must be called after
/// the owner is visible through `route.owner()`; see `buffer_for_owner`.
fn flush_buffered_udp(slot: &Arc<MappingSlot>, owner: &OwnerHandle) {
    if slot.udp_socket.is_none() {
        return;
    }
    let buffered = {
        let mut state = lock(&slot.udp);
        state.buffered_bytes = 0;
        state.buffered.drain(..).collect::<Vec<_>>()
    };
    if buffered.is_empty() {
        return;
    }
    let slot = slot.clone();
    let owner = owner.clone();
    tokio::spawn(async move {
        let max_age = slot
            .route
            .monitor()
            .map_or(UDP_ASSOCIATION_TIMEOUT, |monitor| {
                monitor.policy.wake_timeout
            });
        for datagram in buffered {
            if datagram.received.elapsed() <= max_age {
                forward_public_datagram(&slot, &owner, datagram.peer, &datagram.payload).await;
            }
        }
    });
}

async fn run_server_datagram_receiver(
    owner: OwnerHandle,
    slots: Vec<Arc<MappingSlot>>,
) -> Result<()> {
    let by_port: HashMap<u16, Arc<MappingSlot>> = slots
        .into_iter()
        .filter(|slot| slot.spec.protocol == PortProtocol::Udp)
        .map(|slot| (slot.spec.port, slot))
        .collect();
    let mut reassembly = Reassembler::default();
    loop {
        let bytes = owner.connection.read_datagram().await?;
        let fragment = match decode_udp_fragment(&owner.crypto, &bytes, 1) {
            Ok(fragment) => fragment,
            Err(error) => {
                debug!(%error, "dropping invalid owner UDP fragment");
                continue;
            }
        };
        let Some(slot) = by_port.get(&fragment.port) else {
            continue;
        };
        let payload = match reassembly.push(fragment) {
            Ok(payload) => payload,
            Err(error) => {
                debug!(%error, "dropping invalid owner UDP assembly");
                continue;
            }
        };
        if let Some(payload) = payload {
            let Some(peer) = slot.peer_for(payload.association) else {
                continue;
            };
            if let Some(socket) = &slot.udp_socket {
                if let Err(error) = socket.send_to(&payload.bytes, peer).await {
                    debug!(port = slot.spec.port, %error, "public UDP reply failed");
                }
            }
        }
    }
}

#[derive(Debug)]
struct UdpFragment {
    port: u16,
    association: u32,
    packet: u64,
    index: u16,
    count: u16,
    total: u32,
    payload: Vec<u8>,
}

#[derive(Debug)]
struct ReassembledUdp {
    association: u32,
    bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ReassemblyKey {
    port: u16,
    association: u32,
    packet: u64,
}

struct Assembly {
    created: Instant,
    total: usize,
    fragments: Vec<Option<Vec<u8>>>,
    received: usize,
    reservation: usize,
}

#[derive(Default)]
struct Reassembler {
    assemblies: HashMap<ReassemblyKey, Assembly>,
    reserved_bytes: usize,
}

impl Reassembler {
    fn remove(&mut self, key: &ReassemblyKey) -> Option<Assembly> {
        let assembly = self.assemblies.remove(key)?;
        self.reserved_bytes = self.reserved_bytes.saturating_sub(assembly.reservation);
        Some(assembly)
    }

    fn push(&mut self, fragment: UdpFragment) -> Result<Option<ReassembledUdp>> {
        let now = Instant::now();
        let expired: Vec<_> = self
            .assemblies
            .iter()
            .filter_map(|(key, value)| {
                (now.duration_since(value.created) > UDP_REASSEMBLY_TIMEOUT).then_some(*key)
            })
            .collect();
        for key in expired {
            self.remove(&key);
        }
        if fragment.total as usize > UDP_MAX_PAYLOAD
            || fragment.count == 0
            || fragment.index >= fragment.count
            || fragment.count > 256
        {
            return Err(Error::Protocol("invalid UDP fragment bounds".into()));
        }
        let key = ReassemblyKey {
            port: fragment.port,
            association: fragment.association,
            packet: fragment.packet,
        };
        if !self.assemblies.contains_key(&key) {
            if self.assemblies.len() >= UDP_REASSEMBLY_ASSEMBLY_LIMIT {
                return Err(Error::Protocol(
                    "UDP reassembly assembly limit reached".into(),
                ));
            }
            let reservation = (fragment.total as usize)
                .checked_add(
                    (fragment.count as usize)
                        .checked_mul(std::mem::size_of::<Option<Vec<u8>>>())
                        .ok_or_else(|| Error::Protocol("UDP reservation overflow".into()))?,
                )
                .ok_or_else(|| Error::Protocol("UDP reservation overflow".into()))?;
            if self.reserved_bytes.saturating_add(reservation) > UDP_REASSEMBLY_LIMIT {
                return Err(Error::Protocol(
                    "UDP reassembly memory limit reached".into(),
                ));
            }
            self.reserved_bytes += reservation;
            self.assemblies.insert(
                key,
                Assembly {
                    created: now,
                    total: fragment.total as usize,
                    fragments: vec![None; fragment.count as usize],
                    received: 0,
                    reservation,
                },
            );
        }

        let validation_error = {
            let assembly = self.assemblies.get(&key).expect("assembly exists");
            if assembly.total != fragment.total as usize
                || assembly.fragments.len() != fragment.count as usize
            {
                Some("inconsistent UDP fragment metadata")
            } else if assembly.fragments[fragment.index as usize].is_none()
                && assembly
                    .received
                    .checked_add(fragment.payload.len())
                    .is_none_or(|received| received > assembly.total)
            {
                Some("UDP fragment payload exceeds declared total")
            } else {
                None
            }
        };
        if let Some(message) = validation_error {
            self.remove(&key);
            return Err(Error::Protocol(message.into()));
        }

        let assembly = self.assemblies.get_mut(&key).expect("assembly exists");
        let target = &mut assembly.fragments[fragment.index as usize];
        if target.is_none() {
            assembly.received += fragment.payload.len();
            *target = Some(fragment.payload);
        }
        if assembly.fragments.iter().any(Option::is_none) {
            return Ok(None);
        }
        let assembly = self.remove(&key).expect("complete assembly exists");
        let mut output = Vec::with_capacity(assembly.total);
        for fragment in assembly.fragments {
            output.extend(fragment.expect("complete fragment"));
        }
        if output.len() != assembly.total {
            return Err(Error::Protocol(
                "reassembled UDP length does not match header".into(),
            ));
        }
        Ok(Some(ReassembledUdp {
            association: key.association,
            bytes: output,
        }))
    }
}

async fn send_udp_fragments(
    connection: &Connection,
    crypto: &SessionCrypto,
    direction: u8,
    port: u16,
    association: u32,
    packet: u64,
    payload: &[u8],
) -> Result<()> {
    if payload.len() > UDP_MAX_PAYLOAD {
        return Err(Error::Protocol("UDP payload exceeds 65,507 bytes".into()));
    }
    let max_datagram = connection
        .max_datagram_size()
        .ok_or_else(|| Error::Connection("peer does not support QUIC datagrams".into()))?;
    let fragment_size = max_datagram
        .checked_sub(UDP_HEADER_LEN + UDP_CRYPTO_OVERHEAD)
        .filter(|value| *value > 0)
        .ok_or_else(|| Error::Connection("negotiated QUIC datagram size is too small".into()))?;
    let count = payload.len().max(1).div_ceil(fragment_size);
    let count: u16 = count
        .try_into()
        .map_err(|_| Error::Protocol("UDP packet needs too many fragments".into()))?;
    for index in 0..count {
        let start = index as usize * fragment_size;
        let end = (start + fragment_size).min(payload.len());
        let part = &payload[start..end];
        let mut header = Vec::with_capacity(UDP_HEADER_LEN);
        header.extend_from_slice(b"CU");
        header.push(crate::protocol::VERSION);
        header.push(direction);
        header.extend_from_slice(&port.to_be_bytes());
        header.extend_from_slice(&association.to_be_bytes());
        header.extend_from_slice(&packet.to_be_bytes());
        header.extend_from_slice(&index.to_be_bytes());
        header.extend_from_slice(&count.to_be_bytes());
        header.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        let sealed = crypto.seal_bound(KIND_UDP_FRAGMENT, &header, part)?;
        header.extend_from_slice(&sealed);
        connection
            .send_datagram(Bytes::from(header))
            .map_err(|error| Error::Connection(error.to_string()))?;
    }
    Ok(())
}

fn decode_udp_fragment(
    crypto: &SessionCrypto,
    bytes: &[u8],
    expected_direction: u8,
) -> Result<UdpFragment> {
    if bytes.len() < UDP_HEADER_LEN + UDP_CRYPTO_OVERHEAD || &bytes[..2] != b"CU" {
        return Err(Error::Protocol("invalid UDP datagram header".into()));
    }
    if bytes[2] != crate::protocol::VERSION || bytes[3] != expected_direction {
        return Err(Error::Protocol(
            "invalid UDP datagram version or direction".into(),
        ));
    }
    let port = u16::from_be_bytes(bytes[4..6].try_into().expect("fixed slice"));
    let association = u32::from_be_bytes(bytes[6..10].try_into().expect("fixed slice"));
    let packet = u64::from_be_bytes(bytes[10..18].try_into().expect("fixed slice"));
    let index = u16::from_be_bytes(bytes[18..20].try_into().expect("fixed slice"));
    let count = u16::from_be_bytes(bytes[20..22].try_into().expect("fixed slice"));
    let total = u32::from_be_bytes(bytes[22..26].try_into().expect("fixed slice"));
    let payload = crypto.open_bound(
        KIND_UDP_FRAGMENT,
        &bytes[..UDP_HEADER_LEN],
        &bytes[UDP_HEADER_LEN..],
    )?;
    Ok(UdpFragment {
        port,
        association,
        packet,
        index,
        count,
        total,
        payload,
    })
}

async fn run_owner_datagram_receiver(
    connection: Connection,
    crypto: SessionCrypto,
    target_ip: IpAddr,
    allowed: Vec<PortSpec>,
    cancel: CancellationToken,
    activity: Arc<Activity>,
) -> Result<()> {
    let associations: UdpAssociationMap = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let packet_id = Arc::new(AtomicU64::new(1));
    let context = LocalUdpContext {
        connection: connection.clone(),
        crypto: crypto.clone(),
        packet_id,
        activity: activity.clone(),
    };
    let mut reassembly = Reassembler::default();
    loop {
        let bytes = tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            bytes = connection.read_datagram() => bytes?,
        };
        let fragment = match decode_udp_fragment(&crypto, &bytes, 0) {
            Ok(fragment) => fragment,
            Err(error) => {
                debug!(%error, "dropping invalid server UDP fragment");
                continue;
            }
        };
        if !allowed
            .iter()
            .any(|spec| spec.protocol == PortProtocol::Udp && spec.port == fragment.port)
        {
            continue;
        }
        let port = fragment.port;
        let payload = match reassembly.push(fragment) {
            Ok(payload) => payload,
            Err(error) => {
                debug!(port, %error, "dropping invalid server UDP assembly");
                continue;
            }
        };
        if let Some(payload) = payload {
            activity.touch();
            let key = (port, payload.association);
            let mut map = associations.lock().await;
            map.retain(|_, sender| !sender.is_closed());
            if !map.contains_key(&key) {
                if map.len() >= 4096 {
                    continue;
                }
                map.insert(
                    key,
                    spawn_local_udp_association(
                        SocketAddr::new(target_ip, port),
                        port,
                        payload.association,
                        context.clone(),
                    ),
                );
            }
            let result = map
                .get(&key)
                .expect("association sender was just inserted")
                .try_send(payload.bytes);
            match result {
                Ok(()) => {}
                Err(TrySendError::Full(_)) => {
                    debug!(port, "local UDP association queue is full");
                }
                Err(TrySendError::Closed(bytes)) => {
                    let replacement = spawn_local_udp_association(
                        SocketAddr::new(target_ip, port),
                        port,
                        payload.association,
                        context.clone(),
                    );
                    let _ = replacement.try_send(bytes);
                    map.insert(key, replacement);
                }
            }
        }
    }
}

fn spawn_local_udp_association(
    target: SocketAddr,
    port: u16,
    association: u32,
    context: LocalUdpContext,
) -> mpsc::Sender<Vec<u8>> {
    let (sender, receiver) = mpsc::channel(64);
    tokio::spawn(run_local_udp_association(
        target,
        port,
        association,
        receiver,
        context,
    ));
    sender
}

async fn run_local_udp_association(
    target: SocketAddr,
    port: u16,
    association: u32,
    mut receiver: mpsc::Receiver<Vec<u8>>,
    context: LocalUdpContext,
) -> Result<()> {
    let bind = if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect(target).await?;
    let mut reply = vec![0_u8; 65_535];
    loop {
        let event = timeout(Duration::from_secs(60), async {
            tokio::select! {
                payload = receiver.recv() => Ok::<_, io::Error>((payload, None)),
                result = socket.recv(&mut reply) => result.map(|length| (None, Some(length))),
            }
        })
        .await;
        match event {
            Err(_) => return Ok(()),
            Ok(Ok((Some(payload), None))) => {
                context.activity.touch();
                socket.send(&payload).await.map(|_| ())?
            }
            Ok(Ok((None, Some(length)))) => {
                context.activity.touch();
                let packet = context.packet_id.fetch_add(1, Ordering::Relaxed);
                send_udp_fragments(
                    &context.connection,
                    &context.crypto,
                    1,
                    port,
                    association,
                    packet,
                    &reply[..length],
                )
                .await?;
            }
            Ok(Ok(_)) => return Ok(()),
            Ok(Err(error)) => return Err(Error::Io(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        auto_https::AutoHttpsConfig,
        crypto::{Side, client_proof},
        protocol::{
            HandshakeResponse, HostState, HostStatus, InitFrame, InitUnsigned,
            decode_handshake_response, encode_init, encode_init_unsigned, read_plain_frame,
            write_plain_frame,
        },
    };

    const TEST_TOKEN: &str = "0123456789abcdef0123456789abcdef";

    fn token() -> SecretString {
        SecretString::from(TEST_TOKEN.to_owned())
    }

    fn test_state() -> Arc<ServerState> {
        ServerState::new(
            IpAddr::from([127, 0, 0, 1]),
            token(),
            ServerInfo {
                http_enabled: true,
                tls_enabled: true,
                ..ServerInfo::default()
            },
            ServerLimits::default(),
        )
    }

    fn tcp(port: u16) -> PortSpec {
        PortSpec {
            protocol: PortProtocol::Tcp,
            port,
        }
    }

    fn udp(port: u16) -> PortSpec {
        PortSpec {
            protocol: PortProtocol::Udp,
            port,
        }
    }

    fn http(host: &str) -> DomainSpec {
        DomainSpec {
            kind: DomainRouteKind::Http,
            host: host.into(),
            local_port: 30000,
        }
    }

    fn free_tcp_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn free_udp_port() -> u16 {
        std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn bindable(spec: PortSpec) -> bool {
        let address = SocketAddr::from(([127, 0, 0, 1], spec.port));
        match spec.protocol {
            PortProtocol::Tcp => std::net::TcpListener::bind(address).is_ok(),
            PortProtocol::Udp => std::net::UdpSocket::bind(address).is_ok(),
        }
    }

    /// Polls until an independent socket can bind `spec`, or two seconds pass.
    async fn eventually_bindable(spec: PortSpec) -> bool {
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if bindable(spec) {
                return true;
            }
            sleep(Duration::from_millis(20)).await;
        }
        false
    }

    /// A real loopback QUIC connection, used to build owner and monitor handles.
    struct TestPeer {
        _server: Endpoint,
        _client: Endpoint,
        connection: Connection,
        control: Arc<ControlWriter>,
        crypto: SessionCrypto,
    }

    async fn test_peer() -> TestPeer {
        let server = transport::server_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = server.local_addr().unwrap();
        let accepting = server.clone();
        let accepted =
            tokio::spawn(async move { accepting.accept().await.unwrap().await.unwrap() });
        let client = transport::client_endpoint(address.ip()).unwrap();
        let connection = client
            .connect(address, "careless-tunnel")
            .unwrap()
            .await
            .unwrap();
        let server_connection = accepted.await.unwrap();
        let (send, _recv) = connection.open_bi().await.unwrap();
        let crypto = SessionCrypto::derive(
            &token(),
            &[1; 32],
            &[2; 12],
            &[3; 12],
            &[4; 32],
            Side::Server,
        )
        .unwrap();
        TestPeer {
            _server: server,
            _client: client,
            connection: server_connection,
            control: Arc::new(ControlWriter::new(send, crypto.clone())),
            crypto,
        }
    }

    fn owner_handle(peer: &TestPeer, id: SessionId) -> OwnerHandle {
        OwnerHandle {
            id,
            connection: peer.connection.clone(),
            crypto: peer.crypto.clone(),
            control: peer.control.clone(),
            pending_poweroff: Arc::new(AtomicBool::new(false)),
            next_flow_id: Arc::new(AtomicU64::new(1)),
        }
    }

    fn monitor_handle(peer: &TestPeer, id: SessionId) -> MonitorHandle {
        MonitorHandle {
            id,
            control: peer.control.clone(),
            policy: MonitorPolicy {
                wake_timeout: Duration::from_secs(5),
                trigger: TriggerMode::Connect,
            },
            wake: Arc::new(Mutex::new(WakeState::default())),
        }
    }

    fn registry_len(state: &ServerState) -> (usize, usize) {
        let registry = lock(&state.registry);
        (registry.ports.len(), registry.domains.len())
    }

    #[test]
    fn role_state_transitions_verify_the_session() {
        let mut state = RoleState::<&str>::Vacant;
        assert!(state.reserve(1));
        assert!(!state.reserve(2), "a reserved role cannot be re-reserved");
        assert!(
            !state.activate(2, "intruder"),
            "only the reserving session may activate"
        );
        assert!(
            !state.vacate(2),
            "another session cannot vacate the reservation"
        );
        assert!(state.is_reserved_by(1));
        assert!(state.activate(1, "owner"));
        assert!(
            !state.activate(1, "again"),
            "an active role cannot be re-activated"
        );
        assert!(!state.reserve(2));
        assert!(!state.vacate(2));
        assert_eq!(state.active(), Some(&"owner"));
        assert!(state.vacate(1));
        assert!(state.is_vacant());
        assert!(!state.vacate(1), "vacating twice is a no-op");
    }

    #[tokio::test]
    async fn competing_and_stale_sessions_cannot_overwrite_each_other() {
        let state = test_state();
        let port = tcp(free_tcp_port());
        let alpha = http("alpha.example.com");
        let peer = test_peer().await;

        let first = state
            .claim(SessionRole::Owner, &[port], std::slice::from_ref(&alpha))
            .unwrap();
        for (ports, domains) in [(vec![port], vec![]), (vec![], vec![alpha.clone()])] {
            let error = match state.claim(SessionRole::Owner, &ports, &domains) {
                Ok(_) => panic!("a second owner reserved a held route"),
                Err(error) => error,
            };
            assert_eq!(error.status, StatusCode::AddrInUse);
        }
        // The other role is independent.
        let monitor = state
            .claim(SessionRole::Monitor, &[port], std::slice::from_ref(&alpha))
            .unwrap();
        state
            .attach_monitor(&monitor, &monitor_handle(&peer, monitor.id))
            .unwrap();
        assert!(
            state
                .claim(SessionRole::Monitor, &[port], &[])
                .is_err_and(|error| error.status == StatusCode::MonitorConflict)
        );

        let first_id = first.id;
        drop(first);
        let second = state
            .claim(SessionRole::Owner, &[port], std::slice::from_ref(&alpha))
            .unwrap();

        // A stale claim for the released session can neither attach over the
        // new reservation nor release it.
        let stale = Claim {
            state: state.clone(),
            id: first_id,
            role: SessionRole::Owner,
            ports: second.ports.clone(),
            domains: second.domains.clone(),
        };
        assert!(
            state
                .attach_owner(&stale, &owner_handle(&peer, first_id))
                .is_err()
        );
        drop(stale);
        assert!(
            state
                .claim(SessionRole::Owner, &[port], &[])
                .is_err_and(|error| error.status == StatusCode::AddrInUse),
            "a stale release vacated another session's reservation"
        );

        state
            .attach_owner(&second, &owner_handle(&peer, second.id))
            .unwrap();
        assert_eq!(second.ports[0].route.owner().unwrap().id, second.id);
        assert_eq!(
            second.domains[0].0.route.owner().unwrap().handle.id,
            second.id
        );
        // Attaching twice is refused: the role is already active.
        assert!(
            state
                .attach_owner(&second, &owner_handle(&peer, second.id))
                .is_err()
        );
        drop(second);
        drop(monitor);
        assert_eq!(registry_len(&state), (0, 0));
        assert!(eventually_bindable(port).await);
    }

    #[tokio::test]
    async fn rollback_sweeps_preexisting_idle_slots_and_frees_ports() {
        let state = test_state();
        let ports = [tcp(free_tcp_port()), udp(free_udp_port())];
        let alpha = http("alpha.example.com");

        // A monitor creates the routes, then an owner reserves them.
        let monitor = state
            .claim(SessionRole::Monitor, &ports, std::slice::from_ref(&alpha))
            .unwrap();
        let owner = state
            .claim(SessionRole::Owner, &ports, std::slice::from_ref(&alpha))
            .unwrap();
        assert!(ports.iter().all(|spec| !bindable(*spec)));

        // The monitor leaves while the owner's handshake is still pending: the
        // routes stay published for the owner.
        drop(monitor);
        assert_eq!(registry_len(&state), (2, 1));
        assert!(ports.iter().all(|spec| !bindable(*spec)));

        // The owner's handshake fails. Its rollback must retire the slots it
        // did not create, because they are now completely idle.
        drop(owner);
        assert_eq!(registry_len(&state), (0, 0));
        for spec in ports {
            assert!(eventually_bindable(spec).await, "{spec} was not released");
        }
    }

    #[tokio::test]
    async fn failed_bind_publishes_nothing() {
        let state = test_state();
        let free = tcp(free_tcp_port());
        let occupied = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let busy = udp(occupied.local_addr().unwrap().port());

        let error = match state.claim(
            SessionRole::Owner,
            &[free, busy],
            &[http("alpha.example.com")],
        ) {
            Ok(_) => panic!("claim succeeded on an occupied port"),
            Err(error) => error,
        };
        assert_eq!(error.spec, Some(busy));
        assert_eq!(registry_len(&state), (0, 0));
        assert!(bindable(free), "the socket bound before the failure leaked");
    }

    #[tokio::test]
    async fn duplicate_routes_in_one_request_are_rejected() {
        let state = test_state();
        let port = tcp(free_tcp_port());
        assert!(
            state
                .claim(SessionRole::Owner, &[port, port], &[])
                .is_err_and(|error| error.status == StatusCode::InvalidRequest)
        );
        let alpha = http("alpha.example.com");
        assert!(
            state
                .claim(SessionRole::Owner, &[], &[alpha.clone(), alpha])
                .is_err_and(|error| error.status == StatusCode::InvalidRequest)
        );
        assert_eq!(registry_len(&state), (0, 0));
    }

    #[tokio::test]
    async fn claimed_http_hostnames_under_an_approved_domain_are_reported() {
        let directory = std::env::temp_dir().join(format!(
            "careless-tunnel-server-state-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let config = AutoHttpsConfig {
            domains: vec!["friend.example".into()],
            addresses: Vec::new(),
            requests_path: directory.join("requests.json"),
            status_path: directory.join("status.json"),
        };
        let info = ServerInfo {
            http_enabled: true,
            tls_enabled: true,
            auto_https_domains: config.domains.clone(),
            ..ServerInfo::default()
        };
        let state = ServerState::with_auto_https(
            IpAddr::from([127, 0, 0, 1]),
            token(),
            info.clone(),
            ServerLimits::default(),
            Some(HostRegistry::load(config)),
        );
        assert_eq!(state.current_info(), info);

        // Only the `http:` route under the approved domain gets a certificate;
        // the others are claimed all the same. A `domain:` mapping (the last
        // two routes) brings its own certificate through TLS passthrough.
        let routes = [
            http("dnd.friend.example"),
            DomainSpec {
                kind: DomainRouteKind::Tls,
                host: "passthrough.friend.example".into(),
                local_port: 30001,
            },
            http("other.example.net"),
            http("both.friend.example"),
            DomainSpec {
                kind: DomainRouteKind::Tls,
                host: "both.friend.example".into(),
                local_port: 30000,
            },
        ];
        let claim = state.claim(SessionRole::Monitor, &[], &routes).unwrap();
        state.note_claimed(&routes);
        let current = state.current_info();
        assert_eq!(
            current.auto_https_hosts,
            vec![HostStatus {
                host: "dnd.friend.example".into(),
                state: HostState::Pending,
                detail: String::new(),
            }]
        );
        assert_eq!(
            ServerInfo {
                auto_https_hosts: Vec::new(),
                ..current.clone()
            },
            info
        );
        current.validated().expect("a client must accept the block");

        let mut held = state.held_http_hosts();
        held.sort();
        assert_eq!(held, ["dnd.friend.example", "other.example.net"]);
        drop(claim);
        assert!(state.held_http_hosts().is_empty());
        // The hostname keeps its site after the session is gone.
        assert_eq!(state.current_info().auto_https_hosts.len(), 1);

        // A server without automatic HTTPS reports nothing.
        let plain = test_state();
        plain.note_claimed(&routes);
        assert!(plain.current_info().auto_https_hosts.is_empty());

        // A session that stays connected is not noted again by a handshake;
        // the refresh notes whatever is held, here a name that never was.
        let hosts = state.auto_https.clone().unwrap();
        let held = [http("maps.friend.example")];
        let _claim = state.claim(SessionRole::Owner, &[], &held).unwrap();
        let cancel = CancellationToken::new();
        let refresh = tokio::spawn(refresh_held_hosts(
            state.clone(),
            hosts,
            Duration::from_millis(10),
            cancel.clone(),
        ));
        let deadline = Instant::now() + Duration::from_secs(5);
        while state.current_info().auto_https_hosts.len() < 2 {
            assert!(Instant::now() < deadline, "the held hostname was not noted");
            sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            state.current_info().auto_https_hosts[1].host,
            "maps.friend.example"
        );
        cancel.cancel();
        refresh.await.unwrap();
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[tokio::test]
    async fn owner_wait_observes_an_arrival_between_check_and_wait() {
        let signal = watch::Sender::new(0_u64);
        let started = Instant::now();
        let mut checks = 0;
        let owner = wait_for_signal(&signal, Instant::now() + Duration::from_secs(5), || {
            checks += 1;
            if checks == 1 {
                // The owner attaches right after this check saw no owner.
                signal.send_modify(|generation| *generation += 1);
                None
            } else {
                Some("owner")
            }
        })
        .await
        .unwrap();
        assert_eq!(owner, "owner");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "the wakeup was lost and the wait ran into its deadline"
        );

        let silent = watch::Sender::new(0_u64);
        let missing = wait_for_signal(&silent, Instant::now() + Duration::from_millis(50), || {
            None::<()>
        })
        .await;
        assert!(missing.is_err());
    }

    fn limited_server_config() -> ServerConfig {
        ServerConfig {
            domains: Vec::new(),
            proxies: Vec::new(),
            token: token(),
            bind: "127.0.0.1:0".parse().unwrap(),
            http_bind: None,
            tls_bind: None,
            admin: Default::default(),
            auto_https: None,
        }
    }

    #[tokio::test]
    async fn handshake_admission_is_bounded_and_the_deadline_frees_the_slot() {
        let server = start_server_with_limits(
            limited_server_config(),
            ServerLimits {
                max_handshakes: 1,
                handshake_deadline: Duration::from_millis(400),
            },
        )
        .await
        .unwrap();
        let address = server.quic_addr();

        // An unauthenticated peer completes QUIC and then says nothing,
        // holding the only handshake permit.
        let idle_client = transport::client_endpoint(address.ip()).unwrap();
        let idle = idle_client
            .connect(address, "careless-tunnel")
            .unwrap()
            .await
            .unwrap();

        // The next attempt is refused immediately instead of being queued.
        let started = Instant::now();
        let refused = connect_client(
            &address.to_string(),
            SessionRole::Owner,
            vec![tcp(free_tcp_port())],
            vec![],
            None,
            &token(),
        )
        .await;
        assert!(
            refused.is_err(),
            "a handshake beyond the limit was admitted"
        );
        assert!(started.elapsed() < Duration::from_millis(400));

        // The overall deadline closes the silent connection and frees the permit.
        timeout(Duration::from_secs(3), idle.closed())
            .await
            .expect("the server did not enforce the handshake deadline");
        let port = tcp(free_tcp_port());
        let session = connect_client(
            &address.to_string(),
            SessionRole::Owner,
            vec![port],
            vec![],
            None,
            &token(),
        )
        .await
        .unwrap();
        session.connection.close(0_u32.into(), b"done");
        server.shutdown().await;
    }

    #[tokio::test]
    async fn handshake_deadline_covers_ready_and_rolls_back_reservations() {
        let server = start_server_with_limits(
            limited_server_config(),
            ServerLimits {
                max_handshakes: 4,
                handshake_deadline: Duration::from_millis(500),
            },
        )
        .await
        .unwrap();
        let address = server.quic_addr();
        let port = tcp(free_tcp_port());

        // Authenticate and receive the signed Ack, then never send Ready.
        let endpoint = transport::client_endpoint(address.ip()).unwrap();
        let connection = endpoint
            .connect(address, "careless-tunnel")
            .unwrap()
            .await
            .unwrap();
        let exporter = transport::exporter(&connection).unwrap();
        let (mut send, mut recv) = connection.open_bi().await.unwrap();
        let unsigned = InitUnsigned {
            version: crate::protocol::INIT_VERSION_LEGACY,
            role: SessionRole::Owner,
            client_nonce: [7; 12],
            ports: vec![port],
            domains: vec![],
            monitor: None,
        };
        let init = InitFrame {
            version: unsigned.version,
            role: unsigned.role,
            client_nonce: unsigned.client_nonce,
            ports: unsigned.ports.clone(),
            domains: vec![],
            monitor: None,
            mac: client_proof(
                &token(),
                &exporter,
                &encode_init_unsigned(&unsigned).unwrap(),
            ),
        };
        let encoded = encode_init(&init).unwrap();
        write_plain_frame(&mut send, &encoded).await.unwrap();
        let response = read_plain_frame(&mut recv).await.unwrap();
        assert!(matches!(
            decode_handshake_response(&response, init.version).unwrap(),
            HandshakeResponse::Ack(_)
        ));

        // The route is reserved and bound while the handshake is pending...
        assert!(!bindable(port));
        // ...and released as soon as the deadline expires without Ready.
        timeout(Duration::from_secs(3), connection.closed())
            .await
            .expect("the server did not enforce the Ready deadline");
        assert!(eventually_bindable(port).await);

        // A competing owner can now claim the same route.
        let session = connect_client(
            &address.to_string(),
            SessionRole::Owner,
            vec![port],
            vec![],
            None,
            &token(),
        )
        .await
        .unwrap();
        session.connection.close(0_u32.into(), b"done");
        server.shutdown().await;
    }

    fn fragment(index: u16, payload: &[u8]) -> UdpFragment {
        UdpFragment {
            port: 2045,
            association: 7,
            packet: 11,
            index,
            count: 2,
            total: 5,
            payload: payload.to_vec(),
        }
    }

    #[test]
    fn reassembles_udp_out_of_order() {
        let mut reassembler = Reassembler::default();
        assert!(reassembler.push(fragment(1, b"de")).unwrap().is_none());
        let packet = reassembler.push(fragment(0, b"abc")).unwrap().unwrap();
        assert_eq!(packet.association, 7);
        assert_eq!(packet.bytes, b"abcde");
        assert_eq!(reassembler.reserved_bytes, 0);
    }

    #[test]
    fn rejects_inconsistent_udp_fragments() {
        let mut reassembler = Reassembler::default();
        reassembler.push(fragment(0, b"abc")).unwrap();
        let mut inconsistent = fragment(1, b"de");
        inconsistent.total = 6;
        assert!(reassembler.push(inconsistent).is_err());
        assert!(reassembler.assemblies.is_empty());
        assert_eq!(reassembler.reserved_bytes, 0);
    }

    #[test]
    fn rejects_payload_beyond_declared_total_and_releases_reservation() {
        let mut reassembler = Reassembler::default();
        let mut first = fragment(0, b"abc");
        first.total = 3;
        reassembler.push(first).unwrap();

        let mut overflow = fragment(1, b"d");
        overflow.total = 3;
        assert!(reassembler.push(overflow).is_err());
        assert!(reassembler.assemblies.is_empty());
        assert_eq!(reassembler.reserved_bytes, 0);
    }

    #[test]
    fn enforces_reassembly_memory_reservations() {
        let mut reassembler = Reassembler::default();
        let reservation = UDP_MAX_PAYLOAD + 2 * std::mem::size_of::<Option<Vec<u8>>>();
        let allowed = UDP_REASSEMBLY_LIMIT / reservation;

        for packet in 0..allowed as u64 {
            reassembler
                .push(UdpFragment {
                    port: 2045,
                    association: 7,
                    packet,
                    index: 0,
                    count: 2,
                    total: UDP_MAX_PAYLOAD as u32,
                    payload: vec![0],
                })
                .unwrap();
        }
        assert!(
            reassembler
                .push(UdpFragment {
                    port: 2045,
                    association: 7,
                    packet: allowed as u64,
                    index: 0,
                    count: 2,
                    total: UDP_MAX_PAYLOAD as u32,
                    payload: vec![0],
                })
                .is_err()
        );
        assert!(reassembler.reserved_bytes <= UDP_REASSEMBLY_LIMIT);
    }

    #[test]
    fn enforces_reassembly_assembly_count() {
        let mut reassembler = Reassembler::default();
        for packet in 0..UDP_REASSEMBLY_ASSEMBLY_LIMIT as u64 {
            reassembler
                .push(UdpFragment {
                    port: 2045,
                    association: 7,
                    packet,
                    index: 0,
                    count: 2,
                    total: 2,
                    payload: vec![0],
                })
                .unwrap();
        }
        assert!(
            reassembler
                .push(UdpFragment {
                    port: 2045,
                    association: 7,
                    packet: UDP_REASSEMBLY_ASSEMBLY_LIMIT as u64,
                    index: 0,
                    count: 2,
                    total: 2,
                    payload: vec![0],
                })
                .is_err()
        );
        assert_eq!(reassembler.assemblies.len(), UDP_REASSEMBLY_ASSEMBLY_LIMIT);
    }

    #[test]
    fn expired_reassembly_releases_its_reservation() {
        let mut reassembler = Reassembler::default();
        reassembler.push(fragment(0, b"abc")).unwrap();
        for assembly in reassembler.assemblies.values_mut() {
            assembly.created = Instant::now() - UDP_REASSEMBLY_TIMEOUT - Duration::from_millis(1);
        }

        reassembler
            .push(UdpFragment {
                port: 2045,
                association: 8,
                packet: 12,
                index: 0,
                count: 1,
                total: 1,
                payload: vec![0],
            })
            .unwrap();
        assert!(reassembler.assemblies.is_empty());
        assert_eq!(reassembler.reserved_bytes, 0);
    }

    /// Sends one TCP open request from a stand-in server to
    /// `handle_owner_tcp` over a real loopback QUIC connection and returns the
    /// owner's open result and how the owner flow ended.
    async fn owner_open_result(
        target_port: u16,
        reserved: ReservedSockets,
        open: TcpOpen,
    ) -> (Vec<u8>, Result<()>) {
        let server = transport::server_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = server.local_addr().unwrap();
        let accepting = server.clone();
        let accepted =
            tokio::spawn(async move { accepting.accept().await.unwrap().await.unwrap() });
        let client = transport::client_endpoint(address.ip()).unwrap();
        let owner_connection = client
            .connect(address, "careless-tunnel")
            .unwrap()
            .await
            .unwrap();
        let server_connection = accepted.await.unwrap();
        let derive = |side| {
            SessionCrypto::derive(&token(), &[1; 32], &[2; 12], &[3; 12], &[4; 32], side).unwrap()
        };
        let server_crypto = derive(Side::Server);
        let owner_crypto = derive(Side::Client);

        let ports = [tcp(target_port)];
        let domains = [DomainSpec {
            kind: DomainRouteKind::Http,
            host: "app.example.com".into(),
            local_port: target_port,
        }];
        // Keep a handle so the owner's connection outlives its flow task;
        // dropping the last one would discard the unsent open result.
        let owner_side = owner_connection.clone();
        let owner = tokio::spawn(async move {
            let (send, recv) = owner_side.accept_bi().await.unwrap();
            handle_owner_tcp(
                send,
                recv,
                owner_crypto,
                OwnerTargets {
                    ip: IpAddr::from([127, 0, 0, 1]),
                    ports: &ports,
                    domains: &domains,
                    reserved: &reserved,
                },
                Activity::new(),
            )
            .await
        });

        let flow_id = 7_u64;
        let (mut send, mut recv) = server_connection.open_bi().await.unwrap();
        send.write_all(&flow_id.to_be_bytes()).await.unwrap();
        let open = encode_tcp_open(&open).unwrap();
        write_encrypted_record(&mut send, &server_crypto, KIND_TCP_OPEN, flow_id, &open)
            .await
            .unwrap();
        let result = timeout(
            Duration::from_secs(5),
            read_encrypted_record(&mut recv, &server_crypto, KIND_TCP_OPEN_RESULT, flow_id),
        )
        .await
        .expect("the owner must answer the open request")
        .unwrap();
        let outcome = if result.first() == Some(&0) {
            // An accepted flow keeps pumping until both sides close.
            owner.abort();
            Ok(())
        } else {
            timeout(Duration::from_secs(5), owner)
                .await
                .expect("a refused owner flow must end")
                .unwrap()
        };
        drop((send, recv, owner_connection, client, server));
        (result, outcome)
    }

    /// Even if a mapping to a reserved port reached the owner (for example
    /// one saved before the dashboard moved there), the owner refuses to
    /// connect forwarded traffic to its own dashboard or inhibitor API.
    #[tokio::test]
    async fn owner_refuses_tcp_flows_to_reserved_sockets() {
        let dashboard = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dashboard_addr = dashboard.local_addr().unwrap();
        let port = dashboard_addr.port();
        let reserved =
            ReservedSockets::default().with(dashboard_addr, crate::client_ui::RESERVED_DASHBOARD);
        let peer: SocketAddr = "203.0.113.7:50000".parse().unwrap();

        for open in [
            TcpOpen::Port { port, peer },
            TcpOpen::Domain {
                kind: DomainRouteKind::Http,
                host: "app.example.com".into(),
                local_port: port,
                peer,
            },
        ] {
            let (result, outcome) = owner_open_result(port, reserved.clone(), open).await;
            assert_eq!(result.first(), Some(&1), "the open must be refused");
            assert!(
                String::from_utf8_lossy(&result[1..]).contains("reserved"),
                "{result:?}"
            );
            assert!(outcome.is_err());
            assert!(
                timeout(Duration::from_millis(100), dashboard.accept())
                    .await
                    .is_err(),
                "the reserved socket must never see a connection"
            );
        }

        // The same flow to an unreserved port is connected normally.
        let (result, outcome) = owner_open_result(
            port,
            ReservedSockets::default(),
            TcpOpen::Port { port, peer },
        )
        .await;
        assert_eq!(result, [0]);
        assert!(outcome.is_ok());
        timeout(Duration::from_secs(1), dashboard.accept())
            .await
            .expect("an unreserved target is connected")
            .unwrap();
    }
}
