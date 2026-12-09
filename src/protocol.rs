use std::{
    fmt, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{
    domain::{DomainRouteKind, DomainSpec, MAX_DOMAIN_LEN, MAX_DOMAINS, normalize_host},
    error::{Error, Result},
};

pub const MAGIC: &[u8; 4] = b"CTUN";
/// Record version: bound into every sealed record's associated data and into
/// UDP datagram headers. Unchanged by Init version 3.
pub const VERSION: u8 = 2;
/// Oldest Init version a server still accepts. Its acknowledgement carries no
/// [`ServerInfo`].
pub const INIT_VERSION_LEGACY: u8 = 2;
/// Init version sent by this build. The server answers it with an
/// acknowledgement that ends in a [`ServerInfo`] block, and accepts an owner
/// Init without mappings as a request for that information alone.
pub const INIT_VERSION: u8 = 3;
/// Most reverse-proxied ports a server may advertise in its [`ServerInfo`].
pub const MAX_SERVER_PROXIES: usize = 16;
pub const MAX_CONTROL_FRAME: usize = 64 * 1024;
pub const MAX_ERROR_MESSAGE: usize = 256;
/// Largest plaintext carried by one `KIND_TCP_DATA` record.
pub const MAX_TCP_DATA_RECORD: usize = 16 * 1024;
/// Largest plaintext carried by a `KIND_TCP_OPEN` or `KIND_TCP_OPEN_RESULT`
/// record: a route type, ports, a 253 byte host and a peer address, or a status
/// byte and a reason of at most [`MAX_ERROR_MESSAGE`] bytes.
pub const MAX_TCP_OPEN_RECORD: usize = 1024;

pub const KIND_CONTROL: u8 = 1;
pub const KIND_TCP_OPEN: u8 = 2;
pub const KIND_TCP_OPEN_RESULT: u8 = 3;
pub const KIND_TCP_DATA: u8 = 4;
pub const KIND_UDP_FRAGMENT: u8 = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum PortProtocol {
    Tcp = 1,
    Udp = 2,
}

impl PortProtocol {
    pub fn from_byte(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::Tcp),
            2 => Ok(Self::Udp),
            _ => Err(Error::Protocol(format!("unknown port protocol {value}"))),
        }
    }
}

impl fmt::Display for PortProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp => f.write_str("tcp"),
            Self::Udp => f.write_str("udp"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PortSpec {
    pub protocol: PortProtocol,
    pub port: u16,
}

impl fmt::Display for PortSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.protocol, self.port)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SessionRole {
    Owner = 1,
    Monitor = 2,
}

impl SessionRole {
    fn from_byte(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::Owner),
            2 => Ok(Self::Monitor),
            _ => Err(Error::Protocol(format!("unknown session role {value}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TriggerMode {
    Data = 1,
    Connect = 2,
}

impl TriggerMode {
    fn from_byte(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::Data),
            2 => Ok(Self::Connect),
            _ => Err(Error::Protocol(format!("unknown trigger mode {value}"))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorPolicy {
    pub wake_timeout: Duration,
    pub trigger: TriggerMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitFrame {
    pub version: u8,
    pub role: SessionRole,
    pub client_nonce: [u8; 12],
    pub ports: Vec<PortSpec>,
    pub domains: Vec<DomainSpec>,
    pub monitor: Option<MonitorPolicy>,
    pub mac: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitUnsigned {
    pub version: u8,
    pub role: SessionRole,
    pub client_nonce: [u8; 12],
    pub ports: Vec<PortSpec>,
    pub domains: Vec<DomainSpec>,
    pub monitor: Option<MonitorPolicy>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeAck {
    pub server_nonce: [u8; 12],
    pub mappings: Vec<MappingAck>,
    pub domain_mappings: Vec<DomainMappingAck>,
    /// Present exactly when the Init used [`INIT_VERSION`] or newer.
    pub server_info: Option<ServerInfo>,
    pub mac: [u8; 32],
}

/// A TCP port that an HTTPS reverse proxy in front of the server publishes as
/// `https://<host>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxiedPort {
    pub host: String,
    pub port: u16,
}

/// What the server tells an authenticated client about itself so a dashboard
/// can explain what will work before a mapping is requested. Advisory only:
/// the server does not enforce `domains`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerInfo {
    /// `http:` routes are available (`--http-bind`).
    pub http_enabled: bool,
    /// `tls:` routes are available (`--tls-bind`).
    pub tls_enabled: bool,
    /// Hostnames the admin says point at this server (`serve --domain`).
    pub domains: Vec<String>,
    /// Ports published through an HTTPS reverse proxy (`serve --https-proxy`).
    pub proxies: Vec<ProxiedPort>,
}

impl ServerInfo {
    /// Checks that a client will accept this block: within the limits, with
    /// normalized hostnames and no duplicate domain or proxied port.
    pub fn validated(self) -> Result<Self> {
        let mut encoded = Vec::new();
        put_server_info(&mut encoded, &self)?;
        let mut cursor = Cursor::new(&encoded);
        cursor.server_info()?;
        cursor.finish()?;
        Ok(self)
    }

    /// The proxy hostname that publishes TCP `port`, if any.
    pub fn proxy_host(&self, port: u16) -> Option<&str> {
        self.proxies
            .iter()
            .find(|proxy| proxy.port == port)
            .map(|proxy| proxy.host.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MappingAck {
    pub id: u16,
    pub spec: PortSpec,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainMappingAck {
    pub id: u16,
    pub spec: DomainSpec,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StatusCode {
    Success = 0x00,
    AddrInUse = 0x01,
    PermissionDenied = 0x02,
    BindFailed = 0x03,
    Authentication = 0x10,
    VersionMismatch = 0x11,
    InvalidRequest = 0x12,
    MonitorConflict = 0x13,
    StandbyUnavailable = 0x14,
}

impl StatusCode {
    fn from_byte(value: u8) -> Result<Self> {
        match value {
            0x00 => Ok(Self::Success),
            0x01 => Ok(Self::AddrInUse),
            0x02 => Ok(Self::PermissionDenied),
            0x03 => Ok(Self::BindFailed),
            0x10 => Ok(Self::Authentication),
            0x11 => Ok(Self::VersionMismatch),
            0x12 => Ok(Self::InvalidRequest),
            0x13 => Ok(Self::MonitorConflict),
            0x14 => Ok(Self::StandbyUnavailable),
            _ => Err(Error::Protocol(format!("unknown status code {value:#04x}"))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeError {
    pub server_nonce: [u8; 12],
    pub status: StatusCode,
    pub spec: Option<PortSpec>,
    pub message: String,
    pub mac: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeResponse {
    Ack(HandshakeAck),
    Error(HandshakeError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlMessage {
    Ready,
    WakeRequest { attempt_id: u64 },
    WakeDispatched { attempt_id: u64 },
    WakeFailed { attempt_id: u64, message: String },
    PreparePowerOff { request_id: u64 },
    PowerOffApproved { request_id: u64 },
    PowerOffDeferred { request_id: u64, message: String },
    PowerOffFailed { request_id: u64, message: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpOpen {
    Port {
        port: u16,
        peer: SocketAddr,
    },
    Domain {
        kind: DomainRouteKind,
        host: String,
        local_port: u16,
        peer: SocketAddr,
    },
}

/// An Init without mappings only asks for the server's [`ServerInfo`]. It needs
/// Init version 3 and the owner role.
fn check_init_shape(version: u8, role: SessionRole, is_empty: bool) -> Result<()> {
    if !(INIT_VERSION_LEGACY..=INIT_VERSION).contains(&version) {
        return Err(Error::Protocol(format!(
            "unsupported protocol version {version}"
        )));
    }
    if is_empty && (version < INIT_VERSION || role != SessionRole::Owner) {
        return Err(Error::Protocol(
            "request must contain at least one port or domain".into(),
        ));
    }
    Ok(())
}

pub fn encode_init_unsigned(value: &InitUnsigned) -> Result<Vec<u8>> {
    check_init_shape(
        value.version,
        value.role,
        value.ports.is_empty() && value.domains.is_empty(),
    )?;
    let mut output = Vec::new();
    output.extend_from_slice(MAGIC);
    output.push(value.version);
    output.push(value.role as u8);
    output.extend_from_slice(&value.client_nonce);
    put_ports(&mut output, &value.ports)?;
    put_domains(&mut output, &value.domains)?;
    match &value.monitor {
        Some(policy) => {
            output.push(1);
            let millis: u32 = policy
                .wake_timeout
                .as_millis()
                .try_into()
                .map_err(|_| Error::Protocol("wake timeout is too large".into()))?;
            output.extend_from_slice(&millis.to_be_bytes());
            output.push(policy.trigger as u8);
        }
        None => output.push(0),
    }
    Ok(output)
}

pub fn encode_init(value: &InitFrame) -> Result<Vec<u8>> {
    let mut bytes = encode_init_unsigned(&InitUnsigned {
        version: value.version,
        role: value.role,
        client_nonce: value.client_nonce,
        ports: value.ports.clone(),
        domains: value.domains.clone(),
        monitor: value.monitor.clone(),
    })?;
    bytes.extend_from_slice(&value.mac);
    Ok(bytes)
}

pub fn decode_init(bytes: &[u8]) -> Result<InitFrame> {
    let mut cursor = Cursor::new(bytes);
    let version = cursor.magic_version()?;
    let role = SessionRole::from_byte(cursor.byte()?)?;
    let client_nonce = cursor.array()?;
    let ports = cursor.ports()?;
    let domains = cursor.domains()?;
    check_init_shape(version, role, ports.is_empty() && domains.is_empty())?;
    let monitor = match cursor.byte()? {
        0 => None,
        1 => Some(MonitorPolicy {
            wake_timeout: Duration::from_millis(cursor.u32()? as u64),
            trigger: TriggerMode::from_byte(cursor.byte()?)?,
        }),
        value => return Err(Error::Protocol(format!("invalid monitor flag {value}"))),
    };
    let mac = cursor.array()?;
    cursor.finish()?;
    if role == SessionRole::Monitor && monitor.is_none() {
        return Err(Error::Protocol(
            "monitor role requires a monitor policy".into(),
        ));
    }
    if role == SessionRole::Owner && monitor.is_some() {
        return Err(Error::Protocol(
            "owner role cannot include a monitor policy".into(),
        ));
    }
    Ok(InitFrame {
        version,
        role,
        client_nonce,
        ports,
        domains,
        monitor,
        mac,
    })
}

pub fn encode_ack_unsigned(value: &HandshakeAck) -> Result<Vec<u8>> {
    if value.mappings.len() > 128 {
        return Err(Error::Protocol("too many port mappings".into()));
    }
    if value.domain_mappings.len() > MAX_DOMAINS {
        return Err(Error::Protocol("too many domain mappings".into()));
    }
    let mut output = vec![1];
    output.extend_from_slice(&value.server_nonce);
    output.extend_from_slice(&(value.mappings.len() as u16).to_be_bytes());
    for mapping in &value.mappings {
        output.extend_from_slice(&mapping.id.to_be_bytes());
        output.push(mapping.spec.protocol as u8);
        output.extend_from_slice(&mapping.spec.port.to_be_bytes());
    }
    output.extend_from_slice(&(value.domain_mappings.len() as u16).to_be_bytes());
    for mapping in &value.domain_mappings {
        output.extend_from_slice(&mapping.id.to_be_bytes());
        put_domain_spec(&mut output, &mapping.spec)?;
    }
    if let Some(info) = &value.server_info {
        put_server_info(&mut output, info)?;
    }
    Ok(output)
}

fn put_host(output: &mut Vec<u8>, host: &str) -> Result<()> {
    let bytes = host.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_DOMAIN_LEN {
        return Err(Error::Protocol("domain hostname length is invalid".into()));
    }
    output.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    output.extend_from_slice(bytes);
    Ok(())
}

fn put_server_info(output: &mut Vec<u8>, info: &ServerInfo) -> Result<()> {
    if info.domains.len() > MAX_DOMAINS {
        return Err(Error::Protocol("too many advertised domains".into()));
    }
    if info.proxies.len() > MAX_SERVER_PROXIES {
        return Err(Error::Protocol("too many advertised proxies".into()));
    }
    output.push(u8::from(info.http_enabled) | u8::from(info.tls_enabled) << 1);
    output.extend_from_slice(&(info.domains.len() as u16).to_be_bytes());
    for host in &info.domains {
        put_host(output, host)?;
    }
    output.extend_from_slice(&(info.proxies.len() as u16).to_be_bytes());
    for proxy in &info.proxies {
        if proxy.port == 0 {
            return Err(Error::Protocol("proxied port cannot be 0".into()));
        }
        put_host(output, &proxy.host)?;
        output.extend_from_slice(&proxy.port.to_be_bytes());
    }
    Ok(())
}

pub fn encode_handshake_response(value: &HandshakeResponse) -> Result<Vec<u8>> {
    match value {
        HandshakeResponse::Ack(ack) => {
            let mut output = encode_ack_unsigned(ack)?;
            output.extend_from_slice(&ack.mac);
            Ok(output)
        }
        HandshakeResponse::Error(error) => {
            let mut output = encode_error_unsigned(error)?;
            output.extend_from_slice(&error.mac);
            Ok(output)
        }
    }
}

/// Truncates `message` to at most [`MAX_ERROR_MESSAGE`] bytes, cutting on a
/// UTF-8 character boundary, so it always fits a signed error or control frame.
pub fn bounded_message(mut message: String) -> String {
    if message.len() > MAX_ERROR_MESSAGE {
        let mut end = MAX_ERROR_MESSAGE;
        while !message.is_char_boundary(end) {
            end -= 1;
        }
        message.truncate(end);
    }
    message
}

pub fn encode_error_unsigned(value: &HandshakeError) -> Result<Vec<u8>> {
    let mut output = vec![2];
    output.extend_from_slice(&value.server_nonce);
    output.push(value.status as u8);
    match value.spec {
        Some(spec) => {
            output.push(1);
            output.push(spec.protocol as u8);
            output.extend_from_slice(&spec.port.to_be_bytes());
        }
        None => output.push(0),
    }
    let message = value.message.as_bytes();
    if message.len() > MAX_ERROR_MESSAGE {
        return Err(Error::Protocol(
            "handshake error message is too large".into(),
        ));
    }
    output.extend_from_slice(&(message.len() as u16).to_be_bytes());
    output.extend_from_slice(message);
    Ok(output)
}

/// Decodes the server's answer to an Init of `init_version`, which decides
/// whether an acknowledgement carries a [`ServerInfo`] block.
pub fn decode_handshake_response(bytes: &[u8], init_version: u8) -> Result<HandshakeResponse> {
    let mut cursor = Cursor::new(bytes);
    match cursor.byte()? {
        1 => {
            let server_nonce = cursor.array()?;
            let count = cursor.u16()? as usize;
            if count > 128 {
                return Err(Error::Protocol("too many mapping acknowledgements".into()));
            }
            let mut mappings = Vec::with_capacity(count);
            for _ in 0..count {
                mappings.push(MappingAck {
                    id: cursor.u16()?,
                    spec: PortSpec {
                        protocol: PortProtocol::from_byte(cursor.byte()?)?,
                        port: cursor.u16()?,
                    },
                });
            }
            let domain_count = cursor.u16()? as usize;
            if domain_count > MAX_DOMAINS {
                return Err(Error::Protocol(
                    "too many domain mapping acknowledgements".into(),
                ));
            }
            let mut domain_mappings = Vec::with_capacity(domain_count);
            for _ in 0..domain_count {
                domain_mappings.push(DomainMappingAck {
                    id: cursor.u16()?,
                    spec: cursor.domain_spec()?,
                });
            }
            let server_info = if init_version >= INIT_VERSION {
                Some(cursor.server_info()?)
            } else {
                None
            };
            let mac = cursor.array()?;
            cursor.finish()?;
            Ok(HandshakeResponse::Ack(HandshakeAck {
                server_nonce,
                mappings,
                domain_mappings,
                server_info,
                mac,
            }))
        }
        2 => {
            let server_nonce = cursor.array()?;
            let status = StatusCode::from_byte(cursor.byte()?)?;
            let spec = match cursor.byte()? {
                0 => None,
                1 => Some(PortSpec {
                    protocol: PortProtocol::from_byte(cursor.byte()?)?,
                    port: cursor.u16()?,
                }),
                value => return Err(Error::Protocol(format!("invalid error port flag {value}"))),
            };
            let length = cursor.u16()? as usize;
            if length > MAX_ERROR_MESSAGE {
                return Err(Error::Protocol(
                    "handshake error message is too large".into(),
                ));
            }
            let message = String::from_utf8(cursor.take(length)?.to_vec())
                .map_err(|_| Error::Protocol("handshake error message is not UTF-8".into()))?;
            let mac = cursor.array()?;
            cursor.finish()?;
            Ok(HandshakeResponse::Error(HandshakeError {
                server_nonce,
                status,
                spec,
                message,
                mac,
            }))
        }
        value => Err(Error::Protocol(format!(
            "unknown handshake response {value}"
        ))),
    }
}

pub fn encode_control(message: &ControlMessage) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    match message {
        ControlMessage::Ready => output.push(1),
        ControlMessage::WakeRequest { attempt_id } => {
            output.push(2);
            output.extend_from_slice(&attempt_id.to_be_bytes());
        }
        ControlMessage::WakeDispatched { attempt_id } => {
            output.push(3);
            output.extend_from_slice(&attempt_id.to_be_bytes());
        }
        ControlMessage::WakeFailed {
            attempt_id,
            message,
        } => {
            output.push(4);
            output.extend_from_slice(&attempt_id.to_be_bytes());
            put_string(&mut output, message)?;
        }
        ControlMessage::PreparePowerOff { request_id } => {
            output.push(5);
            output.extend_from_slice(&request_id.to_be_bytes());
        }
        ControlMessage::PowerOffApproved { request_id } => {
            output.push(6);
            output.extend_from_slice(&request_id.to_be_bytes());
        }
        ControlMessage::PowerOffDeferred {
            request_id,
            message,
        } => {
            output.push(7);
            output.extend_from_slice(&request_id.to_be_bytes());
            put_string(&mut output, message)?;
        }
        ControlMessage::PowerOffFailed {
            request_id,
            message,
        } => {
            output.push(8);
            output.extend_from_slice(&request_id.to_be_bytes());
            put_string(&mut output, message)?;
        }
    }
    Ok(output)
}

pub fn decode_control(bytes: &[u8]) -> Result<ControlMessage> {
    let mut cursor = Cursor::new(bytes);
    let message = match cursor.byte()? {
        1 => ControlMessage::Ready,
        2 => ControlMessage::WakeRequest {
            attempt_id: cursor.u64()?,
        },
        3 => ControlMessage::WakeDispatched {
            attempt_id: cursor.u64()?,
        },
        4 => ControlMessage::WakeFailed {
            attempt_id: cursor.u64()?,
            message: cursor.string()?,
        },
        5 => ControlMessage::PreparePowerOff {
            request_id: cursor.u64()?,
        },
        6 => ControlMessage::PowerOffApproved {
            request_id: cursor.u64()?,
        },
        7 => ControlMessage::PowerOffDeferred {
            request_id: cursor.u64()?,
            message: cursor.string()?,
        },
        8 => ControlMessage::PowerOffFailed {
            request_id: cursor.u64()?,
            message: cursor.string()?,
        },
        value => return Err(Error::Protocol(format!("unknown control message {value}"))),
    };
    cursor.finish()?;
    Ok(message)
}

pub fn encode_tcp_open(value: &TcpOpen) -> Result<Vec<u8>> {
    let mut output = Vec::with_capacity(64);
    match value {
        TcpOpen::Port { port, peer } => {
            if *port == 0 {
                return Err(Error::Protocol("TCP open port cannot be 0".into()));
            }
            output.push(0);
            output.extend_from_slice(&port.to_be_bytes());
            encode_socket_addr(*peer, &mut output);
        }
        TcpOpen::Domain {
            kind,
            host,
            local_port,
            peer,
        } => {
            if *local_port == 0 {
                return Err(Error::Protocol("TCP open local port cannot be 0".into()));
            }
            let host_bytes = host.as_bytes();
            if host_bytes.is_empty() || host_bytes.len() > MAX_DOMAIN_LEN {
                return Err(Error::Protocol("invalid domain length in TCP open".into()));
            }
            output.push(*kind as u8);
            output.extend_from_slice(&local_port.to_be_bytes());
            output.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
            output.extend_from_slice(host_bytes);
            encode_socket_addr(*peer, &mut output);
        }
    }
    Ok(output)
}

pub fn decode_tcp_open(bytes: &[u8]) -> Result<TcpOpen> {
    let mut cursor = Cursor::new(bytes);
    let route_type = cursor.byte()?;
    let open = match route_type {
        0 => {
            let port = cursor.u16()?;
            if port == 0 {
                return Err(Error::Protocol("TCP open port cannot be 0".into()));
            }
            let peer = cursor.socket_addr()?;
            TcpOpen::Port { port, peer }
        }
        1 | 2 => {
            let kind = DomainRouteKind::from_byte(route_type)?;
            let local_port = cursor.u16()?;
            if local_port == 0 {
                return Err(Error::Protocol("TCP open local port cannot be 0".into()));
            }
            let host = cursor.domain_host()?;
            let peer = cursor.socket_addr()?;
            TcpOpen::Domain {
                kind,
                host,
                local_port,
                peer,
            }
        }
        value => {
            return Err(Error::Protocol(format!(
                "unknown TCP open route type {value}"
            )));
        }
    };
    cursor.finish()?;
    Ok(open)
}

pub async fn write_plain_frame<W>(writer: &mut W, bytes: &[u8]) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    if bytes.len() > MAX_CONTROL_FRAME {
        return Err(Error::Protocol("control frame is too large".into()));
    }
    writer
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .await?;
    writer.write_all(bytes).await?;
    Ok(())
}

pub async fn read_plain_frame<R>(reader: &mut R) -> Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let length = reader.read_u32().await? as usize;
    if length > MAX_CONTROL_FRAME {
        return Err(Error::Protocol("control frame is too large".into()));
    }
    let mut bytes = vec![0; length];
    reader.read_exact(&mut bytes).await?;
    Ok(bytes)
}

pub fn encode_socket_addr(address: SocketAddr, output: &mut Vec<u8>) {
    match address {
        SocketAddr::V4(value) => {
            output.push(4);
            output.extend_from_slice(&value.ip().octets());
            output.extend_from_slice(&value.port().to_be_bytes());
        }
        SocketAddr::V6(value) => {
            output.push(6);
            output.extend_from_slice(&value.ip().octets());
            output.extend_from_slice(&value.port().to_be_bytes());
        }
    }
}

fn put_ports(output: &mut Vec<u8>, ports: &[PortSpec]) -> Result<()> {
    if ports.len() > 128 {
        return Err(Error::Protocol(
            "request may contain at most 128 ports".into(),
        ));
    }
    output.extend_from_slice(&(ports.len() as u16).to_be_bytes());
    for port in ports {
        if port.port == 0 {
            return Err(Error::Protocol("port 0 is not supported".into()));
        }
        output.push(port.protocol as u8);
        output.extend_from_slice(&port.port.to_be_bytes());
    }
    Ok(())
}

fn put_domains(output: &mut Vec<u8>, domains: &[DomainSpec]) -> Result<()> {
    if domains.len() > MAX_DOMAINS {
        return Err(Error::Protocol(format!(
            "request may contain at most {MAX_DOMAINS} domains"
        )));
    }
    output.extend_from_slice(&(domains.len() as u16).to_be_bytes());
    for domain in domains {
        put_domain_spec(output, domain)?;
    }
    Ok(())
}

fn put_domain_spec(output: &mut Vec<u8>, spec: &DomainSpec) -> Result<()> {
    if spec.local_port == 0 {
        return Err(Error::Protocol("domain local port cannot be 0".into()));
    }
    let host_bytes = spec.host.as_bytes();
    if host_bytes.is_empty() || host_bytes.len() > MAX_DOMAIN_LEN {
        return Err(Error::Protocol("domain hostname length is invalid".into()));
    }
    output.push(spec.kind as u8);
    output.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    output.extend_from_slice(host_bytes);
    output.extend_from_slice(&spec.local_port.to_be_bytes());
    Ok(())
}

fn put_string(output: &mut Vec<u8>, message: &str) -> Result<()> {
    if message.len() > MAX_ERROR_MESSAGE {
        return Err(Error::Protocol("message is too large".into()));
    }
    output.extend_from_slice(&(message.len() as u16).to_be_bytes());
    output.extend_from_slice(message.as_bytes());
    Ok(())
}

struct Cursor<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8]> {
        let end = self
            .position
            .checked_add(length)
            .ok_or_else(|| Error::Protocol("frame length overflow".into()))?;
        let bytes = self
            .bytes
            .get(self.position..end)
            .ok_or_else(|| Error::Protocol("truncated frame".into()))?;
        self.position = end;
        Ok(bytes)
    }

    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?
            .try_into()
            .map_err(|_| Error::Protocol("invalid fixed-width field".into()))
    }

    fn magic_version(&mut self) -> Result<u8> {
        if self.take(4)? != MAGIC {
            return Err(Error::Protocol("invalid protocol magic".into()));
        }
        let version = self.byte()?;
        if !(INIT_VERSION_LEGACY..=INIT_VERSION).contains(&version) {
            return Err(Error::Protocol(format!(
                "unsupported protocol version {version}"
            )));
        }
        Ok(version)
    }

    fn server_info(&mut self) -> Result<ServerInfo> {
        let flags = self.byte()?;
        if flags & !0b11 != 0 {
            return Err(Error::Protocol("unknown server info flags".into()));
        }
        let count = self.u16()? as usize;
        if count > MAX_DOMAINS {
            return Err(Error::Protocol("too many advertised domains".into()));
        }
        let mut domains = Vec::with_capacity(count);
        for _ in 0..count {
            let host = self.domain_host()?;
            if domains.contains(&host) {
                return Err(Error::Protocol("duplicate advertised domain".into()));
            }
            domains.push(host);
        }
        let count = self.u16()? as usize;
        if count > MAX_SERVER_PROXIES {
            return Err(Error::Protocol("too many advertised proxies".into()));
        }
        let mut proxies: Vec<ProxiedPort> = Vec::with_capacity(count);
        for _ in 0..count {
            let host = self.domain_host()?;
            let port = self.u16()?;
            if port == 0 || proxies.iter().any(|proxy| proxy.port == port) {
                return Err(Error::Protocol(
                    "invalid or duplicate advertised proxy port".into(),
                ));
            }
            proxies.push(ProxiedPort { host, port });
        }
        Ok(ServerInfo {
            http_enabled: flags & 0b01 != 0,
            tls_enabled: flags & 0b10 != 0,
            domains,
            proxies,
        })
    }

    fn ports(&mut self) -> Result<Vec<PortSpec>> {
        let count = self.u16()? as usize;
        if count > 128 {
            return Err(Error::Protocol(
                "request may contain at most 128 ports".into(),
            ));
        }
        let mut ports = Vec::with_capacity(count);
        for _ in 0..count {
            let spec = PortSpec {
                protocol: PortProtocol::from_byte(self.byte()?)?,
                port: self.u16()?,
            };
            if spec.port == 0 || ports.contains(&spec) {
                return Err(Error::Protocol("invalid or duplicate port request".into()));
            }
            ports.push(spec);
        }
        Ok(ports)
    }

    fn domain_host(&mut self) -> Result<String> {
        let length = self.u16()? as usize;
        if length == 0 || length > MAX_DOMAIN_LEN {
            return Err(Error::Protocol("invalid domain hostname length".into()));
        }
        let raw = std::str::from_utf8(self.take(length)?)
            .map_err(|_| Error::Protocol("domain hostname is not UTF-8".into()))?;
        let normalized = normalize_host(raw)
            .map_err(|_| Error::Protocol(format!("invalid domain hostname `{raw}`")))?;
        if normalized != raw {
            return Err(Error::Protocol(format!(
                "domain hostname `{raw}` is not normalized"
            )));
        }
        Ok(normalized)
    }

    fn domain_spec(&mut self) -> Result<DomainSpec> {
        let kind = DomainRouteKind::from_byte(self.byte()?)?;
        let host = self.domain_host()?;
        let local_port = self.u16()?;
        if local_port == 0 {
            return Err(Error::Protocol("domain local port cannot be 0".into()));
        }
        Ok(DomainSpec {
            kind,
            host,
            local_port,
        })
    }

    fn domains(&mut self) -> Result<Vec<DomainSpec>> {
        let count = self.u16()? as usize;
        if count > MAX_DOMAINS {
            return Err(Error::Protocol(format!(
                "request may contain at most {MAX_DOMAINS} domains"
            )));
        }
        let mut domains = Vec::with_capacity(count);
        for _ in 0..count {
            let spec = self.domain_spec()?;
            if domains.iter().any(|existing: &DomainSpec| {
                existing.kind == spec.kind && existing.host == spec.host
            }) {
                return Err(Error::Protocol("duplicate domain request".into()));
            }
            domains.push(spec);
        }
        Ok(domains)
    }

    fn socket_addr(&mut self) -> Result<SocketAddr> {
        match self.byte()? {
            4 => {
                let ip = Ipv4Addr::from(self.array::<4>()?);
                let port = self.u16()?;
                Ok(SocketAddr::new(IpAddr::V4(ip), port))
            }
            6 => {
                let ip = Ipv6Addr::from(self.array::<16>()?);
                let port = self.u16()?;
                Ok(SocketAddr::new(IpAddr::V6(ip), port))
            }
            family => Err(Error::Protocol(format!(
                "invalid socket address family {family}"
            ))),
        }
    }

    fn string(&mut self) -> Result<String> {
        let length = self.u16()? as usize;
        if length > MAX_ERROR_MESSAGE {
            return Err(Error::Protocol("message is too large".into()));
        }
        String::from_utf8(self.take(length)?.to_vec())
            .map_err(|_| Error::Protocol("message is not UTF-8".into()))
    }

    fn finish(self) -> Result<()> {
        if self.position == self.bytes.len() {
            Ok(())
        } else {
            Err(Error::Protocol("trailing bytes in frame".into()))
        }
    }
}

pub fn bind_error(status: StatusCode, spec: PortSpec, error: &io::Error) -> HandshakeError {
    let message = match status {
        StatusCode::AddrInUse => format!("Port {} is already in use by another process", spec.port),
        StatusCode::PermissionDenied if spec.port < 1024 => {
            "Privileged ports (<1024) require root capabilities".into()
        }
        StatusCode::PermissionDenied => {
            format!("Permission denied while binding port {}", spec.port)
        }
        _ => format!("Failed to bind {spec}: {error}"),
    };
    HandshakeError {
        server_nonce: [0; 12],
        status,
        spec: Some(spec),
        message,
        mac: [0; 32],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn init() -> InitFrame {
        InitFrame {
            version: INIT_VERSION,
            role: SessionRole::Monitor,
            client_nonce: [7; 12],
            ports: vec![PortSpec {
                protocol: PortProtocol::Tcp,
                port: 25565,
            }],
            domains: vec![
                DomainSpec {
                    kind: DomainRouteKind::Http,
                    host: "dnd.example.com".into(),
                    local_port: 30000,
                },
                DomainSpec {
                    kind: DomainRouteKind::Tls,
                    host: "dnd.example.com".into(),
                    local_port: 30000,
                },
            ],
            monitor: Some(MonitorPolicy {
                wake_timeout: Duration::from_secs(120),
                trigger: TriggerMode::Data,
            }),
            mac: [9; 32],
        }
    }

    #[test]
    fn init_round_trip_and_truncation() {
        let value = init();
        let encoded = encode_init(&value).unwrap();
        assert_eq!(decode_init(&encoded).unwrap(), value);
        for length in 0..encoded.len() {
            assert!(decode_init(&encoded[..length]).is_err());
        }
    }

    #[test]
    fn init_allows_domain_only_requests_and_rejects_empty() {
        let mut value = init();
        value.ports.clear();
        let encoded = encode_init(&value).unwrap();
        assert_eq!(decode_init(&encoded).unwrap(), value);

        value.domains.clear();
        assert!(encode_init(&value).is_err());
    }

    #[test]
    fn handshake_ack_round_trip_with_domains() {
        let response = HandshakeResponse::Ack(HandshakeAck {
            server_nonce: [3; 12],
            mappings: vec![MappingAck {
                id: 1,
                spec: PortSpec {
                    protocol: PortProtocol::Tcp,
                    port: 25565,
                },
            }],
            domain_mappings: vec![DomainMappingAck {
                id: 1,
                spec: DomainSpec {
                    kind: DomainRouteKind::Tls,
                    host: "dnd.example.com".into(),
                    local_port: 30000,
                },
            }],
            server_info: None,
            mac: [5; 32],
        });
        let encoded = encode_handshake_response(&response).unwrap();
        assert_eq!(
            decode_handshake_response(&encoded, INIT_VERSION_LEGACY).unwrap(),
            response
        );
        // The version 2 layout is frozen: tag, nonce, one port, one domain, MAC.
        assert_eq!(
            encoded.len(),
            1 + 12 + (2 + 5) + (2 + 2 + 1 + 2 + 15 + 2) + 32
        );
        // A version 3 client insists on the server info block.
        assert!(decode_handshake_response(&encoded, INIT_VERSION).is_err());
    }

    fn server_info() -> ServerInfo {
        ServerInfo {
            http_enabled: false,
            tls_enabled: true,
            domains: vec!["dnd.example.com".into(), "play.example.com".into()],
            proxies: vec![ProxiedPort {
                host: "dnd.example.com".into(),
                port: 30000,
            }],
        }
    }

    fn ack_with(info: ServerInfo) -> HandshakeAck {
        HandshakeAck {
            server_nonce: [3; 12],
            mappings: Vec::new(),
            domain_mappings: Vec::new(),
            server_info: Some(info),
            mac: [5; 32],
        }
    }

    #[test]
    fn handshake_ack_round_trips_server_info_for_version_3_only() {
        assert_eq!(server_info().validated().unwrap(), server_info());
        let response = HandshakeResponse::Ack(ack_with(server_info()));
        let encoded = encode_handshake_response(&response).unwrap();
        assert_eq!(
            decode_handshake_response(&encoded, INIT_VERSION).unwrap(),
            response
        );
        assert!(decode_handshake_response(&encoded, INIT_VERSION_LEGACY).is_err());
        for length in 0..encoded.len() {
            assert!(decode_handshake_response(&encoded[..length], INIT_VERSION).is_err());
        }
        // The info is part of the signed bytes, so the MAC covers it.
        let HandshakeResponse::Ack(ack) = &response else {
            unreachable!()
        };
        let mut other = ack.clone();
        other.server_info.as_mut().unwrap().tls_enabled = false;
        assert_ne!(
            encode_ack_unsigned(ack).unwrap(),
            encode_ack_unsigned(&other).unwrap()
        );
    }

    #[test]
    fn server_info_rejects_oversized_and_malformed_lists() {
        let mut too_many_domains = server_info();
        too_many_domains.domains = (0..=MAX_DOMAINS)
            .map(|index| format!("h{index}.example.com"))
            .collect();
        let mut too_many_proxies = server_info();
        too_many_proxies.proxies = (0..=MAX_SERVER_PROXIES)
            .map(|index| ProxiedPort {
                host: "dnd.example.com".into(),
                port: 30000 + index as u16,
            })
            .collect();
        let mut zero_port = server_info();
        zero_port.proxies[0].port = 0;
        let mut empty_host = server_info();
        empty_host.domains[0].clear();
        for bad in [too_many_domains, too_many_proxies, zero_port, empty_host] {
            assert!(encode_ack_unsigned(&ack_with(bad)).is_err());
        }

        // Encodable but not acceptable: a hostname that is not normalized, a
        // repeated name, a repeated proxied port, and unknown flag bits.
        let mut upper = server_info();
        upper.domains[0] = "DND.example.com".into();
        let mut repeated = server_info();
        repeated.domains[1] = repeated.domains[0].clone();
        let mut repeated_port = server_info();
        repeated_port.proxies.push(repeated_port.proxies[0].clone());
        for bad in [upper, repeated, repeated_port] {
            assert!(bad.clone().validated().is_err());
            let encoded =
                encode_handshake_response(&HandshakeResponse::Ack(ack_with(bad))).unwrap();
            assert!(decode_handshake_response(&encoded, INIT_VERSION).is_err());
        }
        let mut encoded =
            encode_handshake_response(&HandshakeResponse::Ack(ack_with(ServerInfo::default())))
                .unwrap();
        // tag, nonce, two empty counts, then the flags byte.
        encoded[1 + 12 + 2 + 2] = 0b100;
        assert!(decode_handshake_response(&encoded, INIT_VERSION).is_err());
    }

    #[test]
    fn init_without_mappings_needs_version_3_and_the_owner_role() {
        let mut value = init();
        value.ports.clear();
        value.domains.clear();
        assert!(encode_init(&value).is_err(), "monitor");

        value.role = SessionRole::Owner;
        value.monitor = None;
        let encoded = encode_init(&value).unwrap();
        assert_eq!(decode_init(&encoded).unwrap(), value);

        value.version = INIT_VERSION_LEGACY;
        assert!(encode_init(&value).is_err(), "version 2");
        // Rewriting the version byte of the encoded frame is refused too.
        let mut downgraded = encoded.clone();
        downgraded[4] = INIT_VERSION_LEGACY;
        assert!(decode_init(&downgraded).is_err());
        for version in [0, 1, 4, 255] {
            let mut unknown = encoded.clone();
            unknown[4] = version;
            assert!(decode_init(&unknown).is_err(), "version {version}");
        }
    }

    #[test]
    fn init_round_trips_both_versions() {
        for version in [INIT_VERSION_LEGACY, INIT_VERSION] {
            let mut value = init();
            value.version = version;
            let encoded = encode_init(&value).unwrap();
            assert_eq!(encoded[4], version);
            assert_eq!(decode_init(&encoded).unwrap(), value);
        }
    }

    #[test]
    fn tcp_open_round_trip_for_port_and_domain() {
        let port_open = TcpOpen::Port {
            port: 25565,
            peer: "127.0.0.1:4242".parse().unwrap(),
        };
        let encoded = encode_tcp_open(&port_open).unwrap();
        assert_eq!(decode_tcp_open(&encoded).unwrap(), port_open);

        let domain_open = TcpOpen::Domain {
            kind: DomainRouteKind::Http,
            host: "dnd.example.com".into(),
            local_port: 30000,
            peer: "[::1]:5151".parse().unwrap(),
        };
        let encoded = encode_tcp_open(&domain_open).unwrap();
        assert_eq!(decode_tcp_open(&encoded).unwrap(), domain_open);
    }

    #[test]
    fn bounded_message_truncates_on_char_boundary() {
        assert_eq!(bounded_message("short".into()), "short");
        let exact = "a".repeat(MAX_ERROR_MESSAGE);
        assert_eq!(bounded_message(exact.clone()), exact);

        // 255 ASCII bytes followed by a two byte character straddling the limit.
        let straddling = format!("{}é tail", "a".repeat(MAX_ERROR_MESSAGE - 1));
        let bounded = bounded_message(straddling);
        assert_eq!(bounded.len(), MAX_ERROR_MESSAGE - 1);
        assert!(bounded.chars().all(|c| c == 'a'));

        let long = bounded_message("é".repeat(400));
        assert!(long.len() <= MAX_ERROR_MESSAGE);
        let error = HandshakeError {
            server_nonce: [0; 12],
            status: StatusCode::AddrInUse,
            spec: None,
            message: long,
            mac: [0; 32],
        };
        assert!(encode_error_unsigned(&error).is_ok());
    }

    #[test]
    fn control_round_trip() {
        let messages = [
            ControlMessage::Ready,
            ControlMessage::WakeRequest { attempt_id: 42 },
            ControlMessage::PowerOffDeferred {
                request_id: 9,
                message: "monitor offline".into(),
            },
        ];
        for message in messages {
            assert_eq!(
                decode_control(&encode_control(&message).unwrap()).unwrap(),
                message
            );
        }
    }
}
