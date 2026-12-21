use std::{net::SocketAddr, sync::Arc, time::Duration};

use quinn::{Connection, Endpoint, RecvStream, SendStream};
use rand::RngCore;
use secrecy::SecretString;
use tokio::{
    io::AsyncReadExt,
    net::lookup_host,
    sync::Mutex,
    time::{Instant, timeout, timeout_at},
};

use crate::{
    crypto::{
        SessionCrypto, Side, ack_proof, client_proof, error_proof, sha256, verify_ack_proof,
        verify_client_proof, verify_error_proof,
    },
    domain::DomainSpec,
    error::{Error, Result},
    protocol::{
        ControlMessage, DomainMappingAck, HandshakeAck, HandshakeError, HandshakeResponse,
        INIT_VERSION, InitFrame, InitUnsigned, KIND_CONTROL, KIND_TCP_DATA, KIND_TCP_OPEN,
        KIND_TCP_OPEN_RESULT, MAX_TCP_DATA_RECORD, MAX_TCP_OPEN_RECORD, MappingAck, MonitorPolicy,
        PortSpec, ServerInfo, SessionRole, bounded_message, decode_control,
        decode_handshake_response, decode_init, encode_control, encode_handshake_response,
        encode_init, encode_init_unsigned, read_plain_frame, write_plain_frame,
    },
    transport,
};

/// One deadline covering an entire handshake: the QUIC handshake, Init,
/// authentication, the signed response, and the client's `Ready`.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_ENCRYPTED_RECORD: usize = 1024 * 1024;
/// Counter and Poly1305 tag added to every sealed record.
const SEALED_OVERHEAD: usize = 8 + 16;

/// Rejects a sealed record longer than its kind can legitimately be, before
/// any buffer is allocated for it.
fn check_sealed_len(kind: u8, length: usize) -> Result<()> {
    let limit = match kind {
        KIND_TCP_DATA => MAX_TCP_DATA_RECORD + SEALED_OVERHEAD,
        KIND_TCP_OPEN | KIND_TCP_OPEN_RESULT => MAX_TCP_OPEN_RECORD + SEALED_OVERHEAD,
        _ => MAX_ENCRYPTED_RECORD,
    };
    if length > limit {
        return Err(Error::Protocol(format!(
            "encrypted record of kind {kind} is too large ({length} > {limit} bytes)"
        )));
    }
    Ok(())
}

pub(crate) async fn open_bi_with_timeout(
    connection: &Connection,
    duration: Duration,
    timeout_message: &'static str,
) -> Result<(SendStream, RecvStream)> {
    timeout(duration, connection.open_bi())
        .await
        .map_err(|_| Error::Connection(timeout_message.into()))?
        .map_err(Error::from)
}

pub struct ClientSession {
    pub endpoint: Endpoint,
    pub connection: Connection,
    pub control: Arc<ControlWriter>,
    pub reader: ControlReader,
    pub crypto: SessionCrypto,
    pub mappings: Vec<MappingAck>,
    pub domain_mappings: Vec<DomainMappingAck>,
    /// What the server said about itself in the acknowledgement.
    pub server_info: Option<ServerInfo>,
}

pub struct ServerHello {
    pub connection: Connection,
    pub send: SendStream,
    pub recv: RecvStream,
    pub init: InitFrame,
    pub exporter: [u8; 32],
    pub init_hash: [u8; 32],
}

pub struct ServerSession {
    pub connection: Connection,
    pub control: Arc<ControlWriter>,
    pub reader: ControlReader,
    pub crypto: SessionCrypto,
}

pub struct ControlWriter {
    stream: Mutex<SendStream>,
    crypto: SessionCrypto,
}

pub struct ControlReader {
    stream: RecvStream,
    crypto: SessionCrypto,
}

impl ControlWriter {
    #[cfg(test)]
    pub(crate) fn new(stream: SendStream, crypto: SessionCrypto) -> Self {
        Self {
            stream: Mutex::new(stream),
            crypto,
        }
    }

    pub async fn send(&self, message: &ControlMessage) -> Result<()> {
        let plaintext = encode_control(message)?;
        let sealed = self.crypto.seal(KIND_CONTROL, 0, &plaintext)?;
        let mut stream = self.stream.lock().await;
        write_plain_frame(&mut *stream, &sealed).await
    }
}

impl ControlReader {
    pub async fn receive(&mut self) -> Result<ControlMessage> {
        let sealed = read_plain_frame(&mut self.stream).await?;
        let plaintext = self.crypto.open(KIND_CONTROL, 0, &sealed)?;
        decode_control(&plaintext)
    }
}

pub async fn connect_client(
    server: &str,
    role: SessionRole,
    ports: Vec<PortSpec>,
    domains: Vec<DomainSpec>,
    monitor: Option<MonitorPolicy>,
    token: &SecretString,
) -> Result<ClientSession> {
    let mut last_error = None;
    for address in resolve(server).await? {
        match connect_address(
            address,
            role,
            ports.clone(),
            domains.clone(),
            monitor.clone(),
            token,
        )
        .await
        {
            Ok(session) => return Ok(session),
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| Error::Connection("connection failed".into())))
}

/// Asks the server what it offers without claiming anything: an owner Init
/// with no mappings, answered by a signed acknowledgement that carries the
/// [`ServerInfo`]. Needs a server that speaks Init version 3.
pub async fn fetch_server_info(server: &str, token: &SecretString) -> Result<ServerInfo> {
    fetch_server_info_and_address(server, token)
        .await
        .map(|(info, _)| info)
}

/// [`fetch_server_info`], together with the address the server answered at.
/// A dashboard that has never held a session learns from it where a DNS
/// record for this server has to point.
pub async fn fetch_server_info_and_address(
    server: &str,
    token: &SecretString,
) -> Result<(ServerInfo, SocketAddr)> {
    let mut last_error = None;
    for address in resolve(server).await? {
        match handshake(
            address,
            SessionRole::Owner,
            Vec::new(),
            Vec::new(),
            None,
            token,
        )
        .await
        {
            Ok(handshake) => {
                handshake
                    .connection
                    .close(0_u32.into(), b"server info received");
                // Let the close reach the server so it frees the handshake slot.
                let _ = timeout(Duration::from_secs(1), handshake.endpoint.wait_idle()).await;
                let info = handshake.ack.server_info.ok_or_else(|| {
                    Error::Protocol("handshake acknowledgement has no server info".into())
                })?;
                return Ok((info, address));
            }
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| Error::Connection("connection failed".into())))
}

async fn resolve(server: &str) -> Result<Vec<SocketAddr>> {
    let addresses: Vec<SocketAddr> = lookup_host(server)
        .await
        .map_err(|error| Error::Connection(format!("cannot resolve {server}: {error}")))?
        .collect();
    if addresses.is_empty() {
        return Err(Error::Connection(format!(
            "{server} resolved to no addresses"
        )));
    }
    Ok(addresses)
}

/// A verified acknowledgement and everything needed to derive session keys.
struct Handshake {
    endpoint: Endpoint,
    connection: Connection,
    send: SendStream,
    recv: RecvStream,
    client_nonce: [u8; 12],
    exporter: [u8; 32],
    transcript_hash: [u8; 32],
    ack: HandshakeAck,
}

async fn connect_address(
    address: SocketAddr,
    role: SessionRole,
    ports: Vec<PortSpec>,
    domains: Vec<DomainSpec>,
    monitor: Option<MonitorPolicy>,
    token: &SecretString,
) -> Result<ClientSession> {
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let Handshake {
        endpoint,
        connection,
        send,
        recv,
        client_nonce,
        exporter,
        transcript_hash,
        ack,
    } = handshake(address, role, ports, domains, monitor, token).await?;
    let crypto = SessionCrypto::derive(
        token,
        &exporter,
        &client_nonce,
        &ack.server_nonce,
        &transcript_hash,
        Side::Client,
    )?;
    let control = Arc::new(ControlWriter {
        stream: Mutex::new(send),
        crypto: crypto.clone(),
    });
    timeout_at(deadline, control.send(&ControlMessage::Ready))
        .await
        .map_err(|_| Error::Connection("Ready write timed out".into()))??;
    Ok(ClientSession {
        endpoint,
        connection,
        control,
        reader: ControlReader {
            stream: recv,
            crypto: crypto.clone(),
        },
        crypto,
        mappings: ack.mappings,
        domain_mappings: ack.domain_mappings,
        server_info: ack.server_info,
    })
}

/// Sends the Init and verifies the server's signed answer, all within
/// [`HANDSHAKE_TIMEOUT`].
async fn handshake(
    address: SocketAddr,
    role: SessionRole,
    ports: Vec<PortSpec>,
    domains: Vec<DomainSpec>,
    monitor: Option<MonitorPolicy>,
    token: &SecretString,
) -> Result<Handshake> {
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let endpoint = transport::client_endpoint(address.ip())?;
    let connection = timeout_at(
        deadline,
        endpoint
            .connect(address, "careless-tunnel")
            .map_err(|error| Error::Connection(error.to_string()))?,
    )
    .await
    .map_err(|_| Error::Connection("QUIC connection timed out".into()))?
    .map_err(|error| Error::Connection(error.to_string()))?;
    let exporter = transport::exporter(&connection)?;
    let (mut send, mut recv) = timeout_at(deadline, connection.open_bi())
        .await
        .map_err(|_| Error::Connection("opening client handshake stream timed out".into()))??;

    let mut client_nonce = [0_u8; 12];
    rand::rng().fill_bytes(&mut client_nonce);
    let unsigned = InitUnsigned {
        version: INIT_VERSION,
        role,
        client_nonce,
        ports,
        domains,
        monitor,
    };
    let unsigned_bytes = encode_init_unsigned(&unsigned)?;
    let init = InitFrame {
        version: unsigned.version,
        role: unsigned.role,
        client_nonce: unsigned.client_nonce,
        ports: unsigned.ports,
        domains: unsigned.domains,
        monitor: unsigned.monitor,
        mac: client_proof(token, &exporter, &unsigned_bytes),
    };
    let encoded_init = encode_init(&init)?;
    let init_hash = sha256(&encoded_init);
    timeout_at(deadline, write_plain_frame(&mut send, &encoded_init))
        .await
        .map_err(|_| Error::Connection("initial handshake write timed out".into()))??;

    let response_bytes = timeout_at(deadline, read_plain_frame(&mut recv))
        .await
        .map_err(|_| Error::Connection("handshake response timed out".into()))??;
    let response = decode_handshake_response(&response_bytes, init.version)?;
    let ack = match response {
        HandshakeResponse::Ack(ack) => {
            verify_ack_proof(token, &exporter, &init_hash, &ack)?;
            verify_acknowledged_mappings(&init.ports, &init.domains, &ack)?;
            ack
        }
        HandshakeResponse::Error(error) => {
            verify_error_proof(token, &exporter, &init_hash, &error)?;
            return Err(Error::Rejected {
                status: error.status,
                spec: error.spec,
                message: error.message,
            });
        }
    };
    Ok(Handshake {
        endpoint,
        connection,
        send,
        recv,
        client_nonce,
        exporter,
        transcript_hash: transcript_hash(&init_hash, &response_bytes),
        ack,
    })
}

/// Checks that a signed acknowledgement grants exactly the requested mappings:
/// the same specs in request order, with ids that are their 1-based positions.
/// An omitted, mutated, reordered, extra, or duplicate entry is rejected even
/// though the acknowledgement itself is authentic.
fn verify_acknowledged_mappings(
    ports: &[PortSpec],
    domains: &[DomainSpec],
    ack: &HandshakeAck,
) -> Result<()> {
    let ports_match = ack.mappings.len() == ports.len()
        && ack
            .mappings
            .iter()
            .zip(ports)
            .enumerate()
            .all(|(index, (mapping, spec))| {
                usize::from(mapping.id) == index + 1 && mapping.spec == *spec
            });
    let domains_match =
        ack.domain_mappings.len() == domains.len()
            && ack.domain_mappings.iter().zip(domains).enumerate().all(
                |(index, (mapping, spec))| {
                    usize::from(mapping.id) == index + 1 && mapping.spec == *spec
                },
            );
    if ports_match && domains_match {
        Ok(())
    } else {
        Err(Error::Protocol(
            "handshake acknowledgement does not match the requested mappings".into(),
        ))
    }
}

/// Reads and authenticates the client's Init. Every step is bounded by the
/// overall handshake `deadline`.
pub async fn receive_server_hello(
    connection: Connection,
    token: &SecretString,
    deadline: Instant,
) -> Result<ServerHello> {
    let exporter = transport::exporter(&connection)?;
    let (send, mut recv) = timeout_at(deadline, connection.accept_bi())
        .await
        .map_err(|_| Error::Connection("client handshake timed out".into()))??;
    let bytes = timeout_at(deadline, read_plain_frame(&mut recv))
        .await
        .map_err(|_| Error::Connection("client Init frame timed out".into()))??;
    let init = decode_init(&bytes)?;
    let unsigned = encode_init_unsigned(&InitUnsigned {
        version: init.version,
        role: init.role,
        client_nonce: init.client_nonce,
        ports: init.ports.clone(),
        domains: init.domains.clone(),
        monitor: init.monitor.clone(),
    })?;
    verify_client_proof(token, &exporter, &unsigned, &init.mac)?;
    Ok(ServerHello {
        connection,
        send,
        recv,
        init,
        exporter,
        init_hash: sha256(&bytes),
    })
}

/// Sends a signed error. The message is clamped to the protocol limit before
/// signing so long hostnames can never make the error unencodable.
pub async fn reject_server_hello(
    mut hello: ServerHello,
    token: &SecretString,
    mut error: HandshakeError,
    deadline: Instant,
) -> Result<()> {
    rand::rng().fill_bytes(&mut error.server_nonce);
    error.message = bounded_message(error.message);
    error.mac = error_proof(token, &hello.exporter, &hello.init_hash, &error)?;
    let bytes = encode_handshake_response(&HandshakeResponse::Error(error))?;
    timeout_at(deadline, write_plain_frame(&mut hello.send, &bytes))
        .await
        .map_err(|_| Error::Connection("handshake error write timed out".into()))??;
    hello
        .send
        .finish()
        .map_err(|error| Error::Connection(error.to_string()))?;
    timeout_at(deadline, hello.send.stopped())
        .await
        .map_err(|_| Error::Connection("client did not acknowledge handshake error".into()))?
        .map_err(|error| Error::Connection(error.to_string()))?;
    Ok(())
}

/// The info block in the layout the client's Init version can parse: none for
/// version 2, and no automatic HTTPS details for version 3.
fn info_for(init: &InitFrame, server_info: &ServerInfo) -> Option<ServerInfo> {
    server_info.for_init_version(init.version)
}

/// Answers an Init that has no mappings: a signed acknowledgement carrying the
/// server info, after which the connection is done. Nothing is claimed.
pub async fn answer_info_request(
    mut hello: ServerHello,
    token: &SecretString,
    server_info: &ServerInfo,
    deadline: Instant,
) -> Result<()> {
    let mut ack = HandshakeAck {
        init_version: hello.init.version,
        server_nonce: [0; 12],
        mappings: Vec::new(),
        domain_mappings: Vec::new(),
        server_info: info_for(&hello.init, server_info),
        mac: [0; 32],
    };
    rand::rng().fill_bytes(&mut ack.server_nonce);
    ack.mac = ack_proof(token, &hello.exporter, &hello.init_hash, &ack)?;
    let bytes = encode_handshake_response(&HandshakeResponse::Ack(ack))?;
    timeout_at(deadline, write_plain_frame(&mut hello.send, &bytes))
        .await
        .map_err(|_| Error::Connection("server info write timed out".into()))??;
    hello
        .send
        .finish()
        .map_err(|error| Error::Connection(error.to_string()))?;
    // The client closes the connection once it has read the answer.
    let _ = timeout_at(deadline, hello.connection.closed()).await;
    Ok(())
}

/// Sends the signed acknowledgement and waits for the client's `Ready`, both
/// bounded by the same handshake `deadline` as the Init.
pub async fn accept_server_hello(
    mut hello: ServerHello,
    token: &SecretString,
    mappings: Vec<MappingAck>,
    domain_mappings: Vec<DomainMappingAck>,
    server_info: &ServerInfo,
    deadline: Instant,
) -> Result<ServerSession> {
    let mut ack = HandshakeAck {
        init_version: hello.init.version,
        server_nonce: [0; 12],
        mappings,
        domain_mappings,
        server_info: info_for(&hello.init, server_info),
        mac: [0; 32],
    };
    rand::rng().fill_bytes(&mut ack.server_nonce);
    ack.mac = ack_proof(token, &hello.exporter, &hello.init_hash, &ack)?;
    let response_bytes = encode_handshake_response(&HandshakeResponse::Ack(ack.clone()))?;
    timeout_at(
        deadline,
        write_plain_frame(&mut hello.send, &response_bytes),
    )
    .await
    .map_err(|_| Error::Connection("handshake acknowledgement write timed out".into()))??;
    let transcript_hash = transcript_hash(&hello.init_hash, &response_bytes);
    let crypto = SessionCrypto::derive(
        token,
        &hello.exporter,
        &hello.init.client_nonce,
        &ack.server_nonce,
        &transcript_hash,
        Side::Server,
    )?;
    let mut reader = ControlReader {
        stream: hello.recv,
        crypto: crypto.clone(),
    };
    match timeout_at(deadline, reader.receive())
        .await
        .map_err(|_| Error::Connection("client Ready frame timed out".into()))??
    {
        ControlMessage::Ready => {}
        _ => {
            return Err(Error::Protocol(
                "expected Ready after handshake acknowledgement".into(),
            ));
        }
    }
    Ok(ServerSession {
        connection: hello.connection,
        control: Arc::new(ControlWriter {
            stream: Mutex::new(hello.send),
            crypto: crypto.clone(),
        }),
        reader,
        crypto,
    })
}

fn transcript_hash(init_hash: &[u8; 32], response: &[u8]) -> [u8; 32] {
    let mut transcript = Vec::with_capacity(32 + response.len());
    transcript.extend_from_slice(init_hash);
    transcript.extend_from_slice(response);
    sha256(&transcript)
}

pub async fn write_encrypted_record(
    writer: &mut SendStream,
    crypto: &SessionCrypto,
    kind: u8,
    scope: u64,
    plaintext: &[u8],
) -> Result<()> {
    check_sealed_len(kind, plaintext.len() + SEALED_OVERHEAD)?;
    let sealed = crypto.seal(kind, scope, plaintext)?;
    writer
        .write_all(&(sealed.len() as u32).to_be_bytes())
        .await?;
    writer.write_all(&sealed).await?;
    Ok(())
}

pub async fn read_encrypted_record(
    reader: &mut RecvStream,
    crypto: &SessionCrypto,
    kind: u8,
    scope: u64,
) -> Result<Vec<u8>> {
    let length = reader.read_u32().await? as usize;
    check_sealed_len(kind, length)?;
    let mut sealed = vec![0; length];
    reader.read_exact(&mut sealed).await?;
    crypto.open(kind, scope, &sealed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{domain::DomainRouteKind, protocol::PortProtocol};

    fn requested() -> (Vec<PortSpec>, Vec<DomainSpec>) {
        (
            vec![
                PortSpec {
                    protocol: PortProtocol::Tcp,
                    port: 25565,
                },
                PortSpec {
                    protocol: PortProtocol::Udp,
                    port: 2045,
                },
            ],
            vec![DomainSpec {
                kind: DomainRouteKind::Http,
                host: "dnd.example.com".into(),
                local_port: 30000,
            }],
        )
    }

    fn faithful_ack(ports: &[PortSpec], domains: &[DomainSpec]) -> HandshakeAck {
        HandshakeAck {
            init_version: crate::protocol::INIT_VERSION_LEGACY,
            server_nonce: [1; 12],
            mappings: ports
                .iter()
                .enumerate()
                .map(|(index, spec)| MappingAck {
                    id: index as u16 + 1,
                    spec: *spec,
                })
                .collect(),
            domain_mappings: domains
                .iter()
                .enumerate()
                .map(|(index, spec)| DomainMappingAck {
                    id: index as u16 + 1,
                    spec: spec.clone(),
                })
                .collect(),
            server_info: None,
            mac: [0; 32],
        }
    }

    #[test]
    fn sealed_record_bounds_depend_on_the_record_kind() {
        let data_limit = MAX_TCP_DATA_RECORD + SEALED_OVERHEAD;
        assert!(check_sealed_len(KIND_TCP_DATA, data_limit).is_ok());
        assert!(check_sealed_len(KIND_TCP_DATA, data_limit + 1).is_err());
        let open_limit = MAX_TCP_OPEN_RECORD + SEALED_OVERHEAD;
        for kind in [KIND_TCP_OPEN, KIND_TCP_OPEN_RESULT] {
            assert!(check_sealed_len(kind, open_limit).is_ok());
            assert!(check_sealed_len(kind, open_limit + 1).is_err());
        }
        assert!(check_sealed_len(KIND_CONTROL, MAX_ENCRYPTED_RECORD).is_ok());
        assert!(check_sealed_len(KIND_CONTROL, MAX_ENCRYPTED_RECORD + 1).is_err());
    }

    #[test]
    fn acknowledgement_must_match_requested_mappings() {
        let (ports, domains) = requested();
        let ack = faithful_ack(&ports, &domains);
        assert!(verify_acknowledged_mappings(&ports, &domains, &ack).is_ok());

        let mut omitted = ack.clone();
        omitted.mappings.pop();
        let mut extra = ack.clone();
        extra.domain_mappings.push(extra.domain_mappings[0].clone());
        let mut mutated_port = ack.clone();
        mutated_port.mappings[0].spec.port = 25566;
        let mut mutated_domain = ack.clone();
        mutated_domain.domain_mappings[0].spec.local_port = 30001;
        let mut duplicate_id = ack.clone();
        duplicate_id.mappings[1].id = 1;
        let mut zero_id = ack.clone();
        zero_id.domain_mappings[0].id = 0;
        let mut reordered = ack.clone();
        reordered.mappings.swap(0, 1);

        for (label, bad) in [
            ("omitted", omitted),
            ("extra", extra),
            ("mutated port", mutated_port),
            ("mutated domain", mutated_domain),
            ("duplicate id", duplicate_id),
            ("zero id", zero_id),
            ("reordered", reordered),
        ] {
            assert!(
                verify_acknowledged_mappings(&ports, &domains, &bad).is_err(),
                "{label} acknowledgement was accepted"
            );
        }
    }

    #[tokio::test]
    async fn opening_handshake_stream_times_out_without_peer_capacity() {
        let server =
            transport::server_endpoint_without_bidi_streams("127.0.0.1:0".parse().unwrap())
                .unwrap();
        let address = server.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let incoming = server.accept().await.unwrap();
            let connection = incoming.await.unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
            drop(connection);
        });

        let client = transport::client_endpoint(address.ip()).unwrap();
        let connection = client
            .connect(address, "careless-tunnel")
            .unwrap()
            .await
            .unwrap();
        let error = open_bi_with_timeout(
            &connection,
            Duration::from_millis(25),
            "test stream timeout",
        )
        .await
        .unwrap_err();
        assert_eq!(error.to_string(), "connection failed: test stream timeout");

        server_task.abort();
    }
}
