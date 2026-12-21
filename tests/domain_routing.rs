use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use careless_tunnel::{
    cli::{OwnerConfig, ServerConfig},
    domain::{DomainRouteKind, DomainSpec},
    protocol::{PortProtocol, PortSpec, SessionRole},
    session::connect_client,
    tunnel::{run_owner, start_server},
};
use secrecy::SecretString;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::{sleep, timeout},
};

const TEST_TOKEN: &str = "0123456789abcdef0123456789abcdef";

fn token() -> SecretString {
    SecretString::from(TEST_TOKEN.to_owned())
}

fn build_client_hello(sni: &str) -> Vec<u8> {
    let host_bytes = sni.as_bytes();
    let entry_len = 1 + 2 + host_bytes.len();
    let sni_ext_len = 2 + entry_len;

    let mut extensions = Vec::new();
    extensions.extend_from_slice(&0x0000_u16.to_be_bytes());
    extensions.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    extensions.extend_from_slice(&(entry_len as u16).to_be_bytes());
    extensions.push(0x00);
    extensions.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    extensions.extend_from_slice(host_bytes);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x55; 32]);
    body.push(0);
    body.extend_from_slice(&2_u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);

    let mut handshake = Vec::new();
    handshake.push(0x01);
    let hs_len = body.len();
    handshake.push(((hs_len >> 16) & 0xff) as u8);
    handshake.push(((hs_len >> 8) & 0xff) as u8);
    handshake.push((hs_len & 0xff) as u8);
    handshake.extend_from_slice(&body);

    let mut record = Vec::new();
    record.push(0x16);
    record.extend_from_slice(&[0x03, 0x01]);
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

/// Spawns a local TCP backend that reads until the client shuts down its write
/// half and echoes back `prefix + exact_received_bytes`.
async fn spawn_tagged_echo(prefix: &'static [u8]) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                if stream.read_to_end(&mut buf).await.is_ok() {
                    let _ = stream.write_all(prefix).await;
                    let _ = stream.write_all(&buf).await;
                    let _ = stream.shutdown().await;
                }
            });
        }
    });
    (port, task)
}

async fn send_and_read_all(addr: SocketAddr, chunks: &[&[u8]]) -> Vec<u8> {
    let mut stream = timeout(Duration::from_secs(3), TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    for (idx, chunk) in chunks.iter().enumerate() {
        stream.write_all(chunk).await.unwrap();
        if idx + 1 < chunks.len() {
            sleep(Duration::from_millis(15)).await;
        }
    }
    stream.shutdown().await.unwrap();
    let mut response = Vec::new();
    timeout(Duration::from_secs(3), stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    response
}

fn free_local_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

#[tokio::test]
async fn two_owners_share_server_over_http_host_and_tls_sni_unmodified() {
    let server = start_server(ServerConfig {
        domains: Vec::new(),
        proxies: Vec::new(),
        token: token(),
        bind: "127.0.0.1:0".parse().unwrap(),
        http_bind: Some("127.0.0.1:0".parse().unwrap()),
        tls_bind: Some("127.0.0.1:0".parse().unwrap()),
        admin: Default::default(),
        auto_https: None,
    })
    .await
    .unwrap();
    let quic_addr = server.quic_addr();
    let http_addr = server.http_addr().unwrap();
    let tls_addr = server.tls_addr().unwrap();

    let (alpha_port, alpha_backend) = spawn_tagged_echo(b"ALPHA:").await;
    let (beta_port, beta_backend) = spawn_tagged_echo(b"BETA:").await;

    let owner_alpha = tokio::spawn(run_owner(OwnerConfig {
        ports: vec![],
        domains: vec![
            DomainSpec {
                kind: DomainRouteKind::Http,
                host: "alpha.example.com".into(),
                local_port: alpha_port,
            },
            DomainSpec {
                kind: DomainRouteKind::Tls,
                host: "alpha.example.com".into(),
                local_port: alpha_port,
            },
        ],
        target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        token: token(),
        server: quic_addr.to_string(),
        poweroff_after: None,
        inhibit_api: "127.0.0.1:9909".parse().unwrap(),
    }));

    let owner_beta = tokio::spawn(run_owner(OwnerConfig {
        ports: vec![],
        domains: vec![
            DomainSpec {
                kind: DomainRouteKind::Http,
                host: "beta.example.com".into(),
                local_port: beta_port,
            },
            DomainSpec {
                kind: DomainRouteKind::Tls,
                host: "beta.example.com".into(),
                local_port: beta_port,
            },
        ],
        target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        token: token(),
        server: quic_addr.to_string(),
        poweroff_after: None,
        inhibit_api: "127.0.0.1:9909".parse().unwrap(),
    }));

    // Wait briefly for both owners to complete the handshake and attach.
    sleep(Duration::from_millis(200)).await;

    // 1. HTTP Host routing to alpha (fragmented across two writes)
    let alpha_req_1 = b"GET /world HTTP/1.1\r\nHost: ";
    let alpha_req_2 = b"ALPHA.example.com:80\r\nX-Custom: intact\r\n\r\nbody-alpha";
    let resp = send_and_read_all(http_addr, &[alpha_req_1, alpha_req_2]).await;
    let mut expected = b"ALPHA:".to_vec();
    expected.extend_from_slice(alpha_req_1);
    expected.extend_from_slice(alpha_req_2);
    assert_eq!(resp, expected);

    // 2. HTTP Host routing to beta
    let beta_req = b"POST /api HTTP/1.1\r\nHost: beta.example.com\r\n\r\nbody-beta";
    let resp = send_and_read_all(http_addr, &[beta_req]).await;
    let mut expected = b"BETA:".to_vec();
    expected.extend_from_slice(beta_req);
    assert_eq!(resp, expected);

    // 3. TLS SNI routing to alpha (fragmented ClientHello + trailing bytes replayed verbatim)
    let alpha_hello = build_client_hello("alpha.example.com");
    let split = alpha_hello.len() / 2;
    let trailing = b"ENCRYPTED-AFTER-HELLO";
    let resp = send_and_read_all(
        tls_addr,
        &[&alpha_hello[..split], &alpha_hello[split..], trailing],
    )
    .await;
    let mut expected = b"ALPHA:".to_vec();
    expected.extend_from_slice(&alpha_hello);
    expected.extend_from_slice(trailing);
    assert_eq!(resp, expected);

    // 4. TLS SNI routing to beta
    let beta_hello = build_client_hello("BETA.EXAMPLE.COM.");
    let resp = send_and_read_all(tls_addr, &[&beta_hello]).await;
    let mut expected = b"BETA:".to_vec();
    expected.extend_from_slice(&beta_hello);
    assert_eq!(resp, expected);

    // 5. Unknown host on HTTP returns 404 Not Found
    let unknown_http = send_and_read_all(
        http_addr,
        &[b"GET / HTTP/1.1\r\nHost: unknown.example.com\r\n\r\n"],
    )
    .await;
    assert!(
        String::from_utf8_lossy(&unknown_http).starts_with("HTTP/1.1 404 Not Found"),
        "unexpected response: {:?}",
        String::from_utf8_lossy(&unknown_http)
    );

    // 6. Unknown host on TLS closes silently without leaking anything
    let unknown_tls =
        send_and_read_all(tls_addr, &[&build_client_hello("unknown.example.com")]).await;
    assert!(unknown_tls.is_empty());

    owner_alpha.abort();
    owner_beta.abort();
    alpha_backend.abort();
    beta_backend.abort();
    server.shutdown().await;
}

#[tokio::test]
async fn atomic_conflict_rejection_rolls_back_ports_and_domains() {
    let server = start_server(ServerConfig {
        domains: Vec::new(),
        proxies: Vec::new(),
        token: token(),
        bind: "127.0.0.1:0".parse().unwrap(),
        http_bind: Some("127.0.0.1:0".parse().unwrap()),
        tls_bind: Some("127.0.0.1:0".parse().unwrap()),
        admin: Default::default(),
        auto_https: None,
    })
    .await
    .unwrap();
    let quic_addr = server.quic_addr();

    // Owner 1 claims alpha.example.com
    let session1 = connect_client(
        &quic_addr.to_string(),
        SessionRole::Owner,
        vec![],
        vec![DomainSpec {
            kind: DomainRouteKind::Http,
            host: "alpha.example.com".into(),
            local_port: 30000,
        }],
        None,
        &token(),
    )
    .await
    .unwrap();

    // Owner 2 requests a free TCP port + a free domain + the conflicting domain.
    let candidate_tcp_port = free_local_port();
    let err = match connect_client(
        &quic_addr.to_string(),
        SessionRole::Owner,
        vec![PortSpec {
            protocol: PortProtocol::Tcp,
            port: candidate_tcp_port,
        }],
        vec![
            DomainSpec {
                kind: DomainRouteKind::Http,
                host: "free.example.com".into(),
                local_port: 30001,
            },
            DomainSpec {
                kind: DomainRouteKind::Http,
                host: "alpha.example.com".into(),
                local_port: 30002,
            },
        ],
        None,
        &token(),
    )
    .await
    {
        Ok(_) => panic!("expected conflict rejection"),
        Err(err) => err.to_string(),
    };
    assert!(
        err.contains("alpha.example.com") && err.contains("already has an active owner"),
        "unexpected error: {err}"
    );

    // Because the failed handshake rolled back atomically, Owner 3 can claim
    // BOTH candidate_tcp_port and free.example.com right away.
    let session3 = connect_client(
        &quic_addr.to_string(),
        SessionRole::Owner,
        vec![PortSpec {
            protocol: PortProtocol::Tcp,
            port: candidate_tcp_port,
        }],
        vec![DomainSpec {
            kind: DomainRouteKind::Http,
            host: "free.example.com".into(),
            local_port: 30001,
        }],
        None,
        &token(),
    )
    .await
    .unwrap();

    // Disconnect Owner 1 cleanly and verify alpha.example.com is released.
    session1.connection.close(0_u32.into(), b"done");
    drop(session1);
    sleep(Duration::from_millis(100)).await;

    let session4 = connect_client(
        &quic_addr.to_string(),
        SessionRole::Owner,
        vec![],
        vec![DomainSpec {
            kind: DomainRouteKind::Http,
            host: "alpha.example.com".into(),
            local_port: 30005,
        }],
        None,
        &token(),
    )
    .await
    .unwrap();

    session3.connection.close(0_u32.into(), b"done");
    session4.connection.close(0_u32.into(), b"done");
    server.shutdown().await;
}

#[tokio::test]
async fn server_without_domain_listeners_rejects_domain_requests() {
    let server = start_server(ServerConfig {
        domains: Vec::new(),
        proxies: Vec::new(),
        token: token(),
        bind: "127.0.0.1:0".parse().unwrap(),
        http_bind: None,
        tls_bind: None,
        admin: Default::default(),
        auto_https: None,
    })
    .await
    .unwrap();
    let quic_addr = server.quic_addr();

    let err = match connect_client(
        &quic_addr.to_string(),
        SessionRole::Owner,
        vec![],
        vec![DomainSpec {
            kind: DomainRouteKind::Http,
            host: "alpha.example.com".into(),
            local_port: 30000,
        }],
        None,
        &token(),
    )
    .await
    {
        Ok(_) => panic!("expected disabled-domain rejection"),
        Err(err) => err.to_string(),
    };
    assert!(
        err.contains("--http-bind"),
        "expected helpful --http-bind message, got: {err}"
    );

    server.shutdown().await;
}

#[tokio::test]
async fn mixed_domain_tcp_and_udp_forwarding_work_together() {
    let server = start_server(ServerConfig {
        domains: Vec::new(),
        proxies: Vec::new(),
        token: token(),
        bind: "127.0.0.1:0".parse().unwrap(),
        http_bind: Some("127.0.0.1:0".parse().unwrap()),
        tls_bind: Some("127.0.0.1:0".parse().unwrap()),
        admin: Default::default(),
        auto_https: None,
    })
    .await
    .unwrap();
    let quic_addr = server.quic_addr();
    let http_addr = server.http_addr().unwrap();

    // Bind local backends on IPv6 loopback `[::1]` while the public server
    // listens on IPv4 loopback `127.0.0.1`, so raw TCP/UDP ports can share the
    // same port numbers cleanly on macOS, Linux, and Windows.
    let domain_backend_listener = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await.unwrap();
    let domain_backend_port = domain_backend_listener.local_addr().unwrap().port();
    let domain_backend = tokio::spawn(async move {
        let (mut stream, _) = domain_backend_listener.accept().await.unwrap();
        let mut data = Vec::new();
        stream.read_to_end(&mut data).await.unwrap();
        stream.write_all(b"WEB:").await.unwrap();
        stream.write_all(&data).await.unwrap();
        stream.shutdown().await.unwrap();
    });

    let raw_port = free_local_port();
    let tcp_backend_listener = TcpListener::bind((Ipv6Addr::LOCALHOST, raw_port))
        .await
        .unwrap();
    let tcp_backend = tokio::spawn(async move {
        let (mut stream, _) = tcp_backend_listener.accept().await.unwrap();
        let mut data = Vec::new();
        stream.read_to_end(&mut data).await.unwrap();
        stream.write_all(b"TCP:").await.unwrap();
        stream.write_all(&data).await.unwrap();
        stream.shutdown().await.unwrap();
    });

    let udp_port = free_local_port();
    let udp_backend_sock = UdpSocket::bind((Ipv6Addr::LOCALHOST, udp_port))
        .await
        .unwrap();
    let udp_backend = tokio::spawn(async move {
        let mut buf = [0_u8; 1024];
        let (len, peer) = udp_backend_sock.recv_from(&mut buf).await.unwrap();
        let mut reply = b"UDP:".to_vec();
        reply.extend_from_slice(&buf[..len]);
        udp_backend_sock.send_to(&reply, peer).await.unwrap();
    });

    let owner = tokio::spawn(run_owner(OwnerConfig {
        ports: vec![
            PortSpec {
                protocol: PortProtocol::Tcp,
                port: raw_port,
            },
            PortSpec {
                protocol: PortProtocol::Udp,
                port: udp_port,
            },
        ],
        domains: vec![DomainSpec {
            kind: DomainRouteKind::Http,
            host: "dnd.example.com".into(),
            local_port: domain_backend_port,
        }],
        target_ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
        token: token(),
        server: quic_addr.to_string(),
        poweroff_after: None,
        inhibit_api: "127.0.0.1:9909".parse().unwrap(),
    }));

    sleep(Duration::from_millis(200)).await;

    // Verify domain route
    let http_req = b"GET / HTTP/1.1\r\nHost: dnd.example.com\r\n\r\n";
    let http_resp = send_and_read_all(http_addr, &[http_req]).await;
    assert!(http_resp.starts_with(b"WEB:"));

    // Verify raw TCP route
    let tcp_resp = send_and_read_all(
        SocketAddr::from(([127, 0, 0, 1], raw_port)),
        &[b"minecraft"],
    )
    .await;
    assert_eq!(tcp_resp, b"TCP:minecraft");

    // Verify raw UDP route
    let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client_udp
        .send_to(b"ping", SocketAddr::from(([127, 0, 0, 1], udp_port)))
        .await
        .unwrap();
    let mut udp_buf = [0_u8; 64];
    let len = timeout(Duration::from_secs(3), client_udp.recv(&mut udp_buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&udp_buf[..len], b"UDP:ping");

    owner.abort();
    domain_backend.abort();
    tcp_backend.abort();
    udp_backend.abort();
    server.shutdown().await;
}

#[tokio::test]
async fn domain_standby_monitor_wakes_and_forwards_after_owner_connects() {
    use careless_tunnel::protocol::{ControlMessage, MonitorPolicy, TriggerMode};

    let server = start_server(ServerConfig {
        domains: Vec::new(),
        proxies: Vec::new(),
        token: token(),
        bind: "127.0.0.1:0".parse().unwrap(),
        http_bind: Some("127.0.0.1:0".parse().unwrap()),
        tls_bind: None,
        admin: Default::default(),
        auto_https: None,
    })
    .await
    .unwrap();
    let quic_addr = server.quic_addr();
    let http_addr = server.http_addr().unwrap();

    let (backend_port, backend) = spawn_tagged_echo(b"WOKE:").await;

    let mut monitor = connect_client(
        &quic_addr.to_string(),
        SessionRole::Monitor,
        vec![],
        vec![DomainSpec {
            kind: DomainRouteKind::Http,
            host: "sleepy.example.com".into(),
            local_port: backend_port,
        }],
        Some(MonitorPolicy {
            wake_timeout: Duration::from_secs(5),
            trigger: TriggerMode::Data,
        }),
        &token(),
    )
    .await
    .unwrap();

    // Send HTTP request while owner is offline; server should hold it and send WakeRequest.
    let req_bytes = b"GET /wake HTTP/1.1\r\nHost: sleepy.example.com\r\n\r\n";
    let client_task = tokio::spawn(async move { send_and_read_all(http_addr, &[req_bytes]).await });

    let wake_msg = timeout(Duration::from_secs(3), monitor.reader.receive())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(wake_msg, ControlMessage::WakeRequest { .. }));

    // Now start the owner — the held HTTP connection should replay its peeked bytes and complete!
    let owner = tokio::spawn(run_owner(OwnerConfig {
        ports: vec![],
        domains: vec![DomainSpec {
            kind: DomainRouteKind::Http,
            host: "sleepy.example.com".into(),
            local_port: backend_port,
        }],
        target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        token: token(),
        server: quic_addr.to_string(),
        poweroff_after: None,
        inhibit_api: "127.0.0.1:9909".parse().unwrap(),
    }));

    let resp = timeout(Duration::from_secs(5), client_task)
        .await
        .unwrap()
        .unwrap();
    let mut expected = b"WOKE:".to_vec();
    expected.extend_from_slice(req_bytes);
    assert_eq!(resp, expected);

    owner.abort();
    monitor.connection.close(0_u32.into(), b"done");
    backend.abort();
    server.shutdown().await;
}

fn tls_extension(extension_type: u16, data: &[u8]) -> Vec<u8> {
    let mut out = extension_type.to_be_bytes().to_vec();
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

fn sni_extension(host: &str) -> Vec<u8> {
    let host = host.as_bytes();
    let mut list = vec![0x00];
    list.extend_from_slice(&(host.len() as u16).to_be_bytes());
    list.extend_from_slice(host);
    let mut data = (list.len() as u16).to_be_bytes().to_vec();
    data.extend_from_slice(&list);
    tls_extension(0x0000, &data)
}

/// A ClientHello handshake message (header included) around `extensions`.
fn client_hello_message(extensions: &[u8]) -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x55; 32]);
    body.push(0);
    body.extend_from_slice(&2_u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]);
    body.extend_from_slice(&[1, 0]);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(extensions);
    let mut message = vec![0x01];
    message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    message.extend_from_slice(&body);
    message
}

/// Splits handshake bytes into TLS handshake records of at most `fragment` bytes.
fn tls_records(message: &[u8], fragment: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for chunk in message.chunks(fragment) {
        out.extend_from_slice(&[0x16, 0x03, 0x01]);
        out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

/// Like `send_and_read_all`, but tolerates the server closing early.
async fn send_and_read_lossy(addr: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut stream = timeout(Duration::from_secs(3), TcpStream::connect(addr))
        .await
        .unwrap()
        .unwrap();
    let _ = stream.write_all(payload).await;
    let mut response = Vec::new();
    let _ = timeout(Duration::from_secs(3), stream.read_to_end(&mut response)).await;
    response
}

struct DomainFixture {
    server: careless_tunnel::tunnel::RunningServer,
    owner: tokio::task::JoinHandle<careless_tunnel::Result<()>>,
    backend: tokio::task::JoinHandle<()>,
}

impl DomainFixture {
    /// A server with both domain listeners and one owner serving
    /// `alpha.example.com` over HTTP and TLS from a tagged echo backend.
    async fn start() -> Self {
        let server = start_server(ServerConfig {
            domains: Vec::new(),
            proxies: Vec::new(),
            token: token(),
            bind: "127.0.0.1:0".parse().unwrap(),
            http_bind: Some("127.0.0.1:0".parse().unwrap()),
            tls_bind: Some("127.0.0.1:0".parse().unwrap()),
            admin: Default::default(),
            auto_https: None,
        })
        .await
        .unwrap();
        let (port, backend) = spawn_tagged_echo(b"ALPHA:").await;
        let owner = tokio::spawn(run_owner(OwnerConfig {
            ports: vec![],
            domains: vec![
                DomainSpec {
                    kind: DomainRouteKind::Http,
                    host: "alpha.example.com".into(),
                    local_port: port,
                },
                DomainSpec {
                    kind: DomainRouteKind::Tls,
                    host: "alpha.example.com".into(),
                    local_port: port,
                },
            ],
            target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            token: token(),
            server: server.quic_addr().to_string(),
            poweroff_after: None,
            inhibit_api: "127.0.0.1:9909".parse().unwrap(),
        }));
        sleep(Duration::from_millis(200)).await;
        Self {
            server,
            owner,
            backend,
        }
    }

    fn http(&self) -> SocketAddr {
        self.server.http_addr().unwrap()
    }

    fn tls(&self) -> SocketAddr {
        self.server.tls_addr().unwrap()
    }

    async fn stop(self) {
        self.owner.abort();
        self.backend.abort();
        self.server.shutdown().await;
    }
}

#[tokio::test]
async fn tls_client_hello_split_across_tcp_segments_is_routed() {
    let fixture = DomainFixture::start().await;
    let hello = build_client_hello("alpha.example.com");
    // Segment boundaries inside the record header, the handshake header, and
    // the SNI extension itself.
    let cuts = [2, 7, 40, hello.len() - 3];
    let mut chunks: Vec<&[u8]> = Vec::new();
    let mut start = 0;
    for cut in cuts {
        chunks.push(&hello[start..cut]);
        start = cut;
    }
    chunks.push(&hello[start..]);
    let response = send_and_read_all(fixture.tls(), &chunks).await;
    let mut expected = b"ALPHA:".to_vec();
    expected.extend_from_slice(&hello);
    assert_eq!(response, expected);
    fixture.stop().await;
}

#[tokio::test]
async fn tls_client_hello_fragmented_across_tls_records_is_routed_verbatim() {
    let fixture = DomainFixture::start().await;
    let mut extensions = tls_extension(0x002b, &[2, 0x03, 0x04]);
    extensions.extend_from_slice(&sni_extension("alpha.example.com"));
    extensions.extend_from_slice(&tls_extension(0x000a, &[0, 2, 0, 0x1d]));
    // Three-byte records split even the handshake header across records.
    let wire = tls_records(&client_hello_message(&extensions), 3);
    let trailing = b"\x14\x03\x03\x00\x01\x01ENCRYPTED-AFTER-HELLO";
    let split = wire.len() / 3;
    let response =
        send_and_read_all(fixture.tls(), &[&wire[..split], &wire[split..], trailing]).await;
    let mut expected = b"ALPHA:".to_vec();
    expected.extend_from_slice(&wire);
    expected.extend_from_slice(trailing);
    assert_eq!(response, expected);
    fixture.stop().await;
}

#[tokio::test]
async fn malformed_tls_client_hellos_are_dropped_without_forwarding() {
    let fixture = DomainFixture::start().await;

    let mut duplicate_sni = sni_extension("alpha.example.com");
    duplicate_sni.extend_from_slice(&sni_extension("alpha.example.com"));

    let mut truncated_tail = sni_extension("alpha.example.com");
    truncated_tail.extend_from_slice(&[0x00, 0x2b, 0x00]);

    for (label, extensions) in [
        ("duplicate SNI extension", duplicate_sni),
        ("truncated extension tail", truncated_tail),
    ] {
        let hello = tls_records(&client_hello_message(&extensions), 16_384);
        let response = send_and_read_lossy(fixture.tls(), &hello).await;
        assert!(
            response.is_empty(),
            "{label}: forwarded {:?}",
            String::from_utf8_lossy(&response)
        );
    }

    // The listener still routes a well-formed hello afterwards.
    let hello = build_client_hello("alpha.example.com");
    let response = send_and_read_all(fixture.tls(), &[&hello]).await;
    assert!(response.starts_with(b"ALPHA:"));
    fixture.stop().await;
}

#[tokio::test]
async fn ambiguous_http_requests_are_rejected_before_routing() {
    let fixture = DomainFixture::start().await;
    let rejected: [(&str, &[u8]); 6] = [
        (
            "absolute-form authority mismatch",
            b"GET http://other.example.com/ HTTP/1.1\r\nHost: alpha.example.com\r\n\r\n",
        ),
        (
            "CONNECT",
            b"CONNECT alpha.example.com:443 HTTP/1.1\r\nHost: alpha.example.com:443\r\n\r\n",
        ),
        (
            "conflicting Content-Length",
            b"POST / HTTP/1.1\r\nHost: alpha.example.com\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\nbody",
        ),
        (
            "Transfer-Encoding with Content-Length",
            b"POST / HTTP/1.1\r\nHost: alpha.example.com\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n",
        ),
        (
            "control byte in a header value",
            b"GET / HTTP/1.1\r\nHost: alpha.example.com\r\nX-Note: a\x01b\r\n\r\n",
        ),
        (
            "authority-form target",
            b"GET alpha.example.com:80 HTTP/1.1\r\nHost: alpha.example.com\r\n\r\n",
        ),
    ];
    for (label, request) in rejected {
        let response = send_and_read_lossy(fixture.http(), request).await;
        let text = String::from_utf8_lossy(&response);
        assert!(
            text.starts_with("HTTP/1.1 400 Bad Request") && !text.contains("ALPHA:"),
            "{label}: unexpected response {text:?}"
        );
    }

    // Absolute-form whose authority matches Host is routed unmodified.
    let request = b"GET http://alpha.example.com/x HTTP/1.1\r\nHost: alpha.example.com:80\r\n\r\n";
    let response = send_and_read_all(fixture.http(), &[request]).await;
    let mut expected = b"ALPHA:".to_vec();
    expected.extend_from_slice(request);
    assert_eq!(response, expected);
    fixture.stop().await;
}
