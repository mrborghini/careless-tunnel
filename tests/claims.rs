//! End-to-end tests for route ownership: concurrent claims, rollback, release,
//! and what happens to traffic held for a route while ownership changes.

use std::{
    net::{IpAddr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use careless_tunnel::{
    cli::{OwnerConfig, ServerConfig},
    domain::{DomainRouteKind, DomainSpec},
    protocol::{ControlMessage, MonitorPolicy, PortProtocol, PortSpec, SessionRole, TriggerMode},
    session::connect_client,
    tunnel::{RunningServer, run_owner, start_server},
};
use secrecy::SecretString;
use tokio::{
    io::AsyncReadExt,
    net::{TcpStream, UdpSocket},
    sync::Barrier,
    time::{sleep, timeout},
};

const TEST_TOKEN: &str = "0123456789abcdef0123456789abcdef";

fn token() -> SecretString {
    SecretString::from(TEST_TOKEN.to_owned())
}

async fn start() -> RunningServer {
    start_server(ServerConfig {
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
    .unwrap()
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

fn domain(kind: DomainRouteKind, host: &str) -> DomainSpec {
    DomainSpec {
        kind,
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

fn policy(
    role: SessionRole,
    trigger: TriggerMode,
    wake_timeout: Duration,
) -> Option<MonitorPolicy> {
    (role == SessionRole::Monitor).then_some(MonitorPolicy {
        wake_timeout,
        trigger,
    })
}

fn bindable(spec: PortSpec) -> bool {
    let address = SocketAddr::from(([127, 0, 0, 1], spec.port));
    match spec.protocol {
        PortProtocol::Tcp => std::net::TcpListener::bind(address).is_ok(),
        PortProtocol::Udp => std::net::UdpSocket::bind(address).is_ok(),
    }
}

/// Polls until an independent process could bind `spec`, or three seconds pass.
async fn eventually_bindable(spec: PortSpec) -> bool {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if bindable(spec) {
            return true;
        }
        sleep(Duration::from_millis(20)).await;
    }
    false
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn competing_owners_and_monitors_cannot_both_claim_mixed_routes() {
    const CONTENDERS: usize = 8;
    let server = start().await;
    let address = server.quic_addr().to_string();
    let shared_port = tcp(free_tcp_port());
    let shared_domain = domain(DomainRouteKind::Http, "shared.example.com");

    let mut winners = Vec::new();
    for (role, expected) in [
        (SessionRole::Owner, "already has an active owner"),
        (SessionRole::Monitor, "already has a standby monitor"),
    ] {
        // Every contender shares one port and one domain with the others and
        // also asks for routes nobody else wants, so a loser that leaked a
        // partial allocation would be visible afterwards.
        let unique: Vec<(PortSpec, DomainSpec)> = (0..CONTENDERS)
            .map(|index| {
                (
                    udp(free_udp_port()),
                    domain(
                        DomainRouteKind::Tls,
                        &format!("{}-{index}.example.com", format!("{role:?}").to_lowercase()),
                    ),
                )
            })
            .collect();
        let barrier = Arc::new(Barrier::new(CONTENDERS));
        let tasks: Vec<_> = unique
            .iter()
            .cloned()
            .map(|(port, unique_domain)| {
                let barrier = barrier.clone();
                let address = address.clone();
                let shared_domain = shared_domain.clone();
                tokio::spawn(async move {
                    barrier.wait().await;
                    connect_client(
                        &address,
                        role,
                        vec![shared_port, port],
                        vec![shared_domain, unique_domain],
                        policy(role, TriggerMode::Data, Duration::from_secs(5)),
                        &token(),
                    )
                    .await
                })
            })
            .collect();

        let mut sessions = Vec::new();
        let mut failures = Vec::new();
        for task in tasks {
            match task.await.unwrap() {
                Ok(session) => sessions.push(session),
                Err(error) => failures.push(error.to_string()),
            }
        }
        assert_eq!(
            sessions.len(),
            1,
            "{role:?}: expected exactly one winner; failures: {failures:?}"
        );
        assert!(
            failures.iter().all(|failure| failure.contains(expected)),
            "{role:?}: unexpected failures: {failures:?}"
        );

        let winner = sessions.pop().unwrap();
        let won_port = winner.mappings[1].spec;
        let won_domain = winner.domain_mappings[1].spec.clone();
        for (port, unique_domain) in &unique {
            if *port == won_port {
                assert!(!bindable(*port), "the winner's port is not held");
                continue;
            }
            assert!(
                eventually_bindable(*port).await,
                "{role:?}: a losing contender leaked {port}"
            );
            if *unique_domain != won_domain {
                let probe = connect_client(
                    &address,
                    role,
                    vec![],
                    vec![unique_domain.clone()],
                    policy(role, TriggerMode::Data, Duration::from_secs(5)),
                    &token(),
                )
                .await
                .unwrap_or_else(|error| {
                    panic!("{role:?}: a losing contender leaked {unique_domain}: {error}")
                });
                probe.connection.close(0_u32.into(), b"done");
            }
        }
        winners.push(winner);
    }

    for winner in winners {
        winner.connection.close(0_u32.into(), b"done");
    }
    server.shutdown().await;
}

#[tokio::test]
async fn released_ports_are_rebindable_after_the_owner_disconnects() {
    let server = start().await;
    let ports = [tcp(free_tcp_port()), udp(free_udp_port())];
    let session = connect_client(
        &server.quic_addr().to_string(),
        SessionRole::Owner,
        ports.to_vec(),
        vec![],
        None,
        &token(),
    )
    .await
    .unwrap();
    assert!(ports.iter().all(|spec| !bindable(*spec)));

    session.connection.close(0_u32.into(), b"bye");
    drop(session);
    for spec in ports {
        assert!(
            eventually_bindable(spec).await,
            "{spec} stayed bound after release"
        );
    }
    server.shutdown().await;
}

#[tokio::test]
async fn held_standby_flow_is_cancelled_when_its_route_is_retired() {
    let server = start().await;
    let port = tcp(free_tcp_port());
    let mut monitor = connect_client(
        &server.quic_addr().to_string(),
        SessionRole::Monitor,
        vec![port],
        vec![],
        policy(
            SessionRole::Monitor,
            TriggerMode::Connect,
            Duration::from_secs(60),
        ),
        &token(),
    )
    .await
    .unwrap();

    let mut client = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port.port)))
        .await
        .unwrap();
    let wake = timeout(Duration::from_secs(3), monitor.reader.receive())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(wake, ControlMessage::WakeRequest { .. }));

    // The monitor leaves, so the route has no owner and no monitor and is
    // retired. The held connection must end now, not at the 60 s wake timeout.
    monitor.connection.close(0_u32.into(), b"bye");
    let mut byte = [0_u8; 1];
    let read = timeout(Duration::from_secs(5), client.read(&mut byte))
        .await
        .expect("held flow survived the retirement of its route");
    assert!(matches!(read, Ok(0) | Err(_)));
    assert!(eventually_bindable(port).await);
    server.shutdown().await;
}

#[tokio::test]
async fn udp_datagrams_buffered_in_standby_reach_the_owner() {
    let server = start().await;
    let address = server.quic_addr().to_string();
    let port = free_udp_port();
    let mut monitor = connect_client(
        &address,
        SessionRole::Monitor,
        vec![udp(port)],
        vec![],
        policy(
            SessionRole::Monitor,
            TriggerMode::Data,
            Duration::from_secs(10),
        ),
        &token(),
    )
    .await
    .unwrap();

    let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client
        .send_to(b"ping", SocketAddr::from(([127, 0, 0, 1], port)))
        .await
        .unwrap();
    let wake = timeout(Duration::from_secs(3), monitor.reader.receive())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(wake, ControlMessage::WakeRequest { .. }));

    // The owner's backend listens on IPv6 loopback with the same port number
    // as the public IPv4 mapping.
    let backend = UdpSocket::bind((Ipv6Addr::LOCALHOST, port)).await.unwrap();
    let backend_task = tokio::spawn(async move {
        let mut buffer = [0_u8; 64];
        let (length, peer) = backend.recv_from(&mut buffer).await.unwrap();
        let mut reply = b"UDP:".to_vec();
        reply.extend_from_slice(&buffer[..length]);
        backend.send_to(&reply, peer).await.unwrap();
    });
    let owner = tokio::spawn(run_owner(OwnerConfig {
        ports: vec![udp(port)],
        domains: vec![],
        target_ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
        token: token(),
        server: address,
        poweroff_after: None,
        inhibit_api: "127.0.0.1:9909".parse().unwrap(),
    }));

    let mut reply = [0_u8; 64];
    let length = timeout(Duration::from_secs(5), client.recv(&mut reply))
        .await
        .expect("the buffered datagram was stranded")
        .unwrap();
    assert_eq!(&reply[..length], b"UDP:ping");

    owner.abort();
    backend_task.abort();
    monitor.connection.close(0_u32.into(), b"done");
    server.shutdown().await;
}

#[tokio::test]
async fn long_hostname_conflicts_still_return_a_signed_error() {
    let server = start().await;
    let address = server.quic_addr().to_string();
    let host = format!(
        "{}.{}.{}.{}.com",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(57)
    );
    assert_eq!(host.len(), 253);
    let route = domain(DomainRouteKind::Http, &host);

    let first = connect_client(
        &address,
        SessionRole::Owner,
        vec![],
        vec![route.clone()],
        None,
        &token(),
    )
    .await
    .unwrap();
    let error = match connect_client(
        &address,
        SessionRole::Owner,
        vec![],
        vec![route],
        None,
        &token(),
    )
    .await
    {
        Ok(_) => panic!("a second owner claimed the same hostname"),
        Err(error) => error.to_string(),
    };
    assert!(
        error.starts_with("Domain route already has an active owner: aaaa"),
        "expected the signed conflict error, got: {error}"
    );
    assert!(error.len() <= 256);

    first.connection.close(0_u32.into(), b"done");
    server.shutdown().await;
}
