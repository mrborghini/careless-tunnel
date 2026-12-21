//! Automatic HTTPS as the relay sees it: hostnames that owners claim reach the
//! requests file, and what the helper writes to the status file reaches
//! clients. The helper itself is played by this test.

use std::{
    future::Future,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use careless_tunnel::{
    auto_https::{
        AutoHttpsConfig, RequestedHost, RequestsFile, StatusFile, unix_now, write_state_file,
    },
    cli::{OwnerConfig, ServerConfig},
    domain::{DomainRouteKind, DomainSpec},
    protocol::{HostState, HostStatus, ServerInfo},
    session::fetch_server_info,
    tunnel::{RunningServer, run_owner, start_server},
};
use secrecy::SecretString;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::{sleep, timeout},
};

const TEST_TOKEN: &str = "0123456789abcdef0123456789abcdef";
const APPROVED: &str = "dnd.friend.example";
const UNAPPROVED: &str = "warhammer.example.net";

fn token() -> SecretString {
    SecretString::from(TEST_TOKEN.to_owned())
}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "careless-tunnel-auto-https-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn config(&self) -> AutoHttpsConfig {
        AutoHttpsConfig {
            domains: vec!["friend.example".into()],
            addresses: Vec::new(),
            requests_path: self.0.join("requests.json"),
            status_path: self.0.join("status.json"),
        }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn start(auto_https: AutoHttpsConfig) -> RunningServer {
    start_server(ServerConfig {
        domains: Vec::new(),
        proxies: Vec::new(),
        token: token(),
        bind: "127.0.0.1:0".parse().unwrap(),
        http_bind: Some("127.0.0.1:0".parse().unwrap()),
        tls_bind: None,
        admin: Default::default(),
        auto_https: Some(auto_https),
    })
    .await
    .unwrap()
}

/// A local backend that answers every connection with `tag` and what it read.
async fn spawn_backend(tag: &'static [u8]) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut request = Vec::new();
                if stream.read_to_end(&mut request).await.is_ok() {
                    let _ = stream.write_all(tag).await;
                    let _ = stream.write_all(&request).await;
                    let _ = stream.shutdown().await;
                }
            });
        }
    });
    port
}

/// An owner process in miniature: the real reconnect loop with one `http:`
/// route.
fn spawn_owner(server: &RunningServer, host: &str, local_port: u16) -> JoinHandle<()> {
    let config = OwnerConfig {
        ports: vec![],
        domains: vec![DomainSpec {
            kind: DomainRouteKind::Http,
            host: host.into(),
            local_port,
        }],
        target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        token: token(),
        server: server.quic_addr().to_string(),
        poweroff_after: None,
        inhibit_api: "127.0.0.1:9909".parse().unwrap(),
    };
    tokio::spawn(async move {
        let ended = run_owner(config).await;
        panic!("the owner stopped: {ended:?}");
    })
}

/// One plain HTTP request to the relay's `--http-bind` listener, as Nginx
/// would forward it.
async fn request(http_addr: SocketAddr, host: &str) -> Vec<u8> {
    let exchange = async {
        let mut stream = TcpStream::connect(http_addr).await?;
        stream
            .write_all(format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes())
            .await?;
        stream.shutdown().await?;
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await?;
        std::io::Result::Ok(response)
    };
    timeout(Duration::from_secs(3), exchange)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default()
}

/// Polls `probe` until it yields a value, or fails the test after ten seconds.
async fn eventually<T, F, Fut>(what: &str, mut probe: F) -> T
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Option<T>>,
{
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(value) = probe().await {
            return value;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        sleep(Duration::from_millis(50)).await;
    }
}

/// The requests file exactly as the relay wrote it, without the filter a
/// careful reader applies. `None` while there is no file.
fn requests_on_disk(path: &Path) -> Option<RequestsFile> {
    let bytes = std::fs::read(path).ok()?;
    Some(serde_json::from_slice(&bytes).expect("the relay wrote a malformed requests file"))
}

fn requested_names(path: &Path) -> Vec<String> {
    requests_on_disk(path)
        .map(|file| file.hosts.into_iter().map(|entry| entry.host).collect())
        .unwrap_or_default()
}

/// What the helper does when it has dealt with the requests file.
fn helper_reports(config: &AutoHttpsConfig, statuses: &[HostStatus]) {
    let bytes = StatusFile::from_statuses(statuses).to_bytes();
    // On Windows a file cannot always be replaced at the moment the server
    // has it open for reading, so a refused write is tried again.
    let mut attempts = 0;
    while let Err(error) = write_state_file(&config.status_path, &bytes) {
        attempts += 1;
        assert!(attempts < 50, "cannot write the status file: {error}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn status(host: &str, state: HostState, detail: &str) -> HostStatus {
    HostStatus {
        host: host.into(),
        state,
        detail: detail.into(),
    }
}

async fn server_info(server: &RunningServer) -> ServerInfo {
    fetch_server_info(&server.quic_addr().to_string(), &token())
        .await
        .unwrap()
}

#[tokio::test]
async fn claimed_hostnames_are_requested_and_report_what_the_helper_says() {
    let temp = TempDir::new();
    let config = temp.config();
    let requests = config.requests_path.clone();
    let started = unix_now();
    let server = start(config.clone()).await;
    let http_addr = server.http_addr().unwrap();

    // Before any claim the server only says which domains it covers.
    let info = server_info(&server).await;
    assert_eq!(info.auto_https_domains, ["friend.example"]);
    assert!(info.auto_https_hosts.is_empty());
    assert!(!requests.exists(), "nothing was claimed yet");

    let owner = spawn_owner(&server, APPROVED, spawn_backend(b"DND:").await);
    eventually(
        "the claimed hostname to reach the requests file",
        || async { (requested_names(&requests) == [APPROVED]).then_some(()) },
    )
    .await;
    let file = requests_on_disk(&requests).unwrap();
    assert_eq!(file.version, 1);
    assert!(
        (started..=unix_now()).contains(&file.hosts[0].last_claimed),
        "{file:?}"
    );
    // The helper's careful reader accepts exactly what the relay wrote.
    assert_eq!(
        RequestsFile::parse_filtered(
            &std::fs::read(&requests).unwrap(),
            &config.domains,
            unix_now(),
            32
        ),
        Some(file)
    );
    eventually("the owner to serve its hostname", || async {
        request(http_addr, APPROVED)
            .await
            .starts_with(b"DND:GET / HTTP/1.1")
            .then_some(())
    })
    .await;

    // No certificate yet: the helper has not reported anything.
    let info = server_info(&server).await;
    assert_eq!(info.auto_https_domains, ["friend.example"]);
    assert_eq!(
        info.auto_https_hosts,
        [status(APPROVED, HostState::Pending, "")]
    );

    // The helper finds the name pointing elsewhere, then gets it served. The
    // server reads the status file about once a second, so a fetch right
    // after a change may still show the state before it.
    for reported in [
        status(APPROVED, HostState::Dns, "203.0.113.9"),
        status(APPROVED, HostState::Ready, ""),
    ] {
        helper_reports(&config, std::slice::from_ref(&reported));
        eventually("the server to report the helper's verdict", || async {
            (server_info(&server).await.auto_https_hosts == [reported.clone()]).then_some(())
        })
        .await;
    }

    // A name outside the approved domains is routed like any other. It only
    // gets no certificate: the server neither tracks nor requests it.
    let other = spawn_owner(&server, UNAPPROVED, spawn_backend(b"WARHAMMER:").await);
    eventually("the second owner to serve its hostname", || async {
        request(http_addr, UNAPPROVED)
            .await
            .starts_with(b"WARHAMMER:GET / HTTP/1.1")
            .then_some(())
    })
    .await;
    assert!(request(http_addr, APPROVED).await.starts_with(b"DND:"));
    let info = server_info(&server).await;
    assert_eq!(
        info.auto_https_hosts,
        [status(APPROVED, HostState::Ready, "")]
    );

    owner.abort();
    other.abort();
    // Shutting down writes whatever was still waiting to be written, so the
    // file now shows everything the server ever tracked.
    server.shutdown().await;
    assert_eq!(requested_names(&requests), [APPROVED]);
    let last_claimed = requests_on_disk(&requests).unwrap().hosts[0].last_claimed;

    // A restarted server remembers the hostname before any owner is back.
    let restarted = start(config.clone()).await;
    assert_eq!(
        server_info(&restarted).await.auto_https_hosts,
        [status(APPROVED, HostState::Ready, "")]
    );
    restarted.shutdown().await;
    assert_eq!(
        requests_on_disk(&requests).unwrap().hosts,
        [RequestedHost {
            host: APPROVED.into(),
            last_claimed,
        }],
        "a restart without claims must leave the requests file alone"
    );
}
