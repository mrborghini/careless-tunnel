//! Integration tests for the owner's loopback client dashboard.

use std::{
    collections::HashMap,
    fmt::Debug,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use assert_cmd::Command;
use careless_tunnel::{
    auto_https::AutoHttpsConfig,
    cli::{OwnerConfig, ServerConfig},
    client_ui::{
        self, CONTENT_SECURITY_POLICY, ClientUi, ClientUiOptions, ClientUiSettings, Mapping,
        OwnerLink, OwnerSpec, RESERVED_INHIBIT_API, ReservedSockets,
    },
    protocol::ProxiedPort,
    tunnel::start_server,
};
use predicates::prelude::*;
use secrecy::SecretString;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket},
    sync::mpsc,
    task::JoinHandle,
    time::{sleep, timeout},
};

const TEST_TOKEN: &str = "0123456789abcdef0123456789abcdef-dashboard-test";
/// Dashboard bind for owners under test: the OS picks a free port and the
/// test reads the real address back from `dashboard.url`, so parallel tests
/// can never race each other for a port.
const ANY_LOOPBACK_PORT: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
const EXPECTED_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
const SERVER: &str = "tunnel.example.com:9000";

// ---------------------------------------------------------------- helpers

struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.body)
            .unwrap_or_else(|error| panic!("invalid JSON ({error}): {}", self.body))
    }

    fn raw(&self) -> String {
        let headers: String = self
            .headers
            .iter()
            .map(|(key, value)| format!("{key}: {value}\n"))
            .collect();
        format!("{headers}\n{}", self.body)
    }
}

/// Minimal HTTP/1.1 client (`Connection: close`), so tests need no extra
/// dependencies and can send arbitrary `Host` / `Origin` headers.
async fn http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> HttpResponse {
    let has = |name: &str| {
        headers
            .iter()
            .any(|(key, _)| key.eq_ignore_ascii_case(name))
    };
    let mut request = format!("{method} {path} HTTP/1.1\r\n");
    if !has("host") {
        request.push_str(&format!("Host: {addr}\r\n"));
    }
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("Connection: close\r\n");
    if let Some(body) = body {
        if !has("content-type") {
            request.push_str("Content-Type: application/json\r\n");
        }
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    request.push_str("\r\n");
    request.push_str(body.unwrap_or_default());

    let mut stream = timeout(Duration::from_secs(5), TcpStream::connect(addr))
        .await
        .expect("connect timed out")
        .expect("connect failed");
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut raw))
        .await
        .expect("response timed out")
        .unwrap();
    parse_response(&raw)
}

fn parse_response(raw: &[u8]) -> HttpResponse {
    let split = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("incomplete HTTP response");
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut body = raw[split + 4..].to_vec();
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .expect("invalid status line");
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(key, value)| (key.trim().to_owned(), value.trim().to_owned()))
        .collect();
    let chunked = headers.iter().any(|(key, value)| {
        key.eq_ignore_ascii_case("transfer-encoding") && value.eq_ignore_ascii_case("chunked")
    });
    if chunked {
        body = decode_chunked(&body);
    }
    HttpResponse {
        status,
        headers,
        body: String::from_utf8(body).expect("non-UTF-8 body"),
    }
}

fn decode_chunked(mut input: &[u8]) -> Vec<u8> {
    let mut output = Vec::new();
    loop {
        let line_end = input
            .windows(2)
            .position(|window| window == b"\r\n")
            .expect("bad chunk header");
        let size_text = String::from_utf8_lossy(&input[..line_end]).into_owned();
        let size = usize::from_str_radix(size_text.split(';').next().unwrap().trim(), 16).unwrap();
        input = &input[line_end + 2..];
        if size == 0 {
            return output;
        }
        output.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "careless-tunnel-ui-{name}-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Dashboard {
    ui: ClientUi,
    link: OwnerLink,
    addr: SocketAddr,
}

async fn start_dashboard(specs: &[&str], config_path: Option<PathBuf>) -> Dashboard {
    start_dashboard_reserving(specs, config_path, ReservedSockets::default()).await
}

async fn start_dashboard_reserving(
    specs: &[&str],
    config_path: Option<PathBuf>,
    reserved: ReservedSockets,
) -> Dashboard {
    let mappings = specs
        .iter()
        .map(|spec| Mapping::new(OwnerSpec::parse(spec).unwrap()))
        .collect();
    let (ui, mut link) = ClientUi::start(ClientUiSettings {
        bind: "127.0.0.1:0".parse().unwrap(),
        server: SERVER.into(),
        target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        mappings,
        command_line: vec![],
        config_path,
        reserved,
    })
    .await
    .unwrap();
    // Mark the initial mappings as seen, like the owner loop does.
    link.specs();
    let addr = ui.local_addr();
    Dashboard { ui, link, addr }
}

async fn status(addr: SocketAddr) -> Value {
    let response = http(addr, "GET", "/api/status", &[], None).await;
    assert_eq!(response.status, 200, "{}", response.body);
    response.json()
}

async fn csrf(addr: SocketAddr) -> String {
    status(addr).await["csrf_token"]
        .as_str()
        .expect("csrf_token")
        .to_owned()
}

/// Sends a state-changing request the way `app.js` does.
async fn mutate(addr: SocketAddr, method: &str, path: &str, body: Option<Value>) -> HttpResponse {
    let token = csrf(addr).await;
    let origin = format!("http://{addr}");
    let body = body.map(|body| body.to_string());
    http(
        addr,
        method,
        path,
        &[("X-CT-CSRF", token.as_str()), ("Origin", origin.as_str())],
        body.as_deref(),
    )
    .await
}

fn specs_of(value: &Value) -> Vec<String> {
    value["mappings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|mapping| mapping["spec"].as_str().unwrap().to_owned())
        .collect()
}

fn parse_all(specs: &[&str]) -> Vec<OwnerSpec> {
    specs
        .iter()
        .map(|spec| OwnerSpec::parse(spec).unwrap())
        .collect()
}

async fn expect_reload(link: &mut OwnerLink) -> Vec<OwnerSpec> {
    timeout(Duration::from_secs(1), link.changed())
        .await
        .expect("the hot-reload channel was not triggered within 1s");
    link.specs()
}

async fn expect_no_reload(link: &mut OwnerLink) {
    assert!(
        timeout(Duration::from_millis(200), link.changed())
            .await
            .is_err(),
        "a rejected request must not trigger a hot reload"
    );
}

/// `(method, path, headers, body)` for a request that must be refused.
type RequestCase<'a> = (&'a str, &'a str, Vec<(&'a str, &'a str)>, Option<&'a str>);

fn assert_strict_headers(response: &HttpResponse) {
    assert_eq!(
        response.header("content-security-policy"),
        Some(EXPECTED_CSP)
    );
    assert_eq!(CONTENT_SECURITY_POLICY, EXPECTED_CSP);
    assert_eq!(response.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(response.header("x-frame-options"), Some("DENY"));
}

/// Claims a loopback port without listening on it, for as long as the
/// returned socket lives: connections to the port are refused, and the OS
/// cannot hand it to anyone else in the meantime.
///
/// Binding a listener and dropping it to "find a free port" is a TOCTOU race:
/// a test running in parallel can take the port before it is used.
fn claim_closed_port() -> (TcpSocket, u16) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind(ANY_LOOPBACK_PORT).unwrap();
    let port = socket.local_addr().unwrap().port();
    (socket, port)
}

fn read_config(path: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn command() -> Command {
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("careless-tunnel"));
    command.env_remove("CARELESS_TUNNEL_TOKEN");
    command
}

// ------------------------------------------------------------------ tests

#[tokio::test]
async fn serves_embedded_assets_with_strict_security_headers() {
    let dashboard = start_dashboard(&["tcp:25565"], None).await;
    for (path, content_type, marker) in [
        ("/", "text/html; charset=utf-8", "<!doctype html>"),
        (
            "/app.js",
            "application/javascript; charset=utf-8",
            "'use strict'",
        ),
        ("/styles.css", "text/css; charset=utf-8", ":root"),
    ] {
        let response = http(dashboard.addr, "GET", path, &[], None).await;
        assert_eq!(response.status, 200, "{path}");
        assert_eq!(
            response.header("content-type"),
            Some(content_type),
            "{path}"
        );
        assert!(response.body.contains(marker), "{path}");
        assert_strict_headers(&response);
    }

    let api = http(dashboard.addr, "GET", "/api/status", &[], None).await;
    assert_eq!(api.status, 200);
    assert!(
        api.header("content-type")
            .unwrap()
            .starts_with("application/json")
    );
    assert_eq!(api.header("cache-control"), Some("no-store"));
    assert_strict_headers(&api);
    let body = api.json();
    assert_eq!(body["state"], "connecting");
    assert_eq!(body["server"], SERVER);
    assert_eq!(body["public_host"], "tunnel.example.com");
    assert_eq!(body["persisted"], false);
    assert_eq!(body["csrf_token"].as_str().unwrap().len(), 64);
    let mapping = &body["mappings"][0];
    assert_eq!(mapping["id"], "tcp:25565");
    assert_eq!(mapping["kind"], "tcp");
    assert_eq!(mapping["label"], "Minecraft Java");
    assert_eq!(mapping["public_port"], 25565);
    assert_eq!(mapping["local_port"], 25565);
    assert_eq!(mapping["target_ip"], "127.0.0.1");
    assert_eq!(mapping["public_address"], "tunnel.example.com:25565");

    let missing = http(dashboard.addr, "GET", "/nope", &[], None).await;
    assert_eq!(missing.status, 404);
    assert_strict_headers(&missing);
    dashboard.ui.shutdown().await;
}

#[tokio::test]
async fn rejects_dns_rebinding_host_headers() {
    let dashboard = start_dashboard(&["tcp:25565"], None).await;
    let port = dashboard.addr.port();
    for host in [
        "evil.com".to_owned(),
        format!("evil.com:{port}"),
        format!("127.0.0.1.evil.com:{port}"),
        format!("localhost:{}", port.wrapping_add(1)),
        format!("192.168.1.10:{port}"),
        // The dashboard's port is mandatory (it is not on port 80).
        "127.0.0.1".to_owned(),
        "localhost".to_owned(),
        "[::1]".to_owned(),
    ] {
        for path in ["/", "/app.js", "/api/status"] {
            let response = http(dashboard.addr, "GET", path, &[("Host", &host)], None).await;
            assert_eq!(response.status, 403, "Host: {host} {path}");
            assert_strict_headers(&response);
            assert!(!response.body.contains("csrf_token"));
        }
    }
    for host in [
        format!("127.0.0.1:{port}"),
        format!("localhost:{port}"),
        format!("[::1]:{port}"),
    ] {
        let response = http(dashboard.addr, "GET", "/", &[("Host", &host)], None).await;
        assert_eq!(response.status, 200, "Host: {host}");
    }
    dashboard.ui.shutdown().await;
}

#[tokio::test]
async fn state_changes_require_the_csrf_token_and_a_local_origin() {
    let mut dashboard = start_dashboard(&["tcp:25565"], None).await;
    let addr = dashboard.addr;
    let token = csrf(addr).await;
    let token = token.as_str();
    let wrong_token = "0".repeat(64);
    let body = r#"{"spec":"tcp:7777"}"#;
    let local_origin = format!("http://{addr}");

    let port = addr.port();
    let wrong_port = format!("http://127.0.0.1:{}", port.wrapping_add(1));
    let no_port = "http://127.0.0.1".to_owned();
    let other_alias = format!("http://localhost:{port}");
    let other_alias_v6 = format!("http://[::1]:{port}");
    let https_origin = format!("https://127.0.0.1:{port}");
    let local = ("Origin", local_origin.as_str());
    let update = r#"{"revision":1,"spec":"tcp:25566"}"#;

    let mut cases: Vec<RequestCase> = vec![
        ("POST", "/api/mappings", vec![], Some(body)),
        ("POST", "/api/mappings", vec![local], Some(body)),
        (
            "POST",
            "/api/mappings",
            vec![("X-CT-CSRF", wrong_token.as_str()), local],
            Some(body),
        ),
        (
            "POST",
            "/api/mappings",
            vec![
                ("X-CT-CSRF", token),
                local,
                ("Sec-Fetch-Site", "cross-site"),
            ],
            Some(body),
        ),
        (
            "POST",
            "/api/mappings",
            vec![("X-CT-CSRF", token), local, local],
            Some(body),
        ),
        (
            "PUT",
            "/api/mappings",
            vec![local],
            Some(r#"{"mappings":[]}"#),
        ),
        ("DELETE", "/api/mappings/tcp:25565", vec![local], None),
        ("POST", "/api/reconnect", vec![local], None),
    ];
    // A valid CSRF token is not enough: every change also needs an Origin
    // naming exactly this dashboard, under the same name as the Host header.
    for origin in [
        None,
        Some("https://evil.com"),
        Some("null"),
        Some(wrong_port.as_str()),
        Some(no_port.as_str()),
        Some(https_origin.as_str()),
        Some(other_alias.as_str()),
        Some(other_alias_v6.as_str()),
    ] {
        let mut headers = vec![("X-CT-CSRF", token)];
        headers.extend(origin.map(|origin| ("Origin", origin)));
        cases.extend([
            ("POST", "/api/mappings", headers.clone(), Some(body)),
            (
                "PUT",
                "/api/mappings",
                headers.clone(),
                Some(r#"{"mappings":[]}"#),
            ),
            (
                "PUT",
                "/api/mappings/tcp:25565",
                headers.clone(),
                Some(update),
            ),
            ("DELETE", "/api/mappings/0", headers.clone(), None),
            ("POST", "/api/reconnect", headers, None),
        ]);
    }
    for (method, path, headers, body) in cases {
        let response = http(addr, method, path, &headers, body).await;
        assert_eq!(response.status, 403, "{method} {path} {headers:?}");
        assert!(
            response.json()["error"]
                .as_str()
                .unwrap()
                .starts_with("forbidden")
        );
        assert_strict_headers(&response);
    }
    expect_no_reload(&mut dashboard.link).await;
    assert_eq!(specs_of(&status(addr).await), ["tcp:25565"]);

    let accepted = http(
        addr,
        "POST",
        "/api/mappings",
        &[("X-CT-CSRF", token), local],
        Some(body),
    )
    .await;
    assert_eq!(accepted.status, 201, "{}", accepted.body);

    // A page opened as http://localhost:<port> is its own origin and works
    // when Host and Origin agree.
    let localhost = format!("localhost:{port}");
    let accepted = http(
        addr,
        "POST",
        "/api/mappings",
        &[
            ("Host", localhost.as_str()),
            ("X-CT-CSRF", token),
            ("Origin", other_alias.as_str()),
        ],
        Some(r#"{"spec":"udp:19132"}"#),
    )
    .await;
    assert_eq!(accepted.status, 201, "{}", accepted.body);
    dashboard.ui.shutdown().await;
}

#[tokio::test]
async fn adding_a_mapping_persists_atomically_updates_status_and_hot_reloads() {
    let temp = TempDir::new("add");
    let config_path = temp.file("mappings.json");
    let mut dashboard =
        start_dashboard(&["domain:dnd.example.com:30000"], Some(config_path.clone())).await;
    let addr = dashboard.addr;

    let response = mutate(
        addr,
        "POST",
        "/api/mappings",
        Some(json!({ "spec": "TCP:25565", "label": "  Survival world " })),
    )
    .await;
    assert_eq!(response.status, 201, "{}", response.body);
    let body = response.json();
    assert_eq!(
        specs_of(&body),
        ["domain:dnd.example.com:30000", "tcp:25565"]
    );
    assert_eq!(body["mappings"][0]["label"], "Foundry VTT");
    assert_eq!(
        body["mappings"][0]["public_address"],
        "https://dnd.example.com"
    );
    assert_eq!(body["mappings"][1]["label"], "Survival world");
    assert_eq!(body["mappings"][1]["custom_label"], true);

    let reloaded = expect_reload(&mut dashboard.link).await;
    assert_eq!(
        reloaded,
        parse_all(&["domain:dnd.example.com:30000", "tcp:25565"])
    );
    let (ports, domains) = dashboard.link.mappings();
    assert_eq!((ports.len(), domains.len()), (1, 2));

    let saved = read_config(&config_path);
    assert_eq!(
        saved,
        json!({
            "version": 1,
            "mappings": [
                { "spec": "domain:dnd.example.com:30000" },
                { "spec": "tcp:25565", "label": "Survival world" }
            ]
        })
    );
    let entries: Vec<_> = std::fs::read_dir(&temp.0)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(
        entries,
        ["mappings.json"],
        "temporary files must not remain"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&config_path)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    let current = status(addr).await;
    assert_eq!(current["persisted"], true);
    assert!(
        current["config_path"]
            .as_str()
            .unwrap()
            .ends_with("mappings.json")
    );
    assert_eq!(specs_of(&current), specs_of(&body));
    dashboard.ui.shutdown().await;
}

#[tokio::test]
async fn removing_mappings_hot_reloads_and_can_pause_the_owner() {
    let temp = TempDir::new("remove");
    let config_path = temp.file("mappings.json");
    let mut dashboard = start_dashboard(
        &["tcp:25565", "udp:19132", "http:app.example.com:8080"],
        Some(config_path.clone()),
    )
    .await;
    let addr = dashboard.addr;

    let response = mutate(addr, "DELETE", "/api/mappings/tcp%3A25565", None).await;
    assert_eq!(response.status, 200, "{}", response.body);
    assert_eq!(
        expect_reload(&mut dashboard.link).await,
        parse_all(&["udp:19132", "http:app.example.com:8080"])
    );

    // Specs are matched canonically (case and trailing dot do not matter).
    let response = mutate(
        addr,
        "DELETE",
        "/api/mappings/HTTP:App.Example.com.:8080",
        None,
    )
    .await;
    assert_eq!(response.status, 200, "{}", response.body);
    assert_eq!(
        expect_reload(&mut dashboard.link).await,
        parse_all(&["udp:19132"])
    );

    let response = mutate(addr, "DELETE", "/api/mappings/0", None).await;
    assert_eq!(response.status, 200, "{}", response.body);
    assert!(expect_reload(&mut dashboard.link).await.is_empty());
    assert_eq!(dashboard.link.mappings(), (vec![], vec![]));
    assert_eq!(
        read_config(&config_path),
        json!({ "version": 1, "mappings": [] })
    );

    for missing in ["0", "tcp:25565"] {
        let response = mutate(addr, "DELETE", &format!("/api/mappings/{missing}"), None).await;
        assert_eq!(response.status, 404, "{missing}");
    }
    let response = mutate(addr, "DELETE", "/api/mappings/not-a-spec", None).await;
    assert_eq!(response.status, 400);
    expect_no_reload(&mut dashboard.link).await;
    dashboard.ui.shutdown().await;
}

#[tokio::test]
async fn invalid_mappings_are_rejected_with_400() {
    let mut dashboard = start_dashboard(&["domain:dnd.example.com:30000", "tcp:25565"], None).await;
    let addr = dashboard.addr;
    let token_spec = format!("token:{TEST_TOKEN}");
    for spec in [
        "domain:bad_host!.example.com:30000",
        "domain:nodot:30000",
        "domain:127.0.0.1:30000",
        "tcp:0",
        "udp:0",
        "udp:65536",
        "domain:play.example.com:0",
        "tcp:25565",
        "domain:DND.example.com:30000",
        "http:dnd.example.com:8080",
        "ip:127.0.0.1",
        "ftp:21",
        "",
        token_spec.as_str(),
    ] {
        let response = mutate(addr, "POST", "/api/mappings", Some(json!({ "spec": spec }))).await;
        assert_eq!(response.status, 400, "{spec}: {}", response.body);
        let error = response.json()["error"].as_str().unwrap().to_owned();
        assert!(!error.is_empty());
        assert!(!error.contains(TEST_TOKEN), "{error}");
    }
    let long_label = "x".repeat(65);
    let response = mutate(
        addr,
        "POST",
        "/api/mappings",
        Some(json!({ "spec": "tcp:7777", "label": long_label })),
    )
    .await;
    assert_eq!(response.status, 400);

    let token = csrf(addr).await;
    let origin = format!("http://{addr}");
    let csrf_header = [("X-CT-CSRF", token.as_str()), ("Origin", origin.as_str())];
    let malformed = http(
        addr,
        "POST",
        "/api/mappings",
        &csrf_header,
        Some("{not json"),
    )
    .await;
    assert_eq!(malformed.status, 400);
    let unknown_field = http(
        addr,
        "POST",
        "/api/mappings",
        &csrf_header,
        Some(r#"{"spec":"tcp:7777","token":"x"}"#),
    )
    .await;
    assert!(unknown_field.status == 400 || unknown_field.status == 422);
    let wrong_type = http(
        addr,
        "POST",
        "/api/mappings",
        &[
            ("X-CT-CSRF", token.as_str()),
            ("Origin", origin.as_str()),
            ("Content-Type", "text/plain"),
        ],
        Some(r#"{"spec":"tcp:7777"}"#),
    )
    .await;
    assert_eq!(wrong_type.status, 415);
    let oversized = format!(
        r#"{{"spec":"tcp:7777","label":"{}"}}"#,
        "x".repeat(20 * 1024)
    );
    let too_large = http(
        addr,
        "POST",
        "/api/mappings",
        &csrf_header,
        Some(&oversized),
    )
    .await;
    assert_eq!(too_large.status, 413);

    expect_no_reload(&mut dashboard.link).await;
    assert_eq!(
        specs_of(&status(addr).await),
        ["domain:dnd.example.com:30000", "tcp:25565"]
    );
    dashboard.ui.shutdown().await;
}

#[tokio::test]
async fn replacing_mappings_checks_the_revision_and_hot_reloads() {
    let mut dashboard = start_dashboard(&["tcp:25565"], None).await;
    let addr = dashboard.addr;
    let revision = status(addr).await["revision"].as_u64().unwrap();

    let stale = mutate(
        addr,
        "PUT",
        "/api/mappings",
        Some(json!({ "revision": revision + 1, "mappings": [{ "spec": "tcp:7777" }] })),
    )
    .await;
    assert_eq!(stale.status, 409);
    expect_no_reload(&mut dashboard.link).await;

    let response = mutate(
        addr,
        "PUT",
        "/api/mappings",
        Some(json!({
            "revision": revision,
            "mappings": [
                { "spec": "tcp:25566", "label": "Creative world" },
                { "spec": "udp:19132" }
            ]
        })),
    )
    .await;
    assert_eq!(response.status, 200, "{}", response.body);
    let body = response.json();
    assert_eq!(body["revision"].as_u64().unwrap(), revision + 1);
    assert_eq!(body["mappings"][0]["label"], "Creative world");
    assert_eq!(body["mappings"][1]["label"], "Minecraft Bedrock");
    assert_eq!(
        expect_reload(&mut dashboard.link).await,
        parse_all(&["tcp:25566", "udp:19132"])
    );

    let duplicate = mutate(
        addr,
        "PUT",
        "/api/mappings",
        Some(json!({ "mappings": [{ "spec": "tcp:1" }, { "spec": "tcp:1" }] })),
    )
    .await;
    assert_eq!(duplicate.status, 400);
    dashboard.ui.shutdown().await;
}

#[tokio::test]
async fn reconnect_requests_trigger_the_reload_channel() {
    let mut dashboard = start_dashboard(&["tcp:25565"], None).await;
    let response = mutate(dashboard.addr, "POST", "/api/reconnect", None).await;
    assert_eq!(response.status, 202, "{}", response.body);
    assert_eq!(
        expect_reload(&mut dashboard.link).await,
        parse_all(&["tcp:25565"])
    );
    dashboard.ui.shutdown().await;
}

#[tokio::test]
async fn local_port_probe_reports_whether_the_app_is_listening() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let open_port = listener.local_addr().unwrap().port();
    let (_closed, closed_port) = claim_closed_port();
    let open_spec = format!("tcp:{open_port}");
    let closed_spec = format!("domain:app.example.com:{closed_port}");
    let dashboard = start_dashboard(&[&open_spec, &closed_spec, "udp:19132"], None).await;

    let body = status(dashboard.addr).await;
    assert_eq!(body["mappings"][0]["local_reachable"], true);
    assert_eq!(body["mappings"][1]["local_reachable"], false);
    assert!(body["mappings"][2]["local_reachable"].is_null());

    // Probe results are cached briefly, so the change shows up within a
    // couple of seconds rather than on the very next request.
    drop(listener);
    let started = Instant::now();
    while status(dashboard.addr).await["mappings"][0]["local_reachable"] != false {
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "a stopped app must be reported as unreachable"
        );
        sleep(Duration::from_millis(100)).await;
    }
    dashboard.ui.shutdown().await;
}

#[tokio::test]
async fn editing_one_mapping_checks_the_revision_and_skips_label_only_reloads() {
    let temp = TempDir::new("update");
    let config_path = temp.file("mappings.json");
    let mut dashboard = start_dashboard(
        &["tcp:25565", "domain:dnd.example.com:30000"],
        Some(config_path.clone()),
    )
    .await;
    let addr = dashboard.addr;
    let revision = status(addr).await["revision"].as_u64().unwrap();

    // Renaming keeps the tunnel up: no renegotiation for a label.
    let renamed = mutate(
        addr,
        "PUT",
        "/api/mappings/tcp%3A25565",
        Some(json!({ "revision": revision, "spec": "tcp:25565", "label": "Survival" })),
    )
    .await;
    assert_eq!(renamed.status, 200, "{}", renamed.body);
    let body = renamed.json();
    assert_eq!(body["mappings"][0]["label"], "Survival");
    assert_eq!(body["revision"].as_u64().unwrap(), revision + 1);
    expect_no_reload(&mut dashboard.link).await;
    assert_eq!(
        read_config(&config_path)["mappings"][0],
        json!({ "spec": "tcp:25565", "label": "Survival" })
    );

    // A second tab still holding the old revision cannot overwrite it.
    let stale = mutate(
        addr,
        "PUT",
        "/api/mappings/tcp:25565",
        Some(json!({ "revision": revision, "spec": "tcp:25566" })),
    )
    .await;
    assert_eq!(stale.status, 409, "{}", stale.body);
    expect_no_reload(&mut dashboard.link).await;

    let current = revision + 1;
    for (path, spec, expected) in [
        ("/api/mappings/tcp:7777", "tcp:7778", 404),
        ("/api/mappings/5", "tcp:7778", 404),
        ("/api/mappings/not-a-spec", "tcp:7778", 400),
        // Would duplicate the other mapping's route.
        ("/api/mappings/tcp:25565", "http:dnd.example.com:8080", 400),
        ("/api/mappings/tcp:25565", "tcp:0", 400),
    ] {
        let response = mutate(
            addr,
            "PUT",
            path,
            Some(json!({ "revision": current, "spec": spec })),
        )
        .await;
        assert_eq!(
            response.status, expected,
            "{path} {spec}: {}",
            response.body
        );
    }
    for body in [
        json!({ "spec": "tcp:25566" }),
        json!({ "revision": current, "spec": "tcp:25566", "token": "x" }),
    ] {
        let response = mutate(addr, "PUT", "/api/mappings/0", Some(body)).await;
        assert!(
            response.status == 400 || response.status == 422,
            "{}",
            response.body
        );
    }
    expect_no_reload(&mut dashboard.link).await;

    // Changing the spec renegotiates; the name and position are kept.
    let moved = mutate(
        addr,
        "PUT",
        "/api/mappings/0",
        Some(json!({ "revision": current, "spec": "tcp:25566", "label": "Survival" })),
    )
    .await;
    assert_eq!(moved.status, 200, "{}", moved.body);
    assert_eq!(
        specs_of(&moved.json()),
        ["tcp:25566", "domain:dnd.example.com:30000"]
    );
    assert_eq!(
        expect_reload(&mut dashboard.link).await,
        parse_all(&["tcp:25566", "domain:dnd.example.com:30000"])
    );
    dashboard.ui.shutdown().await;
}

#[tokio::test]
async fn mutating_routes_refuse_unexpected_or_oversized_bodies() {
    let mut dashboard = start_dashboard(&["tcp:25565"], None).await;
    let addr = dashboard.addr;
    let revision = status(addr).await["revision"].as_u64().unwrap();
    let huge = "x".repeat(20 * 1024);
    let cases = [
        (
            "POST",
            "/api/mappings",
            json!({ "spec": "tcp:7777", "label": huge }).to_string(),
        ),
        (
            "PUT",
            "/api/mappings",
            json!({ "mappings": [{ "spec": "tcp:7777", "label": huge }] }).to_string(),
        ),
        (
            "PUT",
            "/api/mappings/tcp:25565",
            json!({ "revision": revision, "spec": "tcp:7777", "label": huge }).to_string(),
        ),
        ("DELETE", "/api/mappings/tcp:25565", huge.clone()),
        ("POST", "/api/reconnect", huge.clone()),
        // Routes without a body refuse even a small one.
        ("DELETE", "/api/mappings/tcp:25565", "{}".to_owned()),
        ("POST", "/api/reconnect", "{}".to_owned()),
    ];
    for (method, path, body) in cases {
        let token = csrf(addr).await;
        let origin = format!("http://{addr}");
        let response = http(
            addr,
            method,
            path,
            &[("X-CT-CSRF", token.as_str()), ("Origin", origin.as_str())],
            Some(&body),
        )
        .await;
        assert_eq!(
            response.status,
            413,
            "{method} {path} ({} bytes): {}",
            body.len(),
            response.body
        );
    }
    expect_no_reload(&mut dashboard.link).await;
    assert_eq!(specs_of(&status(addr).await), ["tcp:25565"]);
    dashboard.ui.shutdown().await;
}

/// Forwarding public traffic to the dashboard would let anyone on the
/// internet read its CSRF token and rewrite what this computer shares; the
/// inhibitor API would let them keep it from powering off.
#[tokio::test]
async fn mappings_cannot_target_the_dashboard_or_the_inhibitor_api() {
    let (_inhibit, inhibit_port) = claim_closed_port();
    let inhibit: SocketAddr = SocketAddr::from(([127, 0, 0, 1], inhibit_port));
    let mut dashboard = start_dashboard_reserving(
        &["tcp:25565"],
        None,
        ReservedSockets::default().with(inhibit, RESERVED_INHIBIT_API),
    )
    .await;
    let addr = dashboard.addr;
    let ui_port = addr.port();
    let revision = status(addr).await["revision"].as_u64().unwrap();

    let blocked = [
        format!("tcp:{ui_port}"),
        format!("domain:app.example.com:{ui_port}"),
        format!("tls:app.example.com:{inhibit_port}"),
        format!("tcp:{inhibit_port}"),
    ];
    for spec in &blocked {
        let added = mutate(addr, "POST", "/api/mappings", Some(json!({ "spec": spec }))).await;
        assert_eq!(added.status, 400, "{spec}: {}", added.body);
        let error = added.json()["error"].as_str().unwrap().to_owned();
        assert!(error.contains("choose another local port"), "{error}");

        let replaced = mutate(
            addr,
            "PUT",
            "/api/mappings",
            Some(json!({ "mappings": [{ "spec": "tcp:25565" }, { "spec": spec }] })),
        )
        .await;
        assert_eq!(replaced.status, 400, "{spec}: {}", replaced.body);

        let updated = mutate(
            addr,
            "PUT",
            "/api/mappings/0",
            Some(json!({ "revision": revision, "spec": spec })),
        )
        .await;
        assert_eq!(updated.status, 400, "{spec}: {}", updated.body);
    }
    // UDP never reaches the dashboard's TCP listener.
    let udp = mutate(
        addr,
        "POST",
        "/api/mappings",
        Some(json!({ "spec": format!("udp:{ui_port}") })),
    )
    .await;
    assert_eq!(udp.status, 201, "{}", udp.body);
    assert_eq!(
        expect_reload(&mut dashboard.link).await,
        parse_all(&["tcp:25565", &format!("udp:{ui_port}")])
    );
    dashboard.ui.shutdown().await;
}

/// A client that disconnects mid-request never leaves the saved file, the
/// dashboard state, and the owner disagreeing: whatever happened is
/// reflected consistently everywhere.
#[tokio::test]
async fn a_disconnecting_client_never_leaves_a_half_applied_edit() {
    let temp = TempDir::new("cancel");
    let config_path = temp.file("mappings.json");
    let mut dashboard = start_dashboard(&["tcp:25565"], Some(config_path.clone())).await;
    let addr = dashboard.addr;
    let token = csrf(addr).await;
    for port in 7000..7010 {
        let body = format!(r#"{{"spec":"tcp:{port}"}}"#);
        let request = format!(
            "POST /api/mappings HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\n\
             X-CT-CSRF: {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        drop(stream);
    }
    sleep(Duration::from_millis(300)).await;

    // On a busy machine an edit can still be in flight and land between the
    // three reads below, so read again until they agree. Only a disagreement
    // that outlasts every in-flight edit is a half-applied one.
    let started = Instant::now();
    loop {
        let shown = specs_of(&status(addr).await);
        let saved = match std::fs::read_to_string(&config_path) {
            Ok(text) => specs_of(&serde_json::from_str(&text).unwrap()),
            // Nothing was applied, so nothing was saved either.
            Err(_) => vec!["tcp:25565".to_owned()],
        };
        let published: Vec<String> = dashboard
            .link
            .specs()
            .iter()
            .map(ToString::to_string)
            .collect();
        if shown == saved && shown == published {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "half-applied edit: shown {shown:?}, saved {saved:?}, published {published:?}"
        );
        sleep(Duration::from_millis(50)).await;
    }
    dashboard.ui.shutdown().await;
}

#[test]
fn cli_refuses_a_non_loopback_ui_bind() {
    for bind in ["0.0.0.0:24532", "[::]:24532", "192.168.1.10:24532"] {
        command()
            .args([
                "tcp:25565",
                "token:0123456789abcdef0123456789abcdef",
                "--server",
                "127.0.0.1",
                "--ui-bind",
                bind,
            ])
            .assert()
            .failure()
            .code(1)
            .stderr(predicate::str::contains("not a loopback address"));
    }
}

/// With `--config`, mappings may come from the file, so the command line may
/// omit them; reaching the token check proves the specs were accepted.
#[test]
fn cli_accepts_owner_without_specs_when_a_config_file_is_given() {
    command()
        .args([
            "token:short",
            "--server",
            "127.0.0.1",
            "--config",
            "mappings.json",
        ])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "token must contain at least 32 bytes",
        ));
    command()
        .args(["token:short", "--server", "127.0.0.1"])
        .assert()
        .failure()
        .code(1)
        .stderr(predicate::str::contains(
            "at least one port or domain specification is required",
        ));
}

/// Spawns a TCP backend that echoes `prefix + request` after the client
/// finishes writing.
async fn spawn_echo(prefix: &'static [u8]) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buffer = Vec::new();
                if stream.read_to_end(&mut buffer).await.is_ok() {
                    let _ = stream.write_all(prefix).await;
                    let _ = stream.write_all(&buffer).await;
                    let _ = stream.shutdown().await;
                }
            });
        }
    });
    port
}

async fn send_http(addr: SocketAddr, request: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut response = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
        .await
        .unwrap()
        .unwrap();
    response
}

async fn wait_for_state(addr: SocketAddr, expected: &str) -> Duration {
    let started = Instant::now();
    loop {
        let body = status(addr).await;
        if body["state"] == expected {
            return started.elapsed();
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "owner never reached `{expected}`: {body}"
        );
        sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn dashboard_hot_reloads_a_live_owner_without_exposing_the_token() {
    let token = || SecretString::from(TEST_TOKEN.to_owned());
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
    let http_addr = server.http_addr().unwrap();
    let backend_port = spawn_echo(b"BACKEND:").await;
    let temp = TempDir::new("e2e");
    let config_path = temp.file("mappings.json");

    // No mappings at all: the owner starts paused and is driven from the UI.
    let mut owner = tokio::spawn(client_ui::run_owner(
        OwnerConfig {
            ports: vec![],
            domains: vec![],
            target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            token: token(),
            server: server.quic_addr().to_string(),
            poweroff_after: None,
            inhibit_api: "127.0.0.1:9909".parse().unwrap(),
        },
        ClientUiOptions {
            bind: Some(ANY_LOOPBACK_PORT),
            config_path: Some(config_path.clone()),
        },
    ));
    // dashboard.url next to the config file tells scripts the real address,
    // including the port the OS picked.
    let ui_addr = wait_for_dashboard(&temp, &mut owner).await;
    assert_private(&temp.file("dashboard.url"));
    wait_for_state(ui_addr, "paused").await;

    let spec = format!("http:alpha.example.com:{backend_port}");
    let response = mutate(
        ui_addr,
        "POST",
        "/api/mappings",
        Some(json!({ "spec": spec })),
    )
    .await;
    assert_eq!(response.status, 201, "{}", response.body);
    let elapsed = wait_for_state(ui_addr, "connected").await;
    assert!(
        elapsed < Duration::from_secs(3),
        "renegotiation took {elapsed:?}"
    );

    let request = b"GET / HTTP/1.1\r\nHost: alpha.example.com\r\n\r\n";
    let routed = send_http(http_addr, request).await;
    assert!(routed.starts_with(b"BACKEND:GET / HTTP/1.1"), "{routed:?}");
    let body = status(ui_addr).await;
    assert_eq!(body["connected"], true);
    assert_eq!(body["mappings"][0]["local_reachable"], true);
    assert!(body["connected_since"].as_u64().unwrap() > 0);
    // This server leaves HTTPS to the app: a plain HTTP name stays one.
    assert_eq!(
        body["mappings"][0]["public_address"],
        "http://alpha.example.com"
    );
    assert_eq!(body["mappings"][0]["setup"], Value::Null);
    assert_eq!(body["server_ip"], "127.0.0.1");

    for path in ["/", "/app.js", "/styles.css", "/api/status"] {
        let response = http(ui_addr, "GET", path, &[], None).await;
        assert_eq!(response.status, 200);
        let raw = response.raw();
        assert!(!raw.contains(TEST_TOKEN), "{path} leaked the tunnel token");
        assert!(
            !raw.contains("CARELESS_TUNNEL_TOKEN"),
            "{path} mentions the token variable"
        );
    }
    let saved = std::fs::read_to_string(&config_path).unwrap();
    assert!(!saved.contains(TEST_TOKEN));

    // Removing the last mapping pauses the owner and releases the route.
    let response = mutate(ui_addr, "DELETE", "/api/mappings/0", None).await;
    assert_eq!(response.status, 200, "{}", response.body);
    wait_for_state(ui_addr, "paused").await;
    let started = Instant::now();
    loop {
        let response = send_http(http_addr, request).await;
        if !response.starts_with(b"BACKEND:") {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "route was never released"
        );
        sleep(Duration::from_millis(50)).await;
    }

    owner.abort();
    let _ = owner.await;
    server.shutdown().await;
}

/// Waits for the owner to write `dashboard.url`. If `run_owner` returns or
/// panics first, fails at once with its outcome instead of timing out.
async fn wait_for_ready_file<T: Debug>(temp: &TempDir, owner: &mut JoinHandle<T>) -> String {
    let path = temp.file("dashboard.url");
    let started = Instant::now();
    loop {
        if let Ok(content) = std::fs::read_to_string(&path) {
            return content;
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "dashboard.url was never written"
        );
        tokio::select! {
            outcome = &mut *owner => {
                panic!("the owner stopped before writing dashboard.url: {outcome:?}")
            }
            () = sleep(Duration::from_millis(20)) => {}
        }
    }
}

/// Waits for the owner's dashboard and returns the address it really serves
/// on, as published in `dashboard.url`.
async fn wait_for_dashboard<T: Debug>(temp: &TempDir, owner: &mut JoinHandle<T>) -> SocketAddr {
    let ready = wait_for_ready_file(temp, owner).await;
    let addr: SocketAddr = ready
        .strip_suffix('\n')
        .and_then(|line| line.strip_prefix("http://"))
        .and_then(|addr| addr.parse().ok())
        .unwrap_or_else(|| panic!("dashboard.url is not `http://<addr>\\n`: {ready:?}"));
    assert_eq!(addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST), "{ready:?}");
    assert_ne!(addr.port(), 0, "{ready:?}");
    addr
}

fn assert_private(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{}", path.display());
    }
    #[cfg(not(unix))]
    assert!(path.exists());
}

fn owner_config(server: String, specs: &[&str]) -> OwnerConfig {
    let (ports, domains) = client_ui_routes(specs);
    OwnerConfig {
        ports,
        domains,
        target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        token: SecretString::from(TEST_TOKEN.to_owned()),
        server,
        poweroff_after: None,
        inhibit_api: "127.0.0.1:9909".parse().unwrap(),
    }
}

fn client_ui_routes(
    specs: &[&str],
) -> (
    Vec<careless_tunnel::protocol::PortSpec>,
    Vec<careless_tunnel::domain::DomainSpec>,
) {
    let values: Vec<String> = specs.iter().map(|spec| (*spec).to_owned()).collect();
    careless_tunnel::cli::parse_mapping_specs(&values).unwrap()
}

/// A UDP socket that swallows QUIC handshakes, so a connection attempt to it
/// hangs until the handshake timeout. Returns the socket and its address.
async fn black_hole() -> (tokio::net::UdpSocket, String) {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap().to_string();
    (socket, addr)
}

/// Without a dashboard (--no-ui, or its port is taken), `dashboard.url` says
/// `headless` so installers do not point people at a dead address.
#[tokio::test]
async fn ready_file_says_headless_without_a_dashboard() {
    let (_hole, server) = black_hole().await;
    let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let occupied_addr = occupied.local_addr().unwrap();
    for bind in [None, Some(occupied_addr)] {
        let temp = TempDir::new("headless");
        let config_path = temp.file("mappings.json");
        // A stale file from an earlier run is replaced.
        std::fs::write(temp.file("dashboard.url"), "http://127.0.0.1:1\n").unwrap();
        let owner = tokio::spawn(client_ui::run_owner(
            owner_config(server.clone(), &["tcp:25565"]),
            ClientUiOptions {
                bind,
                config_path: Some(config_path),
            },
        ));
        let started = Instant::now();
        let ready = loop {
            let ready = std::fs::read_to_string(temp.file("dashboard.url")).unwrap_or_default();
            if ready == "headless\n" {
                break ready;
            }
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "{bind:?}: expected `headless`, found {ready:?}"
            );
            sleep(Duration::from_millis(20)).await;
        };
        assert_eq!(ready, "headless\n");
        assert_private(&temp.file("dashboard.url"));
        owner.abort();
        let _ = owner.await;
    }
    drop(occupied);
}

/// A dashboard edit while the owner is still stuck in a handshake (server
/// offline or slow) starts a new attempt with the new mappings at once,
/// instead of waiting for the old attempt to time out.
#[tokio::test]
async fn edits_restart_a_pending_connection_attempt() {
    let (hole, server) = black_hole().await;
    // The config file is only here so dashboard.url reports the real address.
    let temp = TempDir::new("pending");
    let mut owner = tokio::spawn(client_ui::run_owner(
        owner_config(server, &["tcp:25565"]),
        ClientUiOptions {
            bind: Some(ANY_LOOPBACK_PORT),
            config_path: Some(temp.file("mappings.json")),
        },
    ));
    let ui_addr = wait_for_dashboard(&temp, &mut owner).await;
    let mut buffer = vec![0_u8; 2048];
    let (_, first) = timeout(Duration::from_secs(5), hole.recv_from(&mut buffer))
        .await
        .expect("the owner never tried to connect")
        .unwrap();

    let added = mutate(
        ui_addr,
        "POST",
        "/api/mappings",
        Some(json!({ "spec": "tcp:7777" })),
    )
    .await;
    assert_eq!(added.status, 201, "{}", added.body);
    // Each attempt uses a fresh QUIC endpoint (a new source port). The old
    // attempt would only give up after the 10 s handshake timeout.
    let started = Instant::now();
    loop {
        let (_, from) = timeout(Duration::from_secs(3), hole.recv_from(&mut buffer))
            .await
            .expect("no new connection attempt after the edit")
            .unwrap();
        if from != first {
            break;
        }
    }
    assert!(started.elapsed() < Duration::from_secs(3));
    owner.abort();
    let _ = owner.await;
}

/// The saved file wins over the startup command for the same route: a
/// command-line mapping moved to another local port in the dashboard must
/// survive a restart instead of clashing with the original.
#[tokio::test]
async fn saved_edits_of_command_line_mappings_survive_a_restart() {
    let (_hole, server) = black_hole().await;
    let temp = TempDir::new("restart");
    let config_path = temp.file("mappings.json");
    let command_line = ["domain:dnd.example.com:30000", "tcp:25565"];

    let mut owner = tokio::spawn(client_ui::run_owner(
        owner_config(server.clone(), &command_line),
        ClientUiOptions {
            bind: Some(ANY_LOOPBACK_PORT),
            config_path: Some(config_path.clone()),
        },
    ));
    let ui_addr = wait_for_dashboard(&temp, &mut owner).await;
    let current = status(ui_addr).await;
    assert_eq!(
        specs_of(&current),
        ["domain:dnd.example.com:30000", "tcp:25565"]
    );
    let revision = current["revision"].as_u64().unwrap();
    let moved = mutate(
        ui_addr,
        "PUT",
        "/api/mappings/domain:dnd.example.com:30000",
        Some(
            json!({ "revision": revision, "spec": "domain:dnd.example.com:30001", "label": "D&D" }),
        ),
    )
    .await;
    assert_eq!(moved.status, 200, "{}", moved.body);
    assert_eq!(moved.json()["mappings"][0]["from_command_line"], true);
    owner.abort();
    let _ = owner.await;
    std::fs::remove_file(temp.file("dashboard.url")).unwrap();

    // Restart with the same command line and config file.
    let mut owner = tokio::spawn(client_ui::run_owner(
        owner_config(server, &command_line),
        ClientUiOptions {
            bind: Some(ANY_LOOPBACK_PORT),
            config_path: Some(config_path),
        },
    ));
    let ui_addr = wait_for_dashboard(&temp, &mut owner).await;
    let current = status(ui_addr).await;
    assert_eq!(
        specs_of(&current),
        ["domain:dnd.example.com:30001", "tcp:25565"]
    );
    assert_eq!(current["mappings"][0]["label"], "D&D");
    assert_eq!(current["mappings"][0]["from_command_line"], true);
    owner.abort();
    let _ = owner.await;
}

/// Startup refuses a saved mapping that points at the dashboard and names
/// the file to fix.
#[tokio::test]
async fn startup_refuses_saved_mappings_to_the_dashboard_port() {
    let temp = TempDir::new("reserved");
    let config_path = temp.file("mappings.json");
    // Startup must refuse before binding anything; the claim keeps the port
    // ours regardless, so no other test can be sharing it.
    let (_ui_socket, ui_port) = claim_closed_port();
    let ui_addr = SocketAddr::from(([127, 0, 0, 1], ui_port));
    std::fs::write(
        &config_path,
        json!({ "version": 1, "mappings": [{ "spec": format!("tcp:{}", ui_addr.port()) }] })
            .to_string(),
    )
    .unwrap();
    let error = client_ui::run_owner(
        owner_config("127.0.0.1:9".into(), &[]),
        ClientUiOptions {
            bind: Some(ui_addr),
            config_path: Some(config_path.clone()),
        },
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(error.contains("mappings.json"), "{error}");
    assert!(error.contains("client dashboard"), "{error}");
    assert!(!temp.file("dashboard.url").exists());
}

// ------------------------------------------------- what the server offers

/// Starts an owner with no mappings against `server` and returns its
/// dashboard address once the server has described itself.
async fn start_paused_owner(
    server: SocketAddr,
    temp: &TempDir,
) -> (JoinHandle<careless_tunnel::error::Result<()>>, SocketAddr) {
    let mut owner = tokio::spawn(client_ui::run_owner(
        OwnerConfig {
            ports: vec![],
            domains: vec![],
            target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            token: SecretString::from(TEST_TOKEN.to_owned()),
            server: server.to_string(),
            poweroff_after: None,
            inhibit_api: "127.0.0.1:9909".parse().unwrap(),
        },
        ClientUiOptions {
            bind: Some(ANY_LOOPBACK_PORT),
            config_path: Some(temp.file("mappings.json")),
        },
    ));
    let ui_addr = wait_for_dashboard(temp, &mut owner).await;
    let started = Instant::now();
    loop {
        let body = status(ui_addr).await;
        if body["server_info"]["known"] == true {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the dashboard never learned what the server offers: {body}"
        );
        sleep(Duration::from_millis(50)).await;
    }
    (owner, ui_addr)
}

fn server_config(
    http: bool,
    tls: bool,
    domains: &[&str],
    proxies: Vec<ProxiedPort>,
) -> ServerConfig {
    let bind = |enabled: bool| enabled.then(|| "127.0.0.1:0".parse().unwrap());
    ServerConfig {
        domains: domains.iter().map(|host| (*host).to_owned()).collect(),
        proxies,
        token: SecretString::from(TEST_TOKEN.to_owned()),
        bind: "127.0.0.1:0".parse().unwrap(),
        http_bind: bind(http),
        tls_bind: bind(tls),
        admin: Default::default(),
        auto_https: None,
    }
}

async fn add(ui_addr: SocketAddr, spec: &str) -> HttpResponse {
    mutate(
        ui_addr,
        "POST",
        "/api/mappings",
        Some(json!({ "spec": spec })),
    )
    .await
}

/// An empty dashboard asks the server what it offers, shows it, and refuses
/// a hostname the server does not serve before anything is requested.
#[tokio::test]
async fn dashboard_learns_the_served_domains_and_proxied_ports() {
    let (held, proxied_port) = claim_closed_port();
    drop(held);
    let server = start_server(server_config(
        true,
        true,
        &["dnd.example.com"],
        vec![ProxiedPort {
            host: "dnd.example.com".into(),
            port: proxied_port,
        }],
    ))
    .await
    .unwrap();
    let temp = TempDir::new("server-info");
    let (owner, ui_addr) = start_paused_owner(server.quic_addr(), &temp).await;

    let body = status(ui_addr).await;
    assert_eq!(body["state"], "paused", "asking must not claim anything");
    assert_eq!(
        body["server_info"],
        json!({
            "known": true,
            "http": true,
            "tls": true,
            "domains": ["dnd.example.com"],
            "proxies": [{ "host": "dnd.example.com", "port": proxied_port }],
            "auto_https": { "domains": [] },
        })
    );

    let response = add(ui_addr, "domain:warhammer.example.com:30001").await;
    assert_eq!(response.status, 400, "{}", response.body);
    let error = response.json()["error"].as_str().unwrap().to_owned();
    assert!(
        error.contains("does not serve warhammer.example.com") && error.contains("dnd.example.com"),
        "{error}"
    );
    assert_eq!(status(ui_addr).await["mappings"], json!([]));

    // The proxied port is shown at the address friends really use.
    let response = add(ui_addr, &format!("tcp:{proxied_port}")).await;
    assert_eq!(response.status, 201, "{}", response.body);
    wait_for_state(ui_addr, "connected").await;
    let body = status(ui_addr).await;
    assert_eq!(
        body["mappings"][0]["public_address"],
        "https://dnd.example.com"
    );
    assert_eq!(body["mappings"][0]["problem"], Value::Null);
    assert_eq!(body["mappings"][0]["setup"], Value::Null);
    let response = add(ui_addr, "domain:dnd.example.com:30000").await;
    assert_eq!(response.status, 201, "{}", response.body);

    owner.abort();
    let _ = owner.await;
    server.shutdown().await;
}

/// A server without `--http-bind`/`--tls-bind` (for example one behind an
/// HTTPS reverse proxy) cannot route domains: the dashboard says so instead
/// of letting the whole tunnel go offline.
#[tokio::test]
async fn server_without_domain_routing_refuses_web_mappings_up_front() {
    let server = start_server(server_config(false, false, &[], Vec::new()))
        .await
        .unwrap();
    let temp = TempDir::new("no-domains");
    let (owner, ui_addr) = start_paused_owner(server.quic_addr(), &temp).await;
    let info = status(ui_addr).await["server_info"].clone();
    assert_eq!(
        (&info["http"], &info["tls"]),
        (&json!(false), &json!(false))
    );

    for spec in [
        "domain:dnd.example.com:30000",
        "http:dnd.example.com:30000",
        "tls:dnd.example.com:30000",
    ] {
        let response = add(ui_addr, spec).await;
        assert_eq!(response.status, 400, "{spec}: {}", response.body);
        let error = response.json()["error"].as_str().unwrap().to_owned();
        assert!(error.contains("TCP port"), "{spec}: {error}");
    }
    assert_eq!(status(ui_addr).await["state"], "paused");

    owner.abort();
    let _ = owner.await;
    server.shutdown().await;
}

/// When the server refuses one mapping the whole session is rejected. The
/// dashboard points at the mapping at fault and recovers once it is removed.
#[tokio::test]
async fn refused_mapping_is_flagged_on_its_own_card() {
    let server = start_server(server_config(false, false, &[], Vec::new()))
        .await
        .unwrap();
    let temp = TempDir::new("refused");
    let (owner, ui_addr) = start_paused_owner(server.quic_addr(), &temp).await;

    let (held, good_port) = claim_closed_port();
    drop(held);
    // Something else on the server machine already listens on this port.
    let busy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let busy_port = busy.local_addr().unwrap().port();

    assert_eq!(add(ui_addr, &format!("tcp:{good_port}")).await.status, 201);
    wait_for_state(ui_addr, "connected").await;
    assert_eq!(add(ui_addr, &format!("tcp:{busy_port}")).await.status, 201);
    wait_for_state(ui_addr, "error").await;

    let body = status(ui_addr).await;
    assert_eq!(body["mappings"][0]["problem"], Value::Null, "{body}");
    let problem = body["mappings"][1]["problem"].as_str().unwrap_or_default();
    assert!(problem.contains("refused this service"), "{body}");
    let error = body["last_error"].as_str().unwrap();
    assert!(
        error.contains("already in use") && error.contains("other services"),
        "{error}"
    );

    let response = mutate(
        ui_addr,
        "DELETE",
        &format!("/api/mappings/tcp:{busy_port}"),
        None,
    )
    .await;
    assert_eq!(response.status, 200, "{}", response.body);
    wait_for_state(ui_addr, "connected").await;
    let body = status(ui_addr).await;
    assert_eq!(body["mappings"][0]["problem"], Value::Null);
    assert_eq!(body["last_error"], Value::Null);

    owner.abort();
    let _ = owner.await;
    server.shutdown().await;
}

// --------------------------------------------------------- automatic HTTPS

/// A server that sets up HTTPS by itself for names under `friend.example`.
/// Nothing writes its status file here, so no name ever gets past pending.
fn auto_https_server_config(temp: &TempDir) -> ServerConfig {
    ServerConfig {
        auto_https: Some(AutoHttpsConfig {
            domains: vec!["friend.example".into()],
            addresses: Vec::new(),
            requests_path: temp.file("requests.json"),
            status_path: temp.file("status.json"),
        }),
        ..server_config(true, false, &[], Vec::new())
    }
}

/// The dashboard says which domains are approved and where a DNS record has
/// to point before anything is shared, refuses a name outside them, and shows
/// an approved name at its future `https://` address while it is set up.
#[tokio::test]
async fn approved_names_get_an_https_address_and_show_their_setup() {
    let temp = TempDir::new("auto-https");
    let server = start_server(auto_https_server_config(&temp)).await.unwrap();
    let (owner, ui_addr) = start_paused_owner(server.quic_addr(), &temp).await;

    let body = status(ui_addr).await;
    assert_eq!(body["state"], "paused", "asking must not claim anything");
    assert_eq!(
        body["server_info"]["auto_https"],
        json!({ "domains": ["friend.example"] })
    );
    // Known without a session: the form needs it to explain the DNS record.
    assert_eq!(body["server_ip"], "127.0.0.1");

    let response = add(ui_addr, "http:other.example.net:3000").await;
    assert_eq!(response.status, 400, "{}", response.body);
    let error = response.json()["error"].as_str().unwrap().to_owned();
    assert!(
        error.contains("only sets up names under: friend.example")
            && error.contains("other.example.net")
            && error.contains("server admin has to approve"),
        "{error}"
    );
    assert_eq!(status(ui_addr).await["mappings"], json!([]));

    let response = add(ui_addr, "http:dnd.friend.example:3000").await;
    assert_eq!(response.status, 201, "{}", response.body);
    wait_for_state(ui_addr, "connected").await;
    let body = status(ui_addr).await;
    let mapping = &body["mappings"][0];
    assert_eq!(mapping["public_address"], "https://dnd.friend.example");
    assert_eq!(mapping["problem"], Value::Null);
    assert_eq!(mapping["setup"]["state"], "pending", "{body}");
    let text = mapping["setup"]["text"].as_str().unwrap();
    assert!(text.contains("usually takes about a minute"), "{text}");
    assert_eq!(body["server_ip"], "127.0.0.1");

    // A raw port next to it has no setup to show.
    let (held, port) = claim_closed_port();
    drop(held);
    let response = add(ui_addr, &format!("tcp:{port}")).await;
    assert_eq!(response.status, 201, "{}", response.body);
    wait_for_state(ui_addr, "connected").await;
    let body = status(ui_addr).await;
    assert_eq!(body["mappings"][1]["setup"], Value::Null, "{body}");
    assert_eq!(body["mappings"][0]["setup"]["state"], "pending", "{body}");

    owner.abort();
    let _ = owner.await;
    server.shutdown().await;
}

/// The whole path: the server tracks the claimed name, the helper's verdict
/// (written here by hand, as `auto-https-sync` would) reaches the dashboard
/// through the owner's refreshes, first as a DNS problem and then as ready.
#[tokio::test]
async fn dashboard_follows_a_name_from_setup_to_ready() {
    use careless_tunnel::{
        auto_https::{StatusFile, write_state_file},
        protocol::{HostState, HostStatus},
    };

    let temp = TempDir::new("auto-https-ready");
    let mut config = auto_https_server_config(&temp);
    let status_path = temp.file("status.json");
    config.auto_https.as_mut().unwrap().addresses = vec!["198.51.100.7".parse().unwrap()];
    let server = start_server(config).await.unwrap();
    let (owner, ui_addr) = start_paused_owner(server.quic_addr(), &temp).await;

    // What the server says its public address is wins over how it was reached.
    assert_eq!(status(ui_addr).await["server_ip"], "198.51.100.7");

    let response = add(ui_addr, "http:dnd.friend.example:3000").await;
    assert_eq!(response.status, 201, "{}", response.body);
    wait_for_state(ui_addr, "connected").await;
    assert_eq!(
        status(ui_addr).await["mappings"][0]["setup"]["state"],
        "pending"
    );

    let report = |state, detail: &str| {
        let statuses = [HostStatus {
            host: "dnd.friend.example".into(),
            state,
            detail: detail.into(),
        }];
        let bytes = StatusFile::from_statuses(&statuses).to_bytes();
        // On Windows a file cannot always be replaced at the moment the
        // server has it open for reading, so a refused write is tried again.
        let mut attempts = 0;
        while let Err(error) = write_state_file(&status_path, &bytes) {
            attempts += 1;
            assert!(attempts < 50, "cannot write the status file: {error}");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    let wait_for_setup = |expected: &'static str| async move {
        let started = Instant::now();
        loop {
            let body = status(ui_addr).await;
            let setup = body["mappings"][0]["setup"].clone();
            if setup["state"] == expected {
                return setup;
            }
            assert!(
                started.elapsed() < Duration::from_secs(20),
                "setup never became {expected}: {body}"
            );
            sleep(Duration::from_millis(200)).await;
        }
    };

    report(HostState::Dns, "203.0.113.9");
    let setup = wait_for_setup("dns").await;
    let text = setup["text"].as_str().unwrap();
    assert!(
        text.contains("203.0.113.9") && text.contains("198.51.100.7"),
        "{text}"
    );

    report(HostState::Ready, "");
    wait_for_setup("ready").await;
    let body = status(ui_addr).await;
    assert_eq!(
        body["mappings"][0]["public_address"],
        "https://dnd.friend.example"
    );
    assert_eq!(body["mappings"][0]["problem"], Value::Null);

    owner.abort();
    let _ = owner.await;
    server.shutdown().await;
}

/// Forwards UDP between clients and `server` and reports every new client
/// address. Each QUIC connection an owner opens comes from a port of its own,
/// so the reported addresses count its connections.
async fn spawn_udp_relay(server: SocketAddr) -> (SocketAddr, mpsc::UnboundedReceiver<SocketAddr>) {
    let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr = front.local_addr().unwrap();
    let (seen, clients) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut upstreams: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
        let mut buffer = vec![0_u8; 65_536];
        while let Ok((length, client)) = front.recv_from(&mut buffer).await {
            let upstream = match upstreams.get(&client) {
                Some(upstream) => upstream.clone(),
                None => {
                    let upstream = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                    upstream.connect(server).await.unwrap();
                    upstreams.insert(client, upstream.clone());
                    if seen.send(client).is_err() {
                        return;
                    }
                    let (answers, front) = (upstream.clone(), front.clone());
                    tokio::spawn(async move {
                        let mut buffer = vec![0_u8; 65_536];
                        while let Ok(length) = answers.recv(&mut buffer).await {
                            if front.send_to(&buffer[..length], client).await.is_err() {
                                return;
                            }
                        }
                    });
                    upstream
                }
            };
            let _ = upstream.send(&buffer[..length]).await;
        }
    });
    (addr, clients)
}

/// The next new connection the relay sees within `wait`, if any.
async fn next_connection(
    connections: &mut mpsc::UnboundedReceiver<SocketAddr>,
    wait: Duration,
) -> Option<SocketAddr> {
    timeout(wait, connections.recv()).await.ok().flatten()
}

/// While the server is still setting up HTTPS for one of the owner's names,
/// the owner keeps asking how far it is, over short connections next to its
/// session.
#[tokio::test]
async fn owner_keeps_asking_while_a_name_is_being_set_up() {
    let temp = TempDir::new("auto-https-poll");
    let server = start_server(auto_https_server_config(&temp)).await.unwrap();
    let (relay, mut connections) = spawn_udp_relay(server.quic_addr()).await;
    let (owner, ui_addr) = start_paused_owner(relay, &temp).await;
    let asked = next_connection(&mut connections, Duration::from_secs(1)).await;
    assert!(asked.is_some(), "the paused owner asks what is offered");

    let response = add(ui_addr, "http:dnd.friend.example:3000").await;
    assert_eq!(response.status, 201, "{}", response.body);
    let session = next_connection(&mut connections, Duration::from_secs(5)).await;
    assert!(session.is_some(), "the session itself");
    wait_for_state(ui_addr, "connected").await;
    for round in 1..=2 {
        let asked = next_connection(&mut connections, Duration::from_secs(10)).await;
        assert!(asked.is_some(), "question {round} never came");
    }
    // Asking does not disturb the session or what the dashboard shows.
    let body = status(ui_addr).await;
    assert_eq!(body["state"], "connected", "{body}");
    assert_eq!(body["mappings"][0]["setup"]["state"], "pending", "{body}");

    owner.abort();
    let _ = owner.await;
    server.shutdown().await;
}

/// With no name to set up, the owner holds its session and asks nothing next
/// to it, even on a server that does set up HTTPS for others.
#[tokio::test]
async fn owner_asks_nothing_when_no_name_is_being_set_up() {
    let temp = TempDir::new("auto-https-quiet");
    let server = start_server(auto_https_server_config(&temp)).await.unwrap();
    let (relay, mut connections) = spawn_udp_relay(server.quic_addr()).await;
    let (owner, ui_addr) = start_paused_owner(relay, &temp).await;
    let asked = next_connection(&mut connections, Duration::from_secs(1)).await;
    assert!(asked.is_some(), "the paused owner asks what is offered");

    let (held, port) = claim_closed_port();
    drop(held);
    assert_eq!(add(ui_addr, &format!("tcp:{port}")).await.status, 201);
    let session = next_connection(&mut connections, Duration::from_secs(5)).await;
    assert!(session.is_some(), "the session itself");
    wait_for_state(ui_addr, "connected").await;
    // Longer than the interval the owner would ask at.
    let extra = next_connection(&mut connections, Duration::from_millis(6500)).await;
    assert_eq!(extra, None, "nothing is being set up, so nothing is asked");
    assert_eq!(status(ui_addr).await["state"], "connected");

    owner.abort();
    let _ = owner.await;
    server.shutdown().await;
}
