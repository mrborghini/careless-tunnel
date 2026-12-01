//! Integration tests for the owner's loopback client dashboard.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use assert_cmd::Command;
use careless_tunnel::{
    cli::{OwnerConfig, ServerConfig},
    client_ui::{
        self, CONTENT_SECURITY_POLICY, ClientUi, ClientUiOptions, ClientUiSettings, Mapping,
        OwnerLink, OwnerSpec,
    },
    tunnel::start_server,
};
use predicates::prelude::*;
use secrecy::SecretString;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};

const TEST_TOKEN: &str = "0123456789abcdef0123456789abcdef-dashboard-test";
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
    let mappings = specs
        .iter()
        .map(|spec| Mapping::new(OwnerSpec::parse(spec).unwrap()))
        .collect();
    let (ui, mut link) = ClientUi::start(ClientUiSettings {
        bind: "127.0.0.1:0".parse().unwrap(),
        server: SERVER.into(),
        target_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        mappings,
        config_path,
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

fn free_tcp_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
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

    let cases: Vec<RequestCase> = vec![
        ("POST", "/api/mappings", vec![], Some(body)),
        (
            "POST",
            "/api/mappings",
            vec![("X-CT-CSRF", wrong_token.as_str())],
            Some(body),
        ),
        (
            "POST",
            "/api/mappings",
            vec![("X-CT-CSRF", token), ("Origin", "https://evil.com")],
            Some(body),
        ),
        (
            "POST",
            "/api/mappings",
            vec![("X-CT-CSRF", token), ("Origin", "null")],
            Some(body),
        ),
        (
            "POST",
            "/api/mappings",
            vec![("X-CT-CSRF", token), ("Sec-Fetch-Site", "cross-site")],
            Some(body),
        ),
        ("PUT", "/api/mappings", vec![], Some(r#"{"mappings":[]}"#)),
        ("DELETE", "/api/mappings/tcp:25565", vec![], None),
        (
            "DELETE",
            "/api/mappings/0",
            vec![("X-CT-CSRF", token), ("Origin", "https://evil.com")],
            None,
        ),
        ("POST", "/api/reconnect", vec![], None),
    ];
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
        &[("X-CT-CSRF", token), ("Origin", local_origin.as_str())],
        Some(body),
    )
    .await;
    assert_eq!(accepted.status, 201, "{}", accepted.body);
    // Same-origin requests without an Origin header (older browsers) still work.
    let accepted = http(
        addr,
        "POST",
        "/api/mappings",
        &[("X-CT-CSRF", token)],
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
    let csrf_header = [("X-CT-CSRF", token.as_str())];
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
    let closed_port = free_tcp_port();
    let open_spec = format!("tcp:{open_port}");
    let closed_spec = format!("domain:app.example.com:{closed_port}");
    let dashboard = start_dashboard(&[&open_spec, &closed_spec, "udp:19132"], None).await;

    let body = status(dashboard.addr).await;
    assert_eq!(body["mappings"][0]["local_reachable"], true);
    assert_eq!(body["mappings"][1]["local_reachable"], false);
    assert!(body["mappings"][2]["local_reachable"].is_null());

    drop(listener);
    let body = status(dashboard.addr).await;
    assert_eq!(body["mappings"][0]["local_reachable"], false);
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
        token: token(),
        bind: "127.0.0.1:0".parse().unwrap(),
        http_bind: Some("127.0.0.1:0".parse().unwrap()),
        tls_bind: None,
        admin: Default::default(),
    })
    .await
    .unwrap();
    let http_addr = server.http_addr().unwrap();
    let backend_port = spawn_echo(b"BACKEND:").await;
    let temp = TempDir::new("e2e");
    let config_path = temp.file("mappings.json");
    let ui_addr = SocketAddr::from(([127, 0, 0, 1], free_tcp_port()));

    // No mappings at all: the owner starts paused and is driven from the UI.
    let owner = tokio::spawn(client_ui::run_owner(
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
            bind: Some(ui_addr),
            config_path: Some(config_path.clone()),
        },
    ));
    let started = Instant::now();
    while TcpStream::connect(ui_addr).await.is_err() {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "dashboard never started"
        );
        sleep(Duration::from_millis(20)).await;
    }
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
