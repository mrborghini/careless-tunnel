//! End-to-end tests for `careless-tunnel invite`: the admin API, the one-time
//! install endpoint, the CLI (online and offline) and the generated scripts.

use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use assert_cmd::Command;
use careless_tunnel::{
    cli::ServerConfig,
    invite::{AdminConfig, MAX_PENDING_INVITES, PublicUrl},
    tunnel::{RunningServer, start_server},
};
use predicates::prelude::*;
use secrecy::SecretString;
use serde_json::Value;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

const TOKEN: &str = "0123456789abcdef0123456789abcdef-tunnel";
const PUBLIC_URL: &str = "https://invite.example.com";
const DASHBOARD_URL: &str = "http://127.0.0.1:24532";
/// The banner every installer prints last, byte for byte.
const DASHBOARD_BANNER: &str = "\
================================================================
  careless-tunnel is installed and running!

  Open this URL in your browser to view & manage domains/ports:
    http://127.0.0.1:24532
================================================================
";
/// The dashboard note `invite` prints under its commands.
const DASHBOARD_NOTE: &str =
    "Once installed, the client dashboard runs locally on the device at http://127.0.0.1:24532";

fn command() -> Command {
    let mut command = Command::new(assert_cmd::cargo::cargo_bin!("careless-tunnel"));
    command
        .env_remove("CARELESS_TUNNEL_TOKEN")
        .env_remove("CARELESS_TUNNEL_ADMIN_URL");
    command
}

fn invite_admin(public_url: Option<&str>) -> AdminConfig {
    AdminConfig {
        status_bind: Some("127.0.0.1:0".parse().unwrap()),
        invite_bind: Some("127.0.0.1:0".parse().unwrap()),
        invite_public_url: public_url.map(|url| PublicUrl::parse(url, false, "--flag").unwrap()),
    }
}

async fn start(admin: AdminConfig) -> RunningServer {
    start_server(ServerConfig {
        token: SecretString::from(TOKEN.to_owned()),
        bind: "127.0.0.1:0".parse().unwrap(),
        http_bind: None,
        tls_bind: None,
        admin,
    })
    .await
    .unwrap()
}

async fn start_invites() -> (RunningServer, SocketAddr, SocketAddr) {
    let server = start(invite_admin(Some(PUBLIC_URL))).await;
    let status = server.status_addr().unwrap();
    let invite = server.invite_addr().unwrap();
    (server, status, invite)
}

#[derive(Debug)]
struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|error| {
            panic!("invalid JSON ({error}): {}", self.body);
        })
    }
}

/// One raw HTTP/1.1 exchange, so the exact status, headers and body are seen.
async fn http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> HttpResponse {
    let mut request = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    match body {
        Some(body) => request.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )),
        None => request.push_str("\r\n"),
    }
    let exchange = async {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        raw
    };
    let raw = timeout(Duration::from_secs(10), exchange).await.unwrap();
    let raw = String::from_utf8(raw).unwrap();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap();
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let headers = lines
        .map(|line| {
            let (name, value) = line.split_once(':').unwrap();
            (name.trim().to_owned(), value.trim().to_owned())
        })
        .collect();
    HttpResponse {
        status,
        headers,
        body: body.to_owned(),
    }
}

fn bearer() -> String {
    format!("Bearer {TOKEN}")
}

async fn create_invite(status: SocketAddr, body: &str) -> HttpResponse {
    http(
        status,
        "POST",
        "/admin/invites",
        &[("Authorization", &bearer())],
        Some(body),
    )
    .await
}

async fn create_ok(status: SocketAddr) -> Value {
    let response = create_invite(
        status,
        r#"{"expose":["domain:dnd.example.com:30000 tcp:25565"],"target_ip":"192.168.1.20"}"#,
    )
    .await;
    assert_eq!(response.status, 201, "{}", response.body);
    response.json()
}

fn invite_token(created: &Value) -> String {
    created["token"].as_str().unwrap().to_owned()
}

fn assert_hardened(response: &HttpResponse) {
    assert_eq!(response.header("cache-control"), Some("no-store"));
    assert_eq!(response.header("x-content-type-options"), Some("nosniff"));
    let length: usize = response.header("content-length").unwrap().parse().unwrap();
    assert_eq!(length, response.body.len());
}

fn assert_uniform_404(response: &HttpResponse) {
    assert_eq!(response.status, 404);
    assert_eq!(response.body, "not found\n");
    assert_eq!(
        response.header("content-type"),
        Some("text/plain; charset=utf-8")
    );
    assert_hardened(response);
}

#[tokio::test]
async fn unix_invite_is_served_once_then_burned() {
    let (server, status, invite) = start_invites().await;
    let created = create_ok(status).await;
    let token = invite_token(&created);
    assert_eq!(
        created["server"],
        "invite.example.com:".to_owned() + &server.quic_addr().port().to_string()
    );
    assert_eq!(
        created["unix_url"],
        format!("{PUBLIC_URL}/_ct/install/{token}")
    );
    assert_eq!(
        created["unix_command"],
        format!("curl -fsSL {PUBLIC_URL}/_ct/install/{token} | sudo bash")
    );
    assert_eq!(
        created["windows_command"],
        format!("irm {PUBLIC_URL}/_ct/install/{token}.ps1 | iex")
    );

    let path = format!("/_ct/install/{token}");
    let first = http(invite, "GET", &path, &[], None).await;
    assert_eq!(first.status, 200);
    assert_eq!(
        first.header("content-type"),
        Some("text/x-shellscript; charset=utf-8")
    );
    assert_hardened(&first);
    assert!(first.body.starts_with("#!/usr/bin/env bash\n"));
    assert!(
        first
            .body
            .contains("CT_EXPOSE='domain:dnd.example.com:30000 tcp:25565'")
    );
    assert!(first.body.contains("CT_TARGET_IP='192.168.1.20'"));
    assert_eq!(
        first.body.matches(&format!("CT_TOKEN='{TOKEN}'")).count(),
        1
    );

    let second = http(invite, "GET", &path, &[], None).await;
    assert_uniform_404(&second);
    let windows = http(invite, "GET", &format!("{path}.ps1"), &[], None).await;
    assert_uniform_404(&windows);
    server.shutdown().await;
}

#[tokio::test]
async fn windows_invite_is_served_once_and_burns_the_unix_link_too() {
    let (server, status, invite) = start_invites().await;
    let token = invite_token(&create_ok(status).await);
    let response = http(
        invite,
        "GET",
        &format!("/_ct/install/{token}.ps1"),
        &[],
        None,
    )
    .await;
    assert_eq!(response.status, 200);
    assert_eq!(
        response.header("content-type"),
        Some("text/plain; charset=utf-8")
    );
    assert_hardened(&response);
    assert!(response.body.contains("$ErrorActionPreference = 'Stop'"));
    assert!(response.body.contains(&format!("$CtToken = '{TOKEN}'")));
    let unix = http(invite, "GET", &format!("/_ct/install/{token}"), &[], None).await;
    assert_uniform_404(&unix);
    server.shutdown().await;
}

#[tokio::test]
async fn unknown_malformed_and_foreign_paths_get_the_same_404() {
    let (server, status, invite) = start_invites().await;
    let token = invite_token(&create_ok(status).await);
    let mut forged = token.clone();
    forged.replace_range(0..1, if token.starts_with('A') { "B" } else { "A" });
    for path in [
        format!("/_ct/install/{forged}"),
        format!("/_ct/install/{forged}.ps1"),
        "/_ct/install/short".to_owned(),
        "/_ct/install/".to_owned(),
        "/_ct/install/%2e%2e".to_owned(),
        "/admin/invites".to_owned(),
        "/status".to_owned(),
        "/".to_owned(),
    ] {
        let response = http(invite, "GET", &path, &[], None).await;
        assert_uniform_404(&response);
    }
    // Admin routes are not mounted on the invite listener for any method.
    let post = http(
        invite,
        "POST",
        "/admin/invites",
        &[("Authorization", &bearer())],
        Some(r#"{"expose":["tcp:1"]}"#),
    )
    .await;
    assert_uniform_404(&post);
    let delete = http(
        invite,
        "DELETE",
        "/admin/invites/x",
        &[("Authorization", &bearer())],
        None,
    )
    .await;
    assert_uniform_404(&delete);
    let other_method = http(invite, "POST", &format!("/_ct/install/{token}"), &[], None).await;
    assert_uniform_404(&other_method);
    // None of the misses consumed the real invite.
    let real = http(invite, "GET", &format!("/_ct/install/{token}"), &[], None).await;
    assert_eq!(real.status, 200);
    server.shutdown().await;
}

#[tokio::test]
async fn head_requests_and_link_previews_never_consume_an_invite() {
    let (server, status, invite) = start_invites().await;
    let token = invite_token(&create_ok(status).await);
    let path = format!("/_ct/install/{token}");
    let head = http(invite, "HEAD", &path, &[], None).await;
    assert_eq!(head.status, 404);
    for agent in [
        "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
        "Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)",
        "TelegramBot (like TwitterBot)",
        "WhatsApp/2.23.20.0",
    ] {
        let preview = http(invite, "GET", &path, &[("User-Agent", agent)], None).await;
        assert_uniform_404(&preview);
    }
    let prefetch = http(invite, "GET", &path, &[("Sec-Purpose", "prefetch")], None).await;
    assert_uniform_404(&prefetch);
    let real = http(invite, "GET", &path, &[("User-Agent", "curl/8.7.1")], None).await;
    assert_eq!(real.status, 200);
    server.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_fetches_of_one_link_succeed_exactly_once() {
    let (server, status, invite) = start_invites().await;
    let token = invite_token(&create_ok(status).await);
    let path = format!("/_ct/install/{token}");
    let fetches: Vec<_> = (0..16)
        .map(|_| {
            let path = path.clone();
            tokio::spawn(async move { http(invite, "GET", &path, &[], None).await.status })
        })
        .collect();
    let mut statuses = Vec::new();
    for fetch in fetches {
        statuses.push(fetch.await.unwrap());
    }
    assert_eq!(statuses.iter().filter(|status| **status == 200).count(), 1);
    assert_eq!(statuses.iter().filter(|status| **status == 404).count(), 15);
    server.shutdown().await;
}

#[tokio::test]
async fn admin_api_requires_the_bearer_token() {
    let (server, status, _) = start_invites().await;
    let body = Some(r#"{"expose":["tcp:25565"]}"#);
    for headers in [
        vec![],
        vec![("Authorization", "Bearer wrong-token")],
        vec![("Authorization", "Basic MDEyMzQ1Njc4OWFiY2RlZg==")],
        vec![("Authorization", TOKEN)],
        vec![("Authorization", "Bearer")],
    ] {
        let created = http(status, "POST", "/admin/invites", &headers, body).await;
        assert_eq!(created.status, 401, "{headers:?}");
        assert_eq!(
            created.header("www-authenticate"),
            Some("Bearer realm=\"careless-tunnel\"")
        );
        assert!(!created.body.contains(TOKEN));
        let listed = http(status, "GET", "/admin/invites", &headers, None).await;
        assert_eq!(listed.status, 401, "{headers:?}");
        let revoked = http(
            status,
            "DELETE",
            "/admin/invites/00000000000000000000000000000000",
            &headers,
            None,
        )
        .await;
        assert_eq!(revoked.status, 401, "{headers:?}");
    }
    // Browser requests are refused even with the right token.
    let browser = http(
        status,
        "GET",
        "/admin/invites",
        &[
            ("Authorization", &bearer()),
            ("Origin", "https://evil.example"),
        ],
        None,
    )
    .await;
    assert_eq!(browser.status, 403);
    // The scheme is case-insensitive.
    let lower = http(
        status,
        "GET",
        "/admin/invites",
        &[("Authorization", &format!("bearer {TOKEN}"))],
        None,
    )
    .await;
    assert_eq!(lower.status, 200);
    let health = http(status, "GET", "/status", &[], None).await;
    assert_eq!(health.status, 200);
    assert_eq!(health.json()["invites_enabled"], true);
    server.shutdown().await;
}

#[tokio::test]
async fn revoked_invites_can_no_longer_be_fetched() {
    let (server, status, invite) = start_invites().await;
    let created = create_ok(status).await;
    let id = created["id"].as_str().unwrap();
    let path = format!("/admin/invites/{id}");
    let revoked = http(
        status,
        "DELETE",
        &path,
        &[("Authorization", &bearer())],
        None,
    )
    .await;
    assert_eq!(revoked.status, 204);
    let again = http(
        status,
        "DELETE",
        &path,
        &[("Authorization", &bearer())],
        None,
    )
    .await;
    assert_eq!(again.status, 404);
    let fetched = http(
        invite,
        "GET",
        &format!("/_ct/install/{}", invite_token(&created)),
        &[],
        None,
    )
    .await;
    assert_uniform_404(&fetched);
    server.shutdown().await;
}

#[tokio::test]
async fn listing_invites_never_leaks_tokens() {
    let (server, status, _) = start_invites().await;
    let created = create_ok(status).await;
    let invite_token = invite_token(&created);
    let listed = http(
        status,
        "GET",
        "/admin/invites",
        &[("Authorization", &bearer())],
        None,
    )
    .await;
    assert_eq!(listed.status, 200);
    assert_hardened(&listed);
    assert!(!listed.body.contains(&invite_token));
    assert!(!listed.body.contains(TOKEN));
    assert!(!listed.body.contains("token"));
    let json = listed.json();
    let invites = json["invites"].as_array().unwrap();
    assert_eq!(invites.len(), 1);
    assert_eq!(invites[0]["id"], created["id"]);
    assert_eq!(
        invites[0]["expose"],
        serde_json::json!(["domain:dnd.example.com:30000", "tcp:25565"])
    );
    assert_eq!(invites[0]["target_ip"], "192.168.1.20");
    let remaining = invites[0]["expires_in_secs"].as_u64().unwrap();
    assert!((890..=900).contains(&remaining), "{remaining}");
    server.shutdown().await;
}

#[tokio::test]
async fn pending_invites_are_capped() {
    let (server, status, _) = start_invites().await;
    let mut ids = Vec::new();
    for _ in 0..MAX_PENDING_INVITES {
        ids.push(create_ok(status).await["id"].as_str().unwrap().to_owned());
    }
    let full = create_invite(status, r#"{"expose":["tcp:25565"]}"#).await;
    assert_eq!(full.status, 429, "{}", full.body);
    let revoked = http(
        status,
        "DELETE",
        &format!("/admin/invites/{}", ids[0]),
        &[("Authorization", &bearer())],
        None,
    )
    .await;
    assert_eq!(revoked.status, 204);
    assert_eq!(
        create_ok(status).await["expose"].as_array().unwrap().len(),
        2
    );
    server.shutdown().await;
}

#[tokio::test]
async fn invalid_invite_requests_are_rejected_and_store_nothing() {
    let (server, status, _) = start_invites().await;
    for body in [
        r#"{"expose":[]}"#,
        r#"{"expose":["tcp:1;id"]}"#,
        r#"{"expose":["tcp:25565 token:0123456789abcdef0123456789abcdef"]}"#,
        r#"{"expose":["ip:127.0.0.1"]}"#,
        r#"{"expose":["tcp:1"],"server":"example.com;id"}"#,
        r#"{"expose":["tcp:1"],"server":"$(id).example.com"}"#,
        r#"{"expose":["tcp:1"],"repo":"a/b'c"}"#,
        r#"{"expose":["tcp:1"],"version":"v1.2.3$(id)"}"#,
        r#"{"expose":["tcp:1"],"target_ip":"127.0.0.1;id"}"#,
        r#"{"expose":["tcp:1"],"ttl_secs":59}"#,
        r#"{"expose":["tcp:1"],"ttl_secs":86401}"#,
        r#"{"expose":["tcp:1"],"public_url":"http://dnd.example.com"}"#,
        r#"{"expose":["tcp:1"],"public_url":"https://user@dnd.example.com"}"#,
        r#"{"expose":["tcp:1"],"unknown":true}"#,
        "not json",
    ] {
        let response = create_invite(status, body).await;
        assert_eq!(response.status, 400, "{body}: {}", response.body);
    }
    let listed = http(
        status,
        "GET",
        "/admin/invites",
        &[("Authorization", &bearer())],
        None,
    )
    .await;
    assert_eq!(listed.json()["invites"], serde_json::json!([]));

    // Plaintext non-loopback links need the explicit opt-in.
    let insecure = create_invite(
        status,
        r#"{"expose":["tcp:1"],"public_url":"http://dnd.example.com","allow_insecure_http":true}"#,
    )
    .await;
    assert_eq!(insecure.status, 201, "{}", insecure.body);
    assert!(
        insecure.json()["unix_url"]
            .as_str()
            .unwrap()
            .starts_with("http://dnd.example.com/_ct/install/")
    );
    server.shutdown().await;
}

#[tokio::test]
async fn invites_need_a_public_url_and_an_enabled_endpoint() {
    let server = start(invite_admin(None)).await;
    let status = server.status_addr().unwrap();
    let missing = create_invite(status, r#"{"expose":["tcp:1"]}"#).await;
    assert_eq!(missing.status, 400);
    assert!(missing.body.contains("--public-url"), "{}", missing.body);
    let explicit = create_invite(
        status,
        r#"{"expose":["tcp:1"],"public_url":"https://tunnel.example.org/ct","server":"relay.example.org:9443"}"#,
    )
    .await;
    assert_eq!(explicit.status, 201, "{}", explicit.body);
    let json = explicit.json();
    assert_eq!(json["server"], "relay.example.org:9443");
    assert!(
        json["unix_url"]
            .as_str()
            .unwrap()
            .starts_with("https://tunnel.example.org/ct/_ct/install/")
    );
    server.shutdown().await;

    let status_only = start(AdminConfig {
        status_bind: Some("127.0.0.1:0".parse().unwrap()),
        invite_bind: None,
        invite_public_url: None,
    })
    .await;
    assert!(status_only.invite_addr().is_none());
    let disabled = create_invite(
        status_only.status_addr().unwrap(),
        r#"{"expose":["tcp:1"],"public_url":"https://dnd.example.com"}"#,
    )
    .await;
    assert_eq!(disabled.status, 409);
    status_only.shutdown().await;
}

#[tokio::test]
async fn unsafe_server_configurations_are_refused_at_startup() {
    let config = |admin: AdminConfig, token: &str| ServerConfig {
        token: SecretString::from(token.to_owned()),
        bind: "127.0.0.1:0".parse().unwrap(),
        http_bind: None,
        tls_bind: None,
        admin,
    };
    let public = start_server(config(
        AdminConfig {
            status_bind: Some("0.0.0.0:0".parse().unwrap()),
            invite_bind: None,
            invite_public_url: None,
        },
        TOKEN,
    ))
    .await;
    assert!(public.err().unwrap().to_string().contains("loopback"));
    let orphan = start_server(config(
        AdminConfig {
            status_bind: None,
            invite_bind: Some("127.0.0.1:0".parse().unwrap()),
            invite_public_url: None,
        },
        TOKEN,
    ))
    .await;
    assert!(orphan.err().unwrap().to_string().contains("--status-bind"));
    let unembeddable = start_server(config(
        invite_admin(Some(PUBLIC_URL)),
        "0123456789abcdef0123456789abcdef'$(id)",
    ))
    .await;
    assert!(
        unembeddable
            .err()
            .unwrap()
            .to_string()
            .contains("cannot be embedded")
    );
}

/// Waits for a real 60 second invite to expire (`cargo test -- --ignored`).
/// The default suite covers expiry at the store level with an explicit clock.
#[tokio::test]
#[ignore = "waits more than a minute for a real invite to expire"]
async fn expired_invites_return_404() {
    let (server, status, invite) = start_invites().await;
    let response = create_invite(status, r#"{"expose":["tcp:25565"],"ttl_secs":60}"#).await;
    assert_eq!(response.status, 201);
    let token = invite_token(&response.json());
    tokio::time::sleep(Duration::from_secs(61)).await;
    let expired = http(invite, "GET", &format!("/_ct/install/{token}"), &[], None).await;
    assert_uniform_404(&expired);
    let listed = http(
        status,
        "GET",
        "/admin/invites",
        &[("Authorization", &bearer())],
        None,
    )
    .await;
    assert_eq!(listed.json()["invites"], serde_json::json!([]));
    server.shutdown().await;
}

fn find_url(stdout: &str, suffix: &str) -> String {
    stdout
        .split_whitespace()
        .find(|word| word.contains("/_ct/install/") && word.ends_with(suffix))
        .unwrap_or_else(|| panic!("no install URL in:\n{stdout}"))
        .to_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_mints_lists_and_revokes_invites_online() {
    let server = start(invite_admin(None)).await;
    let admin_url = format!("http://{}", server.status_addr().unwrap());
    let public_url = format!("http://{}", server.invite_addr().unwrap());
    let invite = server.invite_addr().unwrap();

    let run = |args: Vec<String>| {
        tokio::task::spawn_blocking(move || {
            command()
                .env("CARELESS_TUNNEL_TOKEN", TOKEN)
                .args(&args)
                .output()
                .unwrap()
        })
    };
    let output = run(vec![
        "invite".into(),
        "--admin-url".into(),
        admin_url.clone(),
        "--public-url".into(),
        public_url.clone(),
        "--expose".into(),
        "domain:dnd.example.com:30000".into(),
        "--expose".into(),
        "tcp:25565".into(),
        "--ttl".into(),
        "10m".into(),
    ])
    .await
    .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(stdout.contains("| sudo bash"), "{stdout}");
    assert!(stdout.contains("irm "), "{stdout}");
    assert!(stdout.contains("| iex"), "{stdout}");
    assert!(
        stdout.contains("careless-tunnel invite revoke "),
        "{stdout}"
    );
    assert!(stdout.contains("expires in 10m"), "{stdout}");
    // The dashboard note sits under the commands, on a line of its own.
    let windows_line = stdout
        .lines()
        .position(|line| line.contains("| iex"))
        .unwrap();
    let note_line = stdout
        .lines()
        .position(|line| line.trim() == DASHBOARD_NOTE)
        .unwrap_or_else(|| panic!("no dashboard note:\n{stdout}"));
    assert!(note_line > windows_line, "{stdout}");
    assert!(
        !stdout.contains(TOKEN),
        "the tunnel token must never be printed"
    );
    let unix_url = find_url(&stdout, "");
    let windows_url = find_url(&stdout, ".ps1");
    assert_eq!(windows_url, format!("{unix_url}.ps1"));
    let id = stdout.split_whitespace().nth(1).unwrap().to_owned();

    let listed = run(vec![
        "invite".into(),
        "list".into(),
        "--admin-url".into(),
        admin_url.clone(),
    ])
    .await
    .unwrap();
    let listing = String::from_utf8(listed.stdout).unwrap();
    assert!(listed.status.success());
    assert!(listing.contains(&id), "{listing}");
    assert!(
        listing.contains("domain:dnd.example.com:30000 tcp:25565"),
        "{listing}"
    );
    let invite_secret = unix_url.rsplit('/').next().unwrap();
    assert!(!listing.contains(invite_secret), "{listing}");
    assert!(!listing.contains(TOKEN), "{listing}");

    let path = unix_url.trim_start_matches(&public_url).to_owned();
    let fetched = http(invite, "GET", &path, &[], None).await;
    assert_eq!(fetched.status, 200);

    let second = run(vec![
        "invite".into(),
        "--admin-url".into(),
        admin_url.clone(),
        "--public-url".into(),
        public_url.clone(),
        "--expose".into(),
        "udp:2045".into(),
    ])
    .await
    .unwrap();
    assert!(second.status.success());
    let second_stdout = String::from_utf8(second.stdout).unwrap();
    let second_id = second_stdout.split_whitespace().nth(1).unwrap().to_owned();
    let revoke = |id: String| {
        run(vec![
            "invite".into(),
            "revoke".into(),
            id,
            "--admin-url".into(),
            admin_url.clone(),
        ])
    };
    let revoked = revoke(second_id.clone()).await.unwrap();
    assert!(revoked.status.success());
    assert!(String::from_utf8_lossy(&revoked.stdout).contains("Revoked invite"));
    let again = revoke(second_id).await.unwrap();
    assert!(!again.status.success());
    assert!(String::from_utf8_lossy(&again.stderr).contains("no pending invite"));
    let second_url = find_url(&second_stdout, "");
    let fetched = http(
        invite,
        "GET",
        second_url.trim_start_matches(&public_url),
        &[],
        None,
    )
    .await;
    assert_uniform_404(&fetched);

    let wrong_token = tokio::task::spawn_blocking({
        let admin_url = admin_url.clone();
        move || {
            command()
                .env(
                    "CARELESS_TUNNEL_TOKEN",
                    "wrong-token-wrong-token-wrong-token",
                )
                .args(["invite", "list", "--admin-url", &admin_url])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    assert!(!wrong_token.status.success());
    assert!(String::from_utf8_lossy(&wrong_token.stderr).contains("401"));
    server.shutdown().await;
}

#[test]
fn cli_rejects_unsafe_invite_arguments_before_any_network_access() {
    let cases: &[(&[&str], &str)] = &[
        (&["invite"], "--expose requires at least one"),
        (&["invite", "--expose", "tcp:1;id"], "invalid --expose"),
        (
            &[
                "invite",
                "--expose",
                "tcp:1 token:0123456789abcdef0123456789abcdef",
            ],
            "never accepts token",
        ),
        (&["invite", "--expose", "ip:127.0.0.1"], "--target-ip"),
        (
            &["invite", "--expose", "tcp:1", "--ttl", "30s"],
            "--ttl must be between 1m and 24h",
        ),
        (
            &["invite", "--expose", "tcp:1", "--ttl", "25h"],
            "--ttl must be between 1m and 24h",
        ),
        (
            &["invite", "--expose", "tcp:1", "--repo", "a/b;c"],
            "invalid --repo",
        ),
        (
            &["invite", "--expose", "tcp:1", "--version", "v1.2.3$(id)"],
            "invalid --version",
        ),
        (
            &["invite", "--expose", "tcp:1", "--server", "example.com;id"],
            "invalid server",
        ),
        (
            &[
                "invite",
                "--expose",
                "tcp:1",
                "--public-url",
                "http://dnd.example.com",
            ],
            "--allow-insecure-http",
        ),
        (
            &["invite", "--expose", "tcp:1", "--os", "windows"],
            "--os only applies",
        ),
        (
            &[
                "invite",
                "--expose",
                "tcp:1",
                "--admin-url",
                "http://203.0.113.1:9001",
            ],
            "loopback",
        ),
        (&["invite", "revoke", "not-an-id"], "invalid invite id"),
        (
            &[
                "serve",
                "--status-bind",
                "0.0.0.0:9001",
                "token:0123456789abcdef0123456789abcdef",
            ],
            "--status-bind must be a loopback address",
        ),
        (
            &[
                "serve",
                "--invite-bind",
                "127.0.0.1:9002",
                "token:0123456789abcdef0123456789abcdef",
            ],
            "--invite-bind requires --status-bind",
        ),
        (
            &[
                "serve",
                "--status-bind",
                "127.0.0.1:9001",
                "--invite-bind",
                "127.0.0.1:9001",
                "token:0123456789abcdef0123456789abcdef",
            ],
            "distinct socket addresses",
        ),
        (
            &[
                "serve",
                "--status-bind",
                "127.0.0.1:9001",
                "--invite-bind",
                "127.0.0.1:9002",
                "--invite-public-url",
                "http://dnd.example.com",
                "token:0123456789abcdef0123456789abcdef",
            ],
            "--allow-insecure-http-invite",
        ),
    ];
    for (args, needle) in cases {
        command()
            .args(*args)
            .assert()
            .failure()
            .stderr(predicate::str::contains(*needle));
    }
    command()
        .args(["invite", "list", "--expose", "tcp:1"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("unexpected argument"));
}

#[test]
fn offline_stdout_renders_both_scripts() {
    let unix = command()
        .env("CARELESS_TUNNEL_TOKEN", TOKEN)
        .args([
            "invite",
            "--stdout",
            "--server",
            "dnd.example.com",
            "--expose",
            "domain:dnd.example.com:30000 tcp:25565",
            "--target-ip",
            "192.168.1.20",
            "--version",
            "0.3.0",
        ])
        .assert()
        .success()
        .stderr(predicate::str::contains("embeds the tunnel token"));
    let script = String::from_utf8(unix.get_output().stdout.clone()).unwrap();
    assert!(script.starts_with("#!/usr/bin/env bash\n"));
    assert!(script.contains("CT_SERVER='dnd.example.com:9000'"));
    assert!(script.contains("CT_VERSION='v0.3.0'"));
    assert!(script.contains("CT_TARGET_IP='192.168.1.20'"));
    assert_eq!(script.matches(TOKEN).count(), 1);

    let windows = command()
        .env("CARELESS_TUNNEL_TOKEN", TOKEN)
        .args([
            "invite",
            "--stdout",
            "--os",
            "windows",
            "--public-url",
            "https://dnd.example.com",
            "--expose",
            "tcp:25565",
        ])
        .assert()
        .success();
    let script = String::from_utf8(windows.get_output().stdout.clone()).unwrap();
    assert!(script.contains("$CtServer = 'dnd.example.com:9000'"));
    assert_eq!(script.matches(TOKEN).count(), 1);

    command()
        .env(
            "CARELESS_TUNNEL_TOKEN",
            "0123456789abcdef0123456789abcdef'$(id)",
        )
        .args([
            "invite",
            "--stdout",
            "--server",
            "dnd.example.com",
            "--expose",
            "tcp:1",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("cannot be embedded"));
    command()
        .env("CARELESS_TUNNEL_TOKEN", TOKEN)
        .args(["invite", "--stdout", "--expose", "tcp:1"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("need --server"));
}

static SANDBOXES: AtomicUsize = AtomicUsize::new(0);

struct Sandbox(PathBuf);

impl Sandbox {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "ct-invite-{name}-{}-{}",
            std::process::id(),
            SANDBOXES.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.0.join(relative)
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn offline_out_writes_a_private_file_and_never_overwrites() {
    let sandbox = Sandbox::new("out");
    let out = sandbox.path("owner.ps1");
    let run = || {
        command()
            .env("CARELESS_TUNNEL_TOKEN", TOKEN)
            .args([
                "invite",
                "--os",
                "windows",
                "--server",
                "203.0.113.7:9443",
                "--expose",
                "udp:2045",
                "--out",
            ])
            .arg(&out)
            .assert()
    };
    run()
        .success()
        .stdout(predicate::str::contains("-ExecutionPolicy Bypass -File"))
        .stdout(predicate::str::contains(DASHBOARD_NOTE))
        .stdout(predicate::str::contains(TOKEN).not());
    let script = std::fs::read_to_string(&out).unwrap();
    assert!(script.contains("$CtServer = '203.0.113.7:9443'"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    run()
        .failure()
        .stderr(predicate::str::contains("refusing to overwrite"));
    assert_eq!(std::fs::read_to_string(&out).unwrap(), script);
}

fn render(os: &str, extra: &[&str]) -> String {
    let output = command()
        .env("CARELESS_TUNNEL_TOKEN", TOKEN)
        .args([
            "invite",
            "--stdout",
            "--os",
            os,
            "--server",
            "dnd.example.com",
        ])
        .args(extra)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn windows_script_is_strict_and_keeps_the_token_out_of_task_arguments() {
    let script = render(
        "windows",
        &["--expose", "domain:dnd.example.com:30000 tcp:25565"],
    );
    for needle in [
        "Set-StrictMode -Version 3.0",
        "$ErrorActionPreference = 'Stop'",
        "[Net.SecurityProtocolType]::Tls12",
        "'x86_64-pc-windows-msvc'",
        "Get-FileHash -Algorithm SHA256",
        "[IO.Compression.ZipFile]::OpenRead",
        "path traversal in entry",
        "icacls.exe",
        "/inheritance:r",
        "'*S-1-5-18:(F)'",
        "'*S-1-5-32-544:(F)'",
        "$env:CARELESS_TUNNEL_TOKEN",
        "Register-ScheduledTask",
        "Start-ScheduledTask",
        "-RestartCount 999",
        "$TaskName = 'CarelessTunnelOwner'",
        "$env:LOCALAPPDATA",
        "$env:ProgramFiles",
        "-cnotmatch",
        // Dashboard edits persist: mappings.json next to the binary, seeded
        // once (never replaced) and passed to the owner with --config.
        "$MappingsPath = Join-Path $InstallDir 'mappings.json'",
        "$mappingsKept = Test-Path -LiteralPath $MappingsPath",
        "if ($mappingsKept) {",
        "\"{`n  `\"version`\": 1,`n  `\"mappings`\": [`n$entries`n  ]`n}`n\"",
        "\"    {`n      `\"spec`\": `\"$_`\"`n    }\"",
        "(New-Object Text.UTF8Encoding($false))",
        "$ownerArgs = @()",
        // Start-Process joins arguments unquoted, so the path is quoted.
        "'$ownerArgs += @(''--config'', (''\"'' + (Join-Path $PSScriptRoot ''mappings.json'') + ''\"''))',",
        "$DashboardUrl = 'http://127.0.0.1:24532'",
    ] {
        assert!(script.contains(needle), "missing {needle}");
    }
    // Specs are no longer passed on the command line (they would come back
    // after a removal in the dashboard), only through mappings.json.
    assert!(!script.contains("$ownerArgs = @($ExposeItems)"));
    // The banner is printed last, line for line, with the clickable URL.
    let banner: Vec<String> = DASHBOARD_BANNER
        .lines()
        .map(|line| match line {
            "" => "Write-Host ''".to_owned(),
            "    http://127.0.0.1:24532" => "Write-Host \"    $DashboardUrl\"".to_owned(),
            line => format!("Write-Host '{line}'"),
        })
        .collect();
    let lines: Vec<&str> = script.lines().map(str::trim).collect();
    let start = lines
        .windows(banner.len())
        .position(|window| window == banner.as_slice())
        .unwrap_or_else(|| panic!("banner missing:\n{script}"));
    assert!(
        lines[start + banner.len()..]
            .iter()
            .all(|line| !line.starts_with("Write-Host")),
        "the banner must be printed last"
    );
    assert!(script.contains(DASHBOARD_URL));
    let token_lines: Vec<_> = script.lines().filter(|line| line.contains(TOKEN)).collect();
    assert_eq!(token_lines, vec![format!("$CtToken = '{TOKEN}'")]);
    let task_line = script
        .lines()
        .find(|line| line.contains("$taskArguments ="))
        .unwrap();
    assert!(!task_line.contains("CtToken") && !task_line.contains("tunnel.token"));
    // `exit` would close the user's console when run through `iex`.
    assert!(
        !script
            .lines()
            .any(|line| line.trim_start().starts_with("exit")),
        "the installer must throw, never exit"
    );
    assert!(script.trim_end().ends_with('}'));
}

/// Parses the generated PowerShell with the real parser when PowerShell is
/// available (always on Windows CI; `pwsh` elsewhere if installed).
#[test]
fn windows_script_parses_with_powershell_when_available() {
    let sandbox = Sandbox::new("ps1");
    let path = sandbox.path("owner.ps1");
    std::fs::write(
        &path,
        render("windows", &["--expose", "tcp:25565", "--target-ip", "::1"]),
    )
    .unwrap();
    let check = format!(
        "$errors = $null; [void][System.Management.Automation.Language.Parser]::ParseFile('{}', [ref]$null, [ref]$errors); \
         if ($errors.Count -gt 0) {{ $errors | ForEach-Object {{ $_.ToString() }}; exit 1 }}",
        path.display()
    );
    for shell in ["pwsh", "powershell"] {
        match std::process::Command::new(shell)
            .args(["-NoProfile", "-NonInteractive", "-Command", &check])
            .output()
        {
            Ok(output) => {
                assert!(
                    output.status.success(),
                    "{shell} rejected the script:\n{}{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
                return;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!("{shell}: {error}"),
        }
    }
    eprintln!("PowerShell not found; skipping the parser check");
}

#[cfg(unix)]
mod unix_script {
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        path::Path,
        process::{Command, Output},
    };

    use super::*;

    const TAG: &str = "v0.3.0";

    /// What the installers seed: the format the owner itself writes.
    const SEEDED_MAPPINGS: &str = "\
{
  \"version\": 1,
  \"mappings\": [
    {
      \"spec\": \"domain:dnd.example.com:30000\"
    },
    {
      \"spec\": \"tcp:25565\"
    }
  ]
}
";

    fn write_executable(path: &Path, contents: &str) {
        fs::write(path, contents).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    const FAKE_BINARY: &str = "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"${CT_TEST_ARGS_OUT:-/dev/null}\"\nprintf '%s' \"${CARELESS_TUNNEL_TOKEN:-}\" > \"${CT_TEST_ENV_OUT:-/dev/null}\"\n";

    /// A file:// release mirror with Linux and macOS archives and their
    /// SHA256SUMS, plus mocks for every system tool the script may touch.
    struct Fixture {
        sandbox: Sandbox,
        releases: PathBuf,
        mocks: PathBuf,
        log: PathBuf,
    }

    impl Fixture {
        fn new(name: &str) -> Self {
            let sandbox = Sandbox::new(name);
            let releases = sandbox.path("releases");
            let mocks = sandbox.path("mocks");
            let log = sandbox.path("calls.log");
            fs::create_dir_all(sandbox.path("tmp")).unwrap();
            fs::create_dir_all(sandbox.path("home")).unwrap();
            fs::create_dir_all(&mocks).unwrap();
            let mut sums = String::new();
            for target in ["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"] {
                let package = format!("careless-tunnel-{TAG}-{target}");
                let stage = sandbox.path(&format!("stage-{target}"));
                fs::create_dir_all(stage.join(&package)).unwrap();
                write_executable(&stage.join(&package).join("careless-tunnel"), FAKE_BINARY);
                fs::write(stage.join(&package).join("README.md"), "readme\n").unwrap();
                fs::write(stage.join(&package).join("LICENSE"), "license\n").unwrap();
                let archive = sandbox.path(&format!("{package}.tar.gz"));
                let status = Command::new("tar")
                    .env("COPYFILE_DISABLE", "1")
                    .arg("-C")
                    .arg(&stage)
                    .arg("-czf")
                    .arg(&archive)
                    .arg(&package)
                    .status()
                    .unwrap();
                assert!(status.success());
                let digest = careless_tunnel::crypto::sha256(&fs::read(&archive).unwrap());
                sums.push_str(&format!("{}  ./{package}.tar.gz\n", hex::encode(digest)));
                for dir in ["latest/download".to_owned(), format!("download/{TAG}")] {
                    fs::create_dir_all(releases.join(&dir)).unwrap();
                    fs::copy(
                        &archive,
                        releases.join(&dir).join(format!("{package}.tar.gz")),
                    )
                    .unwrap();
                }
            }
            for dir in ["latest/download".to_owned(), format!("download/{TAG}")] {
                fs::write(releases.join(dir).join("SHA256SUMS"), &sums).unwrap();
            }
            write_executable(
                &mocks.join("uname"),
                "#!/bin/sh\ncase \"$1\" in -m) echo \"$CT_TEST_ARCH\" ;; *) echo \"$CT_TEST_OS\" ;; esac\n",
            );
            write_executable(
                &mocks.join("id"),
                "#!/bin/sh\nif [ \"$1\" = \"-u\" ]; then echo \"$CT_TEST_UID\"; exit 0; fi\nexit 1\n",
            );
            for tool in ["systemctl", "launchctl", "useradd", "chown"] {
                write_executable(
                    &mocks.join(tool),
                    &format!(
                        "#!/bin/sh\nprintf '{tool} %s\\n' \"$*\" >> \"$CT_TEST_LOG\"\nexit 0\n"
                    ),
                );
            }
            Self {
                sandbox,
                releases,
                mocks,
                log,
            }
        }

        fn run(&self, script: &str, os: &str, arch: &str, uid: &str, install_root: bool) -> Output {
            let script_path = self.sandbox.path("install.sh");
            fs::write(&script_path, script).unwrap();
            fs::write(&self.log, "").unwrap();
            let mut command = Command::new("bash");
            command
                .arg(&script_path)
                .env_clear()
                .env(
                    "PATH",
                    format!("{}:/usr/bin:/bin:/usr/sbin:/sbin", self.mocks.display()),
                )
                .env("HOME", self.sandbox.path("home"))
                .env("TMPDIR", self.sandbox.path("tmp"))
                .env("CARELESS_MOCK_BIN", &self.mocks)
                .env(
                    "CARELESS_RELEASE_BASE_URL",
                    format!("file://{}", self.releases.display()),
                )
                .env("CT_TEST_OS", os)
                .env("CT_TEST_ARCH", arch)
                .env("CT_TEST_UID", uid)
                .env("CT_TEST_LOG", &self.log);
            if install_root {
                command.env("CARELESS_INSTALL_ROOT", self.sandbox.path("root"));
            }
            command.output().unwrap()
        }

        fn calls(&self) -> String {
            fs::read_to_string(&self.log).unwrap()
        }

        fn root(&self, relative: &str) -> PathBuf {
            self.sandbox.path("root").join(relative)
        }
    }

    fn script() -> String {
        render(
            "unix",
            &[
                "--expose",
                "domain:dnd.example.com:30000 tcp:25565",
                "--target-ip",
                "192.168.1.20",
                "--version",
                TAG,
            ],
        )
    }

    fn assert_success(output: &Output) -> String {
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "stdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            !stdout.contains(TOKEN) && !stderr.contains(TOKEN),
            "token was printed"
        );
        stdout
    }

    #[test]
    fn generated_script_passes_bash_syntax_check_and_shellcheck() {
        let fixture = Fixture::new("syntax");
        for (name, script) in [
            ("pinned.sh", script()),
            (
                "latest.sh",
                render("unix", &["--expose", "tcp:25565 udp:2045"]),
            ),
        ] {
            let path = fixture.sandbox.path(name);
            fs::write(&path, script).unwrap();
            let output = Command::new("bash").arg("-n").arg(&path).output().unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            match Command::new("shellcheck")
                .arg("-s")
                .arg("bash")
                .arg(&path)
                .output()
            {
                Ok(output) => assert!(
                    output.status.success(),
                    "shellcheck:\n{}",
                    String::from_utf8_lossy(&output.stdout)
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    eprintln!("shellcheck not found; skipping");
                }
                Err(error) => panic!("shellcheck: {error}"),
            }
        }
    }

    #[test]
    fn linux_install_writes_a_hardened_unit_and_a_root_only_token_file() {
        let fixture = Fixture::new("linux");
        let stdout = assert_success(&fixture.run(&script(), "Linux", "x86_64", "0", true));
        let binary = fixture.root("usr/local/bin/careless-tunnel");
        assert_eq!(fs::read_to_string(&binary).unwrap(), FAKE_BINARY);
        assert_eq!(mode(&binary), 0o755);
        assert!(!fixture.root("usr/local/bin/README.md").exists());
        let env_file = fixture.root("etc/careless-tunnel/tunnel.env");
        assert_eq!(
            fs::read_to_string(&env_file).unwrap(),
            format!("CARELESS_TUNNEL_TOKEN={TOKEN}\n")
        );
        assert_eq!(mode(&env_file), 0o600);
        assert_eq!(mode(&fixture.root("etc/careless-tunnel")), 0o750);
        let unit_path = fixture.root("etc/systemd/system/careless-tunnel-owner.service");
        let unit = fs::read_to_string(&unit_path).unwrap();
        assert_eq!(mode(&unit_path), 0o644);
        for needle in [
            "ExecStart=/usr/local/bin/careless-tunnel ip:192.168.1.20 --server dnd.example.com:9000 --config /var/lib/careless-tunnel/mappings.json\n",
            "EnvironmentFile=/etc/careless-tunnel/tunnel.env",
            "User=careless-tunnel",
            "NoNewPrivileges=true",
            "ProtectSystem=strict",
            // The only writable path: the dashboard's mappings, not /etc.
            "StateDirectory=careless-tunnel\n",
            "StateDirectoryMode=0700\n",
            "Restart=on-failure",
        ] {
            assert!(unit.contains(needle), "unit lacks {needle}:\n{unit}");
        }
        assert!(!unit.contains("ReadWritePaths"), "{unit}");
        assert!(!unit.contains(TOKEN));
        // The mappings live in the --config file only, never on ExecStart.
        assert!(!unit.contains("tcp:25565"), "{unit}");
        let state_dir = fixture.root("var/lib/careless-tunnel");
        assert_eq!(mode(&state_dir), 0o700);
        let mappings = state_dir.join("mappings.json");
        assert_eq!(fs::read_to_string(&mappings).unwrap(), SEEDED_MAPPINGS);
        assert_eq!(mode(&mappings), 0o600);
        let calls = fixture.calls();
        for needle in [
            "useradd --system",
            "systemctl daemon-reload",
            "systemctl enable --now careless-tunnel-owner",
            "systemctl restart careless-tunnel-owner",
            "systemctl is-active --quiet careless-tunnel-owner",
        ] {
            assert!(calls.contains(needle), "missing call {needle}:\n{calls}");
        }
        // Root reclaims the state directory before writing into it and never
        // chowns anything inside it (systemd hands it to the service user).
        assert!(
            calls.contains(&format!("chown 0:0 {}", state_dir.display())),
            "{calls}"
        );
        assert!(!calls.contains("mappings.json"), "{calls}");
        assert!(!calls.contains(TOKEN));
        assert!(stdout.contains("SHA-256 verified"));
        assert!(stdout.contains("Saved the initial mappings to"), "{stdout}");
        assert!(
            stdout.contains("domain:dnd.example.com:30000 tcp:25565\n"),
            "{stdout}"
        );
        assert!(stdout.contains("ssh -L 24532:127.0.0.1:24532"), "{stdout}");
        assert!(
            stdout.ends_with(&format!("\n{DASHBOARD_BANNER}")),
            "{stdout}"
        );

        // Re-running (upgrade, new token) keeps the mappings edited in the
        // dashboard instead of resetting them to the invite's list.
        let edited = "{\n  \"version\": 1,\n  \"mappings\": [\n    {\n      \"spec\": \"udp:19132\",\n      \"label\": \"Bedrock\"\n    }\n  ]\n}\n";
        fs::write(&mappings, edited).unwrap();
        let stdout = assert_success(&fixture.run(&script(), "Linux", "x86_64", "0", true));
        assert_eq!(fs::read_to_string(&mappings).unwrap(), edited);
        assert!(
            stdout.contains("Kept the existing dashboard mappings"),
            "{stdout}"
        );
        assert!(stdout.contains("kept your saved mappings in"), "{stdout}");
        assert!(
            stdout.ends_with(&format!("\n{DASHBOARD_BANNER}")),
            "{stdout}"
        );
        assert!(
            !fixture
                .calls()
                .contains(&format!("chown 0:0 {}", state_dir.display())),
            "a kept state directory must not be touched"
        );
    }

    /// Kills the owner when a test fails half-way.
    struct Owner(std::process::Child);

    impl Drop for Owner {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// Starts the real binary with the Linux unit's ExecStart arguments, kept
    /// local: the server and forwarding target become loopback addresses, the
    /// config path the fixture's file, and the dashboard a free port.
    async fn start_owner(fixture: &Fixture, exec_args: &[String], ui: SocketAddr) -> Owner {
        let config = fixture.root("var/lib/careless-tunnel/mappings.json");
        let args: Vec<String> = exec_args
            .iter()
            .map(|arg| match arg.as_str() {
                "ip:192.168.1.20" => "ip:127.0.0.1".to_owned(),
                "dnd.example.com:9000" => "127.0.0.1:9".to_owned(),
                "/var/lib/careless-tunnel/mappings.json" => config.display().to_string(),
                other => other.to_owned(),
            })
            .collect();
        let log = fs::File::create(fixture.sandbox.path("owner.log")).unwrap();
        let child = Command::new(assert_cmd::cargo::cargo_bin!("careless-tunnel"))
            .args(&args)
            .arg("--ui-bind")
            .arg(ui.to_string())
            .env("CARELESS_TUNNEL_TOKEN", TOKEN)
            .stdout(std::process::Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
        let owner = Owner(child);
        let started = std::time::Instant::now();
        while TcpStream::connect(ui).await.is_err() {
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "dashboard never started:\n{}",
                fs::read_to_string(fixture.sandbox.path("owner.log")).unwrap()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        owner
    }

    async fn dashboard_specs(ui: SocketAddr) -> (Value, Vec<String>) {
        let response = http(ui, "GET", "/api/status", &[], None).await;
        assert_eq!(response.status, 200, "{}", response.body);
        let status = response.json();
        let specs = status["mappings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|mapping| mapping["spec"].as_str().unwrap().to_owned())
            .collect();
        (status, specs)
    }

    /// The installer's exact arguments and seeded file, run with the real
    /// binary: the dashboard serves the invite's mappings from --config, and a
    /// removal made there survives a restart (as after a reboot) because no
    /// mapping is re-added from the command line.
    #[tokio::test]
    async fn installed_owner_loads_the_seed_and_keeps_dashboard_edits_across_restarts() {
        let fixture = Fixture::new("linux-e2e");
        assert_success(&fixture.run(&script(), "Linux", "x86_64", "0", true));
        let unit =
            fs::read_to_string(fixture.root("etc/systemd/system/careless-tunnel-owner.service"))
                .unwrap();
        let exec_args: Vec<String> = unit
            .lines()
            .find_map(|line| line.strip_prefix("ExecStart=/usr/local/bin/careless-tunnel "))
            .unwrap()
            .split(' ')
            .map(str::to_owned)
            .collect();
        let config = fixture.root("var/lib/careless-tunnel/mappings.json");
        let ui = SocketAddr::from((
            [127, 0, 0, 1],
            std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port(),
        ));

        let owner = start_owner(&fixture, &exec_args, ui).await;
        let (status, specs) = dashboard_specs(ui).await;
        assert_eq!(specs, ["domain:dnd.example.com:30000", "tcp:25565"]);
        assert_eq!(status["persisted"], true, "{status}");
        assert_eq!(status["config_path"], config.display().to_string());
        assert!(
            status["mappings"]
                .as_array()
                .unwrap()
                .iter()
                .all(|mapping| mapping["from_command_line"] == false),
            "{status}"
        );

        let csrf = status["csrf_token"].as_str().unwrap().to_owned();
        let origin = format!("http://{ui}");
        let removed = http(
            ui,
            "DELETE",
            "/api/mappings/tcp:25565",
            &[("X-CT-CSRF", csrf.as_str()), ("Origin", origin.as_str())],
            None,
        )
        .await;
        assert_eq!(removed.status, 200, "{}", removed.body);
        drop(owner);
        assert!(!fs::read_to_string(&config).unwrap().contains("tcp:25565"));

        let _owner = start_owner(&fixture, &exec_args, ui).await;
        let (_, specs) = dashboard_specs(ui).await;
        assert_eq!(specs, ["domain:dnd.example.com:30000"]);
    }

    #[test]
    fn macos_user_install_writes_a_launch_agent_whose_launcher_reads_the_token() {
        let fixture = Fixture::new("mac-user");
        let stdout = assert_success(&fixture.run(&script(), "Darwin", "arm64", "501", false));
        let home = fixture.sandbox.path("home");
        let binary = home.join(".local/bin/careless-tunnel");
        assert_eq!(mode(&binary), 0o755);
        let config = home.join(".config/careless-tunnel");
        assert_eq!(mode(&config), 0o700);
        assert_eq!(mode(&config.join("tunnel.env")), 0o600);
        let launcher = config.join("run-owner.sh");
        assert_eq!(mode(&launcher), 0o700);
        let launcher_text = fs::read_to_string(&launcher).unwrap();
        assert!(!launcher_text.contains(TOKEN));
        let mappings = config.join("mappings.json");
        assert!(
            launcher_text.contains(&format!(
                "exec '{}' 'ip:192.168.1.20' --server 'dnd.example.com:9000' --config '{}'\n",
                binary.display(),
                mappings.display()
            )),
            "{launcher_text}"
        );
        assert_eq!(fs::read_to_string(&mappings).unwrap(), SEEDED_MAPPINGS);
        assert_eq!(mode(&mappings), 0o600);
        let plist_path = home.join("Library/LaunchAgents/com.careless-tunnel.owner.plist");
        let plist = fs::read_to_string(&plist_path).unwrap();
        assert!(!plist.contains(TOKEN));
        assert!(plist.contains(&format!("<string>{}</string>", launcher.display())));
        assert!(plist.contains("<key>KeepAlive</key>"));
        if Path::new("/usr/bin/plutil").exists() {
            let lint = Command::new("/usr/bin/plutil")
                .arg("-lint")
                .arg(&plist_path)
                .output()
                .unwrap();
            assert!(
                lint.status.success(),
                "{}",
                String::from_utf8_lossy(&lint.stdout)
            );
        }
        let calls = fixture.calls();
        assert!(
            calls.contains("launchctl bootout gui/501/com.careless-tunnel.owner"),
            "{calls}"
        );
        assert!(
            calls.contains(&format!(
                "launchctl bootstrap gui/501 {}",
                plist_path.display()
            )),
            "{calls}"
        );
        assert!(calls.contains("launchctl kickstart -k gui/501/com.careless-tunnel.owner"));
        assert!(!calls.contains("systemctl"));
        assert!(stdout.contains("per-user LaunchAgent"));
        assert!(
            stdout.ends_with(&format!("\n{DASHBOARD_BANNER}")),
            "{stdout}"
        );

        // The launcher hands the token to the owner through the environment only.
        let args_out = fixture.sandbox.path("args.out");
        let env_out = fixture.sandbox.path("env.out");
        let status = Command::new("/bin/sh")
            .arg(&launcher)
            .env_remove("CARELESS_TUNNEL_TOKEN")
            .env("CT_TEST_ARGS_OUT", &args_out)
            .env("CT_TEST_ENV_OUT", &env_out)
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(
            fs::read_to_string(&args_out).unwrap(),
            format!(
                "ip:192.168.1.20\n--server\ndnd.example.com:9000\n--config\n{}\n",
                mappings.display()
            )
        );
        assert_eq!(fs::read_to_string(&env_out).unwrap(), TOKEN);
    }

    #[test]
    fn macos_root_install_writes_a_launch_daemon() {
        let fixture = Fixture::new("mac-root");
        let stdout = assert_success(&fixture.run(&script(), "Darwin", "arm64", "0", true));
        let config = fixture.root("Library/Application Support/careless-tunnel");
        assert_eq!(mode(&config.join("tunnel.env")), 0o600);
        assert_eq!(mode(&config.join("run-owner.sh")), 0o700);
        let mappings = config.join("mappings.json");
        assert_eq!(fs::read_to_string(&mappings).unwrap(), SEEDED_MAPPINGS);
        assert_eq!(mode(&mappings), 0o600);
        // The path contains a space, so it must reach the owner quoted.
        let launcher_text = fs::read_to_string(config.join("run-owner.sh")).unwrap();
        assert!(
            launcher_text.contains(&format!(" --config '{}'\n", mappings.display())),
            "{launcher_text}"
        );
        assert_eq!(mode(&fixture.root("usr/local/bin/careless-tunnel")), 0o755);
        let plist_path = fixture.root("Library/LaunchDaemons/com.careless-tunnel.owner.plist");
        assert!(!fs::read_to_string(&plist_path).unwrap().contains(TOKEN));
        let calls = fixture.calls();
        assert!(
            calls.contains(&format!(
                "launchctl bootstrap system {}",
                plist_path.display()
            )),
            "{calls}"
        );
        assert!(calls.contains("chown 0:0"));
        assert!(
            calls.contains(&format!("chown 0:0 {}", mappings.display())),
            "{calls}"
        );
        assert!(stdout.contains("LaunchDaemon"));
        assert!(
            stdout.ends_with(&format!("\n{DASHBOARD_BANNER}")),
            "{stdout}"
        );
    }

    #[test]
    fn tampered_archives_and_unsupported_platforms_install_nothing() {
        let fixture = Fixture::new("tampered");
        let archive = fixture.releases.join(format!(
            "download/{TAG}/careless-tunnel-{TAG}-x86_64-unknown-linux-gnu.tar.gz"
        ));
        let mut bytes = fs::read(&archive).unwrap();
        bytes.extend_from_slice(b"tampered");
        fs::write(&archive, bytes).unwrap();
        let output = fixture.run(&script(), "Linux", "x86_64", "0", true);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("SHA-256 mismatch"));
        assert!(!fixture.root("usr/local/bin/careless-tunnel").exists());
        assert!(!fixture.root("etc/careless-tunnel/tunnel.env").exists());

        let output = fixture.run(&script(), "FreeBSD", "amd64", "0", true);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("Unsupported OS"));

        let output = fixture.run(&script(), "Linux", "riscv64", "0", true);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("Unsupported CPU"));

        // Without root on Linux the script stops before touching anything.
        let output = fixture.run(&script(), "Linux", "x86_64", "1000", false);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("requires root"));
        assert!(fixture.calls().is_empty());
    }

    #[test]
    fn latest_resolves_one_exact_tag() {
        let fixture = Fixture::new("latest");
        let script = render("unix", &["--expose", "tcp:25565"]);
        let stdout = assert_success(&fixture.run(&script, "Linux", "amd64", "0", true));
        assert!(
            stdout.contains(&format!("Latest release resolved to {TAG}")),
            "{stdout}"
        );
        assert!(fixture.root("usr/local/bin/careless-tunnel").exists());
    }

    #[test]
    fn tampering_with_embedded_values_is_detected_by_the_script() {
        let fixture = Fixture::new("embedded");
        let tampered = script().replace(
            "CT_SERVER='dnd.example.com:9000'",
            "CT_SERVER='dnd.example.com:9000;id'",
        );
        let output = fixture.run(&tampered, "Linux", "x86_64", "0", true);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("failed validation"));
        assert!(fixture.calls().is_empty());
    }
}
