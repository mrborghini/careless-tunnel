//! Server-generated client onboarding (`careless-tunnel invite`).
//!
//! An invite is a one-time, expiring code for an owner device. The server keeps
//! at most [`MAX_PENDING_INVITES`] pending invites in memory. Each one is a
//! 256-bit random code; the server stores just its SHA-256 digest and compares
//! digests in constant time.
//!
//! The invite listener serves two static, secret-free bootstrap installers
//! (`GET /_ct/bootstrap.sh` and `GET /_ct/bootstrap.ps1`), so chat link
//! previews, proxies and PowerShell script-block logging never see a secret.
//! The installer then redeems the code with `POST /_ct/redeem`, carrying it in
//! the `X-Careless-Invite` header (never in a URL), and receives the tunnel
//! token and the validated settings as JSON data, which it writes straight into
//! private storage. Redemption removes the invite under the store lock, so a
//! code works exactly once.
//!
//! Offline scripts (`invite --stdout/--out`) are the same templates with the
//! values embedded. Every value placed into a script is validated against a
//! strict allowlist when the invite is created, re-validated at render time,
//! and re-validated a third time by the script itself before use. None of the
//! allowlists admit quotes, backslashes, `$`, backticks or control characters,
//! and values are only ever placed inside single-quoted literals, so neither
//! the POSIX shell nor the PowerShell script can be injected into.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::RngCore;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::{
    cli::{DEFAULT_SERVER_PORT, parse_specs},
    client_ui::DEFAULT_UI_URL,
    crypto::sha256,
    domain::normalize_host,
    error::{Error, Result},
};

pub mod auth;
pub mod client;
pub mod server;

/// Pending (created, not yet fetched, not expired) invites kept per server.
pub const MAX_PENDING_INVITES: usize = 64;
pub const MIN_INVITE_TTL: Duration = Duration::from_secs(60);
pub const MAX_INVITE_TTL: Duration = Duration::from_secs(24 * 60 * 60);
pub const DEFAULT_INVITE_TTL: Duration = Duration::from_secs(15 * 60);
pub const DEFAULT_REPO: &str = "mrborghini/careless-tunnel";
pub const DEFAULT_VERSION: &str = "latest";
pub const DEFAULT_ADMIN_URL: &str = "http://127.0.0.1:9001";
pub const ADMIN_URL_ENV: &str = "CARELESS_TUNNEL_ADMIN_URL";
/// Token file `install.sh` writes on the server; `invite` reads it by default.
pub const DEFAULT_TOKEN_FILE: &str = "/etc/careless-tunnel/tunnel.env";
/// Static, token-free Linux/macOS bootstrap installer.
pub const BOOTSTRAP_SH_PATH: &str = "/_ct/bootstrap.sh";
/// Static, token-free Windows bootstrap installer.
pub const BOOTSTRAP_PS1_PATH: &str = "/_ct/bootstrap.ps1";
/// One-time redemption endpoint (`POST`, code in [`INVITE_HEADER`]).
pub const REDEEM_PATH: &str = "/_ct/redeem";
/// Request header that carries the one-time invite code to [`REDEEM_PATH`].
pub const INVITE_HEADER: &str = "x-careless-invite";
/// Same bounds `install.sh` enforces for every token it writes.
pub const TOKEN_MIN_BYTES: usize = 32;
pub const TOKEN_MAX_BYTES: usize = 4096;

const INVITE_TOKEN_BYTES: usize = 32;
/// Unpadded base64url length of [`INVITE_TOKEN_BYTES`].
pub const INVITE_TOKEN_LEN: usize = 43;
const INVITE_ID_BYTES: usize = 16;
const INVITE_ID_LEN: usize = INVITE_ID_BYTES * 2;
/// 128 ports plus 64 domain routes, the most one owner can request.
const MAX_EXPOSE_ITEMS: usize = 192;
const MAX_REPO_LEN: usize = 200;
const MAX_VERSION_LEN: usize = 64;
const MAX_URL_LEN: usize = 512;
const MAX_SERVER_LEN: usize = 300;

const UNIX_TEMPLATE: &str = include_str!("invite/unix.sh");
const WINDOWS_TEMPLATE: &str = include_str!("invite/windows.ps1");

/// Which install script to render.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ScriptOs {
    /// Bash script for Linux (systemd) and macOS (launchd).
    Unix,
    /// PowerShell script for Windows (Scheduled Task).
    Windows,
}

impl ScriptOs {
    pub fn label(self) -> &'static str {
        match self {
            Self::Unix => "unix",
            Self::Windows => "windows",
        }
    }
}

/// Server-side invite settings carried by `ServerConfig`.
#[derive(Debug, Clone, Default)]
pub struct AdminConfig {
    /// Loopback address of the status/admin API (`/status`, `/admin/invites`).
    pub status_bind: Option<SocketAddr>,
    /// Address that serves only the bootstrap installers and `POST /_ct/redeem`.
    pub invite_bind: Option<SocketAddr>,
    /// Default public base URL used to build invite commands.
    pub invite_public_url: Option<PublicUrl>,
    /// Explicit opt-in for plaintext exposure: a non-loopback `--invite-bind`
    /// (and a plaintext non-loopback `--invite-public-url`).
    pub allow_insecure_http: bool,
}

/// Everything an install script needs besides the tunnel token. Fields are
/// private so a spec can only exist in validated, canonical form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InviteSpec {
    server: String,
    expose: Vec<String>,
    target_ip: Option<IpAddr>,
    repo: String,
    version: String,
}

impl InviteSpec {
    pub fn new(
        server: &str,
        expose: &[String],
        target_ip: Option<IpAddr>,
        repo: &str,
        version: &str,
    ) -> Result<Self> {
        Ok(Self {
            server: normalize_invite_server(server)?,
            expose: canonicalize_expose(expose)?,
            target_ip,
            repo: validate_repo(repo)?.to_owned(),
            version: normalize_version(version)?,
        })
    }

    pub fn server(&self) -> &str {
        &self.server
    }

    pub fn expose(&self) -> &[String] {
        &self.expose
    }

    pub fn target_ip(&self) -> Option<IpAddr> {
        self.target_ip
    }

    pub fn repo(&self) -> &str {
        &self.repo
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    /// Re-runs every validator and requires the stored values to already be
    /// canonical, so rendering never trusts state it did not just check.
    fn check(&self) -> Result<()> {
        let canonical = Self::new(
            &self.server,
            &self.expose,
            self.target_ip,
            &self.repo,
            &self.version,
        )?;
        if &canonical != self {
            return Err(Error::Other("invite spec is not in canonical form".into()));
        }
        Ok(())
    }
}

fn parse_port(raw: &str) -> Option<u16> {
    if raw.is_empty() || raw.len() > 5 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u16>().ok().filter(|port| *port != 0)
}

/// Hostname rule for server addresses and public URLs: a fully qualified RFC
/// 1123 name (lower-cased, trailing dot removed) or `localhost`.
fn normalize_url_host(raw: &str) -> Result<String> {
    if raw.eq_ignore_ascii_case("localhost") {
        return Ok("localhost".into());
    }
    normalize_host(raw)
}

/// Validates `host`, `host:port`, `ipv4[:port]`, `[ipv6][:port]` or a bare
/// IPv6 literal and returns the canonical `host:port` (default port 9000).
pub fn normalize_invite_server(value: &str) -> Result<String> {
    let invalid =
        || Error::Cli("invalid server: expected host[:port], ipv4[:port] or [ipv6][:port]".into());
    if value.is_empty() || value.len() > MAX_SERVER_LEN {
        return Err(invalid());
    }
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let (inner, after) = rest.split_once(']').ok_or_else(invalid)?;
        let ip: Ipv6Addr = inner.parse().map_err(|_| invalid())?;
        let port = match after {
            "" => DEFAULT_SERVER_PORT,
            tail => tail
                .strip_prefix(':')
                .and_then(parse_port)
                .ok_or_else(invalid)?,
        };
        (format!("[{ip}]"), port)
    } else if let Ok(ip) = value.parse::<Ipv6Addr>() {
        (format!("[{ip}]"), DEFAULT_SERVER_PORT)
    } else {
        let (host, port) = match value.rsplit_once(':') {
            Some((host, port)) => (host, parse_port(port).ok_or_else(invalid)?),
            None => (value, DEFAULT_SERVER_PORT),
        };
        let host = match host.parse::<Ipv4Addr>() {
            Ok(ip) => ip.to_string(),
            Err(_) => normalize_url_host(host).map_err(|_| invalid())?,
        };
        (host, port)
    };
    Ok(format!("{host}:{port}"))
}

/// Splits whitespace-separated `--expose` values, validates each item and
/// returns canonical `tcp:<port>`, `udp:<port>` and `domain|http|tls:<host>:<port>`
/// strings. The result is then run through the owner's own spec parser, so an
/// invite can never describe an owner invocation that would be rejected.
pub fn canonicalize_expose(items: &[String]) -> Result<Vec<String>> {
    let mut canonical = Vec::new();
    for raw in items.iter().flat_map(|item| item.split_ascii_whitespace()) {
        if canonical.len() >= MAX_EXPOSE_ITEMS {
            return Err(Error::Cli(format!(
                "--expose accepts at most {MAX_EXPOSE_ITEMS} specifications"
            )));
        }
        let invalid = || Error::Cli(format!("invalid --expose specification `{raw}`"));
        let (kind, rest) = raw.split_once(':').ok_or_else(invalid)?;
        let kind = kind.to_ascii_lowercase();
        let spec = match kind.as_str() {
            "tcp" | "udp" => format!("{kind}:{}", parse_port(rest).ok_or_else(invalid)?),
            "domain" | "http" | "tls" => {
                let (host, port) = rest.rsplit_once(':').ok_or_else(invalid)?;
                let host = normalize_host(host)?;
                format!("{kind}:{host}:{}", parse_port(port).ok_or_else(invalid)?)
            }
            "ip" => {
                return Err(Error::Cli(
                    "--expose does not accept ip:<address>; use --target-ip".into(),
                ));
            }
            "token" => {
                return Err(Error::Cli(
                    "--expose never accepts token:<value>; the server's token is embedded automatically"
                        .into(),
                ));
            }
            _ => {
                // The rejected item is not echoed: it may be a pasted secret.
                return Err(Error::Cli(
                    "unknown --expose specification kind (expected tcp, udp, domain, http or tls)"
                        .into(),
                ));
            }
        };
        canonical.push(spec);
    }
    if canonical.is_empty() {
        return Err(Error::Cli(
            "--expose requires at least one specification, e.g. --expose \"tcp:25565\"".into(),
        ));
    }
    parse_specs(&canonical, false)?;
    Ok(canonical)
}

/// `owner/name` using only `A-Z a-z 0-9 . _ -` (never `.` or `..` alone).
pub fn validate_repo(value: &str) -> Result<&str> {
    let invalid = || {
        Error::Cli(
            "invalid --repo: expected <owner>/<name> using A-Z a-z 0-9 . _ - (never `.` or `..`)"
                .into(),
        )
    };
    if value.len() > MAX_REPO_LEN {
        return Err(invalid());
    }
    let (owner, name) = value.split_once('/').ok_or_else(invalid)?;
    for part in [owner, name] {
        if part.is_empty()
            || part == "."
            || part == ".."
            || !part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(invalid());
        }
    }
    Ok(value)
}

/// `latest`, or a release tag matching `install.sh`'s
/// `^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z-]+)*$` (a missing `v` is added).
pub fn normalize_version(value: &str) -> Result<String> {
    if value == DEFAULT_VERSION {
        return Ok(value.to_owned());
    }
    let bare = value.strip_prefix('v').unwrap_or(value);
    if value.len() > MAX_VERSION_LEN || !is_release_version(bare) {
        return Err(Error::Cli(
            "invalid --version: expected `latest` or vMAJOR.MINOR.PATCH".into(),
        ));
    }
    Ok(format!("v{bare}"))
}

fn is_release_version(bare: &str) -> bool {
    let bytes = bare.as_bytes();
    let mut index = 0;
    for component in 0..3 {
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index == start {
            return false;
        }
        if component < 2 {
            if bytes.get(index) != Some(&b'.') {
                return false;
            }
            index += 1;
        }
    }
    while index < bytes.len() {
        if !matches!(bytes[index], b'.' | b'-') {
            return false;
        }
        index += 1;
        let start = index;
        while index < bytes.len() && (bytes[index].is_ascii_alphanumeric() || bytes[index] == b'-')
        {
            index += 1;
        }
        if index == start {
            return false;
        }
    }
    true
}

pub fn validate_ttl(ttl: Duration) -> Result<Duration> {
    if ttl < MIN_INVITE_TTL || ttl > MAX_INVITE_TTL {
        return Err(Error::Cli(
            "--ttl must be between 1m and 24h (for example 15m or 2h)".into(),
        ));
    }
    Ok(ttl)
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"._~+/=:@,-".contains(&byte)
}

/// The tunnel token is embedded in scripts, so it must use the same alphabet
/// and length bounds `install.sh` enforces.
pub fn validate_embeddable_token(token: &str) -> Result<()> {
    if token.len() < TOKEN_MIN_BYTES || token.len() > TOKEN_MAX_BYTES {
        return Err(Error::Cli(format!(
            "the tunnel token must be {TOKEN_MIN_BYTES} to {TOKEN_MAX_BYTES} bytes to be embedded in an install script"
        )));
    }
    if !token.bytes().all(is_token_byte) {
        return Err(Error::Cli(
            "the tunnel token contains characters that cannot be embedded safely in an install script \
             (allowed: A-Z a-z 0-9 . _ ~ + / = : @ , -); rotate it to one from `careless-tunnel generate-token`"
                .into(),
        ));
    }
    Ok(())
}

/// A validated public base URL: `http(s)://host[:port][/path]` with no
/// credentials, query, fragment, percent-encoding or dot segments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicUrl {
    base: String,
    host: String,
    https: bool,
    loopback: bool,
}

impl PublicUrl {
    /// `insecure_flag` names the option that permits plaintext HTTP, so the
    /// error tells the caller exactly what to pass. Errors never echo the
    /// rejected value: a pasted URL may carry credentials or a secret query.
    pub fn parse(value: &str, allow_insecure_http: bool, insecure_flag: &str) -> Result<Self> {
        let invalid = |why: &str| Error::Cli(format!("invalid public URL: {why}"));
        if value.len() > MAX_URL_LEN {
            return Err(invalid("too long"));
        }
        let scheme_is = |scheme: &str| {
            value
                .get(..scheme.len())
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(scheme))
        };
        let (https, rest) = if scheme_is("https://") {
            (true, &value["https://".len()..])
        } else if scheme_is("http://") {
            (false, &value["http://".len()..])
        } else {
            return Err(invalid("must start with https://"));
        };
        if rest.contains(['?', '#']) {
            return Err(invalid("must not contain a query or fragment"));
        }
        let (authority, path) = match rest.find('/') {
            Some(index) => rest.split_at(index),
            None => (rest, ""),
        };
        if authority.contains('@') {
            return Err(invalid("must not contain credentials"));
        }
        let (host, port, loopback) = if let Some(after) = authority.strip_prefix('[') {
            let (inner, tail) = after
                .split_once(']')
                .ok_or_else(|| invalid("unterminated IPv6 literal"))?;
            let ip: Ipv6Addr = inner.parse().map_err(|_| invalid("invalid IPv6 literal"))?;
            let port = match tail {
                "" => None,
                tail => Some(
                    tail.strip_prefix(':')
                        .and_then(parse_port)
                        .ok_or_else(|| invalid("invalid port"))?,
                ),
            };
            (format!("[{ip}]"), port, ip.is_loopback())
        } else {
            let (host, port) = match authority.rsplit_once(':') {
                Some((host, port)) => (
                    host,
                    Some(parse_port(port).ok_or_else(|| invalid("invalid port"))?),
                ),
                None => (authority, None),
            };
            match host.parse::<Ipv4Addr>() {
                Ok(ip) => (ip.to_string(), port, ip.is_loopback()),
                Err(_) => {
                    let host = normalize_url_host(host).map_err(|_| invalid("invalid host"))?;
                    let loopback = host == "localhost";
                    (host, port, loopback)
                }
            }
        };
        let path = path.trim_end_matches('/');
        if !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~/".contains(&b))
        {
            return Err(invalid("the path may only contain A-Z a-z 0-9 - . _ ~ /"));
        }
        if path
            .split('/')
            .skip(1)
            .any(|segment| segment.is_empty() || segment == "." || segment == "..")
        {
            return Err(invalid("the path must not contain empty or dot segments"));
        }
        if !https && !loopback && !allow_insecure_http {
            return Err(Error::Cli(format!(
                "refusing a plaintext http:// public URL for a non-loopback host: the installer \
                 redeems the invite code for the tunnel token over it; use https:// or pass {insecure_flag}"
            )));
        }
        let authority = match port {
            Some(port) => format!("{host}:{port}"),
            None => host.clone(),
        };
        let scheme = if https { "https" } else { "http" };
        Ok(Self {
            base: format!("{scheme}://{authority}{path}"),
            host,
            https,
            loopback,
        })
    }

    /// The canonical base URL (the "origin" an installer redeems against).
    pub fn as_str(&self) -> &str {
        &self.base
    }

    /// Host part only (`[ipv6]`, `ipv4` or a lower-cased hostname).
    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn is_https(&self) -> bool {
        self.https
    }

    pub fn is_loopback(&self) -> bool {
        self.loopback
    }

    /// Default tunnel server address derived from this URL's host.
    pub fn derived_server(&self, port: u16) -> String {
        format!("{}:{port}", self.host)
    }

    /// The static, secret-free bootstrap installer for `os`.
    pub fn bootstrap_url(&self, os: ScriptOs) -> String {
        let path = match os {
            ScriptOs::Unix => BOOTSTRAP_SH_PATH,
            ScriptOs::Windows => BOOTSTRAP_PS1_PATH,
        };
        format!("{}{path}", self.base)
    }

    pub fn redeem_url(&self) -> String {
        format!("{}{REDEEM_PATH}", self.base)
    }
}

/// The Linux/macOS one-liner. The bootstrap URL carries no secret; the one-time
/// code is an argument that the installer sends in a request header. curl may
/// only use HTTPS for the download and every redirect, and the downloaded
/// script runs only from its last line, so a truncated download does nothing.
/// `sudo` is left out for the macOS per-user variant.
pub fn unix_command(url: &PublicUrl, code: &str, sudo: bool) -> String {
    let shell = if sudo { "sudo bash" } else { "bash" };
    let curl = if url.is_https() {
        "curl -fsSL --proto '=https' --proto-redir '=https'"
    } else {
        // Only reachable for loopback URLs or an explicit plaintext opt-in.
        "curl -fsSL --max-redirs 0"
    };
    let insecure = if url.is_https() || url.is_loopback() {
        ""
    } else {
        "--allow-insecure-http "
    };
    format!(
        "{curl} {} | {shell} -s -- {insecure}{} {code}",
        url.bootstrap_url(ScriptOs::Unix),
        url.as_str()
    )
}

/// The Windows PowerShell one-liner: the static bootstrap runs as a script
/// block with the base URL and the one-time code as arguments, so neither the
/// code nor the tunnel token ever becomes part of logged script text.
pub fn windows_command(url: &PublicUrl, code: &str) -> String {
    let insecure = if url.is_https() || url.is_loopback() {
        ""
    } else {
        " -AllowInsecureHttp"
    };
    format!(
        "& ([scriptblock]::Create((irm -MaximumRedirection 0 '{}'))) '{}' '{code}'{insecure}",
        url.bootstrap_url(ScriptOs::Windows),
        url.as_str()
    )
}

/// Printed under the invite commands: where the installed device's dashboard
/// lives (every generated installer starts the owner with it enabled).
pub fn dashboard_note() -> String {
    format!("Once installed, the client dashboard runs locally on the device at {DEFAULT_UI_URL}")
}

/// Shape check for a presented invite code: exactly 43 base64url characters.
pub fn is_invite_token_shape(value: &str) -> bool {
    value.len() == INVITE_TOKEN_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Invite ids are 32 lower-case hex characters.
pub fn is_invite_id(value: &str) -> bool {
    value.len() == INVITE_ID_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn script_literal_is_safe(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._~+/=:@,-[] ".contains(&b))
}

/// Where a rendered installer gets its settings and the tunnel token from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScriptSource {
    /// The static bootstrap: redeems a one-time code at `POST /_ct/redeem`.
    Redeem,
    /// An offline script with every value (including the token) embedded.
    Embedded,
}

impl ScriptSource {
    fn as_str(self) -> &'static str {
        match self {
            Self::Redeem => "redeem",
            Self::Embedded => "embedded",
        }
    }
}

/// Renders the offline install script for `os` with every value embedded.
/// Every value is re-validated first and substituted in a single pass, so
/// substituted text is never rescanned.
pub fn render_script(os: ScriptOs, spec: &InviteSpec, token: &SecretString) -> Result<String> {
    spec.check()?;
    let token = token.expose_secret();
    validate_embeddable_token(token)?;
    let expose = spec.expose.join(" ");
    let target_ip = spec.target_ip.map(|ip| ip.to_string()).unwrap_or_default();
    render_template(
        os,
        ScriptSource::Embedded,
        [
            spec.server.as_str(),
            expose.as_str(),
            target_ip.as_str(),
            spec.repo.as_str(),
            spec.version.as_str(),
            token,
        ],
    )
}

/// Renders the static, secret-free bootstrap installer for `os`: the same
/// template with every value empty, so it redeems a one-time code at runtime.
/// The output is identical for every request and every invite.
pub fn render_bootstrap(os: ScriptOs) -> Result<String> {
    render_template(os, ScriptSource::Redeem, [""; 6])
}

fn render_template(os: ScriptOs, source: ScriptSource, values: [&str; 6]) -> Result<String> {
    let [server, expose, target_ip, repo, version, token] = values;
    let values = [
        ("SOURCE", source.as_str()),
        ("SERVER", server),
        ("EXPOSE", expose),
        ("TARGET_IP", target_ip),
        ("REPO", repo),
        ("VERSION", version),
        ("TOKEN", token),
    ];
    if let Some((name, _)) = values
        .iter()
        .find(|(_, value)| !script_literal_is_safe(value))
    {
        return Err(Error::Other(format!(
            "refusing to render an install script: {name} contains unsafe characters"
        )));
    }
    let template = match os {
        ScriptOs::Unix => UNIX_TEMPLATE,
        ScriptOs::Windows => WINDOWS_TEMPLATE,
    };
    substitute(&lf_only(template), &values)
}

/// A Windows checkout (core.autocrlf) or a Windows-built binary must still
/// render LF-only scripts: bash refuses `\r` in its own syntax.
fn lf_only(template: &str) -> String {
    template.replace("\r\n", "\n")
}

fn substitute(template: &str, values: &[(&str, &str)]) -> Result<String> {
    let mut output = String::with_capacity(template.len() + 4096);
    let mut used = vec![0_usize; values.len()];
    let mut rest = template;
    while let Some(start) = rest.find("@@") {
        output.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after
            .find("@@")
            .ok_or_else(|| Error::Other("unterminated template placeholder".into()))?;
        let name = &after[..end];
        let index = values
            .iter()
            .position(|(candidate, _)| *candidate == name)
            .ok_or_else(|| Error::Other(format!("unknown template placeholder `{name}`")))?;
        output.push_str(values[index].1);
        used[index] += 1;
        rest = &after[end + 2..];
    }
    output.push_str(rest);
    if used.iter().any(|count| *count != 1) {
        return Err(Error::Other(
            "every template placeholder must appear exactly once".into(),
        ));
    }
    Ok(output)
}

/// `POST /admin/invites` request body.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateInviteRequest {
    pub expose: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_url: Option<String>,
    #[serde(default)]
    pub allow_insecure_http: bool,
}

/// `POST /admin/invites` response body. This is the only place the invite
/// code is ever returned. The CLI builds the commands it prints from these
/// fields itself, after validating every one of them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateInviteResponse {
    pub id: String,
    pub token: String,
    pub expires_at: u64,
    pub expires_in_secs: u64,
    pub server: String,
    pub expose: Vec<String>,
    /// Canonical base URL the installer redeems the code against.
    pub public_url: String,
}

/// `POST /_ct/redeem` response body: everything the installer needs, as data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedeemResponse {
    pub tunnel_token: String,
    pub server: String,
    pub expose: Vec<String>,
    pub target_ip: Option<String>,
    pub repo: String,
    pub version: String,
}

/// Metadata of a pending invite. Deliberately has no token field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteSummary {
    pub id: String,
    pub expose: Vec<String>,
    pub server: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_ip: Option<String>,
    pub expires_at: u64,
    pub expires_in_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteList {
    pub invites: Vec<InviteSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    pub error: String,
}

struct PendingInvite {
    id: String,
    digest: [u8; 32],
    spec: InviteSpec,
    expires: Instant,
    expires_unix: u64,
}

/// A freshly created invite; `token` is the only copy of the secret.
pub struct CreatedInvite {
    pub id: String,
    pub token: SecretString,
    pub expires_unix: u64,
    pub expires_in: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateError {
    InvalidTtl,
    Full,
}

/// Bounded in-memory store of pending invites. Expired entries are purged on
/// every operation.
pub struct InviteStore {
    pending: Mutex<Vec<PendingInvite>>,
    capacity: usize,
}

impl Default for InviteStore {
    fn default() -> Self {
        Self::with_capacity(MAX_PENDING_INVITES)
    }
}

fn unix_seconds(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

fn random_hex(bytes: usize) -> String {
    let mut buffer = vec![0_u8; bytes];
    rand::rng().fill_bytes(&mut buffer);
    hex::encode(buffer)
}

impl InviteStore {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            pending: Mutex::new(Vec::new()),
            capacity,
        }
    }

    // The lock never guards an `.await` and every critical section leaves the
    // list consistent, so a poisoned lock is recovered.
    fn lock(&self) -> MutexGuard<'_, Vec<PendingInvite>> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn purge(pending: &mut Vec<PendingInvite>, now: Instant) {
        pending.retain(|invite| now < invite.expires);
    }

    pub fn create(&self, spec: InviteSpec, ttl: Duration) -> Result<CreatedInvite, CreateError> {
        self.create_at(spec, ttl, Instant::now(), SystemTime::now())
    }

    pub fn create_at(
        &self,
        spec: InviteSpec,
        ttl: Duration,
        now: Instant,
        wall_clock: SystemTime,
    ) -> Result<CreatedInvite, CreateError> {
        if validate_ttl(ttl).is_err() {
            return Err(CreateError::InvalidTtl);
        }
        let mut pending = self.lock();
        Self::purge(&mut pending, now);
        if pending.len() >= self.capacity {
            return Err(CreateError::Full);
        }
        let (token, digest) = loop {
            let mut raw = [0_u8; INVITE_TOKEN_BYTES];
            rand::rng().fill_bytes(&mut raw);
            let token = URL_SAFE_NO_PAD.encode(raw);
            let digest = sha256(token.as_bytes());
            if pending.iter().all(|invite| invite.digest != digest) {
                break (token, digest);
            }
        };
        let id = loop {
            let id = random_hex(INVITE_ID_BYTES);
            if pending.iter().all(|invite| invite.id != id) {
                break id;
            }
        };
        let expires_unix = unix_seconds(wall_clock + ttl);
        pending.push(PendingInvite {
            id: id.clone(),
            digest,
            spec,
            expires: now + ttl,
            expires_unix,
        });
        Ok(CreatedInvite {
            id,
            token: SecretString::from(token),
            expires_unix,
            expires_in: ttl,
        })
    }

    /// Atomically removes and returns the invite matching `presented`. The
    /// digest of every pending invite is compared in constant time and the
    /// scan never stops early, so timing does not reveal partial matches.
    pub fn consume(&self, presented: &str) -> Option<(String, InviteSpec)> {
        self.consume_at(presented, Instant::now())
    }

    pub fn consume_at(&self, presented: &str, now: Instant) -> Option<(String, InviteSpec)> {
        let shaped = is_invite_token_shape(presented);
        let digest = sha256(presented.as_bytes());
        let mut pending = self.lock();
        Self::purge(&mut pending, now);
        if !shaped {
            return None;
        }
        let mut found = None;
        for (index, invite) in pending.iter().enumerate() {
            let matches = bool::from(invite.digest[..].ct_eq(&digest[..]));
            if matches && found.is_none() {
                found = Some(index);
            }
        }
        let invite = pending.swap_remove(found?);
        Some((invite.id, invite.spec))
    }

    pub fn revoke(&self, id: &str) -> bool {
        self.revoke_at(id, Instant::now())
    }

    pub fn revoke_at(&self, id: &str, now: Instant) -> bool {
        let mut pending = self.lock();
        Self::purge(&mut pending, now);
        match pending.iter().position(|invite| invite.id == id) {
            Some(index) => {
                pending.swap_remove(index);
                true
            }
            None => false,
        }
    }

    pub fn list(&self) -> Vec<InviteSummary> {
        self.list_at(Instant::now())
    }

    /// Metadata of every pending invite, soonest expiry first. Never includes
    /// a token or a token digest.
    pub fn list_at(&self, now: Instant) -> Vec<InviteSummary> {
        let mut pending = self.lock();
        Self::purge(&mut pending, now);
        let mut invites: Vec<_> = pending
            .iter()
            .map(|invite| InviteSummary {
                id: invite.id.clone(),
                expose: invite.spec.expose.clone(),
                server: invite.spec.server.clone(),
                target_ip: invite.spec.target_ip.map(|ip| ip.to_string()),
                expires_at: invite.expires_unix,
                expires_in_secs: invite.expires.saturating_duration_since(now).as_secs(),
            })
            .collect();
        invites.sort_by_key(|invite| invite.expires_in_secs);
        invites
    }

    pub fn len(&self) -> usize {
        self.len_at(Instant::now())
    }

    pub fn len_at(&self, now: Instant) -> usize {
        let mut pending = self.lock();
        Self::purge(&mut pending, now);
        pending.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";

    fn spec() -> InviteSpec {
        InviteSpec::new(
            "dnd.example.com",
            &["domain:DnD.Example.com:30000 tcp:25565".into()],
            None,
            DEFAULT_REPO,
            "latest",
        )
        .unwrap()
    }

    fn secret(value: &str) -> SecretString {
        SecretString::from(value.to_owned())
    }

    #[test]
    fn servers_are_normalized_strictly() {
        assert_eq!(
            normalize_invite_server("Example.COM").unwrap(),
            "example.com:9000"
        );
        assert_eq!(
            normalize_invite_server("example.com:443").unwrap(),
            "example.com:443"
        );
        assert_eq!(
            normalize_invite_server("203.0.113.7").unwrap(),
            "203.0.113.7:9000"
        );
        assert_eq!(normalize_invite_server("::1").unwrap(), "[::1]:9000");
        assert_eq!(
            normalize_invite_server("[2001:db8::1]:9443").unwrap(),
            "[2001:db8::1]:9443"
        );
        assert_eq!(
            normalize_invite_server("localhost:9000").unwrap(),
            "localhost:9000"
        );
        for bad in [
            "",
            "example.com:0",
            "example.com:65536",
            "example.com:+80",
            "example.com;id",
            "$(id).example.com",
            "exa mple.com",
            "example.com:80:80",
            "[::1",
            "[::1]9000",
            "user@example.com",
            "example.com\n",
            "'example.com'",
            "single-label",
        ] {
            assert!(normalize_invite_server(bad).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn expose_specs_are_canonicalized_and_validated_by_the_owner_parser() {
        let canonical = canonicalize_expose(&[
            "domain:DnD.Example.COM.:30000  TCP:25565".into(),
            "udp:2045".into(),
        ])
        .unwrap();
        assert_eq!(
            canonical,
            vec!["domain:dnd.example.com:30000", "tcp:25565", "udp:2045"]
        );
        for bad in [
            "",
            "tcp:0",
            "tcp:65536",
            "tcp:+1",
            "tcp:1;id",
            "tcp:$(id)",
            "domain:127.0.0.1:80",
            "domain:example.com",
            "ip:127.0.0.1",
            "token:0123456789abcdef0123456789abcdef",
            "ftp:21",
            "tcp:25565 tcp:25565",
            "domain:example.com:1 http:EXAMPLE.com:2",
            "tcp:1'",
        ] {
            assert!(
                canonicalize_expose(&[bad.into()]).is_err(),
                "{bad:?} accepted"
            );
        }
    }

    #[test]
    fn repos_and_versions_are_validated() {
        assert!(validate_repo("mrborghini/careless-tunnel").is_ok());
        assert!(validate_repo("a.b_c-d/e.f_g-h").is_ok());
        for bad in [
            "", "a", "a/", "/b", "a/b/c", "../b", "a/..", "a/b c", "a/$(id)", "a/b'", "a/b;",
        ] {
            assert!(validate_repo(bad).is_err(), "{bad:?} accepted");
        }
        assert_eq!(normalize_version("latest").unwrap(), "latest");
        assert_eq!(normalize_version("1.2.3").unwrap(), "v1.2.3");
        assert_eq!(normalize_version("v1.2.3-rc.1").unwrap(), "v1.2.3-rc.1");
        assert_eq!(normalize_version("v0.3.0").unwrap(), "v0.3.0");
        for bad in [
            "",
            "v",
            "v1",
            "v1.2",
            "v1.2.",
            "v1.2.3-",
            "v1.2.3_x",
            "LATEST",
            "v1.2.3;id",
            "v1.2.3 ",
            "vv1.2.3",
            "v1.2.3$x",
        ] {
            assert!(normalize_version(bad).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn ttl_is_bounded() {
        assert!(validate_ttl(Duration::from_secs(59)).is_err());
        assert!(validate_ttl(MIN_INVITE_TTL).is_ok());
        assert!(validate_ttl(MAX_INVITE_TTL).is_ok());
        assert!(validate_ttl(MAX_INVITE_TTL + Duration::from_secs(1)).is_err());
    }

    #[test]
    fn tokens_must_be_embeddable() {
        assert!(validate_embeddable_token(TOKEN).is_ok());
        assert!(validate_embeddable_token("short").is_err());
        for bad in ["'", "\"", "$", "`", "\\", " ", "\n", ";", "\u{e9}"] {
            let token = format!("{TOKEN}{bad}");
            assert!(
                validate_embeddable_token(&token).is_err(),
                "{bad:?} accepted"
            );
        }
    }

    #[test]
    fn public_urls_reject_plaintext_unless_loopback_or_allowed() {
        let url = PublicUrl::parse("HTTPS://Dnd.Example.com/", false, "--flag").unwrap();
        assert_eq!(url.as_str(), "https://dnd.example.com");
        assert_eq!(url.derived_server(9000), "dnd.example.com:9000");
        assert_eq!(
            url.bootstrap_url(ScriptOs::Windows),
            "https://dnd.example.com/_ct/bootstrap.ps1"
        );
        assert_eq!(
            url.bootstrap_url(ScriptOs::Unix),
            "https://dnd.example.com/_ct/bootstrap.sh"
        );
        assert_eq!(url.redeem_url(), "https://dnd.example.com/_ct/redeem");
        let url = PublicUrl::parse("https://[2001:db8::1]:8443/ct/", false, "--flag").unwrap();
        assert_eq!(url.as_str(), "https://[2001:db8::1]:8443/ct");
        assert_eq!(url.derived_server(9000), "[2001:db8::1]:9000");

        let error = PublicUrl::parse("http://dnd.example.com", false, "--allow-insecure-http")
            .unwrap_err()
            .to_string();
        assert!(error.contains("--allow-insecure-http"), "{error}");
        assert!(PublicUrl::parse("http://dnd.example.com", true, "--flag").is_ok());
        assert!(PublicUrl::parse("http://203.0.113.9:8080", false, "--flag").is_err());
        for loopback in [
            "http://127.0.0.1:9002",
            "http://localhost:9002",
            "http://[::1]:9002",
        ] {
            assert!(
                PublicUrl::parse(loopback, false, "--flag").is_ok(),
                "{loopback}"
            );
        }
        for bad in [
            "ftp://example.com",
            "example.com",
            "https://user:pw@example.com",
            "https://example.com?x=1",
            "https://example.com#x",
            "https://example.com/a/../b",
            "https://example.com/a//b",
            "https://example.com/%2e",
            "https://example.com/$(id)",
            "https://example.com/'",
            "https://exa mple.com",
            "https://example.com:0",
            "https://[::1",
            "https://\u{e9}xample.com",
        ] {
            assert!(
                PublicUrl::parse(bad, true, "--flag").is_err(),
                "{bad:?} accepted"
            );
        }
    }

    #[test]
    fn plaintext_errors_never_echo_the_url() {
        let error = PublicUrl::parse("http://secret-host.example/x", false, "--flag")
            .unwrap_err()
            .to_string();
        assert!(!error.contains("secret-host"), "{error}");
        let error = PublicUrl::parse("https://u:hunter2@x.example", true, "--flag")
            .unwrap_err()
            .to_string();
        assert!(!error.contains("hunter2"), "{error}");
        for (result, needle) in [
            (normalize_invite_server("bad host!pw"), "pw"),
            (
                validate_repo("own/er/secretrepo").map(|_| String::new()),
                "secretrepo",
            ),
            (
                normalize_version("vSECRET$").map(|_| String::new()),
                "SECRET",
            ),
            (
                canonicalize_expose(&["nope:SECRET".into()]).map(|_| String::new()),
                "SECRET",
            ),
        ] {
            let error = result.unwrap_err().to_string();
            assert!(!error.contains(needle), "{error}");
        }
    }

    const CODE: &str = "Ab-_0123456789abcdefghijklmnopqrstuvwxyzABC";

    #[test]
    fn invite_commands_carry_the_code_only_as_an_argument() {
        assert!(is_invite_token_shape(CODE));
        let url = PublicUrl::parse("https://dnd.example.com/ct", false, "--flag").unwrap();
        assert_eq!(
            unix_command(&url, CODE, true),
            format!(
                "curl -fsSL --proto '=https' --proto-redir '=https' https://dnd.example.com/ct/_ct/bootstrap.sh | sudo bash -s -- https://dnd.example.com/ct {CODE}"
            )
        );
        assert_eq!(
            unix_command(&url, CODE, false),
            format!(
                "curl -fsSL --proto '=https' --proto-redir '=https' https://dnd.example.com/ct/_ct/bootstrap.sh | bash -s -- https://dnd.example.com/ct {CODE}"
            )
        );
        assert_eq!(
            windows_command(&url, CODE),
            format!(
                "& ([scriptblock]::Create((irm -MaximumRedirection 0 'https://dnd.example.com/ct/_ct/bootstrap.ps1'))) 'https://dnd.example.com/ct' '{CODE}'"
            )
        );

        let loopback = PublicUrl::parse("http://127.0.0.1:9002", false, "--flag").unwrap();
        let command = unix_command(&loopback, CODE, true);
        assert!(
            command.starts_with("curl -fsSL --max-redirs 0 http://127.0.0.1:9002/_ct/bootstrap.sh")
        );
        assert!(!command.contains("--allow-insecure-http"), "{command}");
        assert!(!windows_command(&loopback, CODE).contains("AllowInsecureHttp"));

        let plain = PublicUrl::parse("http://dnd.example.com", true, "--flag").unwrap();
        assert!(unix_command(&plain, CODE, true).ends_with(&format!(
            "-s -- --allow-insecure-http http://dnd.example.com {CODE}"
        )));
        assert!(windows_command(&plain, CODE).ends_with(&format!("'{CODE}' -AllowInsecureHttp")));
        for command in [unix_command(&url, CODE, true), windows_command(&url, CODE)] {
            let urls: Vec<&str> = command
                .split(['\'', ' '])
                .filter(|part| part.starts_with("https://"))
                .collect();
            assert!(
                urls.iter().all(|part| !part.contains(CODE)),
                "the code leaked into a URL: {command}"
            );
        }
    }

    #[test]
    fn bootstraps_are_static_and_secret_free() {
        for os in [ScriptOs::Unix, ScriptOs::Windows] {
            let bootstrap = render_bootstrap(os).unwrap();
            assert_eq!(bootstrap, render_bootstrap(os).unwrap());
            assert!(!bootstrap.contains("@@"), "{os:?}");
            assert!(!bootstrap.contains('\r'), "{os:?}");
            let embedded = render_script(os, &spec(), &secret(TOKEN)).unwrap();
            assert!(!bootstrap.contains(TOKEN));
            assert_ne!(bootstrap, embedded);
        }
        let unix = render_bootstrap(ScriptOs::Unix).unwrap();
        assert!(unix.starts_with("#!/usr/bin/env bash\n"));
        for line in ["CT_SOURCE='redeem'", "CT_TOKEN=''", "CT_SERVER=''"] {
            assert!(unix.lines().any(|candidate| candidate == line), "{line}");
        }
        let windows = render_bootstrap(ScriptOs::Windows).unwrap();
        assert!(windows.contains("$CtSource = 'redeem'"));
        assert!(windows.contains("$CtToken = ''"));
        let embedded = render_script(ScriptOs::Unix, &spec(), &secret(TOKEN)).unwrap();
        assert!(embedded.lines().any(|line| line == "CT_SOURCE='embedded'"));
    }

    #[test]
    fn crlf_templates_render_as_lf_scripts() {
        let crlf = UNIX_TEMPLATE.replace("\r\n", "\n").replace('\n', "\r\n");
        let values = [
            ("SOURCE", "redeem"),
            ("SERVER", ""),
            ("EXPOSE", ""),
            ("TARGET_IP", ""),
            ("REPO", ""),
            ("VERSION", ""),
            ("TOKEN", ""),
        ];
        assert!(crlf.starts_with("#!/usr/bin/env bash\r\n"));
        let rendered = substitute(&lf_only(&crlf), &values).unwrap();
        assert!(rendered.starts_with("#!/usr/bin/env bash\n"));
        assert!(!rendered.contains('\r'));
        assert_eq!(rendered, render_bootstrap(ScriptOs::Unix).unwrap());
    }

    #[test]
    fn single_pass_substitution_never_rescans_values() {
        let rendered = substitute("a=@@A@@ b=@@B@@", &[("A", "@@B@@"), ("B", "x")]).unwrap();
        assert_eq!(rendered, "a=@@B@@ b=x");
        assert!(substitute("@@A@@ @@A@@", &[("A", "x")]).is_err());
        assert!(substitute("@@A@@", &[("A", "x"), ("B", "y")]).is_err());
        assert!(substitute("@@C@@", &[("C", "x"), ("D", "y")]).is_err());
        assert!(substitute("@@A", &[("A", "x")]).is_err());
    }

    #[test]
    fn templates_use_each_placeholder_exactly_once() {
        for os in [ScriptOs::Unix, ScriptOs::Windows] {
            let script = render_script(os, &spec(), &secret(TOKEN)).unwrap();
            assert_eq!(script.matches(TOKEN).count(), 1, "{os:?}");
            assert!(!script.contains("@@"), "{os:?}");
        }
    }

    #[test]
    fn unix_script_embeds_values_only_in_single_quoted_assignments() {
        let spec = InviteSpec::new(
            "[2001:db8::1]:9443",
            &["domain:dnd.example.com:30000".into(), "udp:2045".into()],
            Some("192.168.1.20".parse().unwrap()),
            "acme/careless-tunnel",
            "v0.3.0",
        )
        .unwrap();
        let script = render_script(ScriptOs::Unix, &spec, &secret(TOKEN)).unwrap();
        for line in [
            "CT_SERVER='[2001:db8::1]:9443'",
            "CT_EXPOSE='domain:dnd.example.com:30000 udp:2045'",
            "CT_TARGET_IP='192.168.1.20'",
            "CT_REPO='acme/careless-tunnel'",
            "CT_VERSION='v0.3.0'",
        ] {
            assert_eq!(
                script
                    .lines()
                    .filter(|candidate| *candidate == line)
                    .count(),
                1,
                "{line}"
            );
        }
        assert_eq!(
            script
                .lines()
                .filter(|line| line.contains(TOKEN))
                .collect::<Vec<_>>(),
            vec![format!("CT_TOKEN='{TOKEN}'")]
        );
        assert!(script.starts_with("#!/usr/bin/env bash\n"));
        assert!(script.trim_end().ends_with("main \"$@\""));
    }

    #[test]
    fn windows_script_embeds_values_only_in_single_quoted_assignments() {
        let script = render_script(ScriptOs::Windows, &spec(), &secret(TOKEN)).unwrap();
        assert_eq!(
            script
                .lines()
                .filter(|line| line.contains(TOKEN))
                .map(str::trim)
                .collect::<Vec<_>>(),
            vec![format!("$CtToken = '{TOKEN}'")]
        );
        assert!(script.contains("$CtServer = 'dnd.example.com:9000'"));
        assert!(script.contains("$CtExpose = 'domain:dnd.example.com:30000 tcp:25565'"));
    }

    #[test]
    fn scripts_persist_dashboard_edits_and_print_the_dashboard_url() {
        for os in [ScriptOs::Unix, ScriptOs::Windows] {
            let script = render_script(os, &spec(), &secret(TOKEN)).unwrap();
            assert!(script.contains(DEFAULT_UI_URL), "{os:?} lacks the URL");
            assert!(script.contains("--config"), "{os:?} lacks --config");
            assert!(
                script.contains("mappings.json"),
                "{os:?} lacks mappings.json"
            );
        }
        assert!(dashboard_note().contains(DEFAULT_UI_URL));
        assert!(!dashboard_note().contains('\n'));
    }

    #[test]
    fn rendering_rejects_tokens_that_cannot_be_embedded() {
        let error = render_script(ScriptOs::Unix, &spec(), &secret(&format!("{TOKEN}'$(id)'")))
            .unwrap_err()
            .to_string();
        assert!(error.contains("cannot be embedded"), "{error}");
    }

    #[test]
    fn store_consumes_each_invite_exactly_once() {
        let store = InviteStore::default();
        let created = store.create(spec(), DEFAULT_INVITE_TTL).unwrap();
        let token = created.token.expose_secret().to_owned();
        assert_eq!(token.len(), INVITE_TOKEN_LEN);
        assert!(is_invite_id(&created.id));
        assert!(store.consume("not-a-token").is_none());
        let (id, consumed) = store.consume(&token).unwrap();
        assert_eq!(id, created.id);
        assert_eq!(consumed, spec());
        assert!(store.consume(&token).is_none());
        assert!(store.is_empty());
    }

    #[test]
    fn store_finds_the_matching_invite_among_many() {
        let store = InviteStore::default();
        let created: Vec<_> = (0..10)
            .map(|_| store.create(spec(), DEFAULT_INVITE_TTL).unwrap())
            .collect();
        let target = &created[6];
        let (id, _) = store.consume(target.token.expose_secret()).unwrap();
        assert_eq!(id, target.id);
        assert_eq!(store.len(), 9);
        // A token of the right shape that was never issued matches nothing.
        let mut forged = target.token.expose_secret().to_owned();
        let last = if forged.ends_with('A') { "B" } else { "A" };
        forged.replace_range(INVITE_TOKEN_LEN - 1.., last);
        assert!(store.consume(&forged).is_none());
        assert_eq!(store.len(), 9);
    }

    #[test]
    fn expired_invites_are_purged_and_cannot_be_consumed() {
        let store = InviteStore::default();
        let now = Instant::now();
        let created = store
            .create_at(spec(), MIN_INVITE_TTL, now, SystemTime::now())
            .unwrap();
        let token = created.token.expose_secret().to_owned();
        assert_eq!(store.len_at(now + Duration::from_secs(59)), 1);
        let expired = now + MIN_INVITE_TTL;
        assert!(store.consume_at(&token, expired).is_none());
        assert_eq!(store.len_at(expired), 0);
        assert!(store.list_at(expired).is_empty());
    }

    #[test]
    fn store_enforces_its_capacity_and_frees_slots_on_expiry() {
        let store = InviteStore::with_capacity(2);
        let now = Instant::now();
        let wall = SystemTime::now();
        store.create_at(spec(), MIN_INVITE_TTL, now, wall).unwrap();
        store
            .create_at(spec(), Duration::from_secs(120), now, wall)
            .unwrap();
        assert_eq!(
            store.create_at(spec(), MIN_INVITE_TTL, now, wall).err(),
            Some(CreateError::Full)
        );
        let later = now + MIN_INVITE_TTL;
        assert!(store.create_at(spec(), MIN_INVITE_TTL, later, wall).is_ok());
        assert_eq!(
            store
                .create_at(spec(), Duration::from_secs(1), now, wall)
                .err(),
            Some(CreateError::InvalidTtl)
        );
    }

    #[test]
    fn revoke_removes_only_the_named_invite() {
        let store = InviteStore::default();
        let first = store.create(spec(), DEFAULT_INVITE_TTL).unwrap();
        let second = store.create(spec(), DEFAULT_INVITE_TTL).unwrap();
        assert!(store.revoke(&first.id));
        assert!(!store.revoke(&first.id));
        assert!(store.consume(first.token.expose_secret()).is_none());
        assert!(store.consume(second.token.expose_secret()).is_some());
    }

    #[test]
    fn list_never_contains_secrets() {
        let store = InviteStore::default();
        let created = store.create(spec(), DEFAULT_INVITE_TTL).unwrap();
        let listed = store.list();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, created.id);
        assert!(listed[0].expires_in_secs <= DEFAULT_INVITE_TTL.as_secs());
        let json = serde_json::to_string(&InviteList { invites: listed }).unwrap();
        assert!(!json.contains(created.token.expose_secret()));
        assert!(!json.contains("token"));
    }
}
