//! The `careless-tunnel invite` command: talks to the server's loopback admin
//! API (online mode) or renders an install script locally (offline mode).
//!
//! Admin requests are signed with a key derived from the tunnel token (see
//! [`super::auth`]) instead of carrying the token, and every response must be
//! signed by the server before anything in it is shown. The commands printed
//! for the device are built here from validated fields, never copied from the
//! response.

use std::{
    fs,
    io::{self, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use secrecy::{ExposeSecret, SecretString};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

use super::{
    ApiError, CreateInviteRequest, CreateInviteResponse, DEFAULT_TOKEN_FILE, InviteList,
    InviteSpec, PublicUrl, ScriptOs, TOKEN_MIN_BYTES,
    auth::{AdminKey, RESPONSE_HEADER},
    canonicalize_expose, dashboard_note, is_invite_id, is_invite_token_shape,
    normalize_invite_server, render_script, unix_command, windows_command,
};
use crate::{
    cli::TOKEN_ENV,
    error::{Error, Result},
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const TOKEN_FILE_MAX_BYTES: u64 = 16 * 1024;

/// A validated admin API base URL: `http://<loopback>[:port]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminUrl {
    addr: SocketAddr,
    display: String,
}

impl AdminUrl {
    pub fn parse(value: &str) -> Result<Self> {
        let invalid = || {
            Error::Cli(
                "invalid --admin-url: expected http://127.0.0.1:<port> (the admin API is loopback-only)"
                    .into(),
            )
        };
        let rest = value
            .get(.."http://".len())
            .filter(|scheme| scheme.eq_ignore_ascii_case("http://"))
            .map(|_| &value["http://".len()..])
            .ok_or_else(invalid)?;
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        let (host, port) = if let Some(after) = authority.strip_prefix('[') {
            let (inner, tail) = after.split_once(']').ok_or_else(invalid)?;
            let ip: Ipv6Addr = inner.parse().map_err(|_| invalid())?;
            let port = match tail {
                "" => 80,
                tail => tail
                    .strip_prefix(':')
                    .and_then(|port| port.parse::<u16>().ok())
                    .ok_or_else(invalid)?,
            };
            (IpAddr::V6(ip), port)
        } else {
            let (host, port) = match authority.rsplit_once(':') {
                Some((host, port)) => (host, port.parse::<u16>().map_err(|_| invalid())?),
                None => (authority, 80),
            };
            let ip = if host.eq_ignore_ascii_case("localhost") {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            } else {
                host.parse::<IpAddr>().map_err(|_| invalid())?
            };
            (ip, port)
        };
        if !host.is_loopback() || port == 0 {
            return Err(invalid());
        }
        let addr = SocketAddr::new(host, port);
        Ok(Self {
            addr,
            display: format!("http://{addr}"),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl std::fmt::Display for AdminUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.display)
    }
}

/// Where to reach the admin API and how to authenticate.
#[derive(Debug)]
pub struct AdminAccess {
    pub url: AdminUrl,
    pub token: SecretString,
}

#[derive(Debug)]
pub enum CreateMode {
    /// Mint a one-time link through the running server.
    Online {
        access: AdminAccess,
        request: CreateInviteRequest,
    },
    /// Render the script locally to stdout or a file.
    Offline {
        spec: InviteSpec,
        token: SecretString,
        os: ScriptOs,
        out: Option<PathBuf>,
    },
}

#[derive(Debug)]
pub enum InviteCommand {
    Create(CreateMode),
    List(AdminAccess),
    Revoke { access: AdminAccess, id: String },
}

/// Resolves the token used to authenticate to the admin API (online) or to
/// embed in the script (offline): `--token-file`, else `CARELESS_TUNNEL_TOKEN`,
/// else the server's `/etc/careless-tunnel/tunnel.env` when it is readable.
pub fn resolve_invite_token(token_file: Option<&Path>) -> Result<SecretString> {
    let environment = std::env::var(TOKEN_ENV)
        .ok()
        .filter(|value| !value.is_empty());
    match (token_file, environment) {
        (Some(_), Some(_)) => Err(Error::Cli(format!(
            "token was supplied both through --token-file and {TOKEN_ENV}"
        ))),
        (Some(path), None) => read_token_file(path),
        (None, Some(value)) => checked_token(value, TOKEN_ENV),
        (None, None) => {
            let default = Path::new(DEFAULT_TOKEN_FILE);
            match fs::metadata(default) {
                Ok(_) => read_token_file(default),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Err(Error::Cli(format!(
                    "no tunnel token: pass --token-file <path> or set {TOKEN_ENV} ({DEFAULT_TOKEN_FILE} does not exist)"
                ))),
                Err(error) => Err(Error::Cli(format!(
                    "cannot read {DEFAULT_TOKEN_FILE} ({error}); run with sudo, or pass --token-file <path> or set {TOKEN_ENV}"
                ))),
            }
        }
    }
}

fn checked_token(value: String, source: &str) -> Result<SecretString> {
    let secret = SecretString::from(value);
    if secret.expose_secret().len() < TOKEN_MIN_BYTES {
        return Err(Error::Cli(format!(
            "the token from {source} must contain at least {TOKEN_MIN_BYTES} bytes"
        )));
    }
    Ok(secret)
}

/// Reads one token line: the raw token or `CARELESS_TUNNEL_TOKEN=<token>`, with
/// blank lines and `#` comments ignored (the format `install.sh` writes).
pub fn read_token_file(path: &Path) -> Result<SecretString> {
    let label = path.display();
    let metadata = fs::metadata(path)
        .map_err(|error| Error::Cli(format!("cannot read token file {label}: {error}")))?;
    if !metadata.is_file() || metadata.len() > TOKEN_FILE_MAX_BYTES {
        return Err(Error::Cli(format!(
            "token file {label} must be a regular file of at most {TOKEN_FILE_MAX_BYTES} bytes"
        )));
    }
    let contents = SecretString::from(
        fs::read_to_string(path)
            .map_err(|error| Error::Cli(format!("cannot read token file {label}: {error}")))?,
    );
    let mut lines = contents
        .expose_secret()
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    let (Some(line), None) = (lines.next(), lines.next()) else {
        return Err(Error::Cli(format!(
            "token file {label} must contain exactly one token line"
        )));
    };
    let value = line.strip_prefix(&format!("{TOKEN_ENV}=")).unwrap_or(line);
    let value = ['"', '\'']
        .iter()
        .find_map(|quote| {
            value
                .strip_prefix(*quote)
                .and_then(|inner| inner.strip_suffix(*quote))
        })
        .unwrap_or(value);
    checked_token(value.to_owned(), &format!("token file {label}"))
}

pub async fn run(command: InviteCommand) -> Result<()> {
    match command {
        InviteCommand::Create(CreateMode::Online { access, request }) => {
            create_online(&access, &request).await
        }
        InviteCommand::Create(CreateMode::Offline {
            spec,
            token,
            os,
            out,
        }) => create_offline(&spec, &token, os, out.as_deref()),
        InviteCommand::List(access) => list(&access).await,
        InviteCommand::Revoke { access, id } => revoke(&access, &id).await,
    }
}

/// The fields of a creation response after strict validation: the CLI only
/// prints values that passed the same checks the server applied.
struct ValidatedInvite {
    id: String,
    code: String,
    expires_at: u64,
    expires_in: Duration,
    server: String,
    expose: Vec<String>,
    public_url: PublicUrl,
}

fn validate_created(created: CreateInviteResponse) -> Result<ValidatedInvite> {
    let unexpected = |field: &str| {
        Error::Protocol(format!(
            "the admin API returned an invalid `{field}`; refusing to print an install command"
        ))
    };
    if !is_invite_id(&created.id) {
        return Err(unexpected("id"));
    }
    if !is_invite_token_shape(&created.token) {
        return Err(unexpected("token"));
    }
    let server = normalize_invite_server(&created.server).map_err(|_| unexpected("server"))?;
    if server != created.server {
        return Err(unexpected("server"));
    }
    let expose = canonicalize_expose(&created.expose).map_err(|_| unexpected("expose"))?;
    if expose != created.expose {
        return Err(unexpected("expose"));
    }
    // The server already enforced the plaintext policy; this re-checks shape.
    let public_url = PublicUrl::parse(&created.public_url, true, "--allow-insecure-http")
        .map_err(|_| unexpected("public_url"))?;
    if public_url.as_str() != created.public_url {
        return Err(unexpected("public_url"));
    }
    if created.expires_in_secs > super::MAX_INVITE_TTL.as_secs() {
        return Err(unexpected("expires_in_secs"));
    }
    Ok(ValidatedInvite {
        id: created.id,
        code: created.token,
        expires_at: created.expires_at,
        expires_in: Duration::from_secs(created.expires_in_secs),
        server,
        expose,
        public_url,
    })
}

async fn create_online(access: &AdminAccess, request: &CreateInviteRequest) -> Result<()> {
    let body = serde_json::to_vec(request).map_err(|error| Error::Other(error.to_string()))?;
    let (status, response) = admin_request(access, "POST", "/admin/invites", Some(&body)).await?;
    if status != 201 {
        return Err(api_failure(access, status, &response));
    }
    let created: CreateInviteResponse = serde_json::from_slice(&response)
        .map_err(|_| Error::Protocol("unexpected admin API response".into()))?;
    let invite = validate_created(created)?;
    let expiry = SystemTime::UNIX_EPOCH + Duration::from_secs(invite.expires_at);
    let url = &invite.public_url;

    let mut out = String::new();
    out.push_str(&format!(
        "Invite {} created: single use, expires in {} ({}).\n",
        invite.id,
        humantime::format_duration(invite.expires_in),
        humantime::format_rfc3339_seconds(expiry),
    ));
    out.push_str("Send ONE of these commands to the person setting up the device:\n\n");
    out.push_str("  Linux / macOS:\n");
    out.push_str(&format!("    {}\n", unix_command(url, &invite.code, true)));
    out.push_str(&format!(
        "    (macOS without sudo installs a per-user LaunchAgent instead:\n     {})\n",
        unix_command(url, &invite.code, false)
    ));
    out.push_str("\n  Windows (PowerShell):\n");
    out.push_str(&format!("    {}\n\n", windows_command(url, &invite.code)));
    out.push_str(&format!("  {}\n\n", dashboard_note()));
    out.push_str(&format!("  Server:   {}\n", invite.server));
    out.push_str(&format!("  Exposes:  {}\n\n", invite.expose.join(" ")));
    if !url.is_https() && !url.is_loopback() {
        out.push_str(
            "WARNING: this invite uses plaintext http://; the tunnel token will cross the network unencrypted.\n",
        );
    }
    out.push_str(
        "The last argument is a one-time invite code: the installer redeems it for the tunnel\n\
         token. Share the command privately. The URLs themselves carry no secret, so link\n\
         previews cannot use or burn the invite.\n",
    );
    out.push_str(&format!(
        "Revoke it before use with: careless-tunnel invite revoke {}\n",
        invite.id
    ));
    print!("{out}");
    Ok(())
}

/// Single-quotes a value for POSIX shells (`'` becomes `'\''`).
fn sh_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Single-quotes a value for PowerShell (`'` becomes `''`).
fn ps_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn create_offline(
    spec: &InviteSpec,
    token: &SecretString,
    os: ScriptOs,
    out: Option<&Path>,
) -> Result<()> {
    let script = render_script(os, spec, token)?;
    let Some(path) = out else {
        eprintln!(
            "careless-tunnel: the generated {} script embeds the tunnel token; treat it like the token itself \
             (prefer --out <private path>: a shell redirect creates the file with your umask)",
            os.label()
        );
        let mut stdout = io::stdout().lock();
        stdout.write_all(script.as_bytes())?;
        stdout.flush()?;
        return Ok(());
    };
    write_private_file(path, script.as_bytes())?;
    let shown = path.display().to_string();
    #[cfg(unix)]
    let access = "mode 0600";
    #[cfg(windows)]
    let access = "readable only by you, SYSTEM and Administrators";
    #[cfg(not(any(unix, windows)))]
    let access = "private";
    println!("Wrote {shown} ({access}). It embeds the tunnel token: transfer it privately,");
    println!("run it once on the device, then delete it.");
    match os {
        ScriptOs::Unix => {
            let quoted = sh_quote(&shown);
            println!("  Linux / macOS:  sudo bash -- {quoted}");
            println!("  macOS (per-user LaunchAgent, no sudo):  bash -- {quoted}");
        }
        ScriptOs::Windows => {
            println!(
                "  Windows (in PowerShell):  powershell -NoProfile -ExecutionPolicy Bypass -File {}",
                ps_quote(&shown)
            );
        }
    }
    println!("{}", dashboard_note());
    Ok(())
}

/// Creates `path` exclusively (never following or replacing an existing file)
/// and restricts it before any secret is written: mode 0600 on Unix, and on
/// Windows a protected DACL for the current user, SYSTEM and Administrators
/// (the inherited directory ACL could otherwise let other users read it).
fn write_private_file(path: &Path, contents: &[u8]) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|error| {
        if error.kind() == io::ErrorKind::AlreadyExists {
            Error::Cli(format!(
                "{} already exists; refusing to overwrite it",
                path.display()
            ))
        } else {
            Error::Cli(format!("cannot create {}: {error}", path.display()))
        }
    })?;
    #[cfg(windows)]
    if let Err(error) = restrict_to_owner(path) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(Error::Cli(format!(
            "cannot restrict the permissions of {}: {error}",
            path.display()
        )));
    }
    let written = file.write_all(contents).and_then(|()| file.sync_all());
    if let Err(error) = written {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(error.into());
    }
    Ok(())
}

/// Replaces the (still empty) file's DACL with full control for the current
/// user, SYSTEM and Administrators only, inheritance removed, like the
/// Windows installer does for `tunnel.token`.
#[cfg(windows)]
fn restrict_to_owner(path: &Path) -> io::Result<()> {
    use std::process::{Command, Stdio};

    let output = Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let sid = text
        .trim()
        .rsplit(',')
        .next()
        .map(|field| field.trim().trim_matches('"'))
        .filter(|sid| {
            sid.starts_with("S-1-")
                && sid
                    .bytes()
                    .all(|b| b.is_ascii_digit() || b == b'-' || b == b'S')
        })
        .ok_or_else(|| io::Error::other("could not determine the current user's SID"))?
        .to_owned();
    let status = Command::new("icacls")
        .arg(path)
        .args(["/inheritance:r", "/grant:r"])
        .arg(format!("*{sid}:(F)"))
        .args(["/grant:r", "*S-1-5-18:(F)", "/grant:r", "*S-1-5-32-544:(F)"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other("icacls could not restrict the file"))
    }
}

async fn list(access: &AdminAccess) -> Result<()> {
    let (status, body) = admin_request(access, "GET", "/admin/invites", None).await?;
    if status != 200 {
        return Err(api_failure(access, status, &body));
    }
    let list: InviteList = serde_json::from_slice(&body)
        .map_err(|error| Error::Other(format!("unexpected admin API response: {error}")))?;
    if list.invites.is_empty() {
        println!("No pending invites.");
        return Ok(());
    }
    let server_width = list
        .invites
        .iter()
        .map(|invite| invite.server.len())
        .max()
        .unwrap_or(0)
        .max("SERVER".len());
    println!(
        "{:<32}  {:<12}  {:<server_width$}  EXPOSE",
        "ID", "EXPIRES IN", "SERVER"
    );
    for invite in &list.invites {
        let mut expose = invite.expose.join(" ");
        if let Some(ip) = &invite.target_ip {
            expose.push_str(&format!(" (-> {ip})"));
        }
        println!(
            "{:<32}  {:<12}  {:<server_width$}  {expose}",
            invite.id,
            humantime::format_duration(Duration::from_secs(invite.expires_in_secs)).to_string(),
            invite.server,
        );
    }
    Ok(())
}

async fn revoke(access: &AdminAccess, id: &str) -> Result<()> {
    // Validated by the CLI parser already; never echo anything else.
    debug_assert!(is_invite_id(id));
    let (status, body) =
        admin_request(access, "DELETE", &format!("/admin/invites/{id}"), None).await?;
    match status {
        204 => {
            println!("Revoked invite {id}.");
            Ok(())
        }
        404 => Err(Error::Cli(format!(
            "no pending invite with id {id} (it may have been used, expired or revoked)"
        ))),
        _ => Err(api_failure(access, status, &body)),
    }
}

fn api_failure(access: &AdminAccess, status: u16, body: &[u8]) -> Error {
    let message = serde_json::from_slice::<ApiError>(body)
        .map(|error| error.error)
        .unwrap_or_else(|_| {
            String::from_utf8_lossy(body)
                .chars()
                .filter(|character| !character.is_control())
                .take(200)
                .collect()
        });
    Error::Other(format!(
        "the admin API at {} returned {status}: {message}",
        access.url
    ))
}

fn rejected_token(access: &AdminAccess) -> Error {
    Error::Cli(format!(
        "the admin API at {} rejected the credentials (401): pass the server's tunnel token with --token-file or {TOKEN_ENV}",
        access.url
    ))
}

/// One HTTP/1.1 request over a fresh loopback connection (`Connection: close`),
/// signed with the admin key. The tunnel token itself is never sent. Returns
/// the status and body only when the server signed the response; a `401`
/// (which an impostor could also send) is reported without trusting its body.
async fn admin_request(
    access: &AdminAccess,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> Result<(u16, Vec<u8>)> {
    let key = AdminKey::derive(&access.token);
    let payload = body.unwrap_or_default();
    let (authorization, nonce) = key.sign_request(method, path, payload);
    let unreachable = |error: &dyn std::fmt::Display| {
        Error::Other(format!(
            "cannot reach the admin API at {} ({error}). Is `careless-tunnel serve` running with \
             --status-bind {} and --invite-bind? For an offline install script use --stdout or --out.",
            access.url,
            access.url.addr()
        ))
    };
    let mut stream = match timeout(CONNECT_TIMEOUT, TcpStream::connect(access.url.addr())).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => return Err(unreachable(&error)),
        Err(_) => return Err(unreachable(&"connection timed out")),
    };
    let mut request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: careless-tunnel/{}\r\nAccept: application/json\r\nConnection: close\r\nAuthorization: {authorization}\r\n",
        access.url.addr(),
        env!("CARGO_PKG_VERSION"),
    )
    .into_bytes();
    match body {
        Some(body) => {
            request.extend_from_slice(
                format!(
                    "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                )
                .as_bytes(),
            );
            request.extend_from_slice(body);
        }
        None => request.extend_from_slice(b"Content-Length: 0\r\n\r\n"),
    }
    let exchange = async {
        stream.write_all(&request).await?;
        let mut response = Vec::new();
        let mut chunk = [0_u8; 8192];
        loop {
            let read = stream.read(&mut chunk).await?;
            if read == 0 {
                break;
            }
            if response.len() + read > MAX_RESPONSE_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "admin API response is too large",
                ));
            }
            response.extend_from_slice(&chunk[..read]);
        }
        Ok::<_, io::Error>(response)
    };
    let raw = timeout(REQUEST_TIMEOUT, exchange)
        .await
        .map_err(|_| Error::Connection(format!("the admin API at {} timed out", access.url)))??;
    let response = parse_http_response(&raw)?;
    if response.status == 401 {
        return Err(rejected_token(access));
    }
    let signed = response.signature.as_deref().is_some_and(|signature| {
        key.verify_response(&nonce, response.status, &response.body, signature)
    });
    if !signed {
        return Err(Error::Protocol(format!(
            "the program answering at {} could not prove that it knows the tunnel token, so its \
             response was ignored. Is another program using that port, or does the server run an \
             older careless-tunnel? (Pass the right --admin-url and token.)",
            access.url
        )));
    }
    Ok((response.status, response.body))
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// A parsed admin API response.
#[derive(Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
    /// The server's `X-CT-Response-Auth` value, when exactly one was sent.
    pub signature: Option<String>,
}

/// Parses a complete HTTP/1.x response into its status, signature and
/// decoded body.
pub fn parse_http_response(raw: &[u8]) -> Result<HttpResponse> {
    let malformed = || Error::Protocol("malformed HTTP response from the admin API".into());
    let head_end = find(raw, b"\r\n\r\n").ok_or_else(malformed)?;
    let head = std::str::from_utf8(&raw[..head_end]).map_err(|_| malformed())?;
    let mut lines = head.split("\r\n");
    let mut status_line = lines.next().ok_or_else(malformed)?.splitn(3, ' ');
    if !status_line
        .next()
        .is_some_and(|version| version.starts_with("HTTP/1."))
    {
        return Err(malformed());
    }
    let status = status_line
        .next()
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(malformed)?;
    let mut chunked = false;
    let mut length = None;
    let mut signatures = Vec::new();
    for line in lines {
        let (name, value) = line.split_once(':').ok_or_else(malformed)?;
        let value = value.trim();
        if name.trim().eq_ignore_ascii_case("transfer-encoding") {
            chunked = value.to_ascii_lowercase().contains("chunked");
        } else if name.trim().eq_ignore_ascii_case("content-length") {
            length = Some(value.parse::<usize>().map_err(|_| malformed())?);
        } else if name.trim().eq_ignore_ascii_case(RESPONSE_HEADER) {
            signatures.push(value.to_owned());
        }
    }
    let signature = match signatures.len() {
        1 => signatures.pop(),
        _ => None,
    };
    let body = &raw[head_end + 4..];
    let body = if chunked {
        decode_chunked(body).ok_or_else(malformed)?
    } else if let Some(length) = length {
        body.get(..length).ok_or_else(malformed)?.to_vec()
    } else {
        body.to_vec()
    };
    Ok(HttpResponse {
        status,
        body,
        signature,
    })
}

fn decode_chunked(mut data: &[u8]) -> Option<Vec<u8>> {
    let mut decoded = Vec::new();
    loop {
        let line_end = find(data, b"\r\n")?;
        let size = std::str::from_utf8(&data[..line_end]).ok()?;
        let size = usize::from_str_radix(size.split(';').next()?.trim(), 16).ok()?;
        data = &data[line_end + 2..];
        if size == 0 {
            return Some(decoded);
        }
        decoded.extend_from_slice(data.get(..size)?);
        data = data.get(size..)?.strip_prefix(b"\r\n")?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_urls_must_be_loopback_http() {
        assert_eq!(
            AdminUrl::parse("http://127.0.0.1:9001").unwrap().addr(),
            "127.0.0.1:9001".parse().unwrap()
        );
        assert_eq!(
            AdminUrl::parse("http://localhost:9001/").unwrap().addr(),
            "127.0.0.1:9001".parse().unwrap()
        );
        assert_eq!(
            AdminUrl::parse("HTTP://[::1]:9001").unwrap().to_string(),
            "http://[::1]:9001"
        );
        for bad in [
            "https://127.0.0.1:9001",
            "http://203.0.113.1:9001",
            "http://example.com:9001",
            "http://127.0.0.1:0",
            "http://127.0.0.1:9001/admin",
            "http://user@127.0.0.1:9001",
            "127.0.0.1:9001",
        ] {
            assert!(AdminUrl::parse(bad).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn parses_content_length_and_chunked_responses() {
        let response = parse_http_response(
            b"HTTP/1.1 201 Created\r\ncontent-length: 2\r\nX-CT-Response-Auth: abc\r\n\r\n{}extra",
        )
        .unwrap();
        assert_eq!(
            (response.status, response.body.as_slice()),
            (201, b"{}".as_slice())
        );
        assert_eq!(response.signature.as_deref(), Some("abc"));
        let response = parse_http_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nx-ct-response-auth: a\r\nx-ct-response-auth: b\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n",
        )
        .unwrap();
        assert_eq!(
            (response.status, response.body.as_slice()),
            (200, b"abcde".as_slice())
        );
        // Two signatures are as good as none.
        assert!(response.signature.is_none());
        assert!(parse_http_response(b"garbage").is_err());
        assert!(parse_http_response(b"HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\nshort").is_err());
    }

    #[test]
    fn token_files_accept_raw_and_env_formats() {
        let dir =
            std::env::temp_dir().join(format!("careless-tunnel-token-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let token = "0123456789abcdef0123456789abcdef";
        for (name, contents) in [
            ("raw", format!("{token}\n")),
            (
                "env",
                format!("# comment\n\nCARELESS_TUNNEL_TOKEN={token}\r\n"),
            ),
            ("quoted", format!("CARELESS_TUNNEL_TOKEN=\"{token}\"\n")),
        ] {
            let path = dir.join(name);
            fs::write(&path, contents).unwrap();
            assert_eq!(
                read_token_file(&path).unwrap().expose_secret(),
                token,
                "{name}"
            );
        }
        let two = dir.join("two");
        fs::write(&two, format!("{token}\n{token}\n")).unwrap();
        assert!(read_token_file(&two).is_err());
        let tiny = dir.join("tiny");
        fs::write(&tiny, "s3cr3t\n").unwrap();
        let error = read_token_file(&tiny).unwrap_err().to_string();
        assert!(!error.contains("s3cr3t"), "{error}");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn printed_paths_are_quoted_for_their_shell() {
        assert_eq!(sh_quote("/tmp/a b/owner.sh"), "'/tmp/a b/owner.sh'");
        assert_eq!(sh_quote("it's;$(id)"), "'it'\\''s;$(id)'");
        assert_eq!(ps_quote("C:\\x y\\it's.ps1"), "'C:\\x y\\it''s.ps1'");
    }

    fn created() -> CreateInviteResponse {
        CreateInviteResponse {
            id: "0123456789abcdef0123456789abcdef".into(),
            token: "A".repeat(43),
            expires_at: 1,
            expires_in_secs: 900,
            server: "dnd.example.com:9000".into(),
            expose: vec!["tcp:25565".into()],
            public_url: "https://dnd.example.com".into(),
        }
    }

    #[test]
    fn creation_responses_are_validated_before_anything_is_printed() {
        assert!(validate_created(created()).is_ok());
        let mut cases: Vec<CreateInviteResponse> = Vec::new();
        for mutate in [
            (|c: &mut CreateInviteResponse| c.id = "x; rm -rf /".into())
                as fn(&mut CreateInviteResponse),
            |c| c.token = "abc' | sh #".into(),
            |c| c.token = "A".repeat(44),
            |c| c.server = "dnd.example.com:9000; curl evil".into(),
            |c| c.server = "DND.example.com:9000".into(),
            |c| c.expose = vec!["tcp:1 ; id".into()],
            |c| c.public_url = "https://evil.example/$(id)".into(),
            |c| c.public_url = "https://user:pw@evil.example".into(),
            |c| c.expires_in_secs = u64::MAX,
        ] {
            let mut response = created();
            mutate(&mut response);
            cases.push(response);
        }
        for case in cases {
            let error = validate_created(case.clone()).err().unwrap().to_string();
            assert!(error.contains("refusing to print"), "{case:?}: {error}");
        }
    }
}
