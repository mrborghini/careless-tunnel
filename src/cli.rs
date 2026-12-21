use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    str::FromStr,
    time::Duration,
};

use clap::{Args, Parser, Subcommand};
use secrecy::{ExposeSecret, SecretString};

use crate::{
    auto_https::{AutoHttpsConfig, SyncConfig},
    client_ui::{self, ClientUiOptions},
    domain::{DomainRouteKind, DomainSpec, MAX_DOMAINS, normalize_host},
    error::{Error, Result},
    invite::{
        ADMIN_URL_ENV, AdminConfig, CreateInviteRequest, DEFAULT_ADMIN_URL, DEFAULT_INVITE_TTL,
        DEFAULT_REPO, DEFAULT_VERSION, InviteSpec, PublicUrl, ScriptOs, canonicalize_expose,
        client::{AdminAccess, AdminUrl, CreateMode, InviteCommand, resolve_invite_token},
        is_invite_id, normalize_invite_server, normalize_version, validate_embeddable_token,
        validate_repo, validate_ttl,
    },
    protocol::{
        MAX_AUTO_HTTPS_ADDRESSES, MAX_AUTO_HTTPS_DOMAINS, MAX_SERVER_PROXIES, PortProtocol,
        PortSpec, ProxiedPort, TriggerMode,
    },
};

pub const TOKEN_ENV: &str = "CARELESS_TUNNEL_TOKEN";
pub const DEFAULT_SERVER_PORT: u16 = 9000;
/// Where the owner forwards traffic when no `ip:<address>` is supplied.
pub const DEFAULT_TARGET_IP: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

#[derive(Debug, Parser)]
#[command(name = "careless-tunnel", version, about)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,

    /// Tunnel declarations (`tcp:25565`, `udp:2045`, `domain:dnd.example.com:30000`,
    /// `http:app.example.com:8080`, `tls:app.example.com:8443`), an optional
    /// `ip:<address>` forwarding target (default `127.0.0.1`), and optionally
    /// `token:<value>`.
    #[arg(value_name = "SPEC")]
    pub specs: Vec<String>,

    /// Public tunnel server (`host` or `host:port`).
    #[arg(long, value_name = "HOST[:PORT]")]
    pub server: Option<String>,

    /// Power off this owner after a period without tunnel activity (for example `30m`).
    #[arg(long, value_parser = parse_duration)]
    pub poweroff_after: Option<Duration>,

    /// Loopback address for the local shutdown-inhibitor API [default: 127.0.0.1:9909].
    #[arg(long, value_name = "IP:PORT")]
    pub inhibit_api: Option<SocketAddr>,

    /// Loopback address for the local client dashboard (owner mode)
    /// [default: 127.0.0.1:24532].
    #[arg(long, value_name = "IP:PORT")]
    pub ui_bind: Option<SocketAddr>,

    /// Do not start the local client dashboard (owner mode).
    #[arg(long, conflicts_with = "ui_bind")]
    pub no_ui: bool,

    /// JSON file that loads and saves the mappings edited in the dashboard (owner mode).
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the public tunnel server.
    Serve(ServeArgs),
    /// Hold public ports and domains while an owner is offline and dispatch Wake-on-LAN.
    Monitor(MonitorArgs),
    /// Generate a high-entropy tunnel token.
    GenerateToken,
    /// Onboard a client device in one command: mint a one-time, expiring install
    /// link (Linux, macOS and Windows) through the running server, or render an
    /// install script offline with --stdout/--out.
    Invite(InviteArgs),
    /// Set up HTTPS for the hostnames owners claimed: request certificates and
    /// write the Nginx sites. Run as root by the installer's systemd units on
    /// a server started with --auto-https-domain; not meant to be run by hand.
    AutoHttpsSync(AutoHttpsSyncArgs),
}

#[derive(Debug, Args)]
pub struct AutoHttpsSyncArgs {
    /// File the server writes the claimed hostnames to (its --auto-https-requests).
    #[arg(long, value_name = "FILE")]
    pub requests: PathBuf,

    /// File to write each hostname's state to (the server's --auto-https-status).
    /// Its directory must be writable by root only.
    #[arg(long, value_name = "FILE")]
    pub status: PathBuf,

    /// Approved domain (repeatable): only hostnames equal to or below one are set up.
    #[arg(long = "domain", value_name = "DOMAIN", required = true)]
    pub domains: Vec<String>,

    /// Public address of this server (repeatable): a hostname must resolve to
    /// these and nothing else before a certificate is requested.
    #[arg(long = "address", value_name = "IP", required = true)]
    pub addresses: Vec<IpAddr>,

    /// Loopback address of the server's --http-bind, which the sites forward to.
    #[arg(long, value_name = "IP:PORT")]
    pub upstream: SocketAddr,

    /// Nginx file this command owns and rewrites.
    #[arg(
        long,
        value_name = "FILE",
        default_value = "/etc/nginx/conf.d/careless-tunnel-hosts.conf"
    )]
    pub nginx_conf: PathBuf,

    /// `client_max_body_size` for every site, for example `256m`.
    #[arg(long, value_name = "SIZE")]
    pub body_limit: Option<String>,

    /// Certbot's configuration directory.
    #[arg(
        long,
        value_name = "DIR",
        hide = true,
        default_value = "/etc/letsencrypt"
    )]
    pub letsencrypt_dir: PathBuf,

    /// Test hook: answer the DNS check for `<host>=<ip>[,<ip>...]` without a lookup.
    #[arg(long = "resolve", value_name = "HOST=IP[,IP]", hide = true)]
    pub resolve: Vec<String>,

    /// Seconds a run pauses after each pass, before it looks at the requests
    /// file once more. Bounds how often the server can make this command work.
    #[arg(long, value_name = "SECONDS", default_value_t = 5, hide = true)]
    pub min_interval: u64,

    /// Seconds after which a run starts no further certificate request. With
    /// one request of five minutes under way, a run still ends well within
    /// the half hour the installer's unit allows it.
    #[arg(long, value_name = "SECONDS", default_value_t = 900, hide = true)]
    pub run_budget: u64,
}

#[derive(Debug, Args)]
pub struct ServeArgs {
    /// `token:<value>`; CARELESS_TUNNEL_TOKEN is preferred for services.
    #[arg(value_name = "TOKEN")]
    pub token: Option<String>,

    #[arg(long, default_value = "0.0.0.0:9000")]
    pub bind: SocketAddr,

    /// Optional public TCP address for HTTP Host-header domain routing (for example `0.0.0.0:80`).
    #[arg(long, value_name = "ADDR")]
    pub http_bind: Option<SocketAddr>,

    /// Optional public TCP address for TLS SNI domain routing (for example `0.0.0.0:443`).
    #[arg(long, value_name = "ADDR")]
    pub tls_bind: Option<SocketAddr>,

    /// Hostname that points at this server, shown to clients as a domain they
    /// can share a website on (repeatable). Needs --http-bind or --tls-bind.
    /// Informational only: it is not an allow-list.
    #[arg(long = "domain", value_name = "HOST")]
    pub domains: Vec<String>,

    /// `<host>:<port>` that an HTTPS reverse proxy in front of this server
    /// publishes as `https://<host>` (repeatable). Clients that share TCP
    /// `<port>` are shown that address. Informational only: the server does
    /// not proxy anything itself.
    #[arg(long = "https-proxy", value_name = "HOST:PORT")]
    pub https_proxies: Vec<String>,

    /// Domain under which this server sets up HTTPS by itself for every
    /// `http:` hostname an owner claims (repeatable): a hostname equal to or
    /// below it gets a certificate and a site from `auto-https-sync`. Needs
    /// --http-bind, --auto-https-requests and --auto-https-status.
    #[arg(long = "auto-https-domain", value_name = "DOMAIN")]
    pub auto_https_domains: Vec<String>,

    /// Public address of this server (repeatable), told to owner dashboards
    /// as the address a hostname's DNS record has to point at. Give the same
    /// addresses as `auto-https-sync --address`.
    #[arg(long = "auto-https-address", value_name = "IP")]
    pub auto_https_addresses: Vec<IpAddr>,

    /// File this server writes the claimed hostnames to, for `auto-https-sync`.
    #[arg(long, value_name = "FILE")]
    pub auto_https_requests: Option<PathBuf>,

    /// File `auto-https-sync` writes each hostname's state to; read only.
    #[arg(long, value_name = "FILE")]
    pub auto_https_status: Option<PathBuf>,

    /// Loopback address for the status and invite admin API (`/status`,
    /// `/admin/invites`), for example `127.0.0.1:9001`. Admin requests are
    /// authenticated with the tunnel token (`careless-tunnel invite` signs them
    /// with a key derived from it; `Authorization: Bearer <token>` also works).
    #[arg(long, value_name = "ADDR")]
    pub status_bind: Option<SocketAddr>,

    /// Address that serves ONLY the invite endpoints: the static installer
    /// bootstraps (`GET /_ct/bootstrap.sh`, `/_ct/bootstrap.ps1`) and the one-time
    /// code redemption (`POST /_ct/redeem`). Must be loopback (for example
    /// `127.0.0.1:9002` behind an HTTPS reverse proxy) unless
    /// --allow-insecure-http-invite is set. Requires --status-bind.
    #[arg(long, value_name = "ADDR")]
    pub invite_bind: Option<SocketAddr>,

    /// Default public base URL for invite links, for example
    /// `https://dnd.example.com`. Requires --invite-bind.
    #[arg(long, value_name = "URL")]
    pub invite_public_url: Option<String>,

    /// Allow a plaintext `http://` --invite-public-url on a non-loopback host and
    /// a non-loopback --invite-bind (invite codes and the tunnel token would then
    /// travel unencrypted).
    #[arg(long)]
    pub allow_insecure_http_invite: bool,
}

#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
pub struct InviteArgs {
    #[command(subcommand)]
    pub action: Option<InviteAction>,

    #[command(flatten)]
    pub create: InviteCreateArgs,
}

#[derive(Debug, Subcommand)]
pub enum InviteAction {
    /// List pending (unused, unexpired) invites. Never prints secret tokens.
    List(InviteAdminArgs),
    /// Revoke a pending invite before it is used.
    Revoke(InviteRevokeArgs),
}

#[derive(Debug, Args)]
pub struct InviteAdminArgs {
    /// Loopback URL of the server's admin API (its --status-bind). Defaults to
    /// CARELESS_TUNNEL_ADMIN_URL, then http://127.0.0.1:9001.
    #[arg(long, value_name = "URL")]
    pub admin_url: Option<String>,

    /// File with the server's tunnel token (raw or `CARELESS_TUNNEL_TOKEN=<token>`).
    /// Defaults to CARELESS_TUNNEL_TOKEN, then /etc/careless-tunnel/tunnel.env.
    #[arg(long, value_name = "PATH")]
    pub token_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct InviteRevokeArgs {
    /// Invite id as printed by `invite` or `invite list`.
    #[arg(value_name = "ID")]
    pub id: String,

    #[command(flatten)]
    pub admin: InviteAdminArgs,
}

#[derive(Debug, Args)]
pub struct InviteCreateArgs {
    /// Specs the device will expose: repeatable and/or space-separated, for
    /// example --expose "domain:dnd.example.com:30000 tcp:25565".
    #[arg(long = "expose", value_name = "SPECS")]
    pub expose: Vec<String>,

    /// Public tunnel server (`host[:port]`). Defaults to the public URL's host and
    /// the server's QUIC port (9000 offline).
    #[arg(long, value_name = "HOST[:PORT]")]
    pub server: Option<String>,

    /// Local IP the device forwards to (default 127.0.0.1).
    #[arg(long, value_name = "IP")]
    pub target_ip: Option<IpAddr>,

    /// How long the link stays valid, 1m to 24h (online invites only).
    #[arg(long, value_name = "DURATION", value_parser = parse_duration)]
    pub ttl: Option<Duration>,

    /// Public base URL for the link (default: the server's --invite-public-url).
    #[arg(long, value_name = "URL")]
    pub public_url: Option<String>,

    /// Allow a plaintext `http://` --public-url on a non-loopback host.
    #[arg(long)]
    pub allow_insecure_http: bool,

    /// GitHub repository the device downloads release binaries from.
    #[arg(long, value_name = "OWNER/NAME", default_value = DEFAULT_REPO)]
    pub repo: String,

    /// Release to install: `latest` (resolved to one exact tag) or vX.Y.Z.
    #[arg(long = "version", id = "release_version", value_name = "latest|vX.Y.Z", default_value = DEFAULT_VERSION)]
    pub release_version: String,

    /// Offline: print the install script to stdout instead of minting a link.
    #[arg(long, conflicts_with = "out")]
    pub stdout: bool,

    /// Offline: write the install script to a new file (mode 0600).
    #[arg(long, value_name = "PATH")]
    pub out: Option<PathBuf>,

    /// Script flavour for --stdout/--out (default unix).
    #[arg(long, value_enum, value_name = "unix|windows")]
    pub os: Option<ScriptOs>,

    #[command(flatten)]
    pub admin: InviteAdminArgs,
}

#[derive(Debug, Args)]
pub struct MonitorArgs {
    /// Port and/or domain declarations followed by an optional `token:<value>`.
    #[arg(value_name = "SPEC")]
    pub specs: Vec<String>,

    #[arg(long, value_name = "HOST[:PORT]")]
    pub server: String,

    #[arg(long)]
    pub mac: MacAddress,

    #[arg(long, default_value = "255.255.255.255:9")]
    pub wol_destination: SocketAddr,

    #[arg(long)]
    pub wol_bind: Option<IpAddr>,

    #[arg(long, default_value = "120s", value_parser = parse_duration)]
    pub wake_timeout: Duration,

    #[arg(long, value_enum, default_value_t = TriggerArg::Data)]
    pub trigger_on: TriggerArg,
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum TriggerArg {
    Data,
    Connect,
}

impl From<TriggerArg> for TriggerMode {
    fn from(value: TriggerArg) -> Self {
        match value {
            TriggerArg::Data => Self::Data,
            TriggerArg::Connect => Self::Connect,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacAddress(pub [u8; 6]);

impl FromStr for MacAddress {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        let parts: Vec<_> = value.split([':', '-']).collect();
        if parts.len() != 6 {
            return Err("MAC address must contain six hexadecimal octets".into());
        }
        let mut bytes = [0_u8; 6];
        for (index, part) in parts.iter().enumerate() {
            if part.len() != 2 {
                return Err("MAC address octets must contain two hexadecimal digits".into());
            }
            bytes[index] = u8::from_str_radix(part, 16)
                .map_err(|_| "MAC address contains invalid hexadecimal digits".to_string())?;
        }
        Ok(Self(bytes))
    }
}

#[derive(Debug)]
pub struct OwnerConfig {
    pub ports: Vec<PortSpec>,
    pub domains: Vec<DomainSpec>,
    pub target_ip: IpAddr,
    pub token: SecretString,
    pub server: String,
    pub poweroff_after: Option<Duration>,
    pub inhibit_api: SocketAddr,
}

#[derive(Debug)]
pub struct MonitorConfig {
    pub ports: Vec<PortSpec>,
    pub domains: Vec<DomainSpec>,
    pub token: SecretString,
    pub server: String,
    pub mac: MacAddress,
    pub destination: SocketAddr,
    pub bind_ip: Option<IpAddr>,
    pub wake_timeout: Duration,
    pub trigger: TriggerMode,
}

#[derive(Debug)]
pub struct ServerConfig {
    pub token: SecretString,
    pub bind: SocketAddr,
    pub http_bind: Option<SocketAddr>,
    pub tls_bind: Option<SocketAddr>,
    /// Hostnames advertised to clients (`--domain`); not enforced.
    pub domains: Vec<String>,
    /// Reverse-proxied ports advertised to clients (`--https-proxy`).
    pub proxies: Vec<ProxiedPort>,
    /// Status/admin API and one-time install endpoint; disabled by default.
    pub admin: AdminConfig,
    /// Automatic HTTPS for claimed `http:` hostnames (`--auto-https-domain`).
    pub auto_https: Option<AutoHttpsConfig>,
}

pub enum ParsedCommand {
    Owner(OwnerConfig, ClientUiOptions),
    Monitor(MonitorConfig),
    Server(ServerConfig),
    Invite(InviteCommand),
    AutoHttpsSync(SyncConfig),
    GenerateToken,
}

impl Cli {
    pub fn into_command(self) -> Result<ParsedCommand> {
        self.reject_owner_flags_on_subcommands()?;
        match self.command {
            Some(Command::GenerateToken) => Ok(ParsedCommand::GenerateToken),
            Some(Command::Serve(args)) => {
                if !self.specs.is_empty() || self.server.is_some() || self.poweroff_after.is_some()
                {
                    return Err(Error::Cli(
                        "client options cannot be used with `serve`".into(),
                    ));
                }
                if let (Some(http_bind), Some(tls_bind)) = (args.http_bind, args.tls_bind) {
                    if http_bind == tls_bind {
                        return Err(Error::Cli(
                            "--http-bind and --tls-bind must use distinct socket addresses".into(),
                        ));
                    }
                }
                let admin = parse_admin_config(&args)?;
                let (domains, proxies) = parse_advertised(&args)?;
                let auto_https = parse_auto_https(&args)?;
                Ok(ParsedCommand::Server(ServerConfig {
                    auto_https,
                    domains,
                    proxies,
                    token: resolve_token(args.token.as_deref().map(normalize_serve_token))?,
                    bind: args.bind,
                    http_bind: args.http_bind,
                    tls_bind: args.tls_bind,
                    admin,
                }))
            }
            Some(Command::AutoHttpsSync(args)) => {
                if !self.specs.is_empty() || self.server.is_some() || self.poweroff_after.is_some()
                {
                    return Err(Error::Cli(
                        "owner options cannot be used with `auto-https-sync`".into(),
                    ));
                }
                Ok(ParsedCommand::AutoHttpsSync(parse_sync_config(args)?))
            }
            Some(Command::Invite(args)) => {
                if !self.specs.is_empty() || self.server.is_some() || self.poweroff_after.is_some()
                {
                    return Err(Error::Cli(
                        "owner options cannot be used with `invite`".into(),
                    ));
                }
                Ok(ParsedCommand::Invite(args.into_command()?))
            }
            Some(Command::Monitor(args)) => {
                if !self.specs.is_empty() || self.server.is_some() || self.poweroff_after.is_some()
                {
                    return Err(Error::Cli(
                        "owner options cannot be used with `monitor`".into(),
                    ));
                }
                if !args.wol_destination.is_ipv4() {
                    return Err(Error::Cli("Wake-on-LAN destination must be IPv4".into()));
                }
                let parsed = parse_specs(&args.specs, false)?;
                Ok(ParsedCommand::Monitor(MonitorConfig {
                    ports: parsed.ports,
                    domains: parsed.domains,
                    token: resolve_token(parsed.token.as_deref())?,
                    server: normalize_server(&args.server)?,
                    mac: args.mac,
                    destination: args.wol_destination,
                    bind_ip: args.wol_bind,
                    wake_timeout: args.wake_timeout,
                    trigger: args.trigger_on.into(),
                }))
            }
            None => {
                let server = self.server.as_deref().ok_or_else(|| {
                    Error::Cli("owner mode requires --server <host[:port]>".into())
                })?;
                let inhibit_api = self.inhibit_api.unwrap_or_else(default_inhibit_api);
                if self.poweroff_after.is_some() && !inhibit_api.ip().is_loopback() {
                    return Err(Error::Cli(
                        "--inhibit-api must bind to a loopback address".into(),
                    ));
                }
                let ui_bind = match (self.no_ui, self.ui_bind) {
                    (true, _) => None,
                    (false, bind) => Some(bind.unwrap_or_else(default_ui_bind)),
                };
                if let Some(bind) = ui_bind {
                    client_ui::ensure_loopback(bind)?;
                    if self.poweroff_after.is_some() && bind == inhibit_api {
                        return Err(Error::Cli(format!(
                            "--ui-bind and --inhibit-api cannot both use {bind}; pick another \
                             address for one of them"
                        )));
                    }
                }
                // Saved mappings may come from --config, so the command line may omit them.
                let parsed = parse_spec_list(&self.specs, true, self.config.is_none())?;
                Ok(ParsedCommand::Owner(
                    OwnerConfig {
                        ports: parsed.ports,
                        domains: parsed.domains,
                        target_ip: parsed.target_ip.unwrap_or(DEFAULT_TARGET_IP),
                        token: resolve_token(parsed.token.as_deref())?,
                        server: normalize_server(server)?,
                        poweroff_after: self.poweroff_after,
                        inhibit_api,
                    },
                    ClientUiOptions {
                        bind: ui_bind,
                        config_path: self.config,
                    },
                ))
            }
        }
    }
}

/// Default `--inhibit-api` address.
pub const DEFAULT_INHIBIT_API: &str = "127.0.0.1:9909";

fn default_inhibit_api() -> SocketAddr {
    DEFAULT_INHIBIT_API
        .parse()
        .expect("DEFAULT_INHIBIT_API is a socket address")
}

fn default_ui_bind() -> SocketAddr {
    client_ui::DEFAULT_UI_BIND
        .parse()
        .expect("DEFAULT_UI_BIND is a socket address")
}

impl Cli {
    /// The dashboard and power flags only configure owner mode. Silently
    /// ignoring them on a subcommand would hide mistakes such as
    /// `careless-tunnel --no-ui serve`.
    fn reject_owner_flags_on_subcommands(&self) -> Result<()> {
        let name = match &self.command {
            None => return Ok(()),
            Some(Command::Serve(_)) => "serve",
            Some(Command::Monitor(_)) => "monitor",
            Some(Command::GenerateToken) => "generate-token",
            Some(Command::Invite(_)) => "invite",
            Some(Command::AutoHttpsSync(_)) => "auto-https-sync",
        };
        let flag = [
            (self.no_ui, "--no-ui"),
            (self.ui_bind.is_some(), "--ui-bind"),
            (self.config.is_some(), "--config"),
            (self.inhibit_api.is_some(), "--inhibit-api"),
        ]
        .into_iter()
        .find_map(|(present, flag)| present.then_some(flag));
        if let Some(flag) = flag {
            return Err(Error::Cli(format!(
                "{flag} only applies to owner mode and cannot be used with `{name}`"
            )));
        }
        if matches!(self.command, Some(Command::GenerateToken))
            && (!self.specs.is_empty() || self.server.is_some() || self.poweroff_after.is_some())
        {
            return Err(Error::Cli(
                "owner options cannot be used with `generate-token`".into(),
            ));
        }
        Ok(())
    }
}

fn parse_duration(value: &str) -> std::result::Result<Duration, String> {
    humantime::parse_duration(value).map_err(|error| error.to_string())
}

/// Validates the server's status/invite flags before anything is bound.
/// Normalizes approved automatic HTTPS domains, dropping repeats.
fn parse_auto_https_domains(flag: &str, raw: &[String]) -> Result<Vec<String>> {
    let mut domains = Vec::new();
    for value in raw {
        let domain =
            normalize_host(value).map_err(|error| Error::Cli(format!("{flag}: {error}")))?;
        if !domains.contains(&domain) {
            domains.push(domain);
        }
    }
    if domains.len() > MAX_AUTO_HTTPS_DOMAINS {
        return Err(Error::Cli(format!(
            "at most {MAX_AUTO_HTTPS_DOMAINS} {flag} values may be given"
        )));
    }
    Ok(domains)
}

/// A state file path must be absolute: both programs run as services with no
/// meaningful working directory.
fn absolute_path(flag: &str, path: PathBuf) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err(Error::Cli(format!("{flag} must be an absolute path")));
    }
    if path.file_name().is_none() {
        return Err(Error::Cli(format!("{flag} must name a file")));
    }
    Ok(path)
}

/// Drops repeated addresses and refuses ones that cannot be a server's public
/// address.
fn public_addresses(flag: &str, raw: &[IpAddr]) -> Result<Vec<IpAddr>> {
    let mut addresses = Vec::new();
    for address in raw {
        let address = address.to_canonical();
        let unreachable = match address {
            IpAddr::V4(v4) => v4.is_link_local() || v4.is_broadcast(),
            IpAddr::V6(v6) => v6.is_unicast_link_local(),
        };
        if address.is_unspecified()
            || address.is_loopback()
            || address.is_multicast()
            || unreachable
        {
            return Err(Error::Cli(format!(
                "{flag} {address} is not a public address of this server"
            )));
        }
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }
    Ok(addresses)
}

/// Validates `serve`'s automatic HTTPS flags: all three or none, and only
/// with the HTTP listener the sites forward to.
fn parse_auto_https(args: &ServeArgs) -> Result<Option<AutoHttpsConfig>> {
    let given = [
        !args.auto_https_domains.is_empty(),
        args.auto_https_requests.is_some(),
        args.auto_https_status.is_some(),
    ];
    if given == [false; 3] {
        if !args.auto_https_addresses.is_empty() {
            return Err(Error::Cli(
                "--auto-https-address requires --auto-https-domain".into(),
            ));
        }
        return Ok(None);
    }
    let (Some(requests), Some(status), true) = (
        args.auto_https_requests.clone(),
        args.auto_https_status.clone(),
        given[0],
    ) else {
        return Err(Error::Cli(
            "--auto-https-domain, --auto-https-requests and --auto-https-status must be given \
             together"
                .into(),
        ));
    };
    let Some(http_bind) = args.http_bind else {
        return Err(Error::Cli(
            "--auto-https-domain requires --http-bind: the HTTPS sites forward to that listener"
                .into(),
        ));
    };
    // A public listener would serve the same hostnames without TLS, next to
    // the HTTPS sites that are meant to be the only way in.
    if !http_bind.ip().is_loopback() {
        return Err(Error::Cli(
            "--http-bind must be a loopback address with --auto-https-domain: only the HTTPS \
             sites may reach that listener"
                .into(),
        ));
    }
    let requests_path = absolute_path("--auto-https-requests", requests)?;
    let status_path = absolute_path("--auto-https-status", status)?;
    if requests_path == status_path {
        return Err(Error::Cli(
            "--auto-https-requests and --auto-https-status must be different files".into(),
        ));
    }
    let addresses = public_addresses("--auto-https-address", &args.auto_https_addresses)?;
    if addresses.len() > MAX_AUTO_HTTPS_ADDRESSES {
        return Err(Error::Cli(format!(
            "at most {MAX_AUTO_HTTPS_ADDRESSES} --auto-https-address values may be given"
        )));
    }
    Ok(Some(AutoHttpsConfig {
        domains: parse_auto_https_domains("--auto-https-domain", &args.auto_https_domains)?,
        addresses,
        requests_path,
        status_path,
    }))
}

/// Validates the root helper's arguments before it touches anything.
fn parse_sync_config(args: AutoHttpsSyncArgs) -> Result<SyncConfig> {
    let domains = parse_auto_https_domains("--domain", &args.domains)?;
    if !args.upstream.ip().is_loopback() || args.upstream.port() == 0 {
        return Err(Error::Cli(
            "--upstream must be a loopback address with a port (the server's --http-bind)".into(),
        ));
    }
    let addresses = public_addresses("--address", &args.addresses)?;
    if let Some(limit) = &args.body_limit {
        let digits = limit.trim_end_matches(['k', 'K', 'm', 'M', 'g', 'G']);
        let unit = limit.len() - digits.len();
        if digits.is_empty()
            || digits.len() > 9
            || unit > 1
            || !digits.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(Error::Cli(
                "--body-limit must be a size such as 256m (digits and an optional k, m or g)"
                    .into(),
            ));
        }
    }
    let mut resolve_overrides = Vec::new();
    for raw in &args.resolve {
        let invalid = || {
            Error::Cli(format!(
                "--resolve must be <host>=<ip>[,<ip>...], got `{raw}`"
            ))
        };
        let (host, list) = raw.split_once('=').ok_or_else(invalid)?;
        let host = normalize_host(host).map_err(|_| invalid())?;
        let mut ips = Vec::new();
        for ip in list.split(',').filter(|ip| !ip.is_empty()) {
            ips.push(ip.parse::<IpAddr>().map_err(|_| invalid())?);
        }
        resolve_overrides.push((host, ips));
    }
    let requests_path = absolute_path("--requests", args.requests)?;
    let status_path = absolute_path("--status", args.status)?;
    let nginx_conf = absolute_path("--nginx-conf", args.nginx_conf)?;
    if requests_path == status_path || nginx_conf == requests_path || nginx_conf == status_path {
        return Err(Error::Cli(
            "--requests, --status and --nginx-conf must be different files".into(),
        ));
    }
    Ok(SyncConfig {
        requests_path,
        status_path,
        domains,
        addresses,
        upstream: args.upstream,
        nginx_conf,
        body_limit: args.body_limit,
        letsencrypt_dir: absolute_path("--letsencrypt-dir", args.letsencrypt_dir)?,
        resolve_overrides,
        min_interval: Duration::from_secs(args.min_interval.min(60)),
        run_budget: Duration::from_secs(args.run_budget.min(900)),
    })
}

/// Validates what `serve` advertises to clients: `--domain` hostnames and
/// `--https-proxy <host>:<port>` pairs.
fn parse_advertised(args: &ServeArgs) -> Result<(Vec<String>, Vec<ProxiedPort>)> {
    let mut domains = Vec::new();
    for raw in &args.domains {
        let host = normalize_host(raw).map_err(|error| Error::Cli(format!("--domain: {error}")))?;
        if !domains.contains(&host) {
            domains.push(host);
        }
    }
    if !domains.is_empty() && args.http_bind.is_none() && args.tls_bind.is_none() {
        return Err(Error::Cli(
            "--domain requires --http-bind or --tls-bind: without one of them the server cannot              route any domain"
                .into(),
        ));
    }
    if domains.len() > MAX_DOMAINS {
        return Err(Error::Cli(format!(
            "at most {MAX_DOMAINS} --domain values may be given"
        )));
    }
    let mut proxies: Vec<ProxiedPort> = Vec::new();
    for raw in &args.https_proxies {
        let invalid = || Error::Cli(format!("--https-proxy must be <host>:<port>, got `{raw}`"));
        let (host, port) = raw.rsplit_once(':').ok_or_else(invalid)?;
        let host =
            normalize_host(host).map_err(|error| Error::Cli(format!("--https-proxy: {error}")))?;
        let port: u16 = port.parse().map_err(|_| invalid())?;
        if port == 0 {
            return Err(invalid());
        }
        if proxies.iter().any(|proxy| proxy.port == port) {
            return Err(Error::Cli(format!(
                "--https-proxy lists port {port} more than once"
            )));
        }
        proxies.push(ProxiedPort { host, port });
    }
    if proxies.len() > MAX_SERVER_PROXIES {
        return Err(Error::Cli(format!(
            "at most {MAX_SERVER_PROXIES} --https-proxy values may be given"
        )));
    }
    Ok((domains, proxies))
}

fn parse_admin_config(args: &ServeArgs) -> Result<AdminConfig> {
    if let Some(status_bind) = args.status_bind {
        if !status_bind.ip().is_loopback() {
            return Err(Error::Cli(
                "--status-bind must be a loopback address (for example 127.0.0.1:9001): the admin API authenticates with the tunnel token"
                    .into(),
            ));
        }
    }
    if args.invite_bind.is_some() && args.status_bind.is_none() {
        return Err(Error::Cli(
            "--invite-bind requires --status-bind (invites are created through the loopback admin API)"
                .into(),
        ));
    }
    if let Some(invite_bind) = args.invite_bind {
        if !invite_bind.ip().is_loopback() && !args.allow_insecure_http_invite {
            return Err(Error::Cli(
                "--invite-bind serves plaintext HTTP and redeems invite codes for the tunnel token: \
                 bind it to loopback behind an HTTPS reverse proxy (for example 127.0.0.1:9002), or \
                 pass --allow-insecure-http-invite to expose it on purpose"
                    .into(),
            ));
        }
    }
    if args.invite_public_url.is_some() && args.invite_bind.is_none() {
        return Err(Error::Cli(
            "--invite-public-url requires --invite-bind".into(),
        ));
    }
    let tcp_binds: Vec<(&str, SocketAddr)> = [
        ("--http-bind", args.http_bind),
        ("--tls-bind", args.tls_bind),
        ("--status-bind", args.status_bind),
        ("--invite-bind", args.invite_bind),
    ]
    .into_iter()
    .filter_map(|(name, addr)| addr.map(|addr| (name, addr)))
    .collect();
    for (index, (name, addr)) in tcp_binds.iter().enumerate() {
        for (other_name, other) in &tcp_binds[index + 1..] {
            if addr.port() != 0 && addr == other {
                return Err(Error::Cli(format!(
                    "{name} and {other_name} must use distinct socket addresses"
                )));
            }
        }
    }
    let invite_public_url = args
        .invite_public_url
        .as_deref()
        .map(|url| {
            PublicUrl::parse(
                url,
                args.allow_insecure_http_invite,
                "--allow-insecure-http-invite",
            )
        })
        .transpose()?;
    Ok(AdminConfig {
        status_bind: args.status_bind,
        invite_bind: args.invite_bind,
        invite_public_url,
        allow_insecure_http: args.allow_insecure_http_invite,
    })
}

impl InviteAdminArgs {
    fn into_access(self) -> Result<AdminAccess> {
        let url = self
            .admin_url
            .or_else(|| {
                std::env::var(ADMIN_URL_ENV)
                    .ok()
                    .filter(|url| !url.is_empty())
            })
            .unwrap_or_else(|| DEFAULT_ADMIN_URL.to_owned());
        Ok(AdminAccess {
            url: AdminUrl::parse(&url)?,
            token: resolve_invite_token(self.token_file.as_deref())?,
        })
    }
}

impl InviteArgs {
    fn into_command(self) -> Result<InviteCommand> {
        match self.action {
            Some(InviteAction::List(admin)) => Ok(InviteCommand::List(admin.into_access()?)),
            Some(InviteAction::Revoke(args)) => {
                if !is_invite_id(&args.id) {
                    // Never echo the value: a pasted invite code must not land in logs.
                    return Err(Error::Cli(
                        "invalid invite id: expected 32 lower-case hex characters (see `careless-tunnel invite list`)"
                            .into(),
                    ));
                }
                Ok(InviteCommand::Revoke {
                    access: args.admin.into_access()?,
                    id: args.id,
                })
            }
            None => self.create.into_command(),
        }
    }
}

impl InviteCreateArgs {
    /// Everything that can be rejected without the network is rejected here.
    fn into_command(self) -> Result<InviteCommand> {
        let expose = canonicalize_expose(&self.expose)?;
        let repo = validate_repo(&self.repo)?.to_owned();
        let version = normalize_version(&self.release_version)?;
        let ttl = validate_ttl(self.ttl.unwrap_or(DEFAULT_INVITE_TTL))?;
        let public_url = self
            .public_url
            .as_deref()
            .map(|url| PublicUrl::parse(url, self.allow_insecure_http, "--allow-insecure-http"))
            .transpose()?;
        let server = self
            .server
            .as_deref()
            .map(normalize_invite_server)
            .transpose()?;
        let offline = self.stdout || self.out.is_some();
        if !offline {
            if self.os.is_some() {
                return Err(Error::Cli(
                    "--os only applies to --stdout/--out; an online invite serves both scripts"
                        .into(),
                ));
            }
            return Ok(InviteCommand::Create(CreateMode::Online {
                access: self.admin.into_access()?,
                request: CreateInviteRequest {
                    expose,
                    server,
                    target_ip: self.target_ip.map(|ip| ip.to_string()),
                    ttl_secs: Some(ttl.as_secs()),
                    repo: Some(repo),
                    version: Some(version),
                    public_url: public_url.map(|url| url.as_str().to_owned()),
                    allow_insecure_http: self.allow_insecure_http,
                },
            }));
        }
        if self.ttl.is_some() {
            eprintln!(
                "careless-tunnel: note: --ttl is ignored with --stdout/--out; an offline script never expires, so delete it after use"
            );
        }
        let server = server
            .or_else(|| {
                public_url
                    .as_ref()
                    .map(|url| url.derived_server(DEFAULT_SERVER_PORT))
            })
            .ok_or_else(|| {
                Error::Cli(
                    "offline invites need --server <host[:port]> (or --public-url to derive it)"
                        .into(),
                )
            })?;
        let token = resolve_invite_token(self.admin.token_file.as_deref())?;
        validate_embeddable_token(token.expose_secret())?;
        Ok(InviteCommand::Create(CreateMode::Offline {
            spec: InviteSpec::new(&server, &expose, self.target_ip, &repo, &version)?,
            token,
            os: self.os.unwrap_or(ScriptOs::Unix),
            out: self.out,
        }))
    }
}

#[derive(Debug)]
pub(crate) struct ParsedSpecs {
    ports: Vec<PortSpec>,
    domains: Vec<DomainSpec>,
    target_ip: Option<IpAddr>,
    token: Option<String>,
}

fn parse_domain_target(raw: &str, full_value: &str) -> Result<(String, u16)> {
    let (host_raw, port_raw) = raw
        .rsplit_once(':')
        .ok_or_else(|| Error::Cli(format!("invalid domain specification `{full_value}`")))?;
    let host = normalize_host(host_raw)?;
    let local_port = port_raw
        .parse::<u16>()
        .map_err(|_| Error::Cli(format!("invalid local port in `{full_value}`")))?;
    if local_port == 0 {
        return Err(Error::Cli("port 0 is not supported".into()));
    }
    Ok((host, local_port))
}

fn push_domain_spec(
    domains: &mut Vec<DomainSpec>,
    spec: DomainSpec,
    full_value: &str,
) -> Result<()> {
    if domains
        .iter()
        .any(|existing| existing.kind == spec.kind && existing.host == spec.host)
    {
        return Err(Error::Cli(format!(
            "duplicate tunnel specification `{full_value}`"
        )));
    }
    domains.push(spec);
    Ok(())
}

pub(crate) fn parse_specs(values: &[String], allow_ip: bool) -> Result<ParsedSpecs> {
    parse_spec_list(values, allow_ip, true)
}

/// Strictly validates mapping declarations (`tcp:`, `udp:`, `domain:`, `http:`,
/// `tls:`) with exactly the command-line rules, including duplicate detection
/// and limits. `ip:` and `token:` are refused; an empty list is accepted.
pub fn parse_mapping_specs(values: &[String]) -> Result<(Vec<PortSpec>, Vec<DomainSpec>)> {
    let parsed = parse_spec_list(values, true, false)?;
    if parsed.target_ip.is_some() || parsed.token.is_some() {
        return Err(Error::Cli(
            "only tcp:, udp:, domain:, http:, and tls: mappings are accepted here".into(),
        ));
    }
    Ok((parsed.ports, parsed.domains))
}

fn parse_spec_list(
    values: &[String],
    allow_ip: bool,
    require_mapping: bool,
) -> Result<ParsedSpecs> {
    let mut ports = Vec::new();
    let mut domains = Vec::new();
    let mut ip = None;
    let mut token = None;

    for value in values {
        let (kind, raw) = value
            .split_once(':')
            .ok_or_else(|| Error::Cli(format!("invalid specification `{value}`")))?;
        match kind.to_ascii_lowercase().as_str() {
            "tcp" | "udp" => {
                let port = raw
                    .parse::<u16>()
                    .map_err(|_| Error::Cli(format!("invalid port in `{value}`")))?;
                if port == 0 {
                    return Err(Error::Cli("port 0 is not supported".into()));
                }
                let protocol = if kind.eq_ignore_ascii_case("tcp") {
                    PortProtocol::Tcp
                } else {
                    PortProtocol::Udp
                };
                let spec = PortSpec { protocol, port };
                if ports.contains(&spec) {
                    return Err(Error::Cli(format!(
                        "duplicate tunnel specification `{value}`"
                    )));
                }
                ports.push(spec);
            }
            "domain" => {
                let (host, local_port) = parse_domain_target(raw, value)?;
                push_domain_spec(
                    &mut domains,
                    DomainSpec {
                        kind: DomainRouteKind::Http,
                        host: host.clone(),
                        local_port,
                    },
                    value,
                )?;
                push_domain_spec(
                    &mut domains,
                    DomainSpec {
                        kind: DomainRouteKind::Tls,
                        host,
                        local_port,
                    },
                    value,
                )?;
            }
            "http" => {
                let (host, local_port) = parse_domain_target(raw, value)?;
                push_domain_spec(
                    &mut domains,
                    DomainSpec {
                        kind: DomainRouteKind::Http,
                        host,
                        local_port,
                    },
                    value,
                )?;
            }
            "tls" => {
                let (host, local_port) = parse_domain_target(raw, value)?;
                push_domain_spec(
                    &mut domains,
                    DomainSpec {
                        kind: DomainRouteKind::Tls,
                        host,
                        local_port,
                    },
                    value,
                )?;
            }
            "ip" => {
                if ip.is_some() {
                    return Err(Error::Cli("target IP may only be supplied once".into()));
                }
                ip = Some(
                    raw.parse()
                        .map_err(|_| Error::Cli(format!("invalid target IP `{raw}`")))?,
                );
            }
            "token" => {
                if token.is_some() {
                    return Err(Error::Cli("token may only be supplied once".into()));
                }
                token = Some(raw.to_owned());
            }
            _ => return Err(Error::Cli(format!("unknown specification `{kind}`"))),
        }
    }

    if require_mapping && ports.is_empty() && domains.is_empty() {
        return Err(Error::Cli(
            "at least one port or domain specification is required".into(),
        ));
    }
    if ports.len() > 128 {
        return Err(Error::Cli("at most 128 ports may be requested".into()));
    }
    if domains.len() > MAX_DOMAINS {
        return Err(Error::Cli(format!(
            "at most {MAX_DOMAINS} domain routes may be requested"
        )));
    }
    if !allow_ip && ip.is_some() {
        return Err(Error::Cli(
            "monitor mode does not accept ip:<address>".into(),
        ));
    }
    Ok(ParsedSpecs {
        ports,
        domains,
        target_ip: ip,
        token,
    })
}

fn resolve_token(inline: Option<&str>) -> Result<SecretString> {
    let environment = std::env::var(TOKEN_ENV).ok();
    if inline.is_some() && environment.is_some() {
        return Err(Error::Cli(format!(
            "token was supplied both inline and through {TOKEN_ENV}"
        )));
    }
    let token = inline
        .map(str::to_owned)
        .or(environment)
        .ok_or_else(|| Error::Cli(format!("provide token:<value> or set {TOKEN_ENV}")))?;
    let secret = SecretString::from(token);
    if secret.expose_secret().len() < 32 {
        return Err(Error::Cli(
            "token must contain at least 32 bytes; use `careless-tunnel generate-token`".into(),
        ));
    }
    Ok(secret)
}

fn normalize_serve_token(value: &str) -> &str {
    value
        .split_once(':')
        .filter(|(kind, _)| kind.eq_ignore_ascii_case("token"))
        .map_or(value, |(_, token)| token)
}

fn normalize_server(value: &str) -> Result<String> {
    if value.is_empty() {
        return Err(Error::Cli("server host cannot be empty".into()));
    }
    if value.starts_with('[') {
        if value.contains("]:") {
            return Ok(value.to_owned());
        }
        if value.ends_with(']') {
            return Ok(format!("{value}:{DEFAULT_SERVER_PORT}"));
        }
        return Err(Error::Cli("invalid bracketed IPv6 server".into()));
    }
    if value.parse::<IpAddr>().is_ok() && value.contains(':') {
        return Ok(format!("[{value}]:{DEFAULT_SERVER_PORT}"));
    }
    if value
        .rsplit_once(':')
        .is_some_and(|(_, port)| port.parse::<u16>().is_ok())
    {
        Ok(value.to_owned())
    } else {
        Ok(format!("{value}:{DEFAULT_SERVER_PORT}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mac() {
        assert_eq!(
            "aa:BB:01:02:03:ff".parse::<MacAddress>().unwrap().0,
            [0xaa, 0xbb, 1, 2, 3, 0xff]
        );
        assert!("not-a-mac".parse::<MacAddress>().is_err());
    }

    #[test]
    fn normalizes_servers() {
        assert_eq!(normalize_server("example.com").unwrap(), "example.com:9000");
        assert_eq!(normalize_server("127.0.0.1:44").unwrap(), "127.0.0.1:44");
        assert_eq!(normalize_server("::1").unwrap(), "[::1]:9000");
    }

    #[test]
    fn parses_owner_specs() {
        let specs = vec![
            "tcp:25565".into(),
            "udp:25565".into(),
            "ip:127.0.0.1".into(),
        ];
        let parsed = parse_specs(&specs, true).unwrap();
        assert_eq!(parsed.ports.len(), 2);
        assert!(parsed.domains.is_empty());
        assert_eq!(parsed.target_ip.unwrap(), IpAddr::from([127, 0, 0, 1]));
        assert!(parsed.token.is_none());
    }

    #[test]
    fn parses_domain_only_and_mixed_specs() {
        let specs = vec![
            "domain:DnD.Example.COM:30000".into(),
            "http:app.example.com:8080".into(),
            "tls:secure.example.com:8443".into(),
            "tcp:25565".into(),
        ];
        let parsed = parse_specs(&specs, true).unwrap();
        assert_eq!(parsed.ports.len(), 1);
        assert_eq!(
            parsed.domains,
            vec![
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
                DomainSpec {
                    kind: DomainRouteKind::Http,
                    host: "app.example.com".into(),
                    local_port: 8080,
                },
                DomainSpec {
                    kind: DomainRouteKind::Tls,
                    host: "secure.example.com".into(),
                    local_port: 8443,
                },
            ]
        );
    }

    #[test]
    fn rejects_duplicate_and_invalid_domain_specs() {
        let dup = vec![
            "domain:dnd.example.com:30000".into(),
            "http:DND.EXAMPLE.COM.:30001".into(),
        ];
        assert!(parse_specs(&dup, true).is_err());

        let zero = vec!["domain:dnd.example.com:0".into()];
        assert!(parse_specs(&zero, true).is_err());

        let ip = vec!["domain:127.0.0.1:30000".into()];
        assert!(parse_specs(&ip, true).is_err());
    }

    #[test]
    fn owner_specs_may_omit_the_target_ip() {
        let specs = vec!["tcp:25565".into()];
        let parsed = parse_specs(&specs, true).unwrap();
        assert_eq!(parsed.ports.len(), 1);
        assert!(parsed.target_ip.is_none());
        assert_eq!(
            parsed.target_ip.unwrap_or(DEFAULT_TARGET_IP),
            IpAddr::from([127, 0, 0, 1])
        );
    }

    #[test]
    fn monitor_specs_reject_a_target_ip() {
        let specs = vec!["tcp:25565".into(), "ip:127.0.0.1".into()];
        let error = parse_specs(&specs, false).unwrap_err().to_string();
        assert!(error.contains("monitor mode does not accept"), "{error}");
    }

    #[test]
    fn normalizes_prefixed_and_raw_server_tokens() {
        let token = "0123456789abcdef0123456789abcdef";
        assert_eq!(normalize_serve_token(token), token);
        assert_eq!(normalize_serve_token(&format!("token:{token}")), token);
        assert_eq!(normalize_serve_token(&format!("TOKEN:{token}")), token);
    }
}
