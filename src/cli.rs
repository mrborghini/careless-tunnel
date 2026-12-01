use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    str::FromStr,
    time::Duration,
};

use clap::{Args, Parser, Subcommand};
use secrecy::{ExposeSecret, SecretString};

use crate::{
    client_ui::{self, ClientUiOptions},
    domain::{DomainRouteKind, DomainSpec, MAX_DOMAINS, normalize_host},
    error::{Error, Result},
    protocol::{PortProtocol, PortSpec, TriggerMode},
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

    /// Loopback address for the local shutdown-inhibitor API.
    #[arg(long, default_value = "127.0.0.1:9909")]
    pub inhibit_api: SocketAddr,

    /// Loopback address for the local client dashboard (owner mode).
    #[arg(long, value_name = "IP:PORT", default_value = client_ui::DEFAULT_UI_BIND)]
    pub ui_bind: SocketAddr,

    /// Do not start the local client dashboard (owner mode).
    #[arg(long)]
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
}

pub enum ParsedCommand {
    Owner(OwnerConfig, ClientUiOptions),
    Monitor(MonitorConfig),
    Server(ServerConfig),
    GenerateToken,
}

impl Cli {
    pub fn into_command(self) -> Result<ParsedCommand> {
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
                Ok(ParsedCommand::Server(ServerConfig {
                    token: resolve_token(args.token.as_deref().map(normalize_serve_token))?,
                    bind: args.bind,
                    http_bind: args.http_bind,
                    tls_bind: args.tls_bind,
                }))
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
                if self.poweroff_after.is_some() && !self.inhibit_api.ip().is_loopback() {
                    return Err(Error::Cli(
                        "--inhibit-api must bind to a loopback address".into(),
                    ));
                }
                let ui_bind = (!self.no_ui).then_some(self.ui_bind);
                if let Some(bind) = ui_bind {
                    client_ui::ensure_loopback(bind)?;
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
                        inhibit_api: self.inhibit_api,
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

fn parse_duration(value: &str) -> std::result::Result<Duration, String> {
    humantime::parse_duration(value).map_err(|error| error.to_string())
}

#[derive(Debug)]
struct ParsedSpecs {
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

fn parse_specs(values: &[String], allow_ip: bool) -> Result<ParsedSpecs> {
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
