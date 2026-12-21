//! One dashboard mapping per owner declaration (`tcp:25565`,
//! `domain:dnd.example.com:30000`, ...), validated by the command-line parser.

use std::{
    fmt,
    net::{IpAddr, SocketAddr},
    str::FromStr,
};

use crate::{
    cli::parse_mapping_specs,
    domain::{DomainRouteKind, DomainSpec},
    error::{Error, Result},
    protocol::{HostState, PortProtocol, PortSpec, ServerInfo},
};

/// Longest declaration accepted from the dashboard or a config file.
const MAX_SPEC_LEN: usize = 300;
/// Longest user-set friendly name, in characters.
pub const MAX_LABEL_CHARS: usize = 64;

/// A single owner mapping in canonical form.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum OwnerSpec {
    Tcp(u16),
    Udp(u16),
    /// HTTP `Host` and TLS SNI routing for one hostname.
    Domain {
        host: String,
        local_port: u16,
    },
    Http {
        host: String,
        local_port: u16,
    },
    Tls {
        host: String,
        local_port: u16,
    },
}

impl OwnerSpec {
    /// Parses one declaration with the strict command-line rules. Errors never
    /// echo input that is not a recognized mapping kind, so a pasted
    /// `token:<value>` cannot leak into a response or log.
    pub fn parse(value: &str) -> Result<Self> {
        let value = value.trim();
        if value.len() > MAX_SPEC_LEN {
            return Err(Error::Cli("mapping is too long".into()));
        }
        let kind = value
            .split_once(':')
            .map(|(kind, _)| kind.to_ascii_lowercase())
            .unwrap_or_default();
        if !matches!(kind.as_str(), "tcp" | "udp" | "domain" | "http" | "tls") {
            return Err(Error::Cli(
                "unsupported mapping type; use tcp:<port>, udp:<port>, domain:<host>:<port>, http:<host>:<port>, or tls:<host>:<port>".into(),
            ));
        }
        let (ports, domains) = parse_mapping_specs(&[value.to_owned()])?;
        let spec = match (kind.as_str(), ports.as_slice(), domains.as_slice()) {
            ("tcp", [port], []) => Self::Tcp(port.port),
            ("udp", [port], []) => Self::Udp(port.port),
            ("domain", [], [http, ..]) => Self::Domain {
                host: http.host.clone(),
                local_port: http.local_port,
            },
            ("http", [], [route]) => Self::Http {
                host: route.host.clone(),
                local_port: route.local_port,
            },
            ("tls", [], [route]) => Self::Tls {
                host: route.host.clone(),
                local_port: route.local_port,
            },
            _ => return Err(Error::Cli("invalid mapping".into())),
        };
        Ok(spec)
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::Tcp(_) => "tcp",
            Self::Udp(_) => "udp",
            Self::Domain { .. } => "domain",
            Self::Http { .. } => "http",
            Self::Tls { .. } => "tls",
        }
    }

    pub fn host(&self) -> Option<&str> {
        match self {
            Self::Tcp(_) | Self::Udp(_) => None,
            Self::Domain { host, .. } | Self::Http { host, .. } | Self::Tls { host, .. } => {
                Some(host)
            }
        }
    }

    /// The public port for raw `tcp:` / `udp:` mappings.
    pub fn public_port(&self) -> Option<u16> {
        match self {
            Self::Tcp(port) | Self::Udp(port) => Some(*port),
            _ => None,
        }
    }

    /// The port on the owner's target that receives the traffic.
    pub fn local_port(&self) -> u16 {
        match self {
            Self::Tcp(port) | Self::Udp(port) => *port,
            Self::Domain { local_port, .. }
            | Self::Http { local_port, .. }
            | Self::Tls { local_port, .. } => *local_port,
        }
    }

    pub fn is_udp(&self) -> bool {
        matches!(self, Self::Udp(_))
    }

    /// What people type to reach this mapping, given the public server host
    /// and, once known, what the server said about itself: a TCP port behind
    /// the server's HTTPS reverse proxy is reached through that proxy, and an
    /// `http:` name the server sets up HTTPS for is reached over HTTPS.
    pub fn public_address(&self, public_host: &str, info: Option<&ServerInfo>) -> String {
        match self {
            Self::Tcp(port) => match info.and_then(|info| info.proxy_host(*port)) {
                Some(host) => format!("https://{host}"),
                None => format!("{public_host}:{port}"),
            },
            Self::Udp(port) => format!("{public_host}:{port}"),
            Self::Domain { host, .. } | Self::Tls { host, .. } => format!("https://{host}"),
            Self::Http { host, .. } if info.is_some_and(|info| info.auto_https_covers(host)) => {
                format!("https://{host}")
            }
            Self::Http { host, .. } => format!("http://{host}"),
        }
    }

    /// How far the server is with serving `https://<host>` for this mapping
    /// by itself, with the detail it gave. `None` when it does not do that
    /// for this mapping: only an `http:` name under one of its approved
    /// domains qualifies. A name the server has not reported on yet counts as
    /// pending, because the setup starts when the name is claimed.
    pub fn https_setup<'a>(&self, info: &'a ServerInfo) -> Option<(HostState, &'a str)> {
        let Self::Http { host, .. } = self else {
            return None;
        };
        if !info.auto_https_covers(host) {
            return None;
        }
        Some(match info.host_status(host) {
            Some(status) => (status.state, status.detail.as_str()),
            None => (HostState::Pending, ""),
        })
    }

    /// Why the server cannot serve this mapping, judging by what it advertised.
    /// `None` means nothing is known to be wrong; the server still has the
    /// final say when the mapping is requested.
    pub fn server_objection(&self, info: &ServerInfo) -> Option<String> {
        let host = self.host()?;
        let (needs_http, needs_tls) = match self {
            Self::Domain { .. } => (true, true),
            Self::Http { .. } => (true, false),
            _ => (false, true),
        };
        let automatic = !info.auto_https_domains.is_empty();
        if !info.http_enabled && !info.tls_enabled {
            return Some(
                "This server does not share websites by domain name. Share the app's TCP port \
                 instead (choose \"Game or app (TCP port)\")."
                    .into(),
            );
        }
        if needs_http && !info.http_enabled {
            return Some(
                "This server only routes HTTPS domains. Choose \"Website, HTTPS passthrough \
                 only\" (tls:), or share the app's TCP port."
                    .into(),
            );
        }
        if needs_tls && !info.tls_enabled {
            // With automatic HTTPS the dashboard calls the `http:` kind by
            // another name, and it is the one to use.
            return Some(if automatic {
                "This server takes care of HTTPS itself. Choose \"Website on your own domain \
                 (automatic HTTPS)\" (http:), or share the app's TCP port."
                    .into()
            } else {
                "This server only routes plain HTTP domains. Choose \"Website, plain HTTP \
                 only\" (http:), or share the app's TCP port."
                    .into()
            });
        }
        let served = info.domains.iter().any(|served| served == host);
        if automatic && matches!(self, Self::Http { .. }) {
            // The approved domains decide here, not the list of names the
            // admin set up by hand (those still work as before).
            if served || info.auto_https_covers(host) {
                return None;
            }
            return Some(format!(
                "This server only sets up names under: {}. {host} is not one of those, so the \
                 server admin has to approve its domain first.",
                info.auto_https_domains.join(", ")
            ));
        }
        if !info.domains.is_empty() && !served {
            return Some(format!(
                "This server does not serve {host}. It only serves: {}. A new name has to be set \
                 up by the server admin first; to share another app without one, use a TCP port.",
                info.domains.join(", ")
            ));
        }
        None
    }

    /// A friendly name derived from well-known ports.
    pub fn auto_label(&self) -> &'static str {
        let known = match (self, self.local_port()) {
            (_, 30000) => Some("Foundry VTT"),
            (Self::Tcp(_), 25565) => Some("Minecraft Java"),
            (Self::Udp(_), 19132) => Some("Minecraft Bedrock"),
            (Self::Tcp(_), 7777) => Some("Terraria"),
            (Self::Udp(_), 2456) => Some("Valheim"),
            (Self::Udp(_), 34197) => Some("Factorio"),
            (Self::Udp(_), 8211) => Some("Palworld"),
            (_, 27015) => Some("Steam game server"),
            (Self::Udp(_), 9987) => Some("TeamSpeak"),
            (_, 64738) => Some("Mumble"),
            _ => None,
        };
        known.unwrap_or(match self {
            Self::Tcp(_) => "TCP service",
            Self::Udp(_) => "UDP service",
            _ => "Web App",
        })
    }
}

impl fmt::Display for OwnerSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp(port) => write!(f, "tcp:{port}"),
            Self::Udp(port) => write!(f, "udp:{port}"),
            Self::Domain { host, local_port } => write!(f, "domain:{host}:{local_port}"),
            Self::Http { host, local_port } => write!(f, "http:{host}:{local_port}"),
            Self::Tls { host, local_port } => write!(f, "tls:{host}:{local_port}"),
        }
    }
}

impl FromStr for OwnerSpec {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        Self::parse(value)
    }
}

/// Validates a whole mapping list together (duplicates, overlapping domain
/// routes, limits) and expands it into the wire-level port and domain lists.
pub fn validate(specs: &[OwnerSpec]) -> Result<(Vec<PortSpec>, Vec<DomainSpec>)> {
    let values: Vec<String> = specs.iter().map(ToString::to_string).collect();
    parse_mapping_specs(&values)
}

/// Expands already-validated mappings into wire-level port and domain lists.
pub fn expand(specs: &[OwnerSpec]) -> (Vec<PortSpec>, Vec<DomainSpec>) {
    let mut ports = Vec::new();
    let mut domains = Vec::new();
    let mut route = |kind, host: &str, local_port| {
        domains.push(DomainSpec {
            kind,
            host: host.to_owned(),
            local_port,
        });
    };
    for spec in specs {
        match spec {
            OwnerSpec::Tcp(port) => ports.push(PortSpec {
                protocol: PortProtocol::Tcp,
                port: *port,
            }),
            OwnerSpec::Udp(port) => ports.push(PortSpec {
                protocol: PortProtocol::Udp,
                port: *port,
            }),
            OwnerSpec::Domain { host, local_port } => {
                route(DomainRouteKind::Http, host, *local_port);
                route(DomainRouteKind::Tls, host, *local_port);
            }
            OwnerSpec::Http { host, local_port } => {
                route(DomainRouteKind::Http, host, *local_port);
            }
            OwnerSpec::Tls { host, local_port } => route(DomainRouteKind::Tls, host, *local_port),
        }
    }
    (ports, domains)
}

/// Rebuilds mappings from parsed command-line routes. A matching HTTP and TLS
/// route pair collapses into one `domain:` mapping, which is equivalent.
pub fn from_routes(ports: &[PortSpec], domains: &[DomainSpec]) -> Vec<OwnerSpec> {
    let has = |kind, spec: &DomainSpec| {
        domains.iter().any(|other| {
            other.kind == kind && other.host == spec.host && other.local_port == spec.local_port
        })
    };
    let mut specs = Vec::new();
    for spec in domains {
        let host = spec.host.clone();
        let local_port = spec.local_port;
        match spec.kind {
            DomainRouteKind::Http if has(DomainRouteKind::Tls, spec) => {
                specs.push(OwnerSpec::Domain { host, local_port });
            }
            DomainRouteKind::Http => specs.push(OwnerSpec::Http { host, local_port }),
            DomainRouteKind::Tls if has(DomainRouteKind::Http, spec) => {}
            DomainRouteKind::Tls => specs.push(OwnerSpec::Tls { host, local_port }),
        }
    }
    specs.extend(ports.iter().map(|port| match port.protocol {
        PortProtocol::Tcp => OwnerSpec::Tcp(port.port),
        PortProtocol::Udp => OwnerSpec::Udp(port.port),
    }));
    specs
}

/// One public claim of a mapping. Two mappings that share a claim describe the
/// same public route (for example `domain:a.example.com:1` and
/// `http:a.example.com:2` both claim HTTP for `a.example.com`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Claim<'a> {
    Tcp(u16),
    Udp(u16),
    Http(&'a str),
    Tls(&'a str),
}

fn claims(spec: &OwnerSpec) -> Vec<Claim<'_>> {
    match spec {
        OwnerSpec::Tcp(port) => vec![Claim::Tcp(*port)],
        OwnerSpec::Udp(port) => vec![Claim::Udp(*port)],
        OwnerSpec::Domain { host, .. } => vec![Claim::Http(host), Claim::Tls(host)],
        OwnerSpec::Http { host, .. } => vec![Claim::Http(host)],
        OwnerSpec::Tls { host, .. } => vec![Claim::Tls(host)],
    }
}

/// Whether two mappings claim the same public port or the same hostname for
/// the same protocol, regardless of their local ports.
pub fn same_route(left: &OwnerSpec, right: &OwnerSpec) -> bool {
    let right = claims(right);
    claims(left).iter().any(|claim| right.contains(claim))
}

/// What a reserved socket is, for error messages.
pub const RESERVED_DASHBOARD: &str = "this computer's client dashboard";
pub const RESERVED_INHIBIT_API: &str = "the shutdown-inhibitor API (--inhibit-api)";

/// Loopback sockets of the owner's own management listeners: the client
/// dashboard and, with `--poweroff-after`, the shutdown-inhibitor API.
///
/// Forwarded TCP traffic must never reach them. Otherwise a remote client
/// could send arbitrary HTTP through the tunnel to the dashboard, read its
/// CSRF token and change what this computer shares. Mappings that point at a
/// reserved port are refused on load and on every edit, and the owner checks
/// every forwarded connection again right before it connects.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReservedSockets {
    entries: Vec<(SocketAddr, &'static str)>,
}

impl ReservedSockets {
    /// Reserves `addr`; port 0 (not bound yet) is ignored.
    pub fn insert(&mut self, addr: SocketAddr, what: &'static str) {
        if addr.port() != 0 && !self.entries.iter().any(|(existing, _)| *existing == addr) {
            self.entries.push((addr, what));
        }
    }

    pub fn with(mut self, addr: SocketAddr, what: &'static str) -> Self {
        self.insert(addr, what);
        self
    }

    pub fn extend(&mut self, other: &Self) {
        for (addr, what) in &other.entries {
            self.insert(*addr, what);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn addrs(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.entries.iter().map(|(addr, _)| *addr)
    }

    /// The reserved socket a TCP connection to `target` could reach. Every
    /// reserved socket is a loopback address, so only loopback (including
    /// IPv4-mapped loopback) and unspecified targets can hit one; they are
    /// matched by port alone, whichever loopback address they name.
    pub fn blocking(&self, target: SocketAddr) -> Option<(SocketAddr, &'static str)> {
        let ip = target.ip().to_canonical();
        if !(ip.is_loopback() || ip.is_unspecified()) {
            return None;
        }
        self.entries
            .iter()
            .copied()
            .find(|(addr, _)| addr.port() == target.port())
    }

    /// Refuses TCP-carrying mappings whose local target is a reserved socket.
    pub fn check(&self, target_ip: IpAddr, specs: &[OwnerSpec]) -> Result<()> {
        for spec in specs.iter().filter(|spec| !spec.is_udp()) {
            let target = SocketAddr::new(target_ip, spec.local_port());
            if let Some((addr, what)) = self.blocking(target) {
                return Err(Error::Cli(format!(
                    "`{spec}` would forward public traffic to {addr}, which is {what}; \
                     choose another local port"
                )));
            }
        }
        Ok(())
    }

    /// [`Self::check`] for wire-level routes.
    pub fn check_routes(
        &self,
        target_ip: IpAddr,
        ports: &[PortSpec],
        domains: &[DomainSpec],
    ) -> Result<()> {
        self.check(target_ip, &from_routes(ports, domains))
    }
}

/// Trims a user-set friendly name; empty means "use the automatic name".
pub fn normalize_label(label: Option<&str>) -> Result<Option<String>> {
    let Some(label) = label.map(str::trim).filter(|label| !label.is_empty()) else {
        return Ok(None);
    };
    if label.chars().count() > MAX_LABEL_CHARS {
        return Err(Error::Cli(format!(
            "name must be at most {MAX_LABEL_CHARS} characters"
        )));
    }
    if label.chars().any(char::is_control) {
        return Err(Error::Cli("name cannot contain control characters".into()));
    }
    Ok(Some(label.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_canonicalizes_every_kind() {
        for (input, canonical, kind) in [
            ("tcp:25565", "tcp:25565", "tcp"),
            ("UDP:19132", "udp:19132", "udp"),
            (
                " domain:DnD.Example.COM.:30000 ",
                "domain:dnd.example.com:30000",
                "domain",
            ),
            (
                "http:app.example.com:8080",
                "http:app.example.com:8080",
                "http",
            ),
            (
                "tls:app.example.com:8443",
                "tls:app.example.com:8443",
                "tls",
            ),
        ] {
            let spec = OwnerSpec::parse(input).unwrap();
            assert_eq!(spec.to_string(), canonical);
            assert_eq!(spec.kind(), kind);
        }
    }

    #[test]
    fn rejects_invalid_and_non_mapping_specs_without_echoing_them() {
        for bad in [
            "tcp:0",
            "udp:70000",
            "domain:127.0.0.1:30000",
            "domain:nodot:30000",
            "http:bad_host.example.com:80",
            "domain:dnd.example.com:0",
            "ip:127.0.0.1",
            "ftp:21",
            "",
        ] {
            assert!(OwnerSpec::parse(bad).is_err(), "{bad} should be rejected");
        }
        let error = OwnerSpec::parse("token:super-secret-value-0123456789abcdef")
            .unwrap_err()
            .to_string();
        assert!(!error.contains("super-secret"), "{error}");
        assert!(OwnerSpec::parse(&format!("tcp:{}", "9".repeat(400))).is_err());
    }

    #[test]
    fn validate_rejects_duplicates_and_overlapping_domains() {
        let tcp = OwnerSpec::parse("tcp:25565").unwrap();
        assert!(validate(&[tcp.clone(), tcp.clone()]).is_err());
        let udp = OwnerSpec::parse("udp:25565").unwrap();
        assert!(validate(&[tcp, udp]).is_ok());
        let domain = OwnerSpec::parse("domain:dnd.example.com:30000").unwrap();
        let http = OwnerSpec::parse("http:dnd.example.com:30001").unwrap();
        assert!(validate(&[domain, http]).is_err());
        assert_eq!(validate(&[]).unwrap(), (vec![], vec![]));
    }

    #[test]
    fn expand_and_from_routes_round_trip() {
        let specs: Vec<OwnerSpec> = [
            "domain:dnd.example.com:30000",
            "http:app.example.com:8080",
            "tls:secure.example.com:8443",
            "tcp:25565",
            "udp:19132",
        ]
        .iter()
        .map(|value| OwnerSpec::parse(value).unwrap())
        .collect();
        let (ports, domains) = expand(&specs);
        assert_eq!((ports.clone(), domains.clone()), validate(&specs).unwrap());
        assert_eq!(from_routes(&ports, &domains), specs);
    }

    #[test]
    fn labels_and_addresses_are_friendly() {
        let label = |value: &str| OwnerSpec::parse(value).unwrap().auto_label();
        assert_eq!(label("domain:dnd.example.com:30000"), "Foundry VTT");
        assert_eq!(label("tcp:25565"), "Minecraft Java");
        assert_eq!(label("udp:19132"), "Minecraft Bedrock");
        assert_eq!(label("tcp:7777"), "Terraria");
        assert_eq!(label("udp:2456"), "Valheim");
        assert_eq!(label("tcp:4000"), "TCP service");
        assert_eq!(label("udp:4000"), "UDP service");
        assert_eq!(label("http:app.example.com:8080"), "Web App");

        let address = |value: &str| {
            OwnerSpec::parse(value)
                .unwrap()
                .public_address("tunnel.example.com", None)
        };
        assert_eq!(address("tcp:25565"), "tunnel.example.com:25565");

        // A TCP port behind the server's HTTPS proxy is reached through it.
        let proxied = ServerInfo {
            proxies: vec![crate::protocol::ProxiedPort {
                host: "dnd.example.com".into(),
                port: 30000,
            }],
            ..ServerInfo::default()
        };
        let behind = |value: &str| {
            OwnerSpec::parse(value)
                .unwrap()
                .public_address("tunnel.example.com", Some(&proxied))
        };
        assert_eq!(behind("tcp:30000"), "https://dnd.example.com");
        assert_eq!(behind("tcp:27015"), "tunnel.example.com:27015");
        assert_eq!(behind("udp:30000"), "tunnel.example.com:30000");
        assert_eq!(
            address("domain:dnd.example.com:30000"),
            "https://dnd.example.com"
        );
        assert_eq!(
            address("http:app.example.com:8080"),
            "http://app.example.com"
        );
    }

    #[test]
    fn same_route_matches_overlapping_claims_only() {
        let spec = |value: &str| OwnerSpec::parse(value).unwrap();
        assert!(same_route(
            &spec("domain:dnd.example.com:30000"),
            &spec("domain:dnd.example.com:30001")
        ));
        assert!(same_route(
            &spec("domain:dnd.example.com:30000"),
            &spec("tls:dnd.example.com:8443")
        ));
        assert!(same_route(&spec("tcp:25565"), &spec("tcp:25565")));
        assert!(!same_route(&spec("tcp:25565"), &spec("udp:25565")));
        assert!(!same_route(
            &spec("http:dnd.example.com:1"),
            &spec("tls:dnd.example.com:1")
        ));
        assert!(!same_route(
            &spec("domain:a.example.com:1"),
            &spec("domain:b.example.com:1")
        ));
    }

    #[test]
    fn reserved_sockets_block_loopback_targets_on_their_ports() {
        let dashboard: SocketAddr = "127.0.0.1:24532".parse().unwrap();
        let inhibit: SocketAddr = "127.0.0.1:9909".parse().unwrap();
        let reserved = ReservedSockets::default()
            .with(dashboard, RESERVED_DASHBOARD)
            .with(inhibit, RESERVED_INHIBIT_API)
            .with(dashboard, RESERVED_DASHBOARD)
            .with("127.0.0.1:0".parse().unwrap(), "unbound");
        assert_eq!(reserved.addrs().count(), 2);
        for target in [
            "127.0.0.1:24532",
            "127.0.0.2:24532",
            "[::1]:24532",
            "[::ffff:127.0.0.1]:24532",
            "0.0.0.0:24532",
            "[::]:24532",
        ] {
            assert_eq!(
                reserved.blocking(target.parse().unwrap()),
                Some((dashboard, RESERVED_DASHBOARD)),
                "{target}"
            );
        }
        assert_eq!(
            reserved.blocking("127.0.0.1:9909".parse().unwrap()),
            Some((inhibit, RESERVED_INHIBIT_API))
        );
        for target in [
            "127.0.0.1:24533",
            "192.168.1.20:24532",
            "[2001:db8::1]:9909",
        ] {
            assert_eq!(reserved.blocking(target.parse().unwrap()), None, "{target}");
        }

        let local = IpAddr::from([127, 0, 0, 1]);
        let spec = |value: &str| OwnerSpec::parse(value).unwrap();
        for bad in [
            "tcp:24532",
            "domain:dnd.example.com:24532",
            "tls:a.example.com:9909",
        ] {
            let error = reserved.check(local, &[spec(bad)]).unwrap_err().to_string();
            assert!(error.contains("choose another local port"), "{error}");
        }
        // UDP never reaches a TCP listener, and remote targets are not local.
        assert!(reserved.check(local, &[spec("udp:24532")]).is_ok());
        assert!(
            reserved
                .check(IpAddr::from([192, 168, 1, 20]), &[spec("tcp:24532")])
                .is_ok()
        );
        let (ports, domains) = expand(&[spec("http:app.example.com:24532")]);
        assert!(reserved.check_routes(local, &ports, &domains).is_err());
    }

    #[test]
    fn labels_are_trimmed_and_bounded() {
        assert_eq!(normalize_label(None).unwrap(), None);
        assert_eq!(normalize_label(Some("   ")).unwrap(), None);
        assert_eq!(
            normalize_label(Some("  Friday D&D  ")).unwrap().as_deref(),
            Some("Friday D&D")
        );
        assert!(normalize_label(Some(&"x".repeat(MAX_LABEL_CHARS + 1))).is_err());
        assert!(normalize_label(Some("bad\nname")).is_err());
    }

    #[test]
    fn server_objections_follow_what_the_server_advertised() {
        let info = |http_enabled, tls_enabled, domains: &[&str]| ServerInfo {
            http_enabled,
            tls_enabled,
            domains: domains.iter().map(|host| (*host).to_owned()).collect(),
            ..ServerInfo::default()
        };
        let objection =
            |spec: &str, info: &ServerInfo| OwnerSpec::parse(spec).unwrap().server_objection(info);

        // Raw ports are never judged here.
        let closed = info(false, false, &[]);
        assert_eq!(objection("tcp:80", &closed), None);
        assert_eq!(objection("udp:19132", &closed), None);
        for spec in [
            "domain:a.example.com:1",
            "http:a.example.com:1",
            "tls:a.example.com:1",
        ] {
            let text = objection(spec, &closed).unwrap();
            assert!(text.contains("TCP port"), "{spec}: {text}");
        }

        // `domain:` needs both listeners; `http:` and `tls:` need their own.
        let http_only = info(true, false, &[]);
        assert_eq!(objection("http:a.example.com:1", &http_only), None);
        assert!(objection("domain:a.example.com:1", &http_only).is_some());
        assert!(objection("tls:a.example.com:1", &http_only).is_some());
        let tls_only = info(false, true, &[]);
        assert_eq!(objection("tls:a.example.com:1", &tls_only), None);
        assert!(objection("domain:a.example.com:1", &tls_only).is_some());
        assert!(objection("http:a.example.com:1", &tls_only).is_some());

        // No advertised list means any hostname may be tried.
        let open = info(true, true, &[]);
        assert_eq!(objection("domain:anything.example.com:1", &open), None);
        let listed = info(true, true, &["dnd.example.com", "play.example.com"]);
        assert_eq!(objection("domain:dnd.example.com:30000", &listed), None);
        let text = objection("domain:warhammer.example.com:30001", &listed).unwrap();
        assert!(
            text.contains("warhammer.example.com")
                && text.contains("dnd.example.com, play.example.com"),
            "{text}"
        );
    }

    /// A server behind its own HTTPS proxy: `http:` routes only, automatic
    /// HTTPS under two approved domains, one name set up by hand.
    fn automatic_info() -> ServerInfo {
        ServerInfo {
            http_enabled: true,
            domains: vec!["invite.example.com".into()],
            auto_https_domains: vec!["friend.example".into(), "example.org".into()],
            ..ServerInfo::default()
        }
    }

    #[test]
    fn covered_http_names_are_shown_as_https() {
        let info = automatic_info();
        let address = |value: &str, info: Option<&ServerInfo>| {
            OwnerSpec::parse(value)
                .unwrap()
                .public_address("tunnel.example.com", info)
        };
        assert_eq!(
            address("http:dnd.friend.example:30000", Some(&info)),
            "https://dnd.friend.example"
        );
        assert_eq!(
            address("http:example.org:8080", Some(&info)),
            "https://example.org"
        );
        // Not under an approved domain, a look-alike, and a server that has
        // not described itself or does not do this: plain HTTP as before.
        assert_eq!(
            address("http:invite.example.com:8080", Some(&info)),
            "http://invite.example.com"
        );
        assert_eq!(
            address("http:notfriend.example:8080", Some(&info)),
            "http://notfriend.example"
        );
        assert_eq!(
            address("http:dnd.friend.example:30000", None),
            "http://dnd.friend.example"
        );
        assert_eq!(
            address(
                "http:dnd.friend.example:30000",
                Some(&ServerInfo::default())
            ),
            "http://dnd.friend.example"
        );
        // Raw ports are not touched by it.
        assert_eq!(
            address("tcp:30000", Some(&info)),
            "tunnel.example.com:30000"
        );
    }

    #[test]
    fn https_setup_applies_to_covered_http_names_only() {
        let mut info = automatic_info();
        info.auto_https_hosts = vec![
            crate::protocol::HostStatus {
                host: "dnd.friend.example".into(),
                state: HostState::Dns,
                detail: "203.0.113.9".into(),
            },
            crate::protocol::HostStatus {
                host: "other.example.net".into(),
                state: HostState::Ready,
                detail: String::new(),
            },
        ];
        let setup = |value: &str| OwnerSpec::parse(value).unwrap().https_setup(&info);
        assert_eq!(
            setup("http:dnd.friend.example:30000"),
            Some((HostState::Dns, "203.0.113.9"))
        );
        // Covered but not reported yet: the setup has only just started.
        assert_eq!(
            setup("http:new.friend.example:30000"),
            Some((HostState::Pending, ""))
        );
        for unaffected in [
            "http:invite.example.com:8080",
            // Reported by the server, but not under an approved domain.
            "http:other.example.net:8080",
            "domain:dnd.friend.example:30000",
            "tls:dnd.friend.example:30000",
            "tcp:30000",
            "udp:30000",
        ] {
            assert_eq!(setup(unaffected), None, "{unaffected}");
        }
        let plain = ServerInfo {
            http_enabled: true,
            ..ServerInfo::default()
        };
        assert_eq!(
            OwnerSpec::parse("http:dnd.friend.example:30000")
                .unwrap()
                .https_setup(&plain),
            None
        );
    }

    #[test]
    fn http_names_outside_the_approved_domains_are_refused() {
        let objection =
            |spec: &str, info: &ServerInfo| OwnerSpec::parse(spec).unwrap().server_objection(info);
        let info = automatic_info();
        for accepted in [
            "http:dnd.friend.example:30000",
            "http:friend.example:30000",
            "http:a.b.example.org:30000",
            // Set up by hand by the admin: still fine.
            "http:invite.example.com:8080",
            "tcp:30000",
        ] {
            assert_eq!(objection(accepted, &info), None, "{accepted}");
        }
        let text = objection("http:other.example.net:3000", &info).unwrap();
        assert!(
            text.contains("friend.example, example.org")
                && text.contains("other.example.net")
                && text.contains("server admin has to approve"),
            "{text}"
        );
        // A name that merely ends in an approved domain is not under it.
        assert!(objection("http:notfriend.example:3000", &info).is_some());

        // `domain:` and `tls:` keep their own rules. This server has no TLS
        // listener, and the hint names the option the form really shows.
        for spec in ["domain:dnd.friend.example:1", "tls:dnd.friend.example:1"] {
            let text = objection(spec, &info).unwrap();
            assert!(text.contains("automatic HTTPS"), "{spec}: {text}");
        }
        let both = ServerInfo {
            tls_enabled: true,
            ..automatic_info()
        };
        assert_eq!(objection("tls:invite.example.com:1", &both), None);
        let text = objection("domain:dnd.friend.example:1", &both).unwrap();
        assert!(
            text.contains("It only serves: invite.example.com"),
            "{text}"
        );

        // Without approved domains nothing changes for `http:`.
        let plain = ServerInfo {
            http_enabled: true,
            ..ServerInfo::default()
        };
        assert_eq!(objection("http:other.example.net:3000", &plain), None);
    }
}
