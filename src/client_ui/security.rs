//! Request guards for the loopback dashboard: DNS-rebinding (`Host`) checks,
//! same-origin and CSRF checks for state changes, and strict response headers.

use std::net::{IpAddr, SocketAddr};

use axum::http::{HeaderMap, HeaderValue, Method, header};
use subtle::ConstantTimeEq;

pub const CSRF_HEADER: &str = "x-ct-csrf";
pub const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

/// Why a request was refused; every variant maps to `403 Forbidden`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejection {
    Host,
    Origin,
    CrossSite,
    Csrf,
}

impl Rejection {
    pub fn message(self) -> &'static str {
        match self {
            Self::Host => {
                "forbidden: open the dashboard at http://127.0.0.1 or http://localhost on this computer"
            }
            Self::Origin => {
                "forbidden: changes must come from the dashboard page itself (missing or foreign Origin header)"
            }
            Self::CrossSite => "forbidden: cross-site request",
            Self::Csrf => "forbidden: missing or invalid X-CT-CSRF token; reload the page",
        }
    }
}

/// One of the names this dashboard answers to. Two names are the same browser
/// origin only if they are spelled the same way, so `localhost` and
/// `127.0.0.1` are different names even though they reach the same socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LocalName {
    Localhost,
    Ip(IpAddr),
}

/// The dashboard's own address, used to recognize same-origin requests.
#[derive(Debug, Clone, Copy)]
pub struct LocalOrigin {
    ip: IpAddr,
    port: u16,
}

impl LocalOrigin {
    pub fn new(bound: SocketAddr) -> Self {
        Self {
            ip: bound.ip(),
            port: bound.port(),
        }
    }

    /// Accepts `127.0.0.1`, `localhost`, `[::1]`, or the bound IP, always
    /// with the bound port. The port may only be left out when the dashboard
    /// listens on 80, the HTTP default. Anything else (for example a
    /// rebinding attacker's `evil.example:24532`) is refused.
    #[cfg(test)]
    fn is_allowed_authority(&self, authority: &str) -> bool {
        self.resolve(authority).is_some()
    }

    /// An `Origin` header must name this dashboard over plain HTTP.
    #[cfg(test)]
    fn is_allowed_origin(&self, origin: &str) -> bool {
        self.resolve_origin(origin).is_some()
    }

    fn resolve(&self, authority: &str) -> Option<LocalName> {
        let (host, port) = split_authority(authority)?;
        if port.unwrap_or(80) != self.port {
            return None;
        }
        if host.eq_ignore_ascii_case("localhost") {
            return Some(LocalName::Localhost);
        }
        let literal = host
            .strip_prefix('[')
            .and_then(|inner| inner.strip_suffix(']'))
            .unwrap_or(host);
        let ip = literal.parse::<IpAddr>().ok()?;
        // IPv6 literals must be bracketed and IPv4 literals must not be.
        if ip.is_ipv6() == (literal.len() == host.len()) {
            return None;
        }
        let known = ip == self.ip
            || ip == IpAddr::from([127, 0, 0, 1])
            || ip == IpAddr::from([0_u16, 0, 0, 0, 0, 0, 0, 1]);
        known.then_some(LocalName::Ip(ip))
    }

    fn resolve_origin(&self, origin: &str) -> Option<LocalName> {
        self.resolve(origin.strip_prefix("http://")?)
    }
}

/// Splits `host[:port]` / `[v6][:port]`. Rejects paths, userinfo, and junk.
fn split_authority(authority: &str) -> Option<(&str, Option<u16>)> {
    if authority.is_empty()
        || !authority.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':' | b'[' | b']')
        })
    {
        return None;
    }
    let (host, port) = if authority.starts_with('[') {
        let end = authority.find(']')?;
        let (host, rest) = authority.split_at(end + 1);
        match rest {
            "" => (host, None),
            _ => (host, Some(rest.strip_prefix(':')?)),
        }
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    let port = match port {
        Some(digits) if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) => {
            Some(digits.parse().ok()?)
        }
        Some(_) => return None,
        None => None,
    };
    Some((host, port))
}

/// Checks a request before it reaches a handler.
///
/// * `Host` must be exactly one of the dashboard's own names and its port.
/// * State-changing methods must carry exactly one `Origin` naming the same
///   host and port as `Host`. Browsers send `Origin` on every non-GET `fetch`,
///   same-origin included, so a missing one means the request did not come
///   from the dashboard page. Safe methods may omit it, but one that is sent
///   must still match.
/// * API requests with a `Sec-Fetch-Site` other than `same-origin`/`none` are
///   refused.
/// * State-changing methods must present the CSRF token from `/api/status`.
pub fn check_request(
    origin: &LocalOrigin,
    csrf_token: &str,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
) -> Result<(), Rejection> {
    let host = single_header(headers, header::HOST).ok_or(Rejection::Host)?;
    let host = origin.resolve(host).ok_or(Rejection::Host)?;
    let safe = matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);
    if !safe || headers.contains_key(header::ORIGIN) {
        let presented = single_header(headers, header::ORIGIN)
            .and_then(|value| origin.resolve_origin(value))
            .ok_or(Rejection::Origin)?;
        if presented != host {
            return Err(Rejection::Origin);
        }
    }
    if path.starts_with("/api/") && headers.contains_key("sec-fetch-site") {
        let site = single_header(headers, "sec-fetch-site");
        if !matches!(site, Some("same-origin" | "none")) {
            return Err(Rejection::CrossSite);
        }
    }
    if !safe {
        let presented = single_header(headers, CSRF_HEADER).ok_or(Rejection::Csrf)?;
        if !secret_eq(presented.as_bytes(), csrf_token.as_bytes()) {
            return Err(Rejection::Csrf);
        }
    }
    Ok(())
}

fn single_header(headers: &HeaderMap, name: impl header::AsHeaderName + Clone) -> Option<&str> {
    let mut values = headers.get_all(name.clone()).iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    first.to_str().ok()
}

/// Compares secrets in constant time (length differences still return early,
/// which only reveals the token's fixed public length).
fn secret_eq(left: &[u8], right: &[u8]) -> bool {
    left.ct_eq(right).into()
}

/// Adds the strict headers sent on every dashboard response.
pub fn apply_headers(headers: &mut HeaderMap, api: bool) {
    let set = |headers: &mut HeaderMap, name: &'static str, value: &'static str| {
        headers.insert(name, HeaderValue::from_static(value));
    };
    set(headers, "content-security-policy", CONTENT_SECURITY_POLICY);
    set(headers, "x-content-type-options", "nosniff");
    set(headers, "x-frame-options", "DENY");
    set(headers, "referrer-policy", "no-referrer");
    set(headers, "cross-origin-opener-policy", "same-origin");
    set(headers, "cross-origin-resource-policy", "same-origin");
    set(
        headers,
        "cache-control",
        if api { "no-store" } else { "no-cache" },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local() -> LocalOrigin {
        LocalOrigin::new("127.0.0.1:24532".parse().unwrap())
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(*name, HeaderValue::from_str(value).unwrap());
        }
        map
    }

    #[test]
    fn host_allowlist_blocks_dns_rebinding() {
        let local = local();
        for allowed in [
            "127.0.0.1:24532",
            "localhost:24532",
            "LOCALHOST:24532",
            "[::1]:24532",
        ] {
            assert!(local.is_allowed_authority(allowed), "{allowed}");
        }
        for denied in [
            // The port is mandatory unless the dashboard listens on 80.
            "127.0.0.1",
            "localhost",
            "[::1]",
            "127.0.0.1:80",
            "evil.com",
            "evil.com:24532",
            "127.0.0.1:9090",
            "localhost:24533",
            "127.0.0.1.evil.com:24532",
            "localhost.:24532",
            "::1",
            "[127.0.0.1]:24532",
            "user@127.0.0.1:24532",
            "127.0.0.1:24532/path",
            "127.0.0.1:",
            "127.0.0.1:99999",
            "",
            "[::1",
        ] {
            assert!(!local.is_allowed_authority(denied), "{denied}");
        }
        let alternate = LocalOrigin::new("127.0.0.2:8080".parse().unwrap());
        assert!(alternate.is_allowed_authority("127.0.0.2:8080"));
        assert!(!alternate.is_allowed_authority("127.0.0.3:8080"));

        let default_port = LocalOrigin::new("127.0.0.1:80".parse().unwrap());
        for allowed in ["127.0.0.1", "localhost", "127.0.0.1:80", "[::1]"] {
            assert!(default_port.is_allowed_authority(allowed), "{allowed}");
        }
        assert!(!default_port.is_allowed_authority("127.0.0.1:8080"));
    }

    #[test]
    fn origins_must_be_the_dashboard_itself() {
        let local = local();
        assert!(local.is_allowed_origin("http://127.0.0.1:24532"));
        assert!(local.is_allowed_origin("http://localhost:24532"));
        assert!(local.is_allowed_origin("http://[::1]:24532"));
        for denied in [
            "https://127.0.0.1:24532",
            "http://127.0.0.1:24533",
            "http://127.0.0.1",
            "https://evil.com",
            "null",
            "http://127.0.0.1:24532/",
        ] {
            assert!(!local.is_allowed_origin(denied), "{denied}");
        }
    }

    #[test]
    fn unsafe_methods_require_a_matching_origin_and_the_csrf_token() {
        let local = local();
        let token = "a".repeat(64);
        let check = |method: Method, pairs: &[(&'static str, &str)]| {
            check_request(&local, &token, &method, "/api/mappings", &headers(pairs))
        };
        let host = ("host", "127.0.0.1:24532");
        let same = ("origin", "http://127.0.0.1:24532");
        let csrf = ("x-ct-csrf", token.as_str());
        assert_eq!(check(Method::GET, &[host]), Ok(()));
        assert_eq!(check(Method::GET, &[host, same]), Ok(()));
        assert_eq!(check(Method::POST, &[host, same, csrf]), Ok(()));

        // A missing Origin is no longer accepted for changes.
        for method in [Method::POST, Method::PUT, Method::DELETE] {
            assert_eq!(check(method, &[host, csrf]), Err(Rejection::Origin));
        }
        for bad in [
            "https://evil.com",
            "null",
            "https://127.0.0.1:24532",
            "http://127.0.0.1:24533",
            "http://127.0.0.1",
            // Same socket under another name is another browser origin.
            "http://localhost:24532",
            "http://[::1]:24532",
        ] {
            assert_eq!(
                check(Method::POST, &[host, csrf, ("origin", bad)]),
                Err(Rejection::Origin),
                "{bad}"
            );
            assert_eq!(
                check(Method::GET, &[host, ("origin", bad)]),
                Err(Rejection::Origin),
                "{bad}"
            );
        }
        assert_eq!(
            check(Method::POST, &[host, csrf, same, same]),
            Err(Rejection::Origin)
        );
        assert_eq!(
            check(
                Method::POST,
                &[
                    ("host", "localhost:24532"),
                    csrf,
                    ("origin", "http://localhost:24532")
                ]
            ),
            Ok(())
        );

        assert_eq!(check(Method::POST, &[host, same]), Err(Rejection::Csrf));
        assert_eq!(
            check(Method::POST, &[host, same, ("x-ct-csrf", &"b".repeat(64))]),
            Err(Rejection::Csrf)
        );
        assert_eq!(
            check(Method::DELETE, &[host, same, csrf, csrf]),
            Err(Rejection::Csrf)
        );

        assert_eq!(
            check(Method::GET, &[host, ("sec-fetch-site", "cross-site")]),
            Err(Rejection::CrossSite)
        );
        assert_eq!(
            check(
                Method::GET,
                &[
                    host,
                    ("sec-fetch-site", "same-origin"),
                    ("sec-fetch-site", "cross-site")
                ]
            ),
            Err(Rejection::CrossSite)
        );
        assert_eq!(
            check(
                Method::POST,
                &[host, same, csrf, ("sec-fetch-site", "same-origin")]
            ),
            Ok(())
        );
        assert_eq!(
            check(Method::GET, &[("host", "evil.com")]),
            Err(Rejection::Host)
        );
        assert_eq!(
            check(Method::GET, &[("host", "127.0.0.1")]),
            Err(Rejection::Host)
        );
        assert_eq!(check(Method::GET, &[]), Err(Rejection::Host));
    }

    #[test]
    fn secret_eq_matches_only_identical_inputs() {
        assert!(secret_eq(b"abc", b"abc"));
        assert!(!secret_eq(b"abc", b"abd"));
        assert!(!secret_eq(b"abc", b"abcd"));
        assert!(secret_eq(b"", b""));
    }
}
