//! Request guards for the loopback dashboard: DNS-rebinding (`Host`) checks,
//! same-origin and CSRF checks for state changes, and strict response headers.

use std::net::{IpAddr, SocketAddr};

use axum::http::{HeaderMap, HeaderValue, Method, header};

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
            Self::Origin => "forbidden: request came from another website",
            Self::CrossSite => "forbidden: cross-site request",
            Self::Csrf => "forbidden: missing or invalid X-CT-CSRF token; reload the page",
        }
    }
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

    /// Accepts `127.0.0.1`, `localhost`, `[::1]`, or the bound IP, with the
    /// bound port or no port at all. Anything else (for example a rebinding
    /// attacker's `evil.example:24532`) is refused.
    pub fn is_allowed_authority(&self, authority: &str) -> bool {
        let (host, port) = match split_authority(authority) {
            Some(parts) => parts,
            None => return false,
        };
        if port.is_some_and(|port| port != self.port) {
            return false;
        }
        if host.eq_ignore_ascii_case("localhost") {
            return true;
        }
        let literal = host
            .strip_prefix('[')
            .and_then(|inner| inner.strip_suffix(']'))
            .unwrap_or(host);
        let Ok(ip) = literal.parse::<IpAddr>() else {
            return false;
        };
        // IPv6 literals must be bracketed and IPv4 literals must not be.
        if ip.is_ipv6() == (literal.len() == host.len()) {
            return false;
        }
        ip == self.ip
            || ip == IpAddr::from([127, 0, 0, 1])
            || ip == IpAddr::from([0_u16, 0, 0, 0, 0, 0, 0, 1])
    }

    /// An `Origin` header must name this dashboard over plain HTTP.
    pub fn is_allowed_origin(&self, origin: &str) -> bool {
        origin
            .strip_prefix("http://")
            .is_some_and(|authority| self.is_allowed_authority(authority))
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
pub fn check_request(
    origin: &LocalOrigin,
    csrf_token: &str,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
) -> Result<(), Rejection> {
    let host = single_header(headers, header::HOST).ok_or(Rejection::Host)?;
    if !origin.is_allowed_authority(host) {
        return Err(Rejection::Host);
    }
    if let Some(value) = headers.get(header::ORIGIN) {
        let allowed = value
            .to_str()
            .is_ok_and(|value| origin.is_allowed_origin(value));
        if !allowed || headers.get_all(header::ORIGIN).iter().count() != 1 {
            return Err(Rejection::Origin);
        }
    }
    if path.starts_with("/api/") {
        if let Some(site) = headers.get("sec-fetch-site") {
            if !matches!(site.to_str(), Ok("same-origin" | "none")) {
                return Err(Rejection::CrossSite);
            }
        }
    }
    let safe = matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS);
    if !safe {
        let presented = single_header(headers, CSRF_HEADER).ok_or(Rejection::Csrf)?;
        if !constant_time_eq(presented.as_bytes(), csrf_token.as_bytes()) {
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

/// Compares secrets without an early exit on the first differing byte.
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let difference = left
        .iter()
        .zip(right)
        .fold(0_u8, |acc, (a, b)| acc | (a ^ b));
    std::hint::black_box(difference) == 0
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
            "127.0.0.1",
            "localhost",
            "[::1]",
        ] {
            assert!(local.is_allowed_authority(allowed), "{allowed}");
        }
        for denied in [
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
            "https://evil.com",
            "null",
            "http://127.0.0.1:24532/",
        ] {
            assert!(!local.is_allowed_origin(denied), "{denied}");
        }
    }

    #[test]
    fn unsafe_methods_require_the_csrf_token_and_a_local_origin() {
        let local = local();
        let token = "a".repeat(64);
        let check = |method: Method, pairs: &[(&'static str, &str)]| {
            check_request(&local, &token, &method, "/api/mappings", &headers(pairs))
        };
        let host = ("host", "127.0.0.1:24532");
        assert_eq!(check(Method::GET, &[host]), Ok(()));
        assert_eq!(check(Method::POST, &[host]), Err(Rejection::Csrf));
        assert_eq!(
            check(Method::POST, &[host, ("x-ct-csrf", &"b".repeat(64))]),
            Err(Rejection::Csrf)
        );
        assert_eq!(check(Method::POST, &[host, ("x-ct-csrf", &token)]), Ok(()));
        assert_eq!(
            check(
                Method::DELETE,
                &[host, ("x-ct-csrf", &token), ("x-ct-csrf", &token)]
            ),
            Err(Rejection::Csrf)
        );
        assert_eq!(
            check(
                Method::POST,
                &[host, ("x-ct-csrf", &token), ("origin", "https://evil.com")]
            ),
            Err(Rejection::Origin)
        );
        assert_eq!(
            check(
                Method::POST,
                &[
                    host,
                    ("x-ct-csrf", &token),
                    ("origin", "http://localhost:24532")
                ]
            ),
            Ok(())
        );
        assert_eq!(
            check(Method::GET, &[host, ("sec-fetch-site", "cross-site")]),
            Err(Rejection::CrossSite)
        );
        assert_eq!(
            check(Method::GET, &[("host", "evil.com")]),
            Err(Rejection::Host)
        );
        assert_eq!(check(Method::GET, &[]), Err(Rejection::Host));
    }

    #[test]
    fn constant_time_eq_matches_only_identical_inputs() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
        assert!(constant_time_eq(b"", b""));
    }
}
