//! Mutual authentication for the loopback admin API without ever sending the
//! tunnel token over the socket.
//!
//! A local process can bind the admin port while the server is down. If the
//! CLI sent `Authorization: Bearer <tunnel token>`, that process would capture
//! the shared credential. Instead the CLI signs every request with a key
//! derived from the token:
//!
//! ```text
//! Authorization: CT-HMAC ts=<unix seconds>,nonce=<32 hex>,mac=<64 hex>
//! mac = HMAC-SHA256(admin_key, "ct-admin-request-v1\n" METHOD "\n" PATH "\n"
//!                              ts "\n" nonce "\n" hex(SHA-256(body)))
//! ```
//!
//! The server checks the clock window, refuses reused nonces and compares the
//! MAC in constant time. It signs its response the same way
//! (`X-CT-Response-Auth`, bound to the request nonce, status and body), and
//! the CLI trusts nothing (no message, no command) from a response that does
//! not carry a valid signature. A squatting listener therefore learns nothing
//! reusable and cannot feed the CLI commands to print.

use std::{
    sync::{Mutex, PoisonError},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use hmac::{Hmac, Mac};
use rand::RngCore;
use secrecy::{ExposeSecret, SecretString};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::crypto::sha256;

type HmacSha256 = Hmac<Sha256>;

/// Authorization scheme used by the CLI.
pub const SCHEME: &str = "CT-HMAC";
/// Response header carrying the server's signature.
pub const RESPONSE_HEADER: &str = "x-ct-response-auth";
/// Accepted clock difference between the CLI and the server (same host).
pub const MAX_CLOCK_SKEW: Duration = Duration::from_secs(120);
const NONCE_BYTES: usize = 16;
const NONCE_LEN: usize = NONCE_BYTES * 2;
const MAX_REMEMBERED_NONCES: usize = 4096;
const KEY_CONTEXT: &[u8] = b"careless-tunnel admin api v1";
const REQUEST_CONTEXT: &str = "ct-admin-request-v1";
const RESPONSE_CONTEXT: &str = "ct-admin-response-v1";

/// The signing key for admin requests and responses, derived from the token.
#[derive(Clone)]
pub struct AdminKey([u8; 32]);

impl std::fmt::Debug for AdminKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AdminKey(..)")
    }
}

impl AdminKey {
    pub fn derive(token: &SecretString) -> Self {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(token.expose_secret().as_bytes())
            .expect("HMAC accepts keys of any length");
        mac.update(KEY_CONTEXT);
        Self(mac.finalize().into_bytes().into())
    }

    fn mac(&self, message: &str) -> [u8; 32] {
        let mut mac =
            <HmacSha256 as Mac>::new_from_slice(&self.0).expect("HMAC accepts 32-byte keys");
        mac.update(message.as_bytes());
        mac.finalize().into_bytes().into()
    }

    fn request_mac(&self, method: &str, path: &str, ts: u64, nonce: &str, body: &[u8]) -> [u8; 32] {
        self.mac(&format!(
            "{REQUEST_CONTEXT}\n{method}\n{path}\n{ts}\n{nonce}\n{}",
            hex::encode(sha256(body))
        ))
    }

    fn response_mac(&self, nonce: &str, status: u16, body: &[u8]) -> [u8; 32] {
        self.mac(&format!(
            "{RESPONSE_CONTEXT}\n{nonce}\n{status}\n{}",
            hex::encode(sha256(body))
        ))
    }

    /// Builds the `Authorization` header value for one request and returns it
    /// with the nonce the response must be bound to.
    pub fn sign_request(&self, method: &str, path: &str, body: &[u8]) -> (String, String) {
        let mut raw = [0_u8; NONCE_BYTES];
        rand::rng().fill_bytes(&mut raw);
        let nonce = hex::encode(raw);
        let ts = unix_now();
        let mac = self.request_mac(method, path, ts, &nonce, body);
        (
            format!("{SCHEME} ts={ts},nonce={nonce},mac={}", hex::encode(mac)),
            nonce,
        )
    }

    /// The `X-CT-Response-Auth` value the server attaches to its response.
    pub fn sign_response(&self, nonce: &str, status: u16, body: &[u8]) -> String {
        hex::encode(self.response_mac(nonce, status, body))
    }

    /// Checks a response signature in constant time.
    pub fn verify_response(&self, nonce: &str, status: u16, body: &[u8], presented: &str) -> bool {
        let Some(presented) = decode_mac(presented) else {
            return false;
        };
        bool::from(self.response_mac(nonce, status, body)[..].ct_eq(&presented[..]))
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

fn decode_mac(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0_u8; 32];
    hex::decode_to_slice(value, &mut out).ok()?;
    Some(out)
}

/// A parsed `CT-HMAC` credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRequest {
    pub ts: u64,
    pub nonce: String,
    mac: [u8; 32],
}

impl SignedRequest {
    /// Parses the parameters after the `CT-HMAC` scheme: exactly `ts`, `nonce`
    /// and `mac`, each once.
    pub fn parse(params: &str) -> Option<Self> {
        let (mut ts, mut nonce, mut mac) = (None, None, None);
        for part in params.split(',') {
            let (name, value) = part.trim().split_once('=')?;
            let slot = match name {
                "ts" => &mut ts,
                "nonce" => &mut nonce,
                "mac" => &mut mac,
                _ => return None,
            };
            if slot.replace(value).is_some() {
                return None;
            }
        }
        let ts = ts.filter(|ts| {
            !ts.is_empty() && ts.len() <= 20 && ts.bytes().all(|b| b.is_ascii_digit())
        })?;
        let nonce = nonce.filter(|nonce| {
            nonce.len() == NONCE_LEN
                && nonce
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })?;
        Some(Self {
            ts: ts.parse().ok()?,
            nonce: nonce.to_owned(),
            mac: decode_mac(mac?)?,
        })
    }

    fn verify_mac(&self, key: &AdminKey, method: &str, path: &str, body: &[u8]) -> bool {
        let expected = key.request_mac(method, path, self.ts, &self.nonce, body);
        bool::from(expected[..].ct_eq(&self.mac[..]))
    }
}

/// Why a signed request was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    BadSignature,
    Stale,
    Replayed,
    Busy,
}

/// Server-side verifier with a bounded replay cache.
pub struct Verifier {
    key: AdminKey,
    seen: Mutex<Vec<(String, Instant)>>,
}

impl Verifier {
    pub fn new(key: AdminKey) -> Self {
        Self {
            key,
            seen: Mutex::new(Vec::new()),
        }
    }

    pub fn key(&self) -> &AdminKey {
        &self.key
    }

    pub fn verify(
        &self,
        request: &SignedRequest,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<(), Refusal> {
        self.verify_at(request, method, path, body, unix_now(), Instant::now())
    }

    pub fn verify_at(
        &self,
        request: &SignedRequest,
        method: &str,
        path: &str,
        body: &[u8],
        now_unix: u64,
        now: Instant,
    ) -> Result<(), Refusal> {
        if !request.verify_mac(&self.key, method, path, body) {
            return Err(Refusal::BadSignature);
        }
        if now_unix.abs_diff(request.ts) > MAX_CLOCK_SKEW.as_secs() {
            return Err(Refusal::Stale);
        }
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        seen.retain(|(_, expires)| now < *expires);
        if seen.iter().any(|(nonce, _)| *nonce == request.nonce) {
            return Err(Refusal::Replayed);
        }
        if seen.len() >= MAX_REMEMBERED_NONCES {
            return Err(Refusal::Busy);
        }
        // A nonce stays remembered for as long as its timestamp is accepted.
        seen.push((request.nonce.clone(), now + MAX_CLOCK_SKEW * 2));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(token: &str) -> AdminKey {
        AdminKey::derive(&SecretString::from(token.to_owned()))
    }

    fn parse_header(header: &str) -> SignedRequest {
        let params = header.strip_prefix("CT-HMAC ").unwrap();
        SignedRequest::parse(params).unwrap()
    }

    #[test]
    fn signed_requests_verify_once_and_bind_method_path_and_body() {
        let verifier = Verifier::new(key("0123456789abcdef0123456789abcdef"));
        let (header, nonce) = verifier.key().sign_request("POST", "/admin/invites", b"{}");
        assert!(!header.contains("0123456789abcdef"));
        let request = parse_header(&header);
        assert_eq!(request.nonce, nonce);
        assert_eq!(
            verifier.verify(&request, "GET", "/admin/invites", b"{}"),
            Err(Refusal::BadSignature)
        );
        assert_eq!(
            verifier.verify(&request, "POST", "/admin/invites/x", b"{}"),
            Err(Refusal::BadSignature)
        );
        assert_eq!(
            verifier.verify(&request, "POST", "/admin/invites", b"{ }"),
            Err(Refusal::BadSignature)
        );
        assert_eq!(
            verifier.verify(&request, "POST", "/admin/invites", b"{}"),
            Ok(())
        );
        assert_eq!(
            verifier.verify(&request, "POST", "/admin/invites", b"{}"),
            Err(Refusal::Replayed)
        );
    }

    #[test]
    fn other_tokens_and_stale_clocks_are_refused() {
        let verifier = Verifier::new(key("0123456789abcdef0123456789abcdef"));
        let (header, _) = key("ffffffffffffffffffffffffffffffff").sign_request("GET", "/x", b"");
        assert_eq!(
            verifier.verify(&parse_header(&header), "GET", "/x", b""),
            Err(Refusal::BadSignature)
        );
        let (header, _) = verifier.key().sign_request("GET", "/x", b"");
        let request = parse_header(&header);
        let later = request.ts + MAX_CLOCK_SKEW.as_secs() + 1;
        assert_eq!(
            verifier.verify_at(&request, "GET", "/x", b"", later, Instant::now()),
            Err(Refusal::Stale)
        );
    }

    #[test]
    fn responses_are_bound_to_nonce_status_and_body() {
        let key = key("0123456789abcdef0123456789abcdef");
        let signature = key.sign_response("aa", 201, b"body");
        assert!(key.verify_response("aa", 201, b"body", &signature));
        assert!(!key.verify_response("ab", 201, b"body", &signature));
        assert!(!key.verify_response("aa", 200, b"body", &signature));
        assert!(!key.verify_response("aa", 201, b"bodz", &signature));
        assert!(!key.verify_response("aa", 201, b"body", "not hex"));
    }

    #[test]
    fn malformed_credentials_are_rejected() {
        let nonce = "0".repeat(32);
        let mac = "0".repeat(64);
        assert!(SignedRequest::parse(&format!("ts=1,nonce={nonce},mac={mac}")).is_some());
        for bad in [
            String::new(),
            format!("ts=1,nonce={nonce}"),
            format!("ts=1,ts=2,nonce={nonce},mac={mac}"),
            format!("ts=x,nonce={nonce},mac={mac}"),
            format!("ts=1,nonce=ABC,mac={mac}"),
            format!("ts=1,nonce={nonce},mac=zz"),
            format!("ts=1,nonce={nonce},mac={mac},extra=1"),
        ] {
            assert!(SignedRequest::parse(&bad).is_none(), "{bad}");
        }
    }
}
