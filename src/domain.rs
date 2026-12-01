use std::{collections::HashSet, fmt, net::IpAddr};

use crate::error::{Error, Result};

pub const MAX_DOMAIN_LEN: usize = 253;
pub const MAX_DOMAINS: usize = 64;
pub const MAX_PEEK_BYTES: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum DomainRouteKind {
    Http = 1,
    Tls = 2,
}

impl DomainRouteKind {
    pub fn from_byte(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::Http),
            2 => Ok(Self::Tls),
            _ => Err(Error::Protocol(format!(
                "unknown domain route kind {value}"
            ))),
        }
    }
}

impl fmt::Display for DomainRouteKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http => f.write_str("http"),
            Self::Tls => f.write_str("tls"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DomainSpec {
    pub kind: DomainRouteKind,
    pub host: String,
    pub local_port: u16,
}

impl DomainSpec {
    pub fn key(&self) -> (DomainRouteKind, String) {
        (self.kind, self.host.clone())
    }
}

impl fmt::Display for DomainSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.kind, self.host, self.local_port)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeekResult {
    Found(String),
    NeedMore,
    Invalid,
}

/// Validates and normalizes an RFC 1123 hostname.
///
/// Lowercases ASCII letters, strips at most one trailing `.`, requires length
/// `1..=253`, at least one `.` (no single-label names), labels `1..=63` of
/// `[a-z0-9-]` with no leading or trailing `-`, and rejects IP literals,
/// wildcards, whitespace, and control characters.
pub fn normalize_host(raw: &str) -> Result<String> {
    if raw.is_empty() {
        return Err(Error::Cli("domain hostname cannot be empty".into()));
    }

    let trimmed = raw.strip_suffix('.').unwrap_or(raw);
    if trimmed.is_empty() || trimmed.len() > MAX_DOMAIN_LEN {
        return Err(Error::Cli(format!(
            "domain hostname `{raw}` must be 1..={MAX_DOMAIN_LEN} bytes"
        )));
    }

    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return Err(Error::Cli(format!(
            "domain hostname `{raw}` contains invalid characters"
        )));
    }

    let normalized = trimmed.to_ascii_lowercase();
    if normalized.parse::<IpAddr>().is_ok() {
        return Err(Error::Cli(format!(
            "domain hostname `{raw}` cannot be an IP address"
        )));
    }

    let mut label_count = 0usize;
    let mut last_label = "";
    for label in normalized.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(Error::Cli(format!(
                "domain hostname `{raw}` has an invalid label length"
            )));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(Error::Cli(format!(
                "domain hostname `{raw}` label cannot start or end with `-`"
            )));
        }
        label_count += 1;
        last_label = label;
    }

    if label_count < 2 {
        return Err(Error::Cli(format!(
            "domain hostname `{raw}` must contain at least one dot"
        )));
    }

    // RFC 3696 / IANA: top-level domain labels cannot be all-numeric, which
    // also rejects malformed dotted-numeric IPv4 literals such as `1.2.3.999`.
    if last_label.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::Cli(format!(
            "domain hostname `{raw}` cannot use an all-numeric top-level label"
        )));
    }

    Ok(normalized)
}

const TLS_RECORD_HEADER_LEN: usize = 5;
const TLS_HANDSHAKE_HEADER_LEN: usize = 4;
const TLS_MAX_PLAINTEXT_LEN: usize = 16_384;
const TLS_CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const TLS_EXTENSION_SERVER_NAME: u16 = 0x0000;
const SNI_NAME_TYPE_HOST_NAME: u8 = 0x00;

/// Extracts and validates the TLS SNI `host_name` from the first ClientHello
/// of a connection.
///
/// The ClientHello may be fragmented across several TLS records (RFC 8446
/// section 5.1) and across arbitrary TCP segments; it is reassembled within
/// the [`MAX_PEEK_BYTES`] budget. `Found` is only returned once the complete
/// ClientHello has been validated, including the entire extensions block:
/// duplicate extensions of any type, a truncated tail, or more or fewer than
/// one SNI `host_name` are rejected. Bytes after the record that completes the
/// ClientHello are not inspected and are forwarded verbatim by the caller.
pub fn extract_tls_sni(buf: &[u8]) -> PeekResult {
    match reassemble_client_hello(buf) {
        Reassembly::Invalid => PeekResult::Invalid,
        Reassembly::Incomplete if buf.len() >= MAX_PEEK_BYTES => PeekResult::Invalid,
        Reassembly::Incomplete => PeekResult::NeedMore,
        Reassembly::Complete(body) => {
            parse_client_hello(&body).map_or(PeekResult::Invalid, PeekResult::Found)
        }
    }
}

enum Reassembly {
    Invalid,
    Incomplete,
    /// The ClientHello body, without the four byte handshake header.
    Complete(Vec<u8>),
}

/// Concatenates handshake record fragments until the first handshake message,
/// which must be a ClientHello, is complete.
fn reassemble_client_hello(buf: &[u8]) -> Reassembly {
    let mut handshake = Vec::new();
    let mut message_len = None;
    let mut pos = 0;
    loop {
        let header = &buf[pos..buf.len().min(pos + TLS_RECORD_HEADER_LEN)];
        if !record_header_prefix_ok(header) {
            return Reassembly::Invalid;
        }
        if header.len() < TLS_RECORD_HEADER_LEN {
            return Reassembly::Incomplete;
        }
        let record_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        // Zero-length handshake fragments are forbidden by RFC 8446 section 5.1.
        if record_len == 0 || record_len > TLS_MAX_PLAINTEXT_LEN {
            return Reassembly::Invalid;
        }
        let start = pos + TLS_RECORD_HEADER_LEN;
        let end = start + record_len;
        let before = handshake.len();
        handshake.extend_from_slice(&buf[start..buf.len().min(end)]);

        if handshake
            .first()
            .is_some_and(|&kind| kind != TLS_HANDSHAKE_CLIENT_HELLO)
        {
            return Reassembly::Invalid;
        }
        if message_len.is_none() && handshake.len() >= TLS_HANDSHAKE_HEADER_LEN {
            let body_len = (usize::from(handshake[1]) << 16)
                | (usize::from(handshake[2]) << 8)
                | usize::from(handshake[3]);
            let total = TLS_HANDSHAKE_HEADER_LEN + body_len;
            // Even the most compact single-record encoding must fit the budget.
            if body_len == 0 || TLS_RECORD_HEADER_LEN + total > MAX_PEEK_BYTES {
                return Reassembly::Invalid;
            }
            message_len = Some(total);
        }
        if let Some(total) = message_len {
            // The record that completes the ClientHello must end with it: no
            // other handshake message may follow it before the ServerHello.
            if before + record_len > total {
                return Reassembly::Invalid;
            }
            if before + record_len == total {
                if end > buf.len() {
                    return Reassembly::Incomplete;
                }
                return Reassembly::Complete(handshake.split_off(TLS_HANDSHAKE_HEADER_LEN));
            }
        }
        if end > buf.len() {
            return Reassembly::Incomplete;
        }
        pos = end;
    }
}

fn record_header_prefix_ok(header: &[u8]) -> bool {
    header
        .first()
        .is_none_or(|&kind| kind == TLS_CONTENT_TYPE_HANDSHAKE)
        && header.get(1).is_none_or(|&major| major == 0x03)
        && header.get(2).is_none_or(|&minor| minor <= 0x04)
}

/// Bounds-checked big-endian reader for TLS structures.
struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        if len > self.bytes.len() {
            return None;
        }
        let (head, tail) = self.bytes.split_at(len);
        self.bytes = tail;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|bytes| bytes[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2)
            .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn vec8(&mut self) -> Option<&'a [u8]> {
        let len = usize::from(self.u8()?);
        self.take(len)
    }

    fn vec16(&mut self) -> Option<&'a [u8]> {
        let len = usize::from(self.u16()?);
        self.take(len)
    }
}

fn parse_client_hello(body: &[u8]) -> Option<String> {
    let mut hello = Reader::new(body);
    let legacy_version = hello.take(2)?;
    if legacy_version[0] != 0x03 || legacy_version[1] > 0x04 {
        return None;
    }
    hello.take(32)?; // random
    if hello.vec8()?.len() > 32 {
        return None; // legacy_session_id
    }
    let cipher_suites = hello.vec16()?;
    if cipher_suites.len() < 2 || cipher_suites.len() % 2 != 0 {
        return None;
    }
    if hello.vec8()?.is_empty() {
        return None; // legacy_compression_methods
    }
    let extensions = hello.vec16()?;
    if !hello.is_empty() {
        return None;
    }
    parse_extensions(extensions)
}

/// Walks the whole extensions block. RFC 8446 section 4.2 forbids more than
/// one extension of the same type, so any duplicate (including a second SNI
/// extension) invalidates the hello, as does a truncated trailing extension.
fn parse_extensions(block: &[u8]) -> Option<String> {
    let mut extensions = Reader::new(block);
    let mut seen = HashSet::new();
    let mut host = None;
    while !extensions.is_empty() {
        let extension_type = extensions.u16()?;
        let data = extensions.vec16()?;
        if !seen.insert(extension_type) {
            return None;
        }
        if extension_type == TLS_EXTENSION_SERVER_NAME {
            host = Some(parse_server_name(data)?);
        }
    }
    host
}

/// Parses an RFC 6066 `server_name` extension and requires exactly one valid
/// `host_name` entry.
fn parse_server_name(data: &[u8]) -> Option<String> {
    let mut extension = Reader::new(data);
    let list = extension.vec16()?;
    if list.is_empty() || !extension.is_empty() {
        return None;
    }
    let mut names = Reader::new(list);
    let mut host = None;
    while !names.is_empty() {
        let name_type = names.u8()?;
        let name = names.vec16()?;
        if name.is_empty() {
            return None;
        }
        if name_type == SNI_NAME_TYPE_HOST_NAME {
            if host.is_some() {
                return None;
            }
            host = Some(normalize_host(std::str::from_utf8(name).ok()?).ok()?);
        }
    }
    host
}

/// Extracts the routing hostname from an HTTP/1.x request head.
///
/// The request is validated incrementally with the same rules at every split
/// point: `NeedMore` is only returned while the bytes seen so far can still
/// begin a valid request head, and `Found` only once the complete head
/// (terminated by an empty line) has passed every check:
///
/// - the request line is `method SP request-target SP HTTP/1.x`, where the
///   method is any RFC 9110 token except `CONNECT`, and the target is in
///   origin-form, absolute-form (`http`/`https`, no userinfo), or asterisk-form
///   (`OPTIONS` only); authority-form is rejected;
/// - an absolute-form authority must equal the `Host` header after
///   normalization, including the effective port;
/// - exactly one valid `Host` header is present;
/// - field names are tokens with no whitespace before the colon, field values
///   contain no control bytes other than HTAB, and obs-fold, bare CR and bare
///   LF are rejected;
/// - `Content-Length` values are plain decimal and never conflict, and
///   `Transfer-Encoding` is never combined with `Content-Length`, never sent
///   with HTTP/1.0, and always ends with `chunked`.
///
/// Routing is per connection: only the first request head is inspected.
pub fn extract_http_host(buf: &[u8]) -> PeekResult {
    let mut head = RequestHead::default();
    let mut rest = buf;
    let mut request_line = true;
    loop {
        let Some(line_end) = find_subslice(rest, b"\r\n") else {
            // A trailing CR may be the first half of a CRLF split across reads.
            let partial = rest.strip_suffix(b"\r").unwrap_or(rest);
            let plausible = if request_line {
                request_line_prefix_ok(partial)
            } else {
                field_line_prefix_ok(partial)
            };
            return if plausible && buf.len() < MAX_PEEK_BYTES {
                PeekResult::NeedMore
            } else {
                PeekResult::Invalid
            };
        };
        let line = &rest[..line_end];
        rest = &rest[line_end + 2..];
        let valid = if request_line {
            request_line = false;
            head.request_line(line)
        } else if line.is_empty() {
            return head.finish().map_or(PeekResult::Invalid, PeekResult::Found);
        } else {
            head.field_line(line)
        };
        if !valid {
            return PeekResult::Invalid;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Authority {
    host: String,
    port: Option<u16>,
}

#[derive(Debug)]
enum RequestTarget {
    Origin,
    Asterisk,
    Absolute {
        authority: Authority,
        default_port: u16,
    },
}

#[derive(Default)]
struct RequestHead {
    target: Option<RequestTarget>,
    http10: bool,
    host: Option<Authority>,
    content_length: Option<Vec<u8>>,
    transfer_encoding: Option<bool>,
}

impl RequestHead {
    fn request_line(&mut self, line: &[u8]) -> bool {
        if !request_line_prefix_ok(line) {
            return false;
        }
        let mut parts = line.splitn(3, |&byte| byte == b' ');
        let (Some(method), Some(target), Some(version)) =
            (parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        if version.len() != HTTP_VERSION_LEN {
            return false;
        }
        self.http10 = version[HTTP_VERSION_LEN - 1] == b'0';
        self.target = parse_request_target(method, target);
        self.target.is_some()
    }

    fn field_line(&mut self, line: &[u8]) -> bool {
        if !field_line_prefix_ok(line) {
            return false;
        }
        let Some(colon) = line.iter().position(|&byte| byte == b':') else {
            return false;
        };
        let name = &line[..colon];
        let value = trim_ows(&line[colon + 1..]);
        if name.eq_ignore_ascii_case(b"host") {
            if self.host.is_some() {
                return false;
            }
            self.host = parse_authority(value);
            return self.host.is_some();
        }
        if name.eq_ignore_ascii_case(b"content-length") {
            if !is_content_length(value) {
                return false;
            }
            if self
                .content_length
                .as_deref()
                .is_some_and(|previous| previous != value)
            {
                return false;
            }
            self.content_length = Some(value.to_vec());
            return true;
        }
        if name.eq_ignore_ascii_case(b"transfer-encoding") {
            let Some(last) = value
                .split(|&byte| byte == b',')
                .map(trim_ows)
                .rfind(|coding| !coding.is_empty())
            else {
                return false;
            };
            self.transfer_encoding = Some(last.eq_ignore_ascii_case(b"chunked"));
        }
        true
    }

    fn finish(self) -> Option<String> {
        let host = self.host?;
        if let Some(chunked_last) = self.transfer_encoding {
            if !chunked_last || self.content_length.is_some() || self.http10 {
                return None;
            }
        }
        if let Some(RequestTarget::Absolute {
            authority,
            default_port,
        }) = &self.target
        {
            let target_port = authority.port.unwrap_or(*default_port);
            let host_port = host.port.unwrap_or(*default_port);
            if authority.host != host.host || target_port != host_port {
                return None;
            }
        }
        Some(host.host)
    }
}

const HTTP_VERSION_PREFIX: &[u8] = b"HTTP/1.";
const HTTP_VERSION_LEN: usize = HTTP_VERSION_PREFIX.len() + 1;

/// Returns whether `prefix` (which contains no CRLF) can begin a valid request
/// line. Each component is checked as soon as it is complete, so the decision
/// for any byte never depends on where the stream was split.
fn request_line_prefix_ok(prefix: &[u8]) -> bool {
    let mut parts = prefix.splitn(3, |&byte| byte == b' ');
    let method = parts.next().unwrap_or_default();
    if !method.iter().all(|&byte| is_tchar(byte)) {
        return false;
    }
    let Some(target) = parts.next() else {
        return true;
    };
    if method.is_empty() || method.eq_ignore_ascii_case(b"CONNECT") {
        return false;
    }
    if !target.iter().all(|&byte| is_vchar(byte)) {
        return false;
    }
    let Some(version) = parts.next() else {
        return true;
    };
    if parse_request_target(method, target).is_none() || version.len() > HTTP_VERSION_LEN {
        return false;
    }
    HTTP_VERSION_PREFIX
        .iter()
        .zip(version)
        .all(|(expected, actual)| expected == actual)
        && version
            .get(HTTP_VERSION_LEN - 1)
            .is_none_or(u8::is_ascii_digit)
}

/// Returns whether `prefix` (which contains no CRLF) can begin a valid field
/// line.
fn field_line_prefix_ok(prefix: &[u8]) -> bool {
    if matches!(prefix.first(), Some(b' ' | b'\t')) {
        return false; // obs-fold
    }
    match prefix.iter().position(|&byte| byte == b':') {
        Some(colon) => {
            colon > 0
                && prefix[..colon].iter().all(|&byte| is_tchar(byte))
                && prefix[colon + 1..]
                    .iter()
                    .all(|&byte| is_field_value_byte(byte))
        }
        None => prefix.iter().all(|&byte| is_tchar(byte)),
    }
}

fn parse_request_target(method: &[u8], target: &[u8]) -> Option<RequestTarget> {
    if target.is_empty() || target.contains(&b'#') || !target.iter().all(|&byte| is_vchar(byte)) {
        return None;
    }
    if target == b"*" {
        return (method == b"OPTIONS").then_some(RequestTarget::Asterisk);
    }
    if target[0] == b'/' {
        return Some(RequestTarget::Origin);
    }
    // absolute-form; anything else (including authority-form) is rejected.
    let colon = target.iter().position(|&byte| byte == b':')?;
    let scheme = &target[..colon];
    let default_port = if scheme.eq_ignore_ascii_case(b"http") {
        80
    } else if scheme.eq_ignore_ascii_case(b"https") {
        443
    } else {
        return None;
    };
    let rest = target[colon + 1..].strip_prefix(b"//")?;
    let authority_end = rest
        .iter()
        .position(|&byte| byte == b'/' || byte == b'?')
        .unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.contains(&b'@') {
        return None; // userinfo is deprecated and ambiguous
    }
    Some(RequestTarget::Absolute {
        authority: parse_authority(authority)?,
        default_port,
    })
}

/// Parses `host[:port]`, normalizing the host and rejecting IP literals.
fn parse_authority(raw: &[u8]) -> Option<Authority> {
    let text = std::str::from_utf8(raw).ok()?;
    let (host, port) = match text.rsplit_once(':') {
        Some((host, port)) => (host, Some(parse_port(port)?)),
        None => (text, None),
    };
    if host.contains(':') {
        return None;
    }
    Some(Authority {
        host: normalize_host(host).ok()?,
        port,
    })
}

fn parse_port(digits: &str) -> Option<u16> {
    if digits.is_empty() || digits.len() > 5 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u16>().ok().filter(|&port| port != 0)
}

fn is_content_length(value: &[u8]) -> bool {
    !value.is_empty()
        && value.iter().all(u8::is_ascii_digit)
        && std::str::from_utf8(value)
            .ok()
            .and_then(|digits| digits.parse::<u64>().ok())
            .is_some()
}

fn trim_ows(mut value: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = value {
        value = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = value {
        value = rest;
    }
    value
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// RFC 9110 `tchar`.
fn is_tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn is_vchar(byte: u8) -> bool {
    (0x21..=0x7e).contains(&byte)
}

/// RFC 9110 `field-vchar` plus SP and HTAB: every control byte other than
/// HTAB (including NUL, CR, LF and DEL) is rejected; obs-text is allowed.
fn is_field_value_byte(byte: u8) -> bool {
    byte == b'\t' || (0x20..=0x7e).contains(&byte) || byte >= 0x80
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extension(extension_type: u16, data: &[u8]) -> Vec<u8> {
        let mut out = extension_type.to_be_bytes().to_vec();
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
        out
    }

    fn sni_extension(host: &str) -> Vec<u8> {
        let host = host.as_bytes();
        let mut list = vec![SNI_NAME_TYPE_HOST_NAME];
        list.extend_from_slice(&(host.len() as u16).to_be_bytes());
        list.extend_from_slice(host);
        let mut data = (list.len() as u16).to_be_bytes().to_vec();
        data.extend_from_slice(&list);
        extension(TLS_EXTENSION_SERVER_NAME, &data)
    }

    fn supported_versions_extension() -> Vec<u8> {
        extension(0x002b, &[2, 0x03, 0x04])
    }

    /// Builds a ClientHello handshake message (header included) around an
    /// arbitrary extensions block.
    fn client_hello_message(extensions: &[u8]) -> Vec<u8> {
        let mut body = vec![0x03, 0x03]; // legacy_version
        body.extend_from_slice(&[0xaa; 32]); // random
        body.push(0); // legacy_session_id
        body.extend_from_slice(&4_u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01, 0x13, 0x02]);
        body.extend_from_slice(&[1, 0]); // null compression
        body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        body.extend_from_slice(extensions);

        let mut message = vec![TLS_HANDSHAKE_CLIENT_HELLO];
        message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        message.extend_from_slice(&body);
        message
    }

    /// Wraps handshake bytes into TLS records of at most `fragment` bytes.
    fn records(message: &[u8], fragment: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for chunk in message.chunks(fragment) {
            out.extend_from_slice(&[TLS_CONTENT_TYPE_HANDSHAKE, 0x03, 0x01]);
            out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            out.extend_from_slice(chunk);
        }
        out
    }

    fn build_client_hello(sni: Option<&str>) -> Vec<u8> {
        let mut extensions = sni.map(sni_extension).unwrap_or_default();
        extensions.extend_from_slice(&supported_versions_extension());
        let message = client_hello_message(&extensions);
        records(&message, message.len())
    }

    #[test]
    fn normalizes_valid_hostnames() {
        assert_eq!(
            normalize_host("DnD.Example.COM").unwrap(),
            "dnd.example.com"
        );
        assert_eq!(
            normalize_host("app-1.sub.example.com.").unwrap(),
            "app-1.sub.example.com"
        );
        assert_eq!(
            normalize_host("123.example.co.uk").unwrap(),
            "123.example.co.uk"
        );
    }

    #[test]
    fn rejects_invalid_hostnames() {
        let invalid = [
            "",
            ".",
            "localhost",
            "*.example.com",
            "-bad.example.com",
            "bad-.example.com",
            "a..example.com",
            "example.com..",
            "127.0.0.1",
            "192.168.1.1",
            "1.2.3.999",
            "::1",
            "bad host.example.com",
            "bad\n.example.com",
            "bad_underscore.example.com",
            "example.com:443",
        ];
        for candidate in invalid {
            assert!(
                normalize_host(candidate).is_err(),
                "expected `{candidate}` to be rejected"
            );
        }
        let too_long_label = format!("{}.example.com", "a".repeat(64));
        assert!(normalize_host(&too_long_label).is_err());

        let too_long_host = format!(
            "{}.{}.{}.{}.com",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(63)
        );
        assert!(too_long_host.len() > MAX_DOMAIN_LEN);
        assert!(normalize_host(&too_long_host).is_err());
    }

    #[test]
    fn extracts_tls_sni_across_tcp_segmentation() {
        let hello = build_client_hello(Some("DnD.Example.COM."));
        assert_eq!(
            extract_tls_sni(&hello),
            PeekResult::Found("dnd.example.com".into())
        );
        // Every strict prefix (any TCP segmentation point) needs more bytes.
        for len in 0..hello.len() {
            assert_eq!(
                extract_tls_sni(&hello[..len]),
                PeekResult::NeedMore,
                "prefix length {len}"
            );
        }
    }

    #[test]
    fn reassembles_client_hello_fragmented_across_tls_records() {
        let mut extensions = supported_versions_extension();
        extensions.extend_from_slice(&sni_extension("multi.example.com"));
        let message = client_hello_message(&extensions);
        // Fragment sizes 1 and 3 split the four byte handshake header itself.
        for fragment in [1, 3, 7, 50, message.len() - 1] {
            let wire = records(&message, fragment);
            assert_eq!(
                extract_tls_sni(&wire),
                PeekResult::Found("multi.example.com".into()),
                "fragment size {fragment}"
            );
            for len in 0..wire.len() {
                assert_eq!(
                    extract_tls_sni(&wire[..len]),
                    PeekResult::NeedMore,
                    "fragment size {fragment}, prefix length {len}"
                );
            }
            // Bytes after the record that completes the hello are not parsed.
            let mut trailing = wire.clone();
            trailing.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
            trailing.extend_from_slice(b"\x17\x03\x03 opaque early data");
            assert_eq!(
                extract_tls_sni(&trailing),
                PeekResult::Found("multi.example.com".into())
            );
        }
    }

    #[test]
    fn rejects_interleaved_or_overlong_handshake_records() {
        let message = client_hello_message(&sni_extension("a.example.com"));
        let wire = records(&message, 20);

        // A change_cipher_spec record between two ClientHello fragments.
        let mut interleaved = wire[..25].to_vec();
        interleaved.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        interleaved.extend_from_slice(&wire[25..]);
        assert_eq!(extract_tls_sni(&interleaved), PeekResult::Invalid);

        // The completing record carries bytes beyond the ClientHello.
        let mut overlong = message.clone();
        overlong.extend_from_slice(&[0x0b, 0, 0, 0]);
        assert_eq!(
            extract_tls_sni(&records(&overlong, overlong.len())),
            PeekResult::Invalid
        );

        // Zero-length handshake record.
        assert_eq!(
            extract_tls_sni(&[0x16, 0x03, 0x01, 0x00, 0x00]),
            PeekResult::Invalid
        );

        // A ClientHello that can never fit in the peek budget.
        let huge = [0x16, 0x03, 0x01, 0x40, 0x00, 0x01, 0x00, 0x30, 0x00];
        assert_eq!(extract_tls_sni(&huge), PeekResult::Invalid);
    }

    #[test]
    fn rejects_duplicate_sni_and_duplicate_extensions() {
        let mut duplicate_sni = sni_extension("a.example.com");
        duplicate_sni.extend_from_slice(&supported_versions_extension());
        duplicate_sni.extend_from_slice(&sni_extension("b.example.com"));
        let wire = records(&client_hello_message(&duplicate_sni), usize::from(u16::MAX));
        assert_eq!(extract_tls_sni(&wire), PeekResult::Invalid);

        let mut duplicate_other = sni_extension("a.example.com");
        duplicate_other.extend_from_slice(&supported_versions_extension());
        duplicate_other.extend_from_slice(&supported_versions_extension());
        let wire = records(
            &client_hello_message(&duplicate_other),
            usize::from(u16::MAX),
        );
        assert_eq!(extract_tls_sni(&wire), PeekResult::Invalid);
    }

    #[test]
    fn rejects_truncated_or_malformed_extension_tail() {
        // A valid SNI followed by a dangling partial extension header.
        let mut truncated_header = sni_extension("a.example.com");
        truncated_header.extend_from_slice(&[0x00, 0x2b, 0x00]);
        let wire = records(&client_hello_message(&truncated_header), 16_384);
        assert_eq!(extract_tls_sni(&wire), PeekResult::Invalid);

        // A trailing extension whose declared length overruns the block.
        let mut overrun = sni_extension("a.example.com");
        overrun.extend_from_slice(&[0x00, 0x2b, 0x00, 0x09, 0x02, 0x03, 0x04]);
        let wire = records(&client_hello_message(&overrun), 16_384);
        assert_eq!(extract_tls_sni(&wire), PeekResult::Invalid);

        // An SNI extension with trailing junk inside its own data.
        let mut sni = sni_extension("a.example.com");
        sni[3] += 1;
        sni.push(0);
        let wire = records(&client_hello_message(&sni), 16_384);
        assert_eq!(extract_tls_sni(&wire), PeekResult::Invalid);
    }

    #[test]
    fn rejects_tls_without_sni_or_malformed() {
        let no_sni = build_client_hello(None);
        assert_eq!(extract_tls_sni(&no_sni), PeekResult::Invalid);

        // Plain HTTP sent to TLS listener
        assert_eq!(
            extract_tls_sni(b"GET / HTTP/1.1\r\nHost: dnd.example.com\r\n\r\n"),
            PeekResult::Invalid
        );

        // Wrong handshake type (ServerHello = 0x02)
        let mut wrong_hs = build_client_hello(Some("dnd.example.com"));
        wrong_hs[5] = 0x02;
        assert_eq!(extract_tls_sni(&wrong_hs), PeekResult::Invalid);

        // Oversized record length (> 16384)
        let oversized = [0x16, 0x03, 0x01, 0x40, 0x01, 0x01, 0x00, 0x00, 0x10];
        assert_eq!(extract_tls_sni(&oversized), PeekResult::Invalid);

        // IP literal inside SNI
        let ip_sni = build_client_hello(Some("127.0.0.1"));
        assert_eq!(extract_tls_sni(&ip_sni), PeekResult::Invalid);
    }

    fn found(host: &str) -> PeekResult {
        PeekResult::Found(host.into())
    }

    #[test]
    fn extracts_http_host_and_strips_port() {
        let req = b"GET / HTTP/1.1\r\nhost: DnD.Example.COM:8080\r\nUser-Agent: test\r\n\r\n";
        assert_eq!(extract_http_host(req), found("dnd.example.com"));

        // Fragmented request
        assert_eq!(
            extract_http_host(b"GET / HTTP/1.1\r\nHost: dnd.example.com\r\n"),
            PeekResult::NeedMore
        );
    }

    #[test]
    fn every_prefix_of_a_valid_request_needs_more() {
        let requests: [&[u8]; 4] = [
            b"GET /index.html?q=1 HTTP/1.1\r\nHost: a.example.com\r\nAccept: */*\r\n\r\nbody",
            b"PROPFIND http://a.example.com:8080/dav HTTP/1.1\r\nHost: A.example.com:8080\r\n\r\n",
            b"OPTIONS * HTTP/1.0\r\nHost: a.example.com\r\nContent-Length: 0\r\n\r\n",
            b"POST /upload HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\nHost: a.example.com\r\n\r\n",
        ];
        for request in requests {
            let end = find_subslice(request, b"\r\n\r\n").unwrap() + 4;
            assert_eq!(extract_http_host(&request[..end]), found("a.example.com"));
            assert_eq!(extract_http_host(request), found("a.example.com"));
            for len in 0..end {
                assert_eq!(
                    extract_http_host(&request[..len]),
                    PeekResult::NeedMore,
                    "{:?} at prefix length {len}",
                    String::from_utf8_lossy(request)
                );
            }
        }
    }

    #[test]
    fn method_tokens_are_validated_consistently_at_every_split() {
        for method in ["M-SEARCH", "PURGE", "patch", "X_CUSTOM.1"] {
            let request = format!("{method} / HTTP/1.1\r\nHost: a.example.com\r\n\r\n");
            assert_eq!(
                extract_http_host(request.as_bytes()),
                found("a.example.com"),
                "{method}"
            );
        }
        // Once a prefix is invalid, every longer prefix stays invalid, and an
        // invalid method is never accepted regardless of the split point.
        let invalid: [&[u8]; 4] = [
            b"GE(T / HTTP/1.1\r\nHost: a.example.com\r\n\r\n",
            b"GE\x00T / HTTP/1.1\r\nHost: a.example.com\r\n\r\n",
            b" GET / HTTP/1.1\r\nHost: a.example.com\r\n\r\n",
            b"G\xc3\xa9T / HTTP/1.1\r\nHost: a.example.com\r\n\r\n",
        ];
        for request in invalid {
            let mut seen_invalid = false;
            for len in 1..=request.len() {
                let result = extract_http_host(&request[..len]);
                assert_ne!(result, found("a.example.com"));
                if seen_invalid {
                    assert_eq!(result, PeekResult::Invalid, "prefix length {len}");
                }
                seen_invalid |= result == PeekResult::Invalid;
            }
            assert!(seen_invalid);
        }
    }

    #[test]
    fn absolute_form_must_match_host_header() {
        let matching: [&[u8]; 3] = [
            b"GET http://a.example.com/path HTTP/1.1\r\nHost: a.example.com\r\n\r\n",
            b"GET http://A.EXAMPLE.COM:80?x HTTP/1.1\r\nHost: a.example.com\r\n\r\n",
            b"GET https://a.example.com/ HTTP/1.1\r\nHost: a.example.com:443\r\n\r\n",
        ];
        for request in matching {
            assert_eq!(extract_http_host(request), found("a.example.com"));
        }
        let mismatched: [&[u8]; 6] = [
            b"GET http://b.example.com/ HTTP/1.1\r\nHost: a.example.com\r\n\r\n",
            b"GET http://a.example.com:8080/ HTTP/1.1\r\nHost: a.example.com\r\n\r\n",
            b"GET http://a.example.com/ HTTP/1.1\r\nHost: a.example.com:8080\r\n\r\n",
            b"GET http://user@a.example.com/ HTTP/1.1\r\nHost: a.example.com\r\n\r\n",
            b"GET ftp://a.example.com/ HTTP/1.1\r\nHost: a.example.com\r\n\r\n",
            b"GET http:/a.example.com/ HTTP/1.1\r\nHost: a.example.com\r\n\r\n",
        ];
        for request in mismatched {
            assert_eq!(
                extract_http_host(request),
                PeekResult::Invalid,
                "{:?}",
                String::from_utf8_lossy(request)
            );
        }
    }

    #[test]
    fn rejects_connect_authority_form_and_bad_targets() {
        let rejected: [&[u8]; 6] = [
            b"CONNECT a.example.com:443 HTTP/1.1\r\nHost: a.example.com:443\r\n\r\n",
            b"connect a.example.com:443 HTTP/1.1\r\nHost: a.example.com:443\r\n\r\n",
            b"GET a.example.com:443 HTTP/1.1\r\nHost: a.example.com\r\n\r\n",
            b"GET * HTTP/1.1\r\nHost: a.example.com\r\n\r\n",
            b"GET /page#frag HTTP/1.1\r\nHost: a.example.com\r\n\r\n",
            b"GET  / HTTP/1.1\r\nHost: a.example.com\r\n\r\n",
        ];
        for request in rejected {
            assert_eq!(
                extract_http_host(request),
                PeekResult::Invalid,
                "{:?}",
                String::from_utf8_lossy(request)
            );
        }
        // CONNECT is rejected as soon as the method is complete.
        assert_eq!(extract_http_host(b"CONNECT "), PeekResult::Invalid);
        assert_eq!(extract_http_host(b"CONNECT"), PeekResult::NeedMore);
    }

    #[test]
    fn rejects_ambiguous_message_framing() {
        let rejected: [&[u8]; 7] = [
            b"POST / HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: 5, 5\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: -1\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: a.example.com\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n",
            b"POST / HTTP/1.1\r\nContent-Length: 5\r\nHost: a.example.com\r\ntransfer-encoding: chunked\r\n\r\n",
            b"POST / HTTP/1.1\r\nHost: a.example.com\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
            b"POST / HTTP/1.0\r\nHost: a.example.com\r\nTransfer-Encoding: chunked\r\n\r\n",
        ];
        for request in rejected {
            assert_eq!(
                extract_http_host(request),
                PeekResult::Invalid,
                "{:?}",
                String::from_utf8_lossy(request)
            );
        }
        let identical =
            b"POST / HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: 5\r\nContent-Length:5\r\n\r\n";
        assert_eq!(extract_http_host(identical), found("a.example.com"));
    }

    #[test]
    fn rejects_control_bytes_in_any_header() {
        for byte in (0x00_u8..0x20).filter(|&byte| byte != b'\t').chain([0x7f]) {
            let mut value = b"GET / HTTP/1.1\r\nHost: a.example.com\r\nX-Note: a".to_vec();
            value.push(byte);
            value.extend_from_slice(b"b\r\n\r\n");
            assert_eq!(
                extract_http_host(&value),
                PeekResult::Invalid,
                "control byte {byte:#04x} in field value"
            );

            let mut name = b"GET / HTTP/1.1\r\nHost: a.example.com\r\nX-N".to_vec();
            name.push(byte);
            name.extend_from_slice(b"ote: ab\r\n\r\n");
            assert_eq!(
                extract_http_host(&name),
                PeekResult::Invalid,
                "control byte {byte:#04x} in field name"
            );
        }
        // HTAB and obs-text remain legal inside non-Host values.
        let legal = b"GET / HTTP/1.1\r\nHost: a.example.com\r\nX-Note: a\tb \xe9\r\n\r\n";
        assert_eq!(extract_http_host(legal), found("a.example.com"));
    }

    #[test]
    fn rejects_duplicate_http_host_and_smuggling() {
        let dup = b"GET / HTTP/1.1\r\nHost: a.example.com\r\nHost: b.example.com\r\n\r\n";
        assert_eq!(extract_http_host(dup), PeekResult::Invalid);

        let space_before_colon = b"GET / HTTP/1.1\r\nHost : a.example.com\r\n\r\n";
        assert_eq!(extract_http_host(space_before_colon), PeekResult::Invalid);

        let obs_fold = b"GET / HTTP/1.1\r\nHost: a.example.com\r\n X-Folded: 1\r\n\r\n";
        assert_eq!(extract_http_host(obs_fold), PeekResult::Invalid);

        let missing_host = b"GET / HTTP/1.1\r\nAccept: */*\r\n\r\n";
        assert_eq!(extract_http_host(missing_host), PeekResult::Invalid);

        let bad_port = b"GET / HTTP/1.1\r\nHost: a.example.com:notaport\r\n\r\n";
        assert_eq!(extract_http_host(bad_port), PeekResult::Invalid);

        let zero_port = b"GET / HTTP/1.1\r\nHost: a.example.com:0\r\n\r\n";
        assert_eq!(extract_http_host(zero_port), PeekResult::Invalid);

        let ip_host = b"GET / HTTP/1.1\r\nHost: 127.0.0.1:80\r\n\r\n";
        assert_eq!(extract_http_host(ip_host), PeekResult::Invalid);

        let bad_version = b"GET / HTTP/2.0\r\nHost: a.example.com\r\n\r\n";
        assert_eq!(extract_http_host(bad_version), PeekResult::Invalid);

        let bare_lf = b"GET / HTTP/1.1\r\nX-Foo: bar\nHost: a.example.com\r\n\r\n";
        assert_eq!(extract_http_host(bare_lf), PeekResult::Invalid);

        let bare_cr = b"GET / HTTP/1.1\r\nX-Foo: bar\rHost: a.example.com\r\n\r\n";
        assert_eq!(extract_http_host(bare_cr), PeekResult::Invalid);

        let tls_on_http = build_client_hello(Some("a.example.com"));
        assert_eq!(extract_http_host(&tls_on_http), PeekResult::Invalid);

        let mut oversized = b"GET / HTTP/1.1\r\nX-Pad: ".to_vec();
        oversized.resize(MAX_PEEK_BYTES, b'a');
        assert_eq!(extract_http_host(&oversized), PeekResult::Invalid);
    }
}
