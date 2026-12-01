use std::{
    collections::{HashSet, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use chacha20poly1305::{
    ChaCha20Poly1305, Key, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};

use crate::{
    error::{Error, Result},
    protocol::{HandshakeAck, HandshakeError, encode_ack_unsigned, encode_error_unsigned},
};

type HmacSha256 = Hmac<Sha256>;

const REPLAY_CACHE_SIZE: usize = 16_384;

const CLIENT_PROOF: &[u8] = b"careless-tunnel/v1/client-proof";
const SERVER_ACK_PROOF: &[u8] = b"careless-tunnel/v1/server-ack";
const SERVER_ERROR_PROOF: &[u8] = b"careless-tunnel/v1/server-error";

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub fn proof(token: &SecretString, domain: &[u8], exporter: &[u8; 32], body: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(token.expose_secret().as_bytes())
        .expect("HMAC accepts keys of any length");
    mac.update(domain);
    mac.update(exporter);
    mac.update(body);
    mac.finalize().into_bytes().into()
}

pub fn client_proof(token: &SecretString, exporter: &[u8; 32], unsigned_init: &[u8]) -> [u8; 32] {
    proof(token, CLIENT_PROOF, exporter, unsigned_init)
}

pub fn verify_client_proof(
    token: &SecretString,
    exporter: &[u8; 32],
    unsigned_init: &[u8],
    candidate: &[u8; 32],
) -> Result<()> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(token.expose_secret().as_bytes())
        .expect("HMAC accepts keys of any length");
    mac.update(CLIENT_PROOF);
    mac.update(exporter);
    mac.update(unsigned_init);
    mac.verify_slice(candidate)
        .map_err(|_| Error::Authentication)
}

pub fn ack_proof(
    token: &SecretString,
    exporter: &[u8; 32],
    init_hash: &[u8; 32],
    ack: &HandshakeAck,
) -> Result<[u8; 32]> {
    let mut body = Vec::from(init_hash.as_slice());
    body.extend_from_slice(&encode_ack_unsigned(ack)?);
    Ok(proof(token, SERVER_ACK_PROOF, exporter, &body))
}

pub fn error_proof(
    token: &SecretString,
    exporter: &[u8; 32],
    init_hash: &[u8; 32],
    error: &HandshakeError,
) -> Result<[u8; 32]> {
    let mut body = Vec::from(init_hash.as_slice());
    body.extend_from_slice(&encode_error_unsigned(error)?);
    Ok(proof(token, SERVER_ERROR_PROOF, exporter, &body))
}

pub fn verify_ack_proof(
    token: &SecretString,
    exporter: &[u8; 32],
    init_hash: &[u8; 32],
    ack: &HandshakeAck,
) -> Result<()> {
    let expected = ack_proof(token, exporter, init_hash, ack)?;
    constant_verify(&expected, &ack.mac)
}

pub fn verify_error_proof(
    token: &SecretString,
    exporter: &[u8; 32],
    init_hash: &[u8; 32],
    error: &HandshakeError,
) -> Result<()> {
    let expected = error_proof(token, exporter, init_hash, error)?;
    constant_verify(&expected, &error.mac)
}

fn constant_verify(expected: &[u8; 32], candidate: &[u8; 32]) -> Result<()> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(expected).expect("valid HMAC key");
    mac.update(b"verify");
    let mut other = <HmacSha256 as Mac>::new_from_slice(candidate).expect("valid HMAC key");
    other.update(b"verify");
    mac.verify_slice(&other.finalize().into_bytes())
        .map_err(|_| Error::Authentication)
}

#[derive(Debug, Clone, Copy)]
pub enum Side {
    Client,
    Server,
}

#[derive(Debug, Default)]
struct ReplayCache {
    accepted: HashSet<u64>,
    order: VecDeque<u64>,
}

impl ReplayCache {
    fn accept(&mut self, counter: u64) -> bool {
        if !self.accepted.insert(counter) {
            return false;
        }
        self.order.push_back(counter);
        if self.order.len() > REPLAY_CACHE_SIZE {
            if let Some(expired) = self.order.pop_front() {
                self.accepted.remove(&expired);
            }
        }
        true
    }
}

#[derive(Clone)]
pub struct SessionCrypto {
    tx: Arc<ChaCha20Poly1305>,
    rx: Arc<ChaCha20Poly1305>,
    tx_prefix: [u8; 4],
    rx_prefix: [u8; 4],
    tx_counter: Arc<AtomicU64>,
    rx_replay: Arc<Mutex<ReplayCache>>,
}

impl SessionCrypto {
    pub fn derive(
        token: &SecretString,
        exporter: &[u8; 32],
        client_nonce: &[u8; 12],
        server_nonce: &[u8; 12],
        transcript_hash: &[u8; 32],
        side: Side,
    ) -> Result<Self> {
        let mut salt_mac = <HmacSha256 as Mac>::new_from_slice(token.expose_secret().as_bytes())
            .expect("HMAC accepts keys of any length");
        salt_mac.update(b"careless-tunnel/v1/hkdf-salt");
        salt_mac.update(client_nonce);
        salt_mac.update(server_nonce);
        salt_mac.update(transcript_hash);
        let salt = salt_mac.finalize().into_bytes();
        let hkdf = Hkdf::<Sha256>::new(Some(&salt), exporter);
        let mut material = [0_u8; 72];
        hkdf.expand(b"careless-tunnel/v1/application-keys", &mut material)
            .map_err(|_| Error::Crypto)?;

        let (tx_key, tx_prefix, rx_key, rx_prefix) = match side {
            Side::Client => (
                &material[0..32],
                &material[32..36],
                &material[36..68],
                &material[68..72],
            ),
            Side::Server => (
                &material[36..68],
                &material[68..72],
                &material[0..32],
                &material[32..36],
            ),
        };
        Ok(Self {
            tx: Arc::new(ChaCha20Poly1305::new(Key::from_slice(tx_key))),
            rx: Arc::new(ChaCha20Poly1305::new(Key::from_slice(rx_key))),
            tx_prefix: tx_prefix.try_into().expect("fixed slice"),
            rx_prefix: rx_prefix.try_into().expect("fixed slice"),
            tx_counter: Arc::new(AtomicU64::new(0)),
            rx_replay: Arc::new(Mutex::new(ReplayCache::default())),
        })
    }

    pub fn seal(&self, kind: u8, scope: u64, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.seal_bound(kind, &scope.to_be_bytes(), plaintext)
    }

    pub fn seal_bound(&self, kind: u8, binding: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let counter = self.next_tx_counter()?;
        let aad = aad(kind, binding, counter)?;
        let ciphertext = self
            .tx
            .encrypt(
                Nonce::from_slice(&nonce(self.tx_prefix, counter)),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::Crypto)?;
        let mut output = Vec::with_capacity(8 + ciphertext.len());
        output.extend_from_slice(&counter.to_be_bytes());
        output.extend_from_slice(&ciphertext);
        Ok(output)
    }

    /// Reserves the next nonce counter with a checked compare-and-swap that
    /// never wraps. Once the counter reaches `u64::MAX` every later call fails,
    /// so exhaustion is permanent and a nonce can never repeat.
    fn next_tx_counter(&self) -> Result<u64> {
        let mut current = self.tx_counter.load(Ordering::Relaxed);
        loop {
            let next = current.checked_add(1).ok_or(Error::Crypto)?;
            match self.tx_counter.compare_exchange_weak(
                current,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Ok(current),
                Err(actual) => current = actual,
            }
        }
    }

    pub fn open(&self, kind: u8, scope: u64, sealed: &[u8]) -> Result<Vec<u8>> {
        self.open_bound(kind, &scope.to_be_bytes(), sealed)
    }

    pub fn open_bound(&self, kind: u8, binding: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
        if sealed.len() < 8 + 16 {
            return Err(Error::Protocol("encrypted record is truncated".into()));
        }
        let counter = u64::from_be_bytes(sealed[..8].try_into().expect("fixed slice"));
        let aad = aad(kind, binding, counter)?;
        let plaintext = self
            .rx
            .decrypt(
                Nonce::from_slice(&nonce(self.rx_prefix, counter)),
                Payload {
                    msg: &sealed[8..],
                    aad: &aad,
                },
            )
            .map_err(|_| Error::Crypto)?;
        let mut replay = self.rx_replay.lock().map_err(|_| Error::Crypto)?;
        if !replay.accept(counter) {
            return Err(Error::Protocol("replayed encrypted record".into()));
        }
        Ok(plaintext)
    }
}

fn aad(kind: u8, binding: &[u8], counter: u64) -> Result<Vec<u8>> {
    let length: u16 = binding
        .len()
        .try_into()
        .map_err(|_| Error::Protocol("encryption binding is too large".into()))?;
    let mut output = Vec::with_capacity(12 + binding.len());
    output.push(crate::protocol::VERSION);
    output.push(kind);
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(binding);
    output.extend_from_slice(&counter.to_be_bytes());
    Ok(output)
}

fn nonce(prefix: [u8; 4], counter: u64) -> [u8; 12] {
    let mut output = [0_u8; 12];
    output[..4].copy_from_slice(&prefix);
    output[4..].copy_from_slice(&counter.to_be_bytes());
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (SessionCrypto, SessionCrypto) {
        let token = SecretString::from("a".repeat(32));
        let exporter = [1; 32];
        let transcript = [4; 32];
        (
            SessionCrypto::derive(
                &token,
                &exporter,
                &[2; 12],
                &[3; 12],
                &transcript,
                Side::Client,
            )
            .unwrap(),
            SessionCrypto::derive(
                &token,
                &exporter,
                &[2; 12],
                &[3; 12],
                &transcript,
                Side::Server,
            )
            .unwrap(),
        )
    }

    #[test]
    fn encrypts_both_directions_and_rejects_replay() {
        let (client, server) = pair();
        let packet = client.seal(1, 9, b"hello").unwrap();
        assert_eq!(server.open(1, 9, &packet).unwrap(), b"hello");
        assert!(server.open(1, 9, &packet).is_err());
        let reply = server.seal(2, 10, b"world").unwrap();
        assert_eq!(client.open(2, 10, &reply).unwrap(), b"world");
    }

    #[test]
    fn tampering_fails() {
        let (client, server) = pair();
        let mut packet = client.seal(1, 9, b"hello").unwrap();
        *packet.last_mut().unwrap() ^= 1;
        assert!(server.open(1, 9, &packet).is_err());
    }

    #[test]
    fn accepts_out_of_order_records_inside_replay_cache() {
        let (client, server) = pair();
        let first = client.seal(1, 1, b"first").unwrap();
        let second = client.seal(1, 1, b"second").unwrap();
        assert_eq!(server.open(1, 1, &second).unwrap(), b"second");
        assert_eq!(server.open(1, 1, &first).unwrap(), b"first");
        assert!(server.open(1, 1, &first).is_err());
    }

    #[test]
    fn counter_exhaustion_is_permanent() {
        let (client, server) = pair();
        client.tx_counter.store(u64::MAX - 1, Ordering::Relaxed);
        let last = client.seal(1, 1, b"last").unwrap();
        assert_eq!(server.open(1, 1, &last).unwrap(), b"last");
        for _ in 0..3 {
            assert!(matches!(client.seal(1, 1, b"again"), Err(Error::Crypto)));
        }
        assert_eq!(client.tx_counter.load(Ordering::Relaxed), u64::MAX);
    }

    #[test]
    fn additional_binding_is_authenticated() {
        let (client, server) = pair();
        let packet = client.seal_bound(5, b"header", b"payload").unwrap();
        assert!(server.open_bound(5, b"changed", &packet).is_err());
    }

    #[test]
    fn replay_cache_accepts_unseen_reordering_and_stays_bounded() {
        let mut replay = ReplayCache::default();
        for counter in 1..=REPLAY_CACHE_SIZE as u64 {
            assert!(replay.accept(counter));
        }
        assert_eq!(replay.accepted.len(), REPLAY_CACHE_SIZE);
        assert_eq!(replay.order.len(), REPLAY_CACHE_SIZE);

        assert!(replay.accept(0));
        assert!(!replay.accept(0));
        assert_eq!(replay.accepted.len(), REPLAY_CACHE_SIZE);
        assert_eq!(replay.order.len(), REPLAY_CACHE_SIZE);

        assert!(replay.accept(1));
        assert!(!replay.accept(1));
    }
}
