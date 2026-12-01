use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use quinn::{
    ClientConfig, Endpoint, ServerConfig, TransportConfig,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use rustls::{
    DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
};

use crate::error::{Error, Result};

pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-careless-tunnel-v1";
const ALPN_PROTOCOL: &[u8] = b"careless-tunnel/1";
const MAX_CONCURRENT_BIDI_STREAMS: u32 = 1024;

pub fn server_endpoint(bind: SocketAddr) -> Result<Endpoint> {
    server_endpoint_with_bidi_limit(bind, MAX_CONCURRENT_BIDI_STREAMS)
}

fn server_endpoint_with_bidi_limit(
    bind: SocketAddr,
    max_concurrent_bidi_streams: u32,
) -> Result<Endpoint> {
    let certificate = rcgen::generate_simple_self_signed(vec!["careless-tunnel".into()])
        .map_err(|error| Error::Other(format!("failed to generate TLS certificate: {error}")))?;
    let cert_der = CertificateDer::from(certificate.cert);
    let key_der = PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der());
    let mut rustls = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| Error::Other(format!("failed to configure TLS 1.3: {error}")))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der.into())
        .map_err(|error| Error::Other(format!("failed to configure QUIC server: {error}")))?;
    rustls.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
    let crypto = QuicServerConfig::try_from(rustls)
        .map_err(|error| Error::Other(format!("failed to configure QUIC server: {error}")))?;
    let mut config = ServerConfig::with_crypto(Arc::new(crypto));
    config.transport_config(transport_config(max_concurrent_bidi_streams)?);
    Endpoint::server(config, bind).map_err(Error::from)
}

#[cfg(test)]
pub(crate) fn server_endpoint_without_bidi_streams(bind: SocketAddr) -> Result<Endpoint> {
    server_endpoint_with_bidi_limit(bind, 0)
}

pub fn client_endpoint(family: IpAddr) -> Result<Endpoint> {
    let bind = match family {
        IpAddr::V4(_) => SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0),
        IpAddr::V6(_) => SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0),
    };
    let mut endpoint = Endpoint::client(bind)?;
    let provider = crypto_provider();
    let mut rustls = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| Error::Other(format!("failed to configure TLS 1.3: {error}")))?
        .dangerous()
        .with_custom_certificate_verifier(SkipServerVerification::new(provider))
        .with_no_client_auth();
    rustls.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
    let crypto = QuicClientConfig::try_from(rustls)
        .map_err(|error| Error::Other(format!("failed to configure QUIC client: {error}")))?;
    let mut config = ClientConfig::new(Arc::new(crypto));
    config.transport_config(transport_config(MAX_CONCURRENT_BIDI_STREAMS)?);
    endpoint.set_default_client_config(config);
    Ok(endpoint)
}

fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![rustls::crypto::ring::kx_group::X25519];
    Arc::new(provider)
}

fn transport_config(max_concurrent_bidi_streams: u32) -> Result<Arc<TransportConfig>> {
    let mut config = TransportConfig::default();
    config.keep_alive_interval(Some(Duration::from_secs(15)));
    config.max_idle_timeout(Some(
        Duration::from_secs(45)
            .try_into()
            .map_err(|_| Error::Other("invalid QUIC idle timeout".into()))?,
    ));
    config.max_concurrent_bidi_streams(max_concurrent_bidi_streams.into());
    config.datagram_receive_buffer_size(Some(8 * 1024 * 1024));
    config.datagram_send_buffer_size(8 * 1024 * 1024);
    Ok(Arc::new(config))
}

pub fn exporter(connection: &quinn::Connection) -> Result<[u8; 32]> {
    let mut output = [0_u8; 32];
    connection
        .export_keying_material(&mut output, EXPORTER_LABEL, b"")
        .map_err(|error| {
            Error::Other(format!("failed to export TLS keying material: {error:?}"))
        })?;
    Ok(output)
}

#[derive(Debug)]
struct SkipServerVerification(Arc<rustls::crypto::CryptoProvider>);

impl SkipServerVerification {
    fn new(provider: Arc<rustls::crypto::CryptoProvider>) -> Arc<Self> {
        Arc::new(Self(provider))
    }
}

impl ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}
