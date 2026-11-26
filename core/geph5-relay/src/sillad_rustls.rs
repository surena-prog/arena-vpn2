use std::fmt::Debug;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use async_trait::async_trait;
use pin_project::pin_project;
use sillad::{Pipe, dialer::Dialer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::crypto::{
    CryptoProvider, ring, verify_tls12_signature, verify_tls13_signature,
};
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_rustls::rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, SignatureScheme, version,
};

/// Verifier matching Geph5's `PlainTls` bridge transport semantics:
/// `geph5-exit` generates ephemeral self-signed `rcgen` certificates while
/// inner `Sosistab3` cookie + `ExitHello` Ed25519 signature provide strict
/// cryptographic authentication of the exit node.
#[derive(Debug)]
struct NoVerifyBridgeCert(Arc<CryptoProvider>);

impl ServerCertVerifier for NoVerifyBridgeCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(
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
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(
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

#[pin_project]
pub struct RustlsPipe<P: Pipe> {
    #[pin]
    inner: TlsStream<P>,
    remote_addr: Option<String>,
}

impl<P: Pipe> AsyncRead for RustlsPipe<P> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.project().inner.poll_read(cx, buf)
    }
}

impl<P: Pipe> AsyncWrite for RustlsPipe<P> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.project().inner.poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.project().inner.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.project().inner.poll_shutdown(cx)
    }
}

impl<P: Pipe> Pipe for RustlsPipe<P> {
    fn shared_secret(&self) -> Option<&[u8]> {
        self.inner.get_ref().0.shared_secret()
    }

    fn protocol(&self) -> &str {
        "tls"
    }

    fn remote_addr(&self) -> Option<&str> {
        self.remote_addr.as_deref()
    }
}

pub struct RustlsPlainTlsDialer<D: Dialer> {
    inner: D,
    connector: TlsConnector,
    server_name: ServerName<'static>,
}

impl<D: Dialer> RustlsPlainTlsDialer<D> {
    /// Constructs a pure-Rust TLS 1.2 `PlainTls` dialer matching `geph5-client`'s
    /// `ObfsProtocol::PlainTls` / `PlainTlsWithSni` wire profile without OpenSSL.
    pub fn new(inner: D, sni_domain: Option<String>) -> Self {
        let provider = Arc::new(ring::default_provider());
        let mut cfg = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&version::TLS12])
            .expect("TLS 1.2 supported by ring provider")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifyBridgeCert(provider)))
            .with_no_client_auth();

        cfg.enable_sni = sni_domain.is_some();
        cfg.alpn_protocols.clear();

        let domain = sni_domain.unwrap_or_else(|| "example.com".to_string());
        let server_name = ServerName::try_from(domain)
            .unwrap_or_else(|_| ServerName::try_from("example.com".to_string()).unwrap());

        Self {
            inner,
            connector: TlsConnector::from(Arc::new(cfg)),
            server_name,
        }
    }
}

#[async_trait]
impl<D: Dialer> Dialer for RustlsPlainTlsDialer<D> {
    type P = RustlsPipe<D::P>;

    async fn dial(&self) -> io::Result<Self::P> {
        let lower = self.inner.dial().await?;
        let remote_addr = lower.remote_addr().map(|s| s.to_string());
        let tls_stream = self
            .connector
            .connect(self.server_name.clone(), lower)
            .await?;
        Ok(RustlsPipe {
            inner: tls_stream,
            remote_addr,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::socks5_dialer::DirectOrSocks5Dialer;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::rustls::ServerConfig;
    use tokio_rustls::rustls::pki_types::PrivateKeyDer;

    #[test]
    fn rustls_plain_tls_dialer_handshakes_with_self_signed_tls12_bridge() {
        geph5_rt::block_on(async {
            for sni in [Some("cdn.example.net".to_string()), None] {
                let rcgen::CertifiedKey { cert, key_pair } =
                    rcgen::generate_simple_self_signed(vec!["selfsigned.local".into()]).unwrap();
                let key_der =
                    PrivateKeyDer::try_from(key_pair.serialize_der()).expect("valid pkcs8 der");
                let server_cfg = ServerConfig::builder_with_provider(Arc::new(
                    ring::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert.der().clone()], key_der)
                .unwrap();
                let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let expect_sni = sni.clone();
                let server_task = geph5_rt::spawn(async move {
                    let (tcp, _) = listener.accept().await.unwrap();
                    let mut tls = acceptor.accept(tcp).await.unwrap();
                    let (_, conn_info) = tls.get_ref();
                    assert_eq!(
                        conn_info.protocol_version(),
                        Some(tokio_rustls::rustls::ProtocolVersion::TLSv1_2)
                    );
                    assert_eq!(conn_info.server_name(), expect_sni.as_deref());
                    let mut buf = [0u8; 5];
                    tls.read_exact(&mut buf).await.unwrap();
                    assert_eq!(&buf, b"hello");
                    tls.write_all(b"world").await.unwrap();
                });

                let dialer = RustlsPlainTlsDialer::new(
                    DirectOrSocks5Dialer {
                        dest_addr: addr,
                        upstream_socks5: None,
                    },
                    sni,
                );
                let mut pipe = dialer.dial().await.unwrap();
                assert_eq!(pipe.protocol(), "tls");
                pipe.write_all(b"hello").await.unwrap();
                let mut out = [0u8; 5];
                pipe.read_exact(&mut out).await.unwrap();
                assert_eq!(&out, b"world");
                drop(pipe);
                server_task.await;
            }
        });
    }
}
