//! Bounded mandatory mTLS management server; authentication roles remain in handlers.
use anyhow::{Result, ensure};
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use rustls::pki_types::pem::PemObject as _;
use rustls::{RootCertStore, ServerConfig, server::WebPkiClientVerifier};
use std::{future::Future, io::Read, path::Path, sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    time::{sleep, timeout},
};
pub fn tls_config(cert: &Path, key: &Path, ca: &Path, alpn: &[&[u8]]) -> Result<Arc<ServerConfig>> {
    fn bytes(path: &Path) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        std::fs::File::open(path)?
            .take(1024 * 1024 + 1)
            .read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= 1024 * 1024, "TLS material exceeds bound");
        Ok(bytes)
    }
    let cert_bytes = bytes(cert)?;
    let key_bytes = bytes(key)?;
    let ca_bytes = bytes(ca)?;
    let certs = rustls::pki_types::CertificateDer::pem_slice_iter(&cert_bytes)
        .collect::<Result<Vec<_>, _>>()?;
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(&key_bytes)?;
    let mut roots = RootCertStore::empty();
    for cert in rustls::pki_types::CertificateDer::pem_slice_iter(&ca_bytes) {
        roots.add(cert?)?;
    }
    ensure!(!roots.is_empty(), "client CA must not be empty");
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build()?;
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)?;
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    config.max_early_data_size = 0;
    config.cert_compressors.clear();
    config.cert_decompressors.clear();
    Ok(Arc::new(config))
}

/// Server-injected proof of a successfully authenticated TLS client certificate.
#[derive(Clone, Debug)]
pub struct AuthenticatedTlsPeer;

pub async fn serve_https(
    listener: TcpListener,
    config: Arc<ServerConfig>,
    router: axum::Router,
    shutdown: impl Future<Output = ()> + Send,
) -> Result<()> {
    crate::serve_connections(
        listener,
        std::num::NonZeroUsize::new(2048).unwrap(),
        Duration::from_secs(5),
        move |socket, peer| {
            let acceptor = tokio_rustls::TlsAcceptor::from(config.clone());
            let router = router
                .clone()
                .layer(axum::Extension(axum::extract::ConnectInfo(peer)));
            async move {
                if let Ok(Ok(stream)) =
                    timeout(Duration::from_secs(3), acceptor.accept(socket)).await
                {
                    if stream
                        .get_ref()
                        .1
                        .peer_certificates()
                        .is_none_or(|certs| certs.is_empty())
                    {
                        return;
                    }
                    let router = router.layer(axum::Extension(AuthenticatedTlsPeer));
                    let mut builder = hyper::server::conn::http1::Builder::new();
                    builder
                        .timer(TokioTimer::new())
                        .header_read_timeout(Duration::from_secs(5))
                        .max_headers(64)
                        .max_buf_size(32 * 1024);
                    let connection = builder
                        .serve_connection(TokioIo::new(stream), TowerToHyperService::new(router));
                    tokio::pin!(connection);
                    tokio::select! {
                        biased;
                        _ = sleep(Duration::from_secs(300)) => {},
                        _ = &mut connection => return,
                    }
                    connection.as_mut().graceful_shutdown();
                    let _ = timeout(crate::http::CONNECTION_DRAIN, connection).await;
                }
            }
        },
        shutdown,
    )
    .await?;
    Ok(())
}
