//! The HTTP/2 provider client (task 1.3): hyper's HTTP/2 client over tokio-rustls with ALPN
//! `h2`, rustls on `ring`, trust anchors from the platform store. APNs accepts only HTTP/2; FCM
//! HTTP v1 takes it too. One connection per request, bounded by a timeout; blocking over a
//! private runtime.

use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt as _, Full};
use hyper::Request;
use hyper::body::Bytes;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio::runtime::Runtime;
use tokio_rustls::TlsConnector;

use crate::{Provider, PushError, PushRequest};

/// The default bound on one push.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(20);

/// Posts push requests over HTTP/2 + TLS.
pub struct Http2Provider {
    rt: Runtime,
    tls: TlsConnector,
    /// Where to connect, by request host: `None` connects to the host on port 443; tests point it
    /// at a loopback provider.
    connect_to: Option<(String, u16)>,
    timeout: Duration,
}

fn unreachable(e: impl std::fmt::Display) -> PushError {
    PushError::Unreachable(e.to_string())
}

/// rustls on `ring` (deprecated in rustls 0.23.48 for lacking a post-quantum key exchange; the
/// push carries only a random token, see cz-tsp `native::provider`).
#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

impl Http2Provider {
    /// A provider client trusting the platform's roots.
    ///
    /// # Errors
    ///
    /// [`PushError::Unreachable`] when the runtime or TLS configuration cannot be built.
    pub fn platform() -> Result<Http2Provider, PushError> {
        let mut roots = RootCertStore::empty();
        for c in rustls_native_certs::load_native_certs().certs {
            let _ = roots.add(c);
        }
        Http2Provider::with_roots(roots)
    }

    /// A provider client trusting exactly `roots`.
    ///
    /// # Errors
    ///
    /// [`PushError::Unreachable`] when the runtime or TLS configuration cannot be built.
    pub fn with_roots(roots: RootCertStore) -> Result<Http2Provider, PushError> {
        let mut client = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(unreachable)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = vec![b"h2".to_vec()];
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .map_err(unreachable)?;
        Ok(Http2Provider {
            rt,
            tls: TlsConnector::from(Arc::new(client)),
            connect_to: None,
            timeout: DEFAULT_TIMEOUT,
        })
    }

    /// Connects to `addr:port` instead of the request host (the TLS name stays the request host).
    #[must_use]
    pub fn connect_to(mut self, addr: &str, port: u16) -> Http2Provider {
        self.connect_to = Some((addr.to_string(), port));
        self
    }

    async fn post(&self, req: &PushRequest) -> Result<(), PushError> {
        let (addr, port) = self
            .connect_to
            .clone()
            .unwrap_or_else(|| (req.host.clone(), 443));
        let tcp = TcpStream::connect((addr.as_str(), port))
            .await
            .map_err(unreachable)?;
        let name = ServerName::try_from(req.host.clone()).map_err(unreachable)?;
        let tls = self.tls.connect(name, tcp).await.map_err(unreachable)?;
        if tls.get_ref().1.alpn_protocol() != Some(b"h2") {
            return Err(PushError::Unreachable(
                "provider did not negotiate h2".into(),
            ));
        }
        let (mut sender, conn) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                .await
                .map_err(unreachable)?;
        let driver = tokio::spawn(conn);
        let mut b = Request::post(format!("https://{}{}", req.host, req.path));
        for (k, v) in &req.headers {
            b = b.header(k.as_str(), v.as_str());
        }
        let r = b
            .body(Full::new(Bytes::copy_from_slice(&req.body)))
            .map_err(unreachable)?;
        let resp = sender.send_request(r).await.map_err(unreachable)?;
        let status = resp.status();
        // Drain the (small) error body so the stream completes.
        let _ = resp.into_body().collect().await;
        driver.abort();
        if status.is_success() {
            Ok(())
        } else {
            Err(PushError::Refused(status.as_u16()))
        }
    }
}

// @tg: implements:: [[openspec:tsp-messaging#Only two exceptions use other transports]] {note: "push, confined to cz-push"}
impl Provider for Http2Provider {
    fn deliver(&self, req: &PushRequest) -> Result<(), PushError> {
        let t = self.timeout;
        self.rt.block_on(async {
            tokio::time::timeout(t, self.post(req))
                .await
                .map_err(|_| PushError::Unreachable("timed out".into()))?
        })
    }
}
