//! Native byte carriers (feature `native`, not on wasm32), wire-compatible with the SDK's
//! transports (`tsp_sdk` 0.16.0 `transport::{tcp, tls, quic, http}`), which this workspace cannot
//! use: the SDK's `async` feature links aries-askar's SQLite beside tiramemsu's (PINS).
//!
//! - `tcp`, `tls`: each message is one frame, a 4-byte big-endian length then the bytes
//!   (tokio-util's `LengthDelimitedCodec` defaults), over TCP or TLS 1.2/1.3.
//! - `quic`: one unidirectional stream per message, ALPN `hq-29`.
//! - `http`, `https`: the message is the body of a `POST` to the endpoint URL.
//!
//! TLS is rustls on `ring`; roots come from the platform store unless given. Every read is
//! bounded by the largest envelope (4 MiB inline plus 64 KiB of framing) and every operation by a
//! timeout. The API is blocking over a private tokio runtime.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::time::Duration;

use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Runtime;
use tokio::task::JoinHandle;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use url::Url;

use crate::carrier::{Listener, Transport, TransportError};
use crate::envelope::{FRAMING, MAX_INLINE_LIMIT};

/// The QUIC ALPN of the SDK's transport.
pub const ALPN_QUIC: &[u8] = b"hq-29";
/// The largest frame read: the largest envelope.
pub const MAX_FRAME: usize = MAX_INLINE_LIMIT + FRAMING;
/// The default bound on one send, or one frame read.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// How a native carrier connects and listens.
pub struct NativeConfig {
    /// Trust anchors for `tls`, `quic` and `https` peers.
    pub roots: RootCertStore,
    /// The certificate chain and key served when listening on `tls`, `quic` or `https`.
    pub identity: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
    pub max_frame: usize,
    pub timeout: Duration,
}

impl NativeConfig {
    /// The platform's trust anchors (certificates that fail to parse are skipped).
    pub fn platform() -> NativeConfig {
        let mut roots = RootCertStore::empty();
        for c in rustls_native_certs::load_native_certs().certs {
            let _ = roots.add(c);
        }
        NativeConfig::with_roots(roots)
    }

    /// Exactly these trust anchors.
    pub fn with_roots(roots: RootCertStore) -> NativeConfig {
        NativeConfig {
            roots,
            identity: None,
            max_frame: MAX_FRAME,
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Serves `chain` with `key` when listening on a TLS scheme.
    #[must_use]
    pub fn identity(
        mut self,
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> NativeConfig {
        self.identity = Some((chain, key));
        self
    }
}

/// Why a native carrier could not be built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("native carrier: {0}")]
pub struct NativeError(String);

fn err(e: impl std::fmt::Display) -> NativeError {
    NativeError(e.to_string())
}

/// The native carrier of `tcp`, `tls`, `quic`, `http` and `https` endpoints.
pub struct NativeCarrier {
    rt: Arc<Runtime>,
    tls: TlsConnector,
    quic: quinn::ClientConfig,
    server: Option<Arc<ServerConfig>>,
    quic_server: Option<quinn::ServerConfig>,
    max_frame: usize,
    timeout: Duration,
}

/// rustls on `ring`. rustls 0.23.48 deprecates the ring provider because it has no
/// post-quantum key exchange (X25519MLKEM768 needs aws-lc-rs). TLS here is only a carrier: every
/// TSP message is sealed end to end with X-Wing and signed with ML-DSA-65 (adr:0022) before it
/// reaches a socket, so its confidentiality does not rest on the TLS key exchange. A hybrid TLS
/// group is a follow-up (m2-tsp-identity notes).
#[allow(deprecated)]
pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

impl NativeCarrier {
    /// # Errors
    ///
    /// [`NativeError`] when the runtime or a TLS configuration cannot be built.
    pub fn new(config: NativeConfig) -> Result<NativeCarrier, NativeError> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(err)?;
        let client = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(err)?
            .with_root_certificates(config.roots)
            .with_no_client_auth();
        let mut quic_client = client.clone();
        quic_client.alpn_protocols = vec![ALPN_QUIC.to_vec()];
        let quic = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(quic_client).map_err(err)?,
        ));
        let (server, quic_server) = match config.identity {
            None => (None, None),
            Some((chain, key)) => {
                let server = ServerConfig::builder_with_provider(provider())
                    .with_safe_default_protocol_versions()
                    .map_err(err)?
                    .with_no_client_auth()
                    .with_single_cert(chain, key)
                    .map_err(err)?;
                let mut q = server.clone();
                q.alpn_protocols = vec![ALPN_QUIC.to_vec()];
                let q = quinn::ServerConfig::with_crypto(Arc::new(
                    quinn::crypto::rustls::QuicServerConfig::try_from(q).map_err(err)?,
                ));
                (Some(Arc::new(server)), Some(q))
            }
        };
        Ok(NativeCarrier {
            rt: Arc::new(rt),
            tls: TlsConnector::from(Arc::new(client)),
            quic,
            server,
            quic_server,
            max_frame: config.max_frame,
            timeout: config.timeout,
        })
    }

    fn bounded<T>(
        &self,
        endpoint: &Url,
        f: impl std::future::Future<Output = Result<T, TransportError>>,
    ) -> Result<T, TransportError> {
        let t = self.timeout;
        self.rt.block_on(async {
            tokio::time::timeout(t, f)
                .await
                .map_err(|_| TransportError::io(endpoint, "timed out"))?
        })
    }

    fn acceptor(&self, endpoint: &Url) -> Result<TlsAcceptor, TransportError> {
        self.server
            .clone()
            .map(TlsAcceptor::from)
            .ok_or_else(|| TransportError::io(endpoint, "no server identity configured"))
    }
}

fn host(endpoint: &Url) -> Result<String, TransportError> {
    let h = endpoint
        .host_str()
        .ok_or_else(|| TransportError::io(endpoint, "no host"))?;
    // IPv6 literals come bracketed.
    Ok(h.trim_start_matches('[').trim_end_matches(']').to_string())
}

async fn addr(endpoint: &Url) -> Result<SocketAddr, TransportError> {
    let port = endpoint
        .port_or_known_default()
        .ok_or_else(|| TransportError::io(endpoint, "no port"))?;
    tokio::net::lookup_host((host(endpoint)?, port))
        .await
        .map_err(|e| TransportError::io(endpoint, e))?
        .next()
        .ok_or_else(|| TransportError::io(endpoint, "no address"))
}

fn server_name(endpoint: &Url) -> Result<ServerName<'static>, TransportError> {
    ServerName::try_from(host(endpoint)?).map_err(|e| TransportError::io(endpoint, e))
}

async fn write_frame<S: AsyncWrite + Unpin>(
    endpoint: &Url,
    mut s: S,
    bytes: &[u8],
) -> Result<(), TransportError> {
    let io = |e: std::io::Error| TransportError::io(endpoint, e);
    let len = u32::try_from(bytes.len()).map_err(|_| TransportError::TooLarge(bytes.len()))?;
    s.write_all(&len.to_be_bytes()).await.map_err(io)?;
    s.write_all(bytes).await.map_err(io)?;
    s.flush().await.map_err(io)?;
    s.shutdown().await.map_err(io)
}

/// Reads frames from one connection until it closes, a frame exceeds `max`, or a frame takes
/// longer than `timeout`.
async fn read_frames<S: AsyncRead + Unpin>(
    mut s: S,
    tx: Sender<Vec<u8>>,
    max: usize,
    timeout: Duration,
) {
    loop {
        let frame = async {
            let len = usize::try_from(s.read_u32().await.ok()?).ok()?;
            if len > max {
                return None;
            }
            let mut buf = vec![0u8; len];
            s.read_exact(&mut buf).await.ok()?;
            Some(buf)
        };
        match tokio::time::timeout(timeout, frame).await {
            Ok(Some(buf)) => {
                if tx.send(buf).is_err() {
                    return;
                }
            }
            _ => return,
        }
    }
}

async fn post<S>(endpoint: &Url, io: S, bytes: &[u8]) -> Result<(), TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let e = |x: hyper::Error| TransportError::io(endpoint, x);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .map_err(e)?;
    let driver = tokio::spawn(conn);
    let mut target = endpoint.path().to_string();
    if let Some(q) = endpoint.query() {
        target.push('?');
        target.push_str(q);
    }
    let authority = match endpoint.port() {
        Some(p) => format!("{}:{p}", endpoint.host_str().unwrap_or_default()),
        None => endpoint.host_str().unwrap_or_default().to_string(),
    };
    let req = Request::post(target)
        .header(hyper::header::HOST, authority)
        .header(hyper::header::CONTENT_TYPE, "application/octet-stream")
        .body(Full::new(Bytes::copy_from_slice(bytes)))
        .map_err(|x| TransportError::io(endpoint, x))?;
    let resp = sender.send_request(req).await.map_err(e)?;
    driver.abort();
    if resp.status().is_success() {
        Ok(())
    } else {
        Err(TransportError::Refused {
            endpoint: endpoint.to_string(),
            reason: resp.status().to_string(),
        })
    }
}

/// Serves one HTTP connection: every `POST` body (bounded) is a message.
async fn serve_http<S>(io: S, tx: Sender<Vec<u8>>, max: usize)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = hyper::service::service_fn(move |req: Request<Incoming>| {
        let tx = tx.clone();
        async move {
            let status = if req.method() == hyper::Method::POST {
                match Limited::new(req.into_body(), max).collect().await {
                    Ok(body) => {
                        let _ = tx.send(body.to_bytes().to_vec());
                        StatusCode::OK
                    }
                    Err(_) => StatusCode::PAYLOAD_TOO_LARGE,
                }
            } else {
                StatusCode::METHOD_NOT_ALLOWED
            };
            let mut resp = Response::new(Full::new(Bytes::new()));
            *resp.status_mut() = status;
            Ok::<_, std::convert::Infallible>(resp)
        }
    });
    let _ = hyper::server::conn::http1::Builder::new()
        .serve_connection(TokioIo::new(io), service)
        .await;
}

impl Transport for NativeCarrier {
    // @tg: implements:: [[openspec:tsp-messaging#TSP is the only party-to-party protocol]] {note: "native carriers"}
    fn send(&self, endpoint: &Url, bytes: &[u8]) -> Result<(), TransportError> {
        match endpoint.scheme() {
            "tcp" => self.bounded(endpoint, async {
                let s = TcpStream::connect(addr(endpoint).await?)
                    .await
                    .map_err(|e| TransportError::io(endpoint, e))?;
                write_frame(endpoint, s, bytes).await
            }),
            "tls" => self.bounded(endpoint, async {
                let s = TcpStream::connect(addr(endpoint).await?)
                    .await
                    .map_err(|e| TransportError::io(endpoint, e))?;
                let s = self
                    .tls
                    .connect(server_name(endpoint)?, s)
                    .await
                    .map_err(|e| TransportError::io(endpoint, e))?;
                write_frame(endpoint, s, bytes).await
            }),
            "quic" => self.bounded(endpoint, async {
                let to = addr(endpoint).await?;
                let local: SocketAddr = if to.is_ipv6() {
                    SocketAddr::from(([0u16; 8], 0))
                } else {
                    SocketAddr::from(([0u8; 4], 0))
                };
                let io = |e: &dyn std::fmt::Display| TransportError::io(endpoint, e);
                let mut ep = quinn::Endpoint::client(local).map_err(|e| io(&e))?;
                ep.set_default_client_config(self.quic.clone());
                let conn = ep
                    .connect(to, &host(endpoint)?)
                    .map_err(|e| io(&e))?
                    .await
                    .map_err(|e| io(&e))?;
                let mut s = conn.open_uni().await.map_err(|e| io(&e))?;
                s.write_all(bytes).await.map_err(|e| io(&e))?;
                s.finish().map_err(|e| io(&e))?;
                s.stopped().await.map_err(|e| io(&e))?;
                conn.close(0u32.into(), b"");
                ep.wait_idle().await;
                Ok(())
            }),
            "http" => self.bounded(endpoint, async {
                let s = TcpStream::connect(addr(endpoint).await?)
                    .await
                    .map_err(|e| TransportError::io(endpoint, e))?;
                post(endpoint, s, bytes).await
            }),
            "https" => self.bounded(endpoint, async {
                let s = TcpStream::connect(addr(endpoint).await?)
                    .await
                    .map_err(|e| TransportError::io(endpoint, e))?;
                let s = self
                    .tls
                    .connect(server_name(endpoint)?, s)
                    .await
                    .map_err(|e| TransportError::io(endpoint, e))?;
                post(endpoint, s, bytes).await
            }),
            _ => Err(TransportError::Unsupported(endpoint.to_string())),
        }
    }

    fn listen(&self, endpoint: &Url) -> Result<Box<dyn Listener>, TransportError> {
        let (tx, rx) = mpsc::channel();
        let (max, timeout) = (self.max_frame, self.timeout);
        let scheme = endpoint.scheme().to_string();
        let (local, task) = match scheme.as_str() {
            "tcp" | "tls" | "http" | "https" => {
                let tls = match scheme.as_str() {
                    "tls" | "https" => Some(self.acceptor(endpoint)?),
                    _ => None,
                };
                let http = scheme.starts_with("http");
                let listener = self.bounded(endpoint, async {
                    TcpListener::bind(addr(endpoint).await?)
                        .await
                        .map_err(|e| TransportError::io(endpoint, e))
                })?;
                let local = listener
                    .local_addr()
                    .map_err(|e| TransportError::io(endpoint, e))?;
                let task = self.rt.spawn(async move {
                    while let Ok((s, _)) = listener.accept().await {
                        let tx = tx.clone();
                        let tls = tls.clone();
                        tokio::spawn(async move {
                            match (tls, http) {
                                (None, false) => read_frames(s, tx, max, timeout).await,
                                (None, true) => serve_http(s, tx, max).await,
                                (Some(a), http) => {
                                    let Ok(Ok(s)) =
                                        tokio::time::timeout(timeout, a.accept(s)).await
                                    else {
                                        return;
                                    };
                                    if http {
                                        serve_http(s, tx, max).await;
                                    } else {
                                        read_frames(s, tx, max, timeout).await;
                                    }
                                }
                            }
                        });
                    }
                });
                (local, task)
            }
            "quic" => {
                let cfg = self
                    .quic_server
                    .clone()
                    .ok_or_else(|| TransportError::io(endpoint, "no server identity configured"))?;
                let at = self.bounded(endpoint, addr(endpoint))?;
                let ep = {
                    let _g = self.rt.enter();
                    quinn::Endpoint::server(cfg, at).map_err(|e| TransportError::io(endpoint, e))?
                };
                let local = ep
                    .local_addr()
                    .map_err(|e| TransportError::io(endpoint, e))?;
                let task = self.rt.spawn(async move {
                    while let Some(incoming) = ep.accept().await {
                        let tx = tx.clone();
                        tokio::spawn(async move {
                            let Ok(conn) = incoming.await else {
                                return;
                            };
                            while let Ok(mut r) = conn.accept_uni().await {
                                match tokio::time::timeout(timeout, r.read_to_end(max)).await {
                                    Ok(Ok(m)) => {
                                        if tx.send(m).is_err() {
                                            return;
                                        }
                                    }
                                    _ => return,
                                }
                            }
                        });
                    }
                });
                (local, task)
            }
            _ => return Err(TransportError::Unsupported(endpoint.to_string())),
        };
        let mut bound = endpoint.clone();
        bound
            .set_port(Some(local.port()))
            .map_err(|()| TransportError::io(endpoint, "cannot set port"))?;
        Ok(Box::new(NativeListener {
            endpoint: bound,
            rx,
            task,
            _rt: Arc::clone(&self.rt),
        }))
    }
}

struct NativeListener {
    endpoint: Url,
    rx: Receiver<Vec<u8>>,
    task: JoinHandle<()>,
    _rt: Arc<Runtime>,
}

impl Drop for NativeListener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Listener for NativeListener {
    fn endpoint(&self) -> Url {
        self.endpoint.clone()
    }

    fn recv(&mut self, wait: Duration) -> Result<Option<Vec<u8>>, TransportError> {
        match self.rx.recv_timeout(wait) {
            Ok(m) => Ok(Some(m)),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => {
                Err(TransportError::io(&self.endpoint, "listener stopped"))
            }
        }
    }
}
