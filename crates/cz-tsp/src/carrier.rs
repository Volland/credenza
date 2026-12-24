//! Byte carriers (tsp-messaging "TSP is the only party-to-party protocol", design D3): a
//! [`Transport`] moves opaque TSP messages to an endpoint URL and nothing else; sealing, routing
//! and admission stay above it. The in-memory carrier serves tests and in-process peers; the
//! native carriers (`tcp`, `tls`, `quic`, `http(s)`, feature `native`) speak the wire of the
//! SDK's transports; the browser carrier resumes a relay's event stream from a persisted cursor.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use url::Url;

pub mod browser;
#[cfg(all(target_family = "wasm", target_os = "unknown"))]
pub mod web;

/// The TSP endpoint schemes.
pub const SCHEMES: [&str; 5] = ["tcp", "tls", "quic", "http", "https"];

/// Why a carrier could not move a message.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransportError {
    /// The carrier does not serve this endpoint's scheme.
    #[error("unsupported endpoint {0}")]
    Unsupported(String),
    /// The endpoint is not reachable or the connection failed.
    #[error("{endpoint}: {reason}")]
    Io { endpoint: String, reason: String },
    /// The peer answered with a refusal (an HTTP status, a closed stream).
    #[error("{endpoint} refused: {reason}")]
    Refused { endpoint: String, reason: String },
    /// A received frame exceeds the carrier's bound.
    #[error("frame of {0} bytes exceeds the bound")]
    TooLarge(usize),
}

impl TransportError {
    pub(crate) fn io(endpoint: &Url, reason: impl std::fmt::Display) -> TransportError {
        TransportError::Io {
            endpoint: endpoint.to_string(),
            reason: reason.to_string(),
        }
    }
}

/// A carrier of opaque TSP messages.
pub trait Transport {
    /// Sends one TSP message to `endpoint`.
    ///
    /// # Errors
    ///
    /// [`TransportError`] when the endpoint is unsupported or unreachable.
    fn send(&self, endpoint: &Url, bytes: &[u8]) -> Result<(), TransportError>;

    /// Listens at `endpoint` (port 0 picks a free port; the returned listener names it).
    ///
    /// # Errors
    ///
    /// [`TransportError`] when the endpoint is unsupported or cannot be bound.
    fn listen(&self, endpoint: &Url) -> Result<Box<dyn Listener>, TransportError>;
}

/// Messages arriving at a listening endpoint.
pub trait Listener: Send {
    /// The endpoint as bound.
    fn endpoint(&self) -> Url;

    /// The next message, waiting up to `wait`; `None` when none arrived in time.
    ///
    /// # Errors
    ///
    /// [`TransportError`] when the listener failed.
    fn recv(&mut self, wait: Duration) -> Result<Option<Vec<u8>>, TransportError>;
}

type Queues = Arc<Mutex<BTreeMap<String, VecDeque<Vec<u8>>>>>;

/// An in-process carrier: endpoints are queues keyed by URL. Cloning shares the queues. It does
/// not wait (it runs on wasm32 too): `recv` returns what is queued.
#[derive(Debug, Clone, Default)]
pub struct MemoryCarrier {
    queues: Queues,
}

impl MemoryCarrier {
    pub fn new() -> MemoryCarrier {
        MemoryCarrier::default()
    }

    /// Everything queued for `endpoint`, in order.
    pub fn drain(&self, endpoint: &Url) -> Vec<Vec<u8>> {
        self.queues
            .lock()
            .ok()
            .and_then(|mut q| q.get_mut(endpoint.as_str()).map(|d| d.drain(..).collect()))
            .unwrap_or_default()
    }
}

impl Transport for MemoryCarrier {
    fn send(&self, endpoint: &Url, bytes: &[u8]) -> Result<(), TransportError> {
        let mut q = self
            .queues
            .lock()
            .map_err(|_| TransportError::io(endpoint, "poisoned"))?;
        q.entry(endpoint.to_string())
            .or_default()
            .push_back(bytes.to_vec());
        Ok(())
    }

    fn listen(&self, endpoint: &Url) -> Result<Box<dyn Listener>, TransportError> {
        Ok(Box::new(MemoryListener {
            endpoint: endpoint.clone(),
            queues: Arc::clone(&self.queues),
        }))
    }
}

struct MemoryListener {
    endpoint: Url,
    queues: Queues,
}

impl Listener for MemoryListener {
    fn endpoint(&self) -> Url {
        self.endpoint.clone()
    }

    fn recv(&mut self, _wait: Duration) -> Result<Option<Vec<u8>>, TransportError> {
        let mut q = self
            .queues
            .lock()
            .map_err(|_| TransportError::io(&self.endpoint, "poisoned"))?;
        Ok(q.get_mut(self.endpoint.as_str())
            .and_then(VecDeque::pop_front))
    }
}

/// Routes each endpoint to the carrier serving its scheme.
#[derive(Default)]
pub struct Carriers {
    by_scheme: BTreeMap<String, Box<dyn Transport + Send + Sync>>,
}

impl Carriers {
    pub fn new() -> Carriers {
        Carriers::default()
    }

    /// Serves `scheme` with `carrier`.
    #[must_use]
    pub fn with(
        mut self,
        scheme: &str,
        carrier: impl Transport + Send + Sync + 'static,
    ) -> Carriers {
        self.by_scheme.insert(scheme.to_string(), Box::new(carrier));
        self
    }

    fn carrier(&self, endpoint: &Url) -> Result<&(dyn Transport + Send + Sync), TransportError> {
        self.by_scheme
            .get(endpoint.scheme())
            .map(|b| &**b)
            .ok_or_else(|| TransportError::Unsupported(endpoint.to_string()))
    }
}

impl Transport for Carriers {
    fn send(&self, endpoint: &Url, bytes: &[u8]) -> Result<(), TransportError> {
        self.carrier(endpoint)?.send(endpoint, bytes)
    }

    fn listen(&self, endpoint: &Url) -> Result<Box<dyn Listener>, TransportError> {
        self.carrier(endpoint)?.listen(endpoint)
    }
}
