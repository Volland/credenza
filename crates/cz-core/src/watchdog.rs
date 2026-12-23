//! The wall-clock watchdog (m1-records-api design D4, D11): an operator safety net outside the
//! model. Work runs under a [`Watchdog`] with a time limit; it polls its [`Guard`] at points it
//! chooses (every row, every record read), and once the limit has passed the guard stops it. The
//! caller then gets an [`Incident`] carrying only an opaque id, and the operator gets the whole
//! incident through the watchdog's [`IncidentSink`]. A fired watchdog means a modelled budget is
//! wrong, so it is never reported as a modelled `BudgetExceeded`.
//!
//! The clock is injected ([`Clock`]): [`SystemClock`] on native targets, a host clock or
//! [`NoClock`] (which never fires) on wasm32, where `std::time::Instant` is not available.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

/// A monotonic clock: the time elapsed since an arbitrary origin.
pub trait Clock: Send + Sync {
    fn now(&self) -> Duration;
}

/// The operating system's monotonic clock.
#[cfg(not(target_family = "wasm"))]
#[derive(Debug, Clone, Copy)]
pub struct SystemClock {
    origin: std::time::Instant,
}

#[cfg(not(target_family = "wasm"))]
impl SystemClock {
    pub fn new() -> SystemClock {
        SystemClock {
            origin: std::time::Instant::now(),
        }
    }
}

#[cfg(not(target_family = "wasm"))]
impl Default for SystemClock {
    fn default() -> Self {
        SystemClock::new()
    }
}

#[cfg(not(target_family = "wasm"))]
impl Clock for SystemClock {
    fn now(&self) -> Duration {
        self.origin.elapsed()
    }
}

/// A clock that never advances: a watchdog over it never fires (hosts without a clock).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoClock;

impl Clock for NoClock {
    fn now(&self) -> Duration {
        Duration::ZERO
    }
}

/// A fired watchdog, as the operator sees it. Callers see only [`Incident::id`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Incident {
    /// Opaque, unique within the process: `inc-<16 hex digits>`.
    pub id: String,
    /// What was running, such as `query`.
    pub operation: String,
    /// The limit it ran under.
    pub limit: Duration,
    /// How long it had run when the watchdog stopped it.
    pub elapsed: Duration,
}

/// Where incidents go: the operator's side of a fired watchdog.
pub trait IncidentSink: Send + Sync {
    fn raise(&self, incident: &Incident);
}

/// An in-memory incident log.
#[derive(Debug, Default)]
pub struct IncidentLog {
    incidents: Mutex<Vec<Incident>>,
}

impl IncidentLog {
    pub const fn new() -> IncidentLog {
        IncidentLog {
            incidents: Mutex::new(Vec::new()),
        }
    }

    /// Every incident raised so far, oldest first.
    pub fn incidents(&self) -> Vec<Incident> {
        self.incidents
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl IncidentSink for IncidentLog {
    fn raise(&self, incident: &Incident) {
        self.incidents
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(incident.clone());
    }
}

static OPERATOR: IncidentLog = IncidentLog::new();

/// The process's operator incident log, where watchdogs without a sink of their own report.
pub fn operator_log() -> &'static IncidentLog {
    &OPERATOR
}

/// The guard stopped the work: the limit has passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Overrun;

/// What running work polls.
pub struct Guard<'a> {
    clock: &'a dyn Clock,
    start: Duration,
    limit: Duration,
}

impl Guard<'_> {
    /// `Err(Overrun)` once the limit has passed.
    ///
    /// # Errors
    ///
    /// [`Overrun`] when the time since the start exceeds the limit.
    pub fn check(&self) -> Result<(), Overrun> {
        if self.elapsed() > self.limit {
            Err(Overrun)
        } else {
            Ok(())
        }
    }

    fn elapsed(&self) -> Duration {
        self.clock.now().saturating_sub(self.start)
    }
}

static NEXT_INCIDENT: AtomicU64 = AtomicU64::new(1);

/// FNV-1a 64 of the bytes.
fn fnv(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// A wall-clock limit over a clock, reporting to a sink.
pub struct Watchdog<'a> {
    clock: &'a dyn Clock,
    sink: &'a dyn IncidentSink,
    limit: Duration,
}

impl<'a> Watchdog<'a> {
    pub fn new(clock: &'a dyn Clock, sink: &'a dyn IncidentSink, limit: Duration) -> Watchdog<'a> {
        Watchdog { clock, sink, limit }
    }

    /// The limit.
    pub fn limit(&self) -> Duration {
        self.limit
    }

    /// The same watchdog with another limit.
    #[must_use]
    pub fn with_limit(&self, limit: Duration) -> Watchdog<'a> {
        Watchdog {
            clock: self.clock,
            sink: self.sink,
            limit,
        }
    }

    /// Runs `f`, which polls the guard it is given. When `f` stops with [`Overrun`], or returns
    /// after the limit has passed, one incident is raised and returned; otherwise `f`'s value.
    ///
    /// # Errors
    ///
    /// The raised [`Incident`].
    pub fn run<T>(
        &self,
        operation: &str,
        f: impl FnOnce(&Guard<'_>) -> Result<T, Overrun>,
    ) -> Result<T, Incident> {
        let guard = Guard {
            clock: self.clock,
            start: self.clock.now(),
            limit: self.limit,
        };
        let out = f(&guard);
        let elapsed = guard.elapsed();
        match out {
            Ok(v) if elapsed <= self.limit => Ok(v),
            _ => {
                let n = NEXT_INCIDENT.fetch_add(1, Ordering::Relaxed);
                let mut seed = n.to_le_bytes().to_vec();
                seed.extend_from_slice(&elapsed.as_nanos().to_le_bytes());
                seed.extend_from_slice(operation.as_bytes());
                let incident = Incident {
                    id: format!("inc-{:016x}", fnv(&seed)),
                    operation: operation.to_string(),
                    limit: self.limit,
                    elapsed,
                };
                self.sink.raise(&incident);
                Err(incident)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    /// A clock that advances by a fixed step at every reading.
    struct Stepping {
        step: Duration,
        t: AtomicU64,
    }

    impl Clock for Stepping {
        fn now(&self) -> Duration {
            let ns = u64::try_from(self.step.as_nanos()).unwrap_or(u64::MAX);
            Duration::from_nanos(self.t.fetch_add(ns, Ordering::SeqCst))
        }
    }

    #[test]
    fn watchdog_fires_once_on_overrun() {
        let clock = Stepping {
            step: Duration::from_millis(10),
            t: AtomicU64::new(0),
        };
        let log = IncidentLog::new();
        let w = Watchdog::new(&clock, &log, Duration::from_millis(25));
        let r: Result<(), Incident> = w.run("test", |g| {
            loop {
                g.check()?;
            }
        });
        let inc = r.unwrap_err();
        assert!(inc.id.starts_with("inc-") && inc.id.len() == 20);
        assert_eq!(log.incidents(), vec![inc]);
    }

    #[test]
    fn watchdog_quiet_within_limit() {
        let log = IncidentLog::new();
        let w = Watchdog::new(&NoClock, &log, Duration::from_millis(1));
        assert_eq!(w.run("test", |g| g.check().map(|()| 7)), Ok(7));
        assert!(log.incidents().is_empty());
    }
}
