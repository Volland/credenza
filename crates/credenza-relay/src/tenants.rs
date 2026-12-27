//! One core instance per owner file (relay-host "One core instance per owner file", design D1):
//! each registered owner's tiramemsu file and blob directory, under names derived from the SHA-256
//! of the owner VID, opened by the same `cz-store` the owner's device uses. A tenant is its owner's
//! single writer: writes run one at a time, each at a node time later than every earlier one.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use cz_store::tiramemsu::LeaseClaim;
use cz_store::{NodeTime, OpenMode, OwnerStore, StoreHost, StoreName};
use cz_store_native::NativeHost;

use crate::RelayError;
use crate::system::SystemFile;

/// Node time: the relay's receive clock, epoch milliseconds.
pub trait NodeClock: Send + Sync {
    fn now_ms(&self) -> i64;
}

/// The system clock.
pub struct SystemClock;

impl NodeClock for SystemClock {
    fn now_ms(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
    }
}

/// A clock stopped at one node time: the time of the message being handled.
pub struct FixedNow(pub i64);

impl NodeClock for FixedNow {
    fn now_ms(&self) -> i64 {
        self.0
    }
}

/// The subject of the subscription leases in an owner file (P11, design D2): a live subscription
/// holds the lease on `(SUBSCRIPTIONS, holder)`, so the file is busy, and never evicted, until the
/// subscription releases it or stops renewing it and it expires.
pub const SUBSCRIPTIONS: &str = "urn:cz:relay:subscriptions";

/// One owner's core instance.
// @tg: implements:: [[openspec:relay-host#One core instance per owner file]]
pub struct Tenant {
    owner_vid: String,
    store: OwnerStore,
    /// The last node time handed out; held for the whole of a write.
    writer: Mutex<i64>,
    /// The latest expiry of the subscription leases live when they last changed: the file is busy
    /// at node time `t` while `t < busy_until`.
    busy_until: AtomicI64,
}

impl Tenant {
    pub fn owner_vid(&self) -> &str {
        &self.owner_vid
    }

    /// The owner's store, for reads.
    pub fn store(&self) -> &OwnerStore {
        &self.store
    }

    /// Runs `f` as the owner's single writer, at a node time later than every earlier write's:
    /// `max(clock, last + 1)`. Concurrent writes for one owner are applied in one order.
    // @tg: implements:: [[openspec:relay-host#One core instance per owner file]] {note: "single writer"}
    pub fn write<R>(&self, clock: &dyn NodeClock, f: impl FnOnce(&OwnerStore, NodeTime) -> R) -> R {
        let mut last = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let t = clock.now_ms().max(last.saturating_add(1));
        *last = t;
        f(&self.store, NodeTime(t))
    }

    /// Runs `f` holding the owner's writer, handing out no node time: no write for the owner
    /// starts or is in flight while it runs (a backup).
    pub fn quiesced<R>(&self, f: impl FnOnce(&OwnerStore) -> R) -> R {
        let _w = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        f(&self.store)
    }

    /// Opens or renews `holder`'s subscription (an IRI, such as the subscriber's VID) for
    /// `ttl_ms` from the write's node time: the P11 lease on `(SUBSCRIPTIONS, holder)`. Returns the
    /// node time it expires at. A subscriber renews before then; one that stops lets it expire.
    ///
    /// # Errors
    ///
    /// A store failure (`InvalidLease` when `ttl_ms` is not positive).
    // @tg: implements:: [[openspec:relay-host#Owner files open on demand]] {note: "live subscription as a lease"}
    // @tg: implements:: [[decisions-relay#Subscriptions hold leases in the owner file]]
    pub fn subscribe(
        &self,
        clock: &dyn NodeClock,
        holder: &str,
        ttl_ms: i64,
    ) -> Result<i64, RelayError> {
        self.write(clock, |store, at| {
            let until = at.0.saturating_add(ttl_ms);
            // the key is the holder, so no other holder can hold it: the claim is always granted
            let expires = match store.claim_lease(SUBSCRIPTIONS, holder, holder, at, until)? {
                LeaseClaim::Granted(l) | LeaseClaim::Held(l) => l.expires_at,
            };
            self.refresh_busy(at)?;
            Ok(expires)
        })
    }

    /// Ends `holder`'s subscription; false when it holds none.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub fn unsubscribe(&self, clock: &dyn NodeClock, holder: &str) -> Result<bool, RelayError> {
        self.write(clock, |store, at| {
            let released = store.release_lease(SUBSCRIPTIONS, holder, holder)?;
            self.refresh_busy(at)?;
            Ok(released)
        })
    }

    /// The subscriptions live at node time `now`, as `(holder, expiry)`.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub fn subscriptions(&self, now: i64) -> Result<Vec<(String, i64)>, RelayError> {
        Ok(self
            .store
            .live_leases(SUBSCRIPTIONS, NodeTime(now))?
            .into_iter()
            .map(|(k, l)| (k, l.expires_at))
            .collect())
    }

    /// True while a subscription lease is live at node time `now`.
    pub fn subscribed_at(&self, now: i64) -> bool {
        now < self.busy_until.load(Ordering::Relaxed)
    }

    fn refresh_busy(&self, at: NodeTime) -> Result<(), RelayError> {
        let until = self
            .store
            .live_leases(SUBSCRIPTIONS, at)?
            .iter()
            .map(|(_, l)| l.expires_at)
            .max()
            .unwrap_or(i64::MIN);
        self.busy_until.store(until, Ordering::Relaxed);
        Ok(())
    }
}

/// The tiramemsu origin number of every owner file the relay holds (the node origin); the owner's
/// core file takes [`OWNER_ORIGIN`]. Distinct numbers are what let the two files merge each
/// other's change sets (export now, owner sync in M3).
pub const RELAY_ORIGIN: u16 = 2;
/// The tiramemsu origin number of the owner's core file (the owner origin).
pub const OWNER_ORIGIN: u16 = 1;

/// The default cap on open owner files (design D2).
pub const DEFAULT_MAX_OPEN_OWNERS: usize = 1024;

struct Slot {
    tenant: Arc<Tenant>,
    /// The pool tick of the last access: the LRU order.
    used: u64,
}

#[derive(Default)]
struct Open {
    slots: BTreeMap<StoreName, Slot>,
    tick: u64,
}

/// The highest node time recorded in `store` (`receivedAt` of every item), so a reopened instance
/// hands out node times greater than every one before it closed.
pub(crate) fn high_water(store: &OwnerStore) -> Result<i64, RelayError> {
    let view = store.db().now();
    let Some(p) = view.encode(&cz_store::tiramemsu::Value::iri(
        cz_store::vocab::RECEIVED_AT,
    ))?
    else {
        return Ok(i64::MIN);
    };
    let mut hw = i64::MIN;
    for t in view.triples(None, Some(p), None)? {
        if let cz_store::tiramemsu::Value::Int(n) = view.decode(t.o)? {
            hw = hw.max(n);
        }
    }
    Ok(hw)
}

/// The open owner instances of a relay (relay-host "Owner files open on demand", design D2): a
/// file opens when something for its owner arrives, at most `maxOpenOwners` stay open, and the
/// least recently used idle one is closed to make room. An instance is busy, and never evicted,
/// while anything outside the pool holds its handle (a write in progress, an open transaction) or
/// while a subscription lease in its file is live at the pool's node clock ([`Tenant::subscribe`]).
/// When every file is busy the new one opens above the cap, a capacity warning is counted, and the
/// pool trims back to the cap at its next access after a file goes idle.
pub struct TenantPool {
    host: Arc<NativeHost>,
    open: Mutex<Open>,
    max_open: AtomicUsize,
    capacity_warnings: AtomicU64,
    /// The node clock subscription leases are judged by.
    clock: RwLock<Arc<dyn NodeClock>>,
}

impl TenantPool {
    /// Owner files live under `<root>/owners` (`graphs/`, `blobs/`, `locks/`, `erasure-logs/`).
    pub fn new(root: &Path) -> TenantPool {
        TenantPool {
            host: Arc::new(NativeHost::new(root.join("owners"))),
            open: Mutex::new(Open::default()),
            max_open: AtomicUsize::new(DEFAULT_MAX_OPEN_OWNERS),
            capacity_warnings: AtomicU64::new(0),
            clock: RwLock::new(Arc::new(SystemClock)),
        }
    }

    /// Sets the node clock subscription leases are judged by (the system clock by default).
    pub fn set_clock(&self, clock: Arc<dyn NodeClock>) {
        *self.clock.write().unwrap_or_else(PoisonError::into_inner) = clock;
    }

    fn now_ms(&self) -> i64 {
        self.clock
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .now_ms()
    }

    /// Sets `maxOpenOwners` (at least 1).
    pub fn set_max_open(&self, n: usize) {
        self.max_open.store(n.max(1), Ordering::Relaxed);
    }

    /// How many times a file opened above the cap because every open file was busy.
    pub fn capacity_warnings(&self) -> u64 {
        self.capacity_warnings.load(Ordering::Relaxed)
    }

    /// How many owner files are open now.
    pub fn open_count(&self) -> usize {
        self.lock().slots.len()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Open> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Closes least recently used idle files, other than `keep`, until at most `maxOpenOwners`
    /// are open. A file is idle when the pool holds its only handle and no subscription lease in
    /// it is live at node time `now`. Returns whether the cap was reached.
    fn trim(&self, open: &mut Open, keep: Option<&StoreName>, now: i64) -> bool {
        let max = self.max_open.load(Ordering::Relaxed);
        while open.slots.len() > max {
            let victim = open
                .slots
                .iter()
                .filter(|(n, s)| {
                    Some(*n) != keep
                        && Arc::strong_count(&s.tenant) == 1
                        && !s.tenant.subscribed_at(now)
                })
                .min_by_key(|(_, s)| s.used)
                .map(|(n, _)| *n);
            match victim {
                // dropping the last handle flushes and closes the file and releases its lock
                Some(n) => drop(open.slots.remove(&n)),
                None => return false,
            }
        }
        true
    }

    pub fn host(&self) -> &NativeHost {
        &self.host
    }

    /// The host, shared (a restore opens the new file through it).
    pub fn host_arc(&self) -> Arc<dyn cz_store::StoreHost> {
        self.host.clone()
    }

    /// Closes `owner_vid`'s instance, if open.
    ///
    /// # Errors
    ///
    /// An I/O error of kind `ResourceBusy` when the instance is in use.
    pub fn close(&self, owner_vid: &str) -> Result<(), RelayError> {
        let name = StoreName::for_vid(owner_vid);
        let mut open = self.lock();
        if let Some(slot) = open.slots.get(&name)
            && Arc::strong_count(&slot.tenant) > 1
        {
            return Err(RelayError::Io(std::io::Error::new(
                std::io::ErrorKind::ResourceBusy,
                "owner file in use",
            )));
        }
        drop(open.slots.remove(&name));
        Ok(())
    }

    /// Creates the owner file of a newly registered owner and opens its instance.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub fn create(&self, owner_vid: &str) -> Result<Arc<Tenant>, RelayError> {
        self.get(owner_vid, OpenMode::Create)
    }

    /// The instance of a registered owner, opening its file when it is not open.
    ///
    /// # Errors
    ///
    /// `UnknownOwner` when `owner_vid` is not registered (or has offboarded), or a store failure.
    pub fn tenant(&self, system: &SystemFile, owner_vid: &str) -> Result<Arc<Tenant>, RelayError> {
        Ok(self.tenant_opened(system, owner_vid)?.0)
    }

    /// As [`TenantPool::tenant`], and whether the file opened now (it was not open before).
    ///
    /// # Errors
    ///
    /// As [`TenantPool::tenant`].
    pub fn tenant_opened(
        &self,
        system: &SystemFile,
        owner_vid: &str,
    ) -> Result<(Arc<Tenant>, bool), RelayError> {
        match system.registration(owner_vid)? {
            Some(r) if r.offboarded_at.is_none() => self.get_opened(owner_vid, OpenMode::Write),
            _ => Err(RelayError::UnknownOwner),
        }
    }

    /// The instances open now, for the per-tenant tick.
    pub fn open_tenants(&self) -> Vec<Arc<Tenant>> {
        self.lock()
            .slots
            .values()
            .map(|s| Arc::clone(&s.tenant))
            .collect()
    }

    /// The node time of the pool's clock.
    pub fn now(&self) -> i64 {
        self.now_ms()
    }

    /// The instance of an owner whose data is still held, offboarded or not: the caller checked
    /// the grace period ([`Relay::export_owner`](crate::Relay::export_owner)). No message path
    /// uses it.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub(crate) fn open_held(&self, owner_vid: &str) -> Result<Arc<Tenant>, RelayError> {
        self.get(owner_vid, OpenMode::Write)
    }

    /// The instance serving `receiver`, found through the routing table alone.
    ///
    /// # Errors
    ///
    /// `UnknownOwner` when no route exists, or as [`TenantPool::tenant`].
    pub fn for_receiver(
        &self,
        system: &SystemFile,
        receiver: &str,
    ) -> Result<Arc<Tenant>, RelayError> {
        let owner = system.route(receiver)?.ok_or(RelayError::UnknownOwner)?;
        self.tenant(system, &owner)
    }

    /// Closes `owner_vid`'s instance and deletes its owner file, blob directory and lock: undoes a
    /// [`TenantPool::create`] whose onboarding failed, and clears a registered owner's file for a
    /// restore ([`Relay::restore_owner`](crate::Relay::restore_owner)), which reads its erasure
    /// log first.
    ///
    /// # Errors
    ///
    /// An I/O failure.
    pub fn discard(&self, owner_vid: &str) -> Result<(), RelayError> {
        let name = StoreName::for_vid(owner_vid);
        drop(self.lock().slots.remove(&name));
        for f in [self.host.graph_path(&name), self.host.lock_path(&name)] {
            if f.exists() {
                std::fs::remove_file(&f)?;
            }
        }
        for sidecar in ["-wal", "-shm", "-journal"] {
            let mut f = self.host.graph_path(&name).into_os_string();
            f.push(sidecar);
            let f = std::path::PathBuf::from(f);
            if f.exists() {
                std::fs::remove_file(&f)?;
            }
        }
        let blobs = self.host.blob_dir(&name);
        if blobs.exists() {
            std::fs::remove_dir_all(&blobs)?;
        }
        Ok(())
    }

    /// Whether `owner_vid`'s file is open now.
    pub fn is_open(&self, owner_vid: &str) -> bool {
        self.lock()
            .slots
            .contains_key(&StoreName::for_vid(owner_vid))
    }

    // @tg: implements:: [[openspec:relay-host#Owner files open on demand]]
    fn get(&self, owner_vid: &str, mode: OpenMode) -> Result<Arc<Tenant>, RelayError> {
        Ok(self.get_opened(owner_vid, mode)?.0)
    }

    fn get_opened(
        &self,
        owner_vid: &str,
        mode: OpenMode,
    ) -> Result<(Arc<Tenant>, bool), RelayError> {
        let name = StoreName::for_vid(owner_vid);
        let now = self.now_ms();
        let mut open = self.lock();
        open.tick = open.tick.saturating_add(1);
        let tick = open.tick;
        if let Some(slot) = open.slots.get_mut(&name) {
            slot.used = tick;
            let t = Arc::clone(&slot.tenant);
            self.trim(&mut open, Some(&name), now);
            return Ok((t, false));
        }
        let host: Arc<dyn StoreHost> = self.host.clone();
        let store = OwnerStore::open(host, owner_vid, mode)?;
        if mode == OpenMode::Create {
            store.db().set_origin(RELAY_ORIGIN)?;
        }
        let last = high_water(&store)?;
        let t = Arc::new(Tenant {
            owner_vid: owner_vid.to_string(),
            store,
            writer: Mutex::new(last),
            busy_until: AtomicI64::new(i64::MIN),
        });
        // subscription leases outlive a close and a restart: a reopened file is busy until they
        // are released or expire
        t.refresh_busy(NodeTime(now))?;
        open.slots.insert(
            name,
            Slot {
                tenant: Arc::clone(&t),
                used: tick,
            },
        );
        if !self.trim(&mut open, Some(&name), now) {
            self.capacity_warnings.fetch_add(1, Ordering::Relaxed);
            eprintln!(
                "credenza-relay: capacity warning: {} owner files open, every one busy (maxOpenOwners {})",
                open.slots.len(),
                self.max_open.load(Ordering::Relaxed)
            );
        }
        Ok((t, true))
    }
}
