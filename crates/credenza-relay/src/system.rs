//! The relay's system file (relay-host "The system file holds only routing, quotas and
//! registry", design D1): a tiramemsu file of its own, beside the owner files, holding the owner
//! registry (owner VID, store name, node delegation grant id, onboarding and offboarding times)
//! and the routing table from receiver VID to owner. Quota settings and counters and tombstones
//! join it in later tasks. It never holds record content, projections, receipts or owner-custody
//! bytes: nothing here is written from a message's payload.
//!
//! Subjects are named by the SHA-256 of the VID they describe, so the file's IRIs reveal no VID.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use cz_store::StoreName;
use cz_store::tiramemsu::{Backend, Db, ObjectId, OpenOptions, TxOptions, Valid, Value, View};

use crate::RelayError;

/// The owner registry entry of a subject.
pub const OWNER_VID: &str = "urn:cz:relay:ownerVid";
/// The owner's store name (hex), which names its graph file and blob directory.
pub const STORE: &str = "urn:cz:relay:store";
/// The id of the node delegation grant the owner onboarded with.
pub const GRANT: &str = "urn:cz:relay:grant";
pub const ONBOARDED_AT: &str = "urn:cz:relay:onboardedAt";
pub const OFFBOARDED_AT: &str = "urn:cz:relay:offboardedAt";
/// A route subject's receiver VID.
pub const RECEIVER: &str = "urn:cz:relay:receiver";
/// A route subject's owner subject.
pub const ROUTES_TO: &str = "urn:cz:relay:routesTo";

/// Every predicate the system file may hold: what its audit (`tests/system_file.rs`) accepts.
pub const PREDICATES: &[&str] = &[
    OWNER_VID,
    STORE,
    GRANT,
    ONBOARDED_AT,
    OFFBOARDED_AT,
    RECEIVER,
    ROUTES_TO,
];

/// The subject of an owner's registry entry.
pub fn owner_iri(owner_vid: &str) -> String {
    format!(
        "urn:cz:relay:owner:{}",
        StoreName::for_vid(owner_vid).as_hex()
    )
}

/// The subject of a receiver VID's route.
pub fn route_iri(receiver: &str) -> String {
    format!(
        "urn:cz:relay:route:{}",
        StoreName::for_vid(receiver).as_hex()
    )
}

/// An owner hosted by the relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    pub owner_vid: String,
    /// The node delegation grant id the owner onboarded with.
    pub grant_id: String,
    /// Node time of onboarding (ms).
    pub onboarded_at: i64,
    /// Node time of offboarding, once the owner left.
    pub offboarded_at: Option<i64>,
}

/// The system file.
pub struct SystemFile {
    db: Db,
    path: PathBuf,
    writer: Mutex<()>,
}

fn objects(view: &View<'_>, s: ObjectId, p: &str) -> Result<Vec<Value>, RelayError> {
    let Some(p) = view.encode(&Value::iri(p))? else {
        return Ok(Vec::new());
    };
    view.triples(Some(s), Some(p), None)?
        .into_iter()
        .map(|t| Ok(view.decode(t.o)?))
        .collect()
}

fn one(view: &View<'_>, s: ObjectId, p: &str) -> Result<Option<Value>, RelayError> {
    Ok(objects(view, s, p)?.into_iter().next())
}

fn text(v: Option<Value>) -> Option<String> {
    match v {
        Some(Value::Str(s)) => Some(s),
        _ => None,
    }
}

fn int(v: Option<Value>) -> Option<i64> {
    match v {
        Some(Value::Int(n)) => Some(n),
        _ => None,
    }
}

/// Replace every `(s, p, ?)` live now by `o`.
fn set(
    tx: &mut cz_store::tiramemsu::Tx<'_>,
    s: &str,
    p: &str,
    o: Value,
) -> cz_store::tiramemsu::Result<()> {
    let sid = tx.encode(Value::iri(s))?;
    let pid = tx.encode(Value::iri(p))?;
    tx.retract_matching(Some(sid), Some(pid), None)?;
    tx.assert(sid, pid, o, Valid::ALWAYS)?;
    Ok(())
}

impl SystemFile {
    /// The path of the system file under the relay root.
    pub fn path_in(root: &Path) -> PathBuf {
        root.join("system").join("system.tm")
    }

    /// Opens the system file under `root`, creating it when absent.
    ///
    /// # Errors
    ///
    /// An I/O or graph failure.
    pub fn open(root: &Path) -> Result<SystemFile, RelayError> {
        let path = Self::path_in(root);
        let db = if path.exists() {
            Db::open(&path, OpenOptions::default())?
        } else {
            std::fs::create_dir_all(root.join("system"))?;
            Db::create(&path, Backend::Sqlite, OpenOptions::default())?
        };
        Ok(SystemFile {
            db,
            path,
            writer: Mutex::new(()),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn transact(
        &self,
        f: impl FnOnce(&mut cz_store::tiramemsu::Tx<'_>) -> cz_store::tiramemsu::Result<()>,
    ) -> Result<(), RelayError> {
        let _w = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        self.db.transact(TxOptions::default(), f)?;
        Ok(())
    }

    /// Registers an owner and routes its own VID to it. Registering again updates the grant and
    /// the onboarding time and clears an offboarding.
    ///
    /// # Errors
    ///
    /// A graph failure.
    pub fn register(&self, r: &Registration) -> Result<(), RelayError> {
        let owner = owner_iri(&r.owner_vid);
        let store = StoreName::for_vid(&r.owner_vid).as_hex();
        self.transact(|tx| {
            set(tx, &owner, OWNER_VID, Value::str(r.owner_vid.as_str()))?;
            set(tx, &owner, STORE, Value::str(store.as_str()))?;
            set(tx, &owner, GRANT, Value::str(r.grant_id.as_str()))?;
            set(tx, &owner, ONBOARDED_AT, Value::Int(r.onboarded_at))?;
            let sid = tx.encode(Value::iri(owner.as_str()))?;
            let pid = tx.encode(Value::iri(OFFBOARDED_AT))?;
            tx.retract_matching(Some(sid), Some(pid), None)?;
            if let Some(t) = r.offboarded_at {
                tx.assert(sid, pid, Value::Int(t), Valid::ALWAYS)?;
            }
            let route = route_iri(&r.owner_vid);
            set(tx, &route, RECEIVER, Value::str(r.owner_vid.as_str()))?;
            set(tx, &route, ROUTES_TO, Value::iri(owner.as_str()))?;
            Ok(())
        })
    }

    /// The registration of `owner_vid`, if it was ever onboarded.
    ///
    /// # Errors
    ///
    /// A graph failure.
    pub fn registration(&self, owner_vid: &str) -> Result<Option<Registration>, RelayError> {
        let view = self.db.now();
        let Some(s) = view.encode(&Value::iri(owner_iri(owner_vid)))? else {
            return Ok(None);
        };
        self.read_registration(&view, s)
    }

    fn read_registration(
        &self,
        view: &View<'_>,
        s: ObjectId,
    ) -> Result<Option<Registration>, RelayError> {
        let Some(owner_vid) = text(one(view, s, OWNER_VID)?) else {
            return Ok(None);
        };
        Ok(Some(Registration {
            owner_vid,
            grant_id: text(one(view, s, GRANT)?).unwrap_or_default(),
            onboarded_at: int(one(view, s, ONBOARDED_AT)?).unwrap_or(0),
            offboarded_at: int(one(view, s, OFFBOARDED_AT)?),
        }))
    }

    /// Every registered owner, by owner VID.
    ///
    /// # Errors
    ///
    /// A graph failure.
    pub fn owners(&self) -> Result<Vec<Registration>, RelayError> {
        let view = self.db.now();
        let Some(p) = view.encode(&Value::iri(OWNER_VID))? else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for t in view.triples(None, Some(p), None)? {
            if let Some(r) = self.read_registration(&view, t.s)? {
                out.push(r);
            }
        }
        out.sort_by(|a, b| a.owner_vid.cmp(&b.owner_vid));
        out.dedup_by(|a, b| a.owner_vid == b.owner_vid);
        Ok(out)
    }

    /// Routes messages for `receiver` (an agent, pairwise or node-facing VID of the owner) to
    /// `owner_vid`'s instance.
    ///
    /// # Errors
    ///
    /// `UnknownOwner` when `owner_vid` is not registered, or a graph failure.
    pub fn add_route(&self, receiver: &str, owner_vid: &str) -> Result<(), RelayError> {
        if self.registration(owner_vid)?.is_none() {
            return Err(RelayError::UnknownOwner);
        }
        let route = route_iri(receiver);
        let owner = owner_iri(owner_vid);
        self.transact(|tx| {
            set(tx, &route, RECEIVER, Value::str(receiver))?;
            set(tx, &route, ROUTES_TO, Value::iri(owner.as_str()))?;
            Ok(())
        })
    }

    /// The owner VID whose instance serves `receiver`, read from the routing table alone (no
    /// owner file is opened).
    ///
    /// # Errors
    ///
    /// A graph failure.
    pub fn route(&self, receiver: &str) -> Result<Option<String>, RelayError> {
        let view = self.db.now();
        let Some(r) = view.encode(&Value::iri(route_iri(receiver)))? else {
            return Ok(None);
        };
        let Some(Value::Iri(owner)) = one(&view, r, ROUTES_TO)? else {
            return Ok(None);
        };
        let Some(o) = view.encode(&Value::iri(owner))? else {
            return Ok(None);
        };
        Ok(text(one(&view, o, OWNER_VID)?))
    }

    /// Every statement live now, decoded as `(subject, predicate, object)` debug strings: the
    /// dump the system-file audit reads.
    ///
    /// # Errors
    ///
    /// A graph failure.
    pub fn dump(&self) -> Result<Vec<(String, String, String)>, RelayError> {
        let view = self.db.now();
        view.triples(None, None, None)?
            .into_iter()
            .map(|t| {
                Ok((
                    format!("{:?}", view.decode(t.s)?),
                    format!("{:?}", view.decode(t.p)?),
                    format!("{:?}", view.decode(t.o)?),
                ))
            })
            .collect()
    }
}
