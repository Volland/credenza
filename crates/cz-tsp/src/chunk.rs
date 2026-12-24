//! Data above the inline limit (tsp-messaging "Large data travels in CID-addressed chunks",
//! design D10 and D17): the sender splits it into `credenza/chunk/v1` TSP messages of at most
//! the inline limit, each naming `dataCid`, its index and the count, and sends the message after
//! them. The receiver assembles per `(sender, dataCid)` within the relay's assembly window of node
//! time from the first chunk, and admits the message only once the assembled bytes hash to
//! `dataCid`. Chunks from another sender never complete an upload: they are another assembly.

use std::collections::BTreeMap;

use cz_model::Time;
use cz_model::wire::{Chunk, Payload, WireError, decode_chunk, encode_chunk, encode_payload};
use cz_store::Cid;

use crate::envelope::{DEFAULT_INLINE_LIMIT, MAX_INLINE_LIMIT};
use crate::rules;

/// The assembly window by default: 10 minutes of node time.
pub const DEFAULT_WINDOW_MS: u64 = 10 * 60_000;
/// The shortest window a relay may set: 1 minute.
pub const MIN_WINDOW_MS: u64 = 60_000;
/// The longest window a relay may set: 60 minutes.
pub const MAX_WINDOW_MS: u64 = 60 * 60_000;
/// The largest assembled data: ingest's 64 MiB ceiling.
pub const MAX_ASSEMBLED: u64 = 64 << 20;
/// What a message payload needs beside its base64url data (the 16 KiB message, signature and
/// wrapper), when deciding whether data fits inline.
pub const MESSAGE_ALLOWANCE: usize = 24 << 10;

/// A relay's assembly window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssemblyWindow(u64);

impl Default for AssemblyWindow {
    fn default() -> Self {
        AssemblyWindow(DEFAULT_WINDOW_MS)
    }
}

impl AssemblyWindow {
    /// A window of `minutes`, from 1 to 60.
    pub fn minutes(minutes: u64) -> Option<AssemblyWindow> {
        let ms = minutes.checked_mul(60_000)?;
        (MIN_WINDOW_MS..=MAX_WINDOW_MS)
            .contains(&ms)
            .then_some(AssemblyWindow(ms))
    }

    pub fn ms(&self) -> u64 {
        self.0
    }
}

/// Splits data into chunk payloads of at most the inline limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chunker {
    inline: usize,
}

impl Default for Chunker {
    fn default() -> Self {
        Chunker {
            inline: DEFAULT_INLINE_LIMIT,
        }
    }
}

impl Chunker {
    /// A chunker for a receiver whose inline limit is `inline` (clamped to `1..=4 MiB`).
    pub fn new(inline: usize) -> Chunker {
        Chunker {
            inline: inline.clamp(1, MAX_INLINE_LIMIT),
        }
    }

    /// Whether `len` bytes of data must travel in chunks: their base64url form and the message
    /// beside it would exceed the inline limit.
    pub fn needs_chunks(&self, len: usize) -> bool {
        len.div_ceil(3)
            .saturating_mul(4)
            .saturating_add(MESSAGE_ALLOWANCE)
            > self.inline
    }

    /// The chunk payloads of `data`, in order.
    ///
    /// # Errors
    ///
    /// [`WireError`] when a header has no JCS form.
    // @tg: implements:: [[openspec:tsp-messaging#Large data travels in CID-addressed chunks]]
    pub fn split(&self, data: &[u8]) -> Result<Vec<Vec<u8>>, WireError> {
        let cid = Cid::of(data).to_string();
        let parts: Vec<&[u8]> = data.chunks(self.inline).collect();
        let count = u32::try_from(parts.len())
            .map_err(|_| WireError::PayloadMalformed("too many chunks".into()))?;
        parts
            .into_iter()
            .zip(0u32..)
            .map(|(bytes, index)| {
                encode_chunk(&Chunk {
                    data_cid: cid.clone(),
                    index,
                    count,
                    bytes: bytes.to_vec(),
                })
            })
            .collect()
    }
}

#[derive(Debug)]
struct Assembly {
    first_at: Time,
    count: u32,
    parts: BTreeMap<u32, Vec<u8>>,
    /// The message naming this data, if it arrived before the last chunk.
    message: Option<Payload>,
    /// The assembled bytes, once complete and hashing to the CID.
    complete: Option<Vec<u8>>,
}

/// What the assembler did with a chunk or a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Assembled {
    /// Waiting for more chunks (or for the message).
    Waiting,
    /// The message with its assembled data inline, ready for admission.
    Ready(Vec<u8>),
}

/// An upload that did not complete in time: its partial chunks were discarded, and a receipt
/// records `(admission, "data-incomplete")`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expired {
    pub sender: String,
    pub data_cid: String,
    pub received: usize,
    pub count: u32,
}

/// Assembles chunk uploads per `(sender, dataCid)`.
#[derive(Debug)]
pub struct Assembler {
    inline: usize,
    window: AssemblyWindow,
    open: BTreeMap<(String, String), Assembly>,
}

impl Assembler {
    pub fn new(inline: usize, window: AssemblyWindow) -> Assembler {
        Assembler {
            inline: inline.clamp(1, MAX_INLINE_LIMIT),
            window,
            open: BTreeMap::new(),
        }
    }

    /// Assemblies in progress.
    pub fn len(&self) -> usize {
        self.open.len()
    }

    pub fn is_empty(&self) -> bool {
        self.open.is_empty()
    }

    fn entry(&mut self, sender: &str, cid: &str, count: u32, now: Time) -> &mut Assembly {
        self.open
            .entry((sender.to_string(), cid.to_string()))
            .or_insert_with(|| Assembly {
                first_at: now,
                count,
                parts: BTreeMap::new(),
                message: None,
                complete: None,
            })
    }

    /// Takes one chunk payload from `sender` at node time `now`.
    ///
    /// # Errors
    ///
    /// The refusal rule: `payload-malformed` (bad chunk, a count that disagrees, a chunk over the
    /// inline limit or an upload over 64 MiB), `data-cid-mismatch` (assembled bytes that do not
    /// hash to the CID; the assembly is discarded).
    // @tg: implements:: [[openspec:tsp-messaging#Payload data is referenced by CID]] {note: "assembled chunks hash to dataCid"}
    pub fn chunk(
        &mut self,
        sender: &str,
        payload: &[u8],
        now: Time,
    ) -> Result<Assembled, &'static str> {
        let c = decode_chunk(payload).map_err(|_| rules::PAYLOAD_MALFORMED)?;
        if c.bytes.len() > self.inline
            || u64::from(c.count).saturating_mul(u64::try_from(self.inline).unwrap_or(u64::MAX))
                > MAX_ASSEMBLED.saturating_add(u64::try_from(self.inline).unwrap_or(u64::MAX))
            || Cid::parse(&c.data_cid).is_err()
        {
            return Err(rules::PAYLOAD_MALFORMED);
        }
        let a = self.entry(sender, &c.data_cid, c.count, now);
        if a.count != c.count {
            return Err(rules::PAYLOAD_MALFORMED);
        }
        a.parts.entry(c.index).or_insert(c.bytes);
        if a.complete.is_none() && u32::try_from(a.parts.len()).ok() == Some(a.count) {
            let data: Vec<u8> = a.parts.values().flatten().copied().collect();
            if !Cid::parse(&c.data_cid).is_ok_and(|cid| cid.matches(&data)) {
                self.open.remove(&(sender.to_string(), c.data_cid));
                return Err(rules::DATA_CID_MISMATCH);
            }
            a.parts.clear();
            a.complete = Some(data);
        }
        self.ready(sender, &c.data_cid)
    }

    /// Takes a message from `sender` whose data travels in chunks (it names `dataCid` and
    /// carries no `data`).
    ///
    /// # Errors
    ///
    /// `payload-malformed` when it names no `dataCid`.
    pub fn message(
        &mut self,
        sender: &str,
        payload: Payload,
        now: Time,
    ) -> Result<Assembled, &'static str> {
        let Some(cid) = payload.message.data_cid.clone() else {
            return Err(rules::PAYLOAD_MALFORMED);
        };
        let a = self.entry(sender, &cid, 0, now);
        a.message = Some(payload);
        self.ready(sender, &cid)
    }

    fn ready(&mut self, sender: &str, cid: &str) -> Result<Assembled, &'static str> {
        let key = (sender.to_string(), cid.to_string());
        let done = self
            .open
            .get(&key)
            .is_some_and(|a| a.complete.is_some() && a.message.is_some());
        if !done {
            return Ok(Assembled::Waiting);
        }
        let Some(a) = self.open.remove(&key) else {
            return Ok(Assembled::Waiting);
        };
        let (Some(data), Some(m)) = (a.complete, a.message) else {
            return Ok(Assembled::Waiting);
        };
        let inline = cz_ingest::encode_base64url(&data);
        encode_payload(&m.message, &m.author_sig, Some(&inline))
            .map(Assembled::Ready)
            .map_err(|_| rules::PAYLOAD_MALFORMED)
    }

    /// Discards every assembly whose window has passed at node time `now`.
    // @tg: implements:: [[openspec:tsp-messaging#Large data travels in CID-addressed chunks]] {note: "assembly window"}
    pub fn expire(&mut self, now: Time) -> Vec<Expired> {
        let window = self.window.ms();
        let due: Vec<(String, String)> = self
            .open
            .iter()
            .filter(|(_, a)| now >= a.first_at.saturating_add(window))
            .map(|(k, _)| k.clone())
            .collect();
        due.into_iter()
            .filter_map(|k| {
                let a = self.open.remove(&k)?;
                Some(Expired {
                    sender: k.0,
                    data_cid: k.1,
                    received: a.parts.len(),
                    count: a.count,
                })
            })
            .collect()
    }
}
