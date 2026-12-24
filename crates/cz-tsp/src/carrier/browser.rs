//! The browser carrier's protocol, without I/O (tsp-messaging "Browser carriers resume from a
//! stored cursor"): a browser receives from its relay over a streaming `fetch` of the SDK's HTTP
//! transport (an event stream, `id:` the relay's monotonic sequence, `data:` the CESR-T base64url
//! TSP message) and resumes after a reload with `Last-Event-ID` from a cursor it persisted. The
//! relay resumes from that header only: a cursor in the URL (`?cursor=`, `?lastEventId=`) is
//! ignored, so URLs (which logs and referrers keep) carry no position.
//!
//! The wasm32 glue ([`super::web`]) performs the requests this module builds.

use std::collections::BTreeMap;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use url::Url;

/// The header a client resumes with.
pub const LAST_EVENT_ID: &str = "Last-Event-ID";
/// The longest event-stream line read (a TSP message of the 4 MiB limit plus framing, in
/// base64url).
pub const MAX_LINE: usize = (4 << 20) / 3 * 4 + (128 << 10);

/// A request for the host's `fetch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchRequest {
    pub method: &'static str,
    pub url: Url,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

/// Where a browser keeps its cursor per relay endpoint (IndexedDB or OPFS in the browser).
pub trait CursorStore {
    fn load(&self, endpoint: &Url) -> Option<u64>;
    fn save(&mut self, endpoint: &Url, cursor: u64);
}

/// A cursor store in memory (tests; a page without persistence).
#[derive(Debug, Clone, Default)]
pub struct MemoryCursors(BTreeMap<String, u64>);

impl CursorStore for MemoryCursors {
    fn load(&self, endpoint: &Url) -> Option<u64> {
        self.0.get(endpoint.as_str()).copied()
    }
    fn save(&mut self, endpoint: &Url, cursor: u64) {
        self.0.insert(endpoint.to_string(), cursor);
    }
}

/// One event of the stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub id: Option<u64>,
    pub data: String,
}

/// An incremental `text/event-stream` parser: feed it the body as it arrives.
#[derive(Debug, Default)]
pub struct EventParser {
    line: Vec<u8>,
    id: Option<u64>,
    data: Option<String>,
    overflow: bool,
}

impl EventParser {
    pub fn new() -> EventParser {
        EventParser::default()
    }

    /// The events completed by `chunk`.
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<Event> {
        let mut out = Vec::new();
        for &b in chunk {
            if b == b'\n' {
                let line = std::mem::take(&mut self.line);
                let overflow = std::mem::take(&mut self.overflow);
                if !overflow {
                    self.line_done(&line, &mut out);
                }
            } else if self.line.len() < MAX_LINE {
                self.line.push(b);
            } else {
                self.overflow = true;
            }
        }
        out
    }

    fn line_done(&mut self, line: &[u8], out: &mut Vec<Event>) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            if let Some(data) = self.data.take() {
                out.push(Event { id: self.id, data });
            }
            return;
        }
        let Ok(line) = std::str::from_utf8(line) else {
            return;
        };
        let (field, value) = line.split_once(':').unwrap_or((line, ""));
        let value = value.strip_prefix(' ').unwrap_or(value);
        match field {
            "id" => self.id = value.parse().ok(),
            "data" => {
                let d = self.data.get_or_insert_with(String::new);
                if !d.is_empty() {
                    d.push('\n');
                }
                d.push_str(value);
            }
            _ => {}
        }
    }
}

/// A browser's receiving side for one relay endpoint.
#[derive(Debug)]
pub struct BrowserCarrier<S: CursorStore> {
    endpoint: Url,
    cursors: S,
    parser: EventParser,
}

impl<S: CursorStore> BrowserCarrier<S> {
    pub fn new(endpoint: Url, cursors: S) -> BrowserCarrier<S> {
        BrowserCarrier {
            endpoint,
            cursors,
            parser: EventParser::new(),
        }
    }

    pub fn cursors(&self) -> &S {
        &self.cursors
    }

    /// The streaming request that opens (or, after a reload, resumes) the event stream: the
    /// persisted cursor goes in `Last-Event-ID`, never in the URL.
    // @tg: implements:: [[openspec:tsp-messaging#Browser carriers resume from a stored cursor]]
    pub fn open(&mut self) -> FetchRequest {
        self.parser = EventParser::new();
        let mut headers = vec![("Accept".to_string(), "text/event-stream".to_string())];
        if let Some(c) = self.cursors.load(&self.endpoint) {
            headers.push((LAST_EVENT_ID.to_string(), c.to_string()));
        }
        let mut url = self.endpoint.clone();
        url.set_query(None);
        FetchRequest {
            method: "GET",
            url,
            headers,
            body: None,
        }
    }

    /// The TSP messages completed by a body chunk, each after the persisted cursor; the cursor
    /// advances and is persisted as each one is handed up. Events at or before the cursor (a
    /// relay replaying) are skipped.
    pub fn on_chunk(&mut self, chunk: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for ev in self.parser.feed(chunk) {
            let last = self.cursors.load(&self.endpoint);
            if let (Some(id), Some(last)) = (ev.id, last)
                && id <= last
            {
                continue;
            }
            let Ok(bytes) = Base64UrlUnpadded::decode_vec(&ev.data) else {
                continue;
            };
            if let Some(id) = ev.id {
                self.cursors.save(&self.endpoint, id);
            }
            out.push(bytes);
        }
        out
    }

    /// The request that sends a TSP message to the relay (the SDK's HTTP transport: the message
    /// as the POST body).
    pub fn send(&self, bytes: &[u8]) -> FetchRequest {
        FetchRequest {
            method: "POST",
            url: self.endpoint.clone(),
            headers: vec![(
                "Content-Type".to_string(),
                "application/octet-stream".to_string(),
            )],
            body: Some(bytes.to_vec()),
        }
    }

    /// The cumulative acknowledgement up to the persisted cursor (`POST /ack/<vid>`), if any.
    pub fn ack(&self, vid: &str) -> Option<FetchRequest> {
        let c = self.cursors.load(&self.endpoint)?;
        let mut url = self.endpoint.clone();
        url.set_path(&format!("/ack/{vid}"));
        url.set_query(None);
        Some(FetchRequest {
            method: "POST",
            url,
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body: Some(format!("{{\"up_to_sequence\":{c}}}").into_bytes()),
        })
    }
}

/// The relay's side: the sequence a stream resumes after, from the `Last-Event-ID` header only.
/// The URL is not consulted; a header that is not a sequence number resumes from the start.
// @tg: implements:: [[openspec:tsp-messaging#Browser carriers resume from a stored cursor]] {note: "the relay ignores URL cursors"}
pub fn resume_after(headers: &[(String, String)], _url: &Url) -> Option<u64> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(LAST_EVENT_ID))
        .and_then(|(_, v)| v.trim().parse().ok())
}

/// A relay's buffer of messages for one recipient, with monotonic sequence numbers.
#[derive(Debug, Clone, Default)]
pub struct Mailbox {
    next: u64,
    events: Vec<(u64, Vec<u8>)>,
}

impl Mailbox {
    pub fn new() -> Mailbox {
        Mailbox {
            next: 1,
            events: Vec::new(),
        }
    }

    /// Buffers a message; its sequence number.
    pub fn push(&mut self, bytes: Vec<u8>) -> u64 {
        let id = self.next.max(1);
        self.next = id.saturating_add(1);
        self.events.push((id, bytes));
        id
    }

    /// Drops everything acknowledged up to `seq`.
    pub fn ack(&mut self, seq: u64) {
        self.events.retain(|(id, _)| *id > seq);
    }

    /// The event-stream body for a request: every buffered message after the request's
    /// `Last-Event-ID`.
    pub fn stream(&self, headers: &[(String, String)], url: &Url) -> String {
        let after = resume_after(headers, url).unwrap_or(0);
        self.events
            .iter()
            .filter(|(id, _)| *id > after)
            .map(|(id, b)| {
                format!(
                    "id: {id}\ndata: {}\n\n",
                    Base64UrlUnpadded::encode_string(b)
                )
            })
            .collect()
    }
}
