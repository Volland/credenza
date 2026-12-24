//! The wasm32 glue of the browser carrier (tsp-messaging "Browser carriers resume from a stored
//! cursor"): performs the [`FetchRequest`]s of [`BrowserCarrier`] with the page's or worker's
//! streaming `fetch`, and feeds the response body to the carrier chunk by chunk, so the cursor is
//! persisted as each message is handed up.

use js_sys::{Reflect, Uint8Array};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use web_sys::{Headers, ReadableStreamDefaultReader, Request, RequestInit, Response};

use super::browser::{BrowserCarrier, CursorStore, FetchRequest};

fn js(e: JsValue) -> String {
    e.as_string().unwrap_or_else(|| format!("{e:?}"))
}

async fn fetch(req: &FetchRequest) -> Result<Response, String> {
    let init = RequestInit::new();
    init.set_method(req.method);
    let headers = Headers::new().map_err(js)?;
    for (k, v) in &req.headers {
        headers.append(k, v).map_err(js)?;
    }
    init.set_headers(&headers);
    if let Some(body) = &req.body {
        init.set_body(&Uint8Array::from(body.as_slice()));
    }
    let request = Request::new_with_str_and_init(req.url.as_str(), &init).map_err(js)?;
    let global = js_sys::global();
    let fetch_fn = Reflect::get(&global, &JsValue::from_str("fetch")).map_err(js)?;
    let fetch_fn: js_sys::Function = fetch_fn.dyn_into().map_err(js)?;
    let promise: js_sys::Promise = fetch_fn
        .call1(&global, &request)
        .map_err(js)?
        .dyn_into()
        .map_err(js)?;
    let resp: Response = JsFuture::from(promise)
        .await
        .map_err(js)?
        .dyn_into()
        .map_err(js)?;
    if !resp.ok() {
        return Err(format!("{} answered {}", req.url, resp.status()));
    }
    Ok(resp)
}

/// Sends one request whose answer has no body of interest (a message, an ack).
///
/// # Errors
///
/// The fetch failed or the relay answered with an error status.
pub async fn perform(req: &FetchRequest) -> Result<(), String> {
    fetch(req).await.map(|_| ())
}

/// Opens (or resumes) the event stream and hands every TSP message to `deliver` until the stream
/// ends.
///
/// # Errors
///
/// The fetch or a read failed.
pub async fn receive<S: CursorStore>(
    carrier: &mut BrowserCarrier<S>,
    mut deliver: impl FnMut(Vec<u8>),
) -> Result<(), String> {
    let resp = fetch(&carrier.open()).await?;
    let body = resp.body().ok_or("no body")?;
    let reader: ReadableStreamDefaultReader = body
        .get_reader()
        .dyn_into()
        .map_err(|_| "no stream reader".to_string())?;
    loop {
        let chunk = JsFuture::from(reader.read()).await.map_err(js)?;
        let done = Reflect::get(&chunk, &JsValue::from_str("done"))
            .map_err(js)?
            .as_bool()
            .unwrap_or(true);
        if done {
            return Ok(());
        }
        let value = Reflect::get(&chunk, &JsValue::from_str("value")).map_err(js)?;
        let bytes = Uint8Array::new(&value).to_vec();
        for m in carrier.on_chunk(&bytes) {
            deliver(m);
        }
    }
}
