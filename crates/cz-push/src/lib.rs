//! Content-free push (tsp-messaging "Push wake tokens carry no content", design D16): the one
//! non-TSP transport besides DID resolution (adr:0020). A push wakes an owner's device and says
//! nothing else: it carries a random, single-use, 16-byte [`WakeToken`] and the provider's
//! mandatory fields. The woken device fetches its mail over TSP.
//!
//! [`Push::send`] takes only a [`DeviceToken`] and a [`WakeToken`], so no message content can
//! reach a provider by type. Providers: [`MockProvider`] records requests (tests), and
//! [`http2::Http2Provider`] (feature `http2`) posts them over HTTP/2 to APNs or FCM at the API
//! versions in `PINS`. Used only by `credenza-relay`.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use base64ct::{Base64UrlUnpadded, Encoding as _};
use rand_core::CryptoRng;

#[cfg(feature = "http2")]
pub mod http2;

/// The length of a wake token.
pub const WAKE_LEN: usize = 16;
/// APNs: the request path prefix (`/3/device/<device token>`).
pub const APNS_PATH: &str = "/3/device/";
/// APNs production host.
pub const APNS_HOST: &str = "api.push.apple.com";
/// FCM HTTP v1 host.
pub const FCM_HOST: &str = "fcm.googleapis.com";

/// A random, single-use, 16-byte wake token. It is not `Clone`: sending consumes it.
#[derive(PartialEq, Eq)]
pub struct WakeToken([u8; WAKE_LEN]);

impl std::fmt::Debug for WakeToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WakeToken(..)")
    }
}

impl WakeToken {
    /// Its wire form: 22 characters of unpadded base64url.
    pub fn encode(&self) -> String {
        Base64UrlUnpadded::encode_string(&self.0)
    }
}

/// Issues wake tokens and redeems each at most once (tsp-messaging "Tokens are not reused"): a
/// token is never issued twice, and one presented again in a TSP pull is ignored.
#[derive(Debug, Default)]
pub struct WakeTokens {
    issued: BTreeSet<[u8; WAKE_LEN]>,
    redeemed: BTreeSet<[u8; WAKE_LEN]>,
}

impl WakeTokens {
    pub fn new() -> WakeTokens {
        WakeTokens::default()
    }

    /// A fresh token from `rng`, distinct from every token issued before.
    pub fn issue<R: CryptoRng + ?Sized>(&mut self, rng: &mut R) -> WakeToken {
        loop {
            let mut b = [0u8; WAKE_LEN];
            rng.fill_bytes(&mut b);
            if self.issued.insert(b) {
                return WakeToken(b);
            }
        }
    }

    /// Redeems a token presented in a TSP pull: `true` the first time an issued token is
    /// presented, `false` for an unknown token or one presented before.
    // @tg: implements:: [[openspec:tsp-messaging#Push wake tokens carry no content]] {note: "single use"}
    pub fn redeem(&mut self, presented: &str) -> bool {
        let Ok(raw) = Base64UrlUnpadded::decode_vec(presented) else {
            return false;
        };
        let Ok(b) = <[u8; WAKE_LEN]>::try_from(raw.as_slice()) else {
            return false;
        };
        self.issued.contains(&b) && self.redeemed.insert(b)
    }
}

/// A device's push registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceToken {
    /// An APNs device token (hex) and the app's topic (bundle id).
    Apns { token: String, topic: String },
    /// An FCM registration token and the Firebase project id.
    Fcm { token: String, project: String },
}

/// One provider request: method `POST`, a path, headers and a body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushRequest {
    /// `api.push.apple.com` or `fcm.googleapis.com`.
    pub host: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Why a push was not delivered.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PushError {
    /// The device token is not of the provider's form.
    #[error("invalid device token")]
    InvalidDevice,
    /// The provider could not be reached.
    #[error("provider unreachable: {0}")]
    Unreachable(String),
    /// The provider answered with a non-success status.
    #[error("provider refused: {0}")]
    Refused(u16),
}

/// The APNs body: exactly `{"aps":{"content-available":1},"w":"<token>"}`.
// @tg: implements:: [[openspec:tsp-messaging#Push wake tokens carry no content]]
pub fn apns_body(wake: &WakeToken) -> String {
    format!(
        "{{\"aps\":{{\"content-available\":1}},\"w\":\"{}\"}}",
        wake.encode()
    )
}

/// The FCM HTTP v1 body: a data-only message with the token as `w`, high priority; the
/// registration token is the provider's mandatory field.
pub fn fcm_body(device: &str, wake: &WakeToken) -> String {
    format!(
        "{{\"message\":{{\"android\":{{\"priority\":\"HIGH\"}},\"data\":{{\"w\":\"{}\"}},\"token\":\"{device}\"}}}}",
        wake.encode()
    )
}

fn valid_apns(token: &str) -> bool {
    !token.is_empty() && token.len() <= 200 && token.bytes().all(|b| b.is_ascii_hexdigit())
}

fn valid_fcm(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 4096
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'))
}

/// The provider request of a push. `auth` is the provider credential the host configures (an APNs
/// provider JWT, an FCM OAuth access token); it is sent as a bearer token.
///
/// # Errors
///
/// [`PushError::InvalidDevice`] when the device token is not of the provider's form.
pub fn request(
    device: &DeviceToken,
    wake: &WakeToken,
    auth: &str,
) -> Result<PushRequest, PushError> {
    let bearer = ("authorization".to_string(), format!("bearer {auth}"));
    match device {
        DeviceToken::Apns { token, topic } => {
            if !valid_apns(token) || topic.is_empty() || topic.contains(['\r', '\n']) {
                return Err(PushError::InvalidDevice);
            }
            Ok(PushRequest {
                host: APNS_HOST.to_string(),
                path: format!("{APNS_PATH}{token}"),
                headers: vec![
                    bearer,
                    ("apns-push-type".to_string(), "background".to_string()),
                    ("apns-priority".to_string(), "5".to_string()),
                    ("apns-topic".to_string(), topic.clone()),
                ],
                body: apns_body(wake).into_bytes(),
            })
        }
        DeviceToken::Fcm { token, project } => {
            if !valid_fcm(token)
                || project.is_empty()
                || !project
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(PushError::InvalidDevice);
            }
            Ok(PushRequest {
                host: FCM_HOST.to_string(),
                path: format!("/v1/projects/{project}/messages:send"),
                headers: vec![
                    bearer,
                    ("content-type".to_string(), "application/json".to_string()),
                ],
                body: fcm_body(token, wake).into_bytes(),
            })
        }
    }
}

/// A push provider.
pub trait Provider {
    /// Delivers one request.
    ///
    /// # Errors
    ///
    /// [`PushError`] when the provider is unreachable or refuses.
    fn deliver(&self, req: &PushRequest) -> Result<(), PushError>;
}

/// Records every request and delivers nothing. Cloning shares the record.
#[derive(Debug, Clone, Default)]
pub struct MockProvider {
    sent: Arc<Mutex<Vec<PushRequest>>>,
}

impl MockProvider {
    pub fn new() -> MockProvider {
        MockProvider::default()
    }

    /// Every request delivered so far.
    pub fn sent(&self) -> Vec<PushRequest> {
        self.sent.lock().map(|s| s.clone()).unwrap_or_default()
    }
}

impl Provider for MockProvider {
    fn deliver(&self, req: &PushRequest) -> Result<(), PushError> {
        self.sent
            .lock()
            .map_err(|_| PushError::Unreachable("poisoned".into()))?
            .push(req.clone());
        Ok(())
    }
}

/// The relay's push sender over one provider, with the provider credential.
pub struct Push<P: Provider> {
    provider: P,
    auth: String,
}

impl<P: Provider> Push<P> {
    pub fn new(provider: P, auth: impl Into<String>) -> Push<P> {
        Push {
            provider,
            auth: auth.into(),
        }
    }

    pub fn provider(&self) -> &P {
        &self.provider
    }

    /// Wakes `device` with `wake`, which is consumed.
    ///
    /// # Errors
    ///
    /// [`PushError`] when the device token is invalid or the provider fails.
    // @tg: implements:: [[openspec:tsp-messaging#Push wake tokens carry no content]] {note: "only a device and a wake token reach a provider"}
    pub fn send(&self, device: &DeviceToken, wake: WakeToken) -> Result<(), PushError> {
        self.provider.deliver(&request(device, &wake, &self.auth)?)
    }
}
