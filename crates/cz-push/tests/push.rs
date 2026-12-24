//! Push wake tokens (m2-tsp-identity task 3.3, tsp-messaging "Push wake tokens carry no
//! content"): the exact APNs JSON against a mock provider, single-use tokens, and the HTTP/2
//! client against a loopback provider.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod push {
    use std::sync::{Arc, Mutex};

    use chacha20::ChaCha20Rng;
    use cz_push::{
        DeviceToken, MockProvider, Provider, Push, PushError, WakeTokens, apns_body, request,
    };
    use rand_core::SeedableRng;

    fn apns() -> DeviceToken {
        DeviceToken::Apns {
            token: "a1b2".repeat(16),
            topic: "org.example.credenza".into(),
        }
    }

    // @tg: verifies:: [[openspec:tsp-messaging#Push wake tokens carry no content#Push payload is opaque]]
    #[test]
    fn push_payload_is_opaque() {
        let mock = MockProvider::new();
        let push = Push::new(mock.clone(), "provider-jwt");
        let mut tokens = WakeTokens::new();
        let mut rng = ChaCha20Rng::from_seed([1; 32]);
        push.send(&apns(), tokens.issue(&mut rng)).unwrap();
        let sent = mock.sent();
        assert_eq!(sent.len(), 1);
        let body = String::from_utf8(sent[0].body.clone()).unwrap();
        let token = body
            .strip_prefix("{\"aps\":{\"content-available\":1},\"w\":\"")
            .and_then(|r| r.strip_suffix("\"}"))
            .unwrap_or_else(|| panic!("{body}"));
        assert_eq!(token.len(), 22);
        assert!(
            token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
        // Exactly that JSON object and nothing else.
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"aps": {"content-available": 1}, "w": token})
        );
        // Only the provider's mandatory fields beside it.
        assert_eq!(sent[0].path, format!("/3/device/{}", "a1b2".repeat(16)));
        let names: Vec<&str> = sent[0].headers.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            names,
            [
                "authorization",
                "apns-push-type",
                "apns-priority",
                "apns-topic"
            ]
        );
    }

    // @tg: verifies:: [[openspec:tsp-messaging#Push wake tokens carry no content#Tokens are not reused]]
    #[test]
    fn push_tokens_are_not_reused() {
        let mock = MockProvider::new();
        let push = Push::new(mock.clone(), "provider-jwt");
        let mut tokens = WakeTokens::new();
        let mut rng = ChaCha20Rng::from_seed([2; 32]);
        push.send(&apns(), tokens.issue(&mut rng)).unwrap();
        push.send(&apns(), tokens.issue(&mut rng)).unwrap();
        let sent = mock.sent();
        let w = |i: usize| -> String {
            let v: serde_json::Value = serde_json::from_slice(&sent[i].body).unwrap();
            v["w"].as_str().unwrap().to_string()
        };
        assert_ne!(w(0), w(1));
        // Presented in a TSP pull: honoured once, ignored the second time.
        assert!(tokens.redeem(&w(0)));
        assert!(!tokens.redeem(&w(0)));
        assert!(tokens.redeem(&w(1)));
        assert!(!tokens.redeem("AAAAAAAAAAAAAAAAAAAAAA"));
        assert!(!tokens.redeem("not a token"));
        // A generator that repeats itself still yields distinct tokens.
        let mut t = WakeTokens::new();
        let mut a = ChaCha20Rng::from_seed([3; 32]);
        let x = t.issue(&mut a).encode();
        let mut b = ChaCha20Rng::from_seed([3; 32]);
        assert_ne!(t.issue(&mut b).encode(), x);
    }

    #[test]
    fn push_fcm_and_invalid_devices() {
        let mut tokens = WakeTokens::new();
        let mut rng = ChaCha20Rng::from_seed([5; 32]);
        let wake = tokens.issue(&mut rng);
        let fcm = DeviceToken::Fcm {
            token: "dGVzdA:APA91b-x_y".into(),
            project: "credenza-test".into(),
        };
        let r = request(&fcm, &wake, "oauth").unwrap();
        assert_eq!(r.path, "/v1/projects/credenza-test/messages:send");
        let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"message": {
                "token": "dGVzdA:APA91b-x_y",
                "data": {"w": wake.encode()},
                "android": {"priority": "HIGH"},
            }})
        );
        for bad in [
            DeviceToken::Apns {
                token: "not hex\"".into(),
                topic: "t".into(),
            },
            DeviceToken::Apns {
                token: "ab".into(),
                topic: "t\r\nx: y".into(),
            },
            DeviceToken::Fcm {
                token: "a\"b".into(),
                project: "p".into(),
            },
            DeviceToken::Fcm {
                token: "a".into(),
                project: "../x".into(),
            },
        ] {
            assert_eq!(request(&bad, &wake, "x"), Err(PushError::InvalidDevice));
        }
        assert_eq!(
            apns_body(&wake),
            format!(
                "{{\"aps\":{{\"content-available\":1}},\"w\":\"{}\"}}",
                wake.encode()
            )
        );
    }

    /// What the loopback provider saw.
    #[derive(Debug, Default, Clone)]
    struct Seen {
        version: String,
        method: String,
        path: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    /// A loopback HTTP/2 provider over TLS (ALPN h2) answering 200; its port and certificate.
    fn loopback_provider(
        rt: &tokio::runtime::Runtime,
        seen: Arc<Mutex<Vec<Seen>>>,
    ) -> (u16, rustls::pki_types::CertificateDer<'static>) {
        use http_body_util::BodyExt as _;
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

        let ck = rcgen::generate_simple_self_signed(vec![cz_push::APNS_HOST.to_string()]).unwrap();
        let cert = ck.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .unwrap();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let listener = rt
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        rt.spawn(async move {
            while let Ok((s, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let seen = seen.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(s).await else {
                        return;
                    };
                    let service = hyper::service::service_fn(
                        move |req: hyper::Request<hyper::body::Incoming>| {
                            let seen = seen.clone();
                            async move {
                                let (parts, body) = req.into_parts();
                                let body = body.collect().await.unwrap().to_bytes().to_vec();
                                seen.lock().unwrap().push(Seen {
                                    version: format!("{:?}", parts.version),
                                    method: parts.method.to_string(),
                                    path: parts.uri.path().to_string(),
                                    headers: parts
                                        .headers
                                        .iter()
                                        .map(|(k, v)| {
                                            (k.to_string(), v.to_str().unwrap().to_string())
                                        })
                                        .collect(),
                                    body,
                                });
                                Ok::<_, std::convert::Infallible>(hyper::Response::new(
                                    http_body_util::Full::new(hyper::body::Bytes::new()),
                                ))
                            }
                        },
                    );
                    let _ = hyper::server::conn::http2::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), service)
                    .await;
                });
            }
        });
        (port, cert)
    }

    #[test]
    fn push_over_http2_to_a_loopback_provider() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (port, cert) = loopback_provider(&rt, seen.clone());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let client = cz_push::http2::Http2Provider::with_roots(roots)
            .unwrap()
            .connect_to("127.0.0.1", port);
        let push = Push::new(client, "provider-jwt");
        let mut tokens = WakeTokens::new();
        let mut rng = ChaCha20Rng::from_seed([6; 32]);
        let wake = tokens.issue(&mut rng);
        let expected = apns_body(&wake);
        push.send(&apns(), wake).unwrap();
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1);
        let s = &seen[0];
        assert_eq!(s.version, "HTTP/2.0");
        assert_eq!(s.method, "POST");
        assert_eq!(s.path, format!("/3/device/{}", "a1b2".repeat(16)));
        assert_eq!(String::from_utf8(s.body.clone()).unwrap(), expected);
        let h = |k: &str| {
            s.headers
                .iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.as_str())
        };
        assert_eq!(h("authorization"), Some("bearer provider-jwt"));
        assert_eq!(h("apns-push-type"), Some("background"));
        assert_eq!(h("apns-topic"), Some("org.example.credenza"));
        // A provider refusal is reported with its status.
        let failing = cz_push::http2::Http2Provider::with_roots(rustls::RootCertStore::empty())
            .unwrap()
            .connect_to("127.0.0.1", port);
        assert!(matches!(
            failing.deliver(&request(&apns(), &tokens.issue(&mut rng), "x").unwrap()),
            Err(PushError::Unreachable(_))
        ));
    }
}
