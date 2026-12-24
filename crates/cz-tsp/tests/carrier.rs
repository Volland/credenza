//! Byte carriers (m2-tsp-identity task 3.1, tsp-messaging "TSP is the only party-to-party
//! protocol"): the in-memory carrier and the native `tcp`, `tls`, `quic`, `http` and `https`
//! carriers on loopback only.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod carrier {
    use std::io::{Read as _, Write as _};
    use std::time::Duration;

    use cz_model::Custody;
    use cz_tsp::carrier::{Carriers, MemoryCarrier, Transport};
    use cz_tsp::envelope::{Limits, probe};
    use cz_tsp::native::{NativeCarrier, NativeConfig};
    use cz_tsp::seal::seal_for;
    use cz_tsp::{Party, TransportError};
    use rustls::RootCertStore;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use url::Url;

    const WAIT: Duration = Duration::from_secs(10);

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    /// A loopback carrier with a self-signed `localhost` identity it also trusts.
    fn native(max_frame: Option<usize>) -> NativeCarrier {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert: CertificateDer<'static> = ck.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
        let mut roots = RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let mut cfg = NativeConfig::with_roots(roots).identity(vec![cert], key);
        if let Some(m) = max_frame {
            cfg.max_frame = m;
        }
        cfg.timeout = Duration::from_secs(10);
        NativeCarrier::new(cfg).unwrap()
    }

    /// A real TSP envelope: Bob to the node, node custody.
    fn envelope() -> Vec<u8> {
        let e = url("tcp://127.0.0.1:4000");
        let bob = Party::generate("did:example:bob", e.clone());
        let node = Party::generate("did:web:relay.example.org", e);
        seal_for(
            Custody::Node,
            &bob,
            &node.public(),
            &node.public(),
            b"{\"k\":1}",
        )
        .unwrap()
        .bytes
    }

    // @tg: verifies:: [[openspec:tsp-messaging#TSP is the only party-to-party protocol#Listening sockets belong to TSP transports]]
    #[test]
    fn carrier_native_loopback_every_scheme() {
        let c = native(None);
        let bytes = envelope();
        for scheme in ["tcp", "tls", "quic", "http", "https"] {
            let mut l = c
                .listen(&url(&format!("{scheme}://localhost:0/tsp")))
                .unwrap();
            let at = l.endpoint();
            assert_ne!(at.port(), Some(0), "{scheme}");
            c.send(&at, &bytes)
                .unwrap_or_else(|e| panic!("{scheme}: {e}"));
            let got = l
                .recv(WAIT)
                .unwrap()
                .unwrap_or_else(|| panic!("{scheme}: nothing"));
            assert_eq!(got, bytes, "{scheme}");
            assert!(probe(&got, &Limits::default(), 0).is_ok(), "{scheme}");
            // Two messages on two connections arrive in turn.
            c.send(&at, b"second").unwrap();
            assert_eq!(l.recv(WAIT).unwrap().unwrap(), b"second", "{scheme}");
        }
    }

    #[test]
    fn carrier_memory_round_trip_and_routing() {
        let m = MemoryCarrier::new();
        let e = url("tcp://relay.example.org:4000");
        let mut l = m.listen(&e).unwrap();
        m.send(&e, b"one").unwrap();
        m.send(&e, b"two").unwrap();
        assert_eq!(l.recv(Duration::ZERO).unwrap().unwrap(), b"one");
        assert_eq!(l.recv(Duration::ZERO).unwrap().unwrap(), b"two");
        assert_eq!(l.recv(Duration::ZERO).unwrap(), None);
        let all = Carriers::new().with("tcp", m.clone());
        all.send(&e, b"three").unwrap();
        assert_eq!(m.drain(&e), vec![b"three".to_vec()]);
        assert!(matches!(
            all.send(&url("ws://relay.example.org/"), b"x"),
            Err(TransportError::Unsupported(_))
        ));
        assert!(matches!(
            native(None).send(&url("ftp://localhost:21/"), b"x"),
            Err(TransportError::Unsupported(_))
        ));
    }

    #[test]
    fn carrier_frames_are_bounded() {
        let c = native(Some(1024));
        for scheme in ["tcp", "http"] {
            let mut l = c.listen(&url(&format!("{scheme}://localhost:0/"))).unwrap();
            let at = l.endpoint();
            // Over the bound: never delivered (HTTP answers 413).
            let r = c.send(&at, &vec![7u8; 4096]);
            if scheme == "http" {
                assert!(matches!(r, Err(TransportError::Refused { .. })), "{r:?}");
            }
            assert_eq!(
                l.recv(Duration::from_millis(300)).unwrap(),
                None,
                "{scheme}"
            );
            c.send(&at, &[1u8; 512]).unwrap();
            assert_eq!(l.recv(WAIT).unwrap().unwrap().len(), 512, "{scheme}");
        }
    }

    #[test]
    fn carrier_plain_http_request_gets_no_data() {
        let c = native(None);
        let l = c.listen(&url("http://localhost:0/tsp")).unwrap();
        let at = l.endpoint();
        let mut s = std::net::TcpStream::connect(("localhost", at.port().unwrap())).unwrap();
        s.write_all(b"GET /tsp HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.starts_with("HTTP/1.1 405"), "{resp}");
        assert!(resp.ends_with("\r\n\r\n"), "a body was served: {resp}");
        // An unreachable endpoint is an error, not a hang.
        drop(l);
        assert!(c.send(&url("tcp://127.0.0.1:1/"), b"x").is_err());
    }
}
