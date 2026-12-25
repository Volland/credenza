//! The socket surface of a relay (m2-tsp-identity task 3.2, tsp-messaging "Only two exceptions
//! use other transports", "TSP is the only party-to-party protocol"). There is no
//! `credenza-relay` binary yet (it arrives with the relay changes), so this test starts the relay
//! fixture the binary will be: the native carrier listening on every TSP endpoint its node DID
//! document declares, resolving through the identity-resolution seam and waking devices through
//! `cz-push`. It then enumerates the process's sockets. Its own binary: no other test shares the
//! process.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod exceptions {
    use std::collections::BTreeSet;
    use std::io::{Read as _, Write as _};
    use std::net::{IpAddr, SocketAddr, TcpStream};
    use std::time::Duration;

    use cz_model::Custody;
    use cz_push::{DeviceToken, MockProvider, Push, WakeTokens};
    use cz_tsp::carrier::{Listener, Transport};
    use cz_tsp::envelope::Limits;
    use cz_tsp::native::{NativeCarrier, NativeConfig};
    use cz_tsp::receive::{NoContext, Node, Received};
    use cz_tsp::seal::seal_to_owner;
    use cz_tsp::stage_one::NoPolicy;
    use cz_tsp::{Party, StaticResolver};
    use rustls::RootCertStore;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use url::Url;

    const NODE: &str = "did:web:relay.example.org";
    const OWNER: &str = "did:example:owner";

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    /// A socket of this process: protocol, local address, remote address, listening.
    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
    struct Socket {
        proto: &'static str,
        local: SocketAddr,
        remote: Option<SocketAddr>,
        listening: bool,
    }

    // Used by the `lsof` path only; Linux reads /proc/net instead.
    #[cfg(not(target_os = "linux"))]
    fn parse_addr(s: &str) -> Option<SocketAddr> {
        let s = s.trim();
        if let Some(rest) = s.strip_prefix('*') {
            let port = rest.strip_prefix(':')?.parse().ok()?;
            return Some(SocketAddr::from(([0u8; 4], port)));
        }
        let (host, port) = s.rsplit_once(':')?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let ip: IpAddr = host.split('%').next()?.parse().ok()?;
        Some(SocketAddr::new(ip, port.parse().ok()?))
    }

    /// The process's internet sockets, from `lsof` (macOS, BSD) or `/proc` (Linux).
    fn sockets() -> Vec<Socket> {
        #[cfg(target_os = "linux")]
        {
            linux_sockets()
        }
        #[cfg(not(target_os = "linux"))]
        {
            lsof_sockets()
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn lsof_sockets() -> Vec<Socket> {
        let pid = std::process::id().to_string();
        let out = std::process::Command::new("lsof")
            .args(["-nP", "-a", "-p", &pid, "-i"])
            .output()
            .expect("lsof");
        let text = String::from_utf8_lossy(&out.stdout);
        let mut v = Vec::new();
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            let Some(proto_i) = cols.iter().position(|c| *c == "TCP" || *c == "UDP") else {
                continue;
            };
            let proto = if cols[proto_i] == "TCP" { "tcp" } else { "udp" };
            let Some(name) = cols.get(proto_i + 1) else {
                continue;
            };
            let state = cols.get(proto_i + 2).copied().unwrap_or("");
            let (local, remote) = match name.split_once("->") {
                Some((l, r)) => (parse_addr(l), parse_addr(r)),
                None => (parse_addr(name), None),
            };
            let Some(local) = local else { continue };
            v.push(Socket {
                proto,
                local,
                remote,
                listening: state.contains("LISTEN") || (proto == "udp" && remote.is_none()),
            });
        }
        v
    }

    #[cfg(target_os = "linux")]
    fn linux_sockets() -> Vec<Socket> {
        let mut inodes = BTreeSet::new();
        for e in std::fs::read_dir("/proc/self/fd").unwrap().flatten() {
            if let Ok(t) = std::fs::read_link(e.path()) {
                let t = t.to_string_lossy().to_string();
                if let Some(i) = t.strip_prefix("socket:[").and_then(|r| r.strip_suffix(']')) {
                    inodes.insert(i.to_string());
                }
            }
        }
        let hex_addr = |s: &str, v6: bool| -> Option<SocketAddr> {
            let (a, p) = s.split_once(':')?;
            let port = u16::from_str_radix(p, 16).ok()?;
            let ip = if v6 {
                let mut b = [0u8; 16];
                for (i, w) in (0..4).map(|i| &a[i * 8..i * 8 + 8]).enumerate() {
                    let x = u32::from_str_radix(w, 16).ok()?.to_le_bytes();
                    b[i * 4..i * 4 + 4].copy_from_slice(&x);
                }
                IpAddr::from(b)
            } else {
                IpAddr::from(u32::from_str_radix(a, 16).ok()?.to_le_bytes())
            };
            Some(SocketAddr::new(ip, port))
        };
        let mut v = Vec::new();
        for (file, proto, v6) in [
            ("tcp", "tcp", false),
            ("tcp6", "tcp", true),
            ("udp", "udp", false),
            ("udp6", "udp", true),
        ] {
            let Ok(text) = std::fs::read_to_string(format!("/proc/self/net/{file}")) else {
                continue;
            };
            for line in text.lines().skip(1) {
                let c: Vec<&str> = line.split_whitespace().collect();
                if c.len() < 10 || !inodes.contains(c[9]) {
                    continue;
                }
                let (Some(local), remote) = (hex_addr(c[1], v6), hex_addr(c[2], v6)) else {
                    continue;
                };
                let remote = remote.filter(|r| r.port() != 0);
                let listening = if proto == "tcp" {
                    c[3] == "0A"
                } else {
                    remote.is_none()
                };
                v.push(Socket {
                    proto,
                    local,
                    remote,
                    listening,
                });
            }
        }
        v
    }

    fn native() -> NativeCarrier {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert: CertificateDer<'static> = ck.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
        let mut roots = RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        NativeCarrier::new(NativeConfig::with_roots(roots).identity(vec![cert], key)).unwrap()
    }

    // @tg: verifies:: [[openspec:tsp-messaging#TSP is the only party-to-party protocol#Listening sockets belong to TSP transports]]
    // @tg: verifies:: [[openspec:tsp-messaging#Only two exceptions use other transports]]
    #[test]
    fn exceptions_relay_listens_only_on_declared_tsp_endpoints() {
        let before: BTreeSet<Socket> = sockets().into_iter().collect();
        // The relay fixture in its default configuration: every TSP transport of its node DID
        // document.
        let carrier = native();
        let mut listeners: Vec<Box<dyn Listener>> = ["tcp", "tls", "quic", "https"]
            .iter()
            .map(|s| {
                carrier
                    .listen(&url(&format!("{s}://localhost:0/tsp")))
                    .unwrap()
            })
            .collect();
        let declared: Vec<Url> = listeners.iter().map(|l| l.endpoint()).collect();
        let node = Party::generate(NODE, declared[0].clone());
        let owner = Party::generate(OWNER, declared[0].clone());
        let bob = Party::generate("did:example:bob", declared[0].clone());
        // Resolution goes through the identity-resolution seam (cz-resolve's HTTPS client is the
        // only other socket user; here an in-process document set).
        let resolver = StaticResolver::new();
        resolver.publish(node.public(), vec![]);
        resolver.publish(owner.public(), vec![NODE.to_string()]);
        resolver.publish(bob.public(), vec![]);
        let hosted = vec![OWNER.to_string()];
        let relay = Node {
            party: &node,
            hosted: &hosted,
            forwards: &[],
            resolver: &resolver,
            context: &NoContext,
            limits: Limits::default(),
        };
        // An owner-custody message over each transport is held, and wakes the owner's device.
        let push = Push::new(MockProvider::new(), "provider-jwt");
        let mut tokens = WakeTokens::new();
        let mut rng = <chacha20::ChaCha20Rng as rand_core::SeedableRng>::from_seed([4; 32]);
        let device = DeviceToken::Apns {
            token: "ab".repeat(32),
            topic: "org.example.credenza".into(),
        };
        for (l, at) in listeners.iter_mut().zip(&declared) {
            let s = seal_to_owner(Custody::Owner, &bob, OWNER, &resolver, 0, false, b"{}").unwrap();
            carrier.send(at, &s.bytes).unwrap();
            let got = l.recv(Duration::from_secs(10)).unwrap().unwrap();
            assert!(matches!(
                relay.receive(&got, 0, &NoPolicy).unwrap(),
                Received::Held(_)
            ));
            push.send(&device, tokens.issue(&mut rng)).unwrap();
        }
        assert_eq!(push.provider().sent().len(), declared.len());

        let after: BTreeSet<Socket> = sockets().into_iter().collect();
        let new: Vec<&Socket> = after.difference(&before).collect();
        let ports: BTreeSet<(&str, u16)> = declared
            .iter()
            .map(|u| {
                (
                    if u.scheme() == "quic" { "udp" } else { "tcp" },
                    u.port().unwrap(),
                )
            })
            .collect();
        // Every listening socket is a declared TSP endpoint, and every declared endpoint listens.
        let listening: BTreeSet<(&str, u16)> = new
            .iter()
            .filter(|s| s.listening)
            .map(|s| (s.proto, s.local.port()))
            .collect();
        assert!(!new.is_empty(), "socket enumeration found nothing");
        for l in &listening {
            assert!(
                ports.contains(l),
                "undeclared listening socket {l:?}: {new:?}"
            );
        }
        for p in &ports {
            assert!(
                listening.contains(p),
                "declared endpoint {p:?} not listening: {new:?}"
            );
        }
        // Any connection still open is between loopback TSP endpoints.
        for s in new.iter().filter(|s| !s.listening) {
            if let Some(r) = s.remote {
                assert!(r.ip().is_loopback(), "connection off loopback: {s:?}");
                assert!(
                    ports.contains(&(s.proto, r.port()))
                        || ports.contains(&(s.proto, s.local.port())),
                    "connection to a non-TSP endpoint: {s:?}"
                );
            }
        }
        // A plain HTTP request to a TSP endpoint receives no store data.
        for at in declared.iter().filter(|u| u.scheme() != "quic") {
            let mut c = TcpStream::connect(("localhost", at.port().unwrap())).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let _ = c.write_all(b"GET /records HTTP/1.1\r\nHost: localhost\r\n\r\n");
            let mut resp = Vec::new();
            let _ = c.read_to_end(&mut resp);
            let text = String::from_utf8_lossy(&resp);
            let body = text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
            assert!(body.is_empty(), "{at}: {text}");
        }
        drop(listeners);
    }
}
