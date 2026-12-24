//! The TSP payload wire form (m2-tsp-identity task 3.4, tsp-messaging "Payload is a canonical
//! Credenza message"): strict decoding compared as JCS, and the chunk form of task 3.7.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test helpers

use cz_model::wire::{
    Chunk, MessageBody, ProtocolRef, WireError, decode_chunk, decode_payload, encode_chunk,
    encode_payload, is_chunk,
};

fn body() -> MessageBody {
    serde_json::from_value(serde_json::json!({
        "op": "create",
        "author": "did:example:bob",
        "protocol": {"uri": "https://example.com/p1", "hash": "P1"},
        "path": ["thread"],
        "dateCreated": "2027-01-15T08:00:00Z",
    }))
    .unwrap()
}

/// A wire payload from JSON text, canonicalized.
fn jcs(v: &serde_json::Value) -> Vec<u8> {
    serde_json_canonicalizer::to_vec(v).unwrap()
}

fn wrapper() -> serde_json::Value {
    serde_json::json!({
        "type": "credenza/message/v1",
        "message": serde_json::to_value(body()).unwrap(),
        "authorSig": "uAAAA",
    })
}

mod payload {
    use super::*;

    // @tg: verifies:: [[openspec:tsp-messaging#Payload is a canonical Credenza message#Canonical payload round-trips]]
    #[test]
    fn canonical_payload_round_trips() {
        let bytes = encode_payload(&body(), "uAAAA", None).unwrap();
        let p = decode_payload(&bytes).unwrap();
        assert_eq!(p.message, body());
        assert_eq!(
            encode_payload(&p.message, &p.author_sig, None).unwrap(),
            bytes
        );
        // With data, too, and the bytes are those of the JCS form.
        let mut v = wrapper();
        v["data"] = "uYWJj".into();
        v["message"]["dataCid"] = "bafkreiexample".into();
        v["message"]["dataFormat"] = "application/json".into();
        let bytes = jcs(&v);
        let p = decode_payload(&bytes).unwrap();
        assert_eq!(
            encode_payload(&p.message, &p.author_sig, p.data.as_deref()).unwrap(),
            bytes
        );
        assert_eq!(p.message_jcs, jcs(&v["message"]));
        assert_eq!(
            p.signing_input(),
            [b"credenza/message/v1\0".as_slice(), &p.message_jcs].concat()
        );
        assert_eq!(p.message_hash().multihash().len(), 34);
    }

    // @tg: verifies:: [[openspec:tsp-messaging#Payload is a canonical Credenza message#Non-canonical payload is refused]]
    #[test]
    fn non_canonical_payload_is_refused() {
        let canonical = jcs(&wrapper());
        let text = String::from_utf8(canonical.clone()).unwrap();
        // "protocol" before "path": keys out of JCS order inside the message.
        let swapped = text.replacen(
            "\"path\":[\"thread\"],\"protocol\":{\"hash\":\"P1\",\"uri\":\"https://example.com/p1\"}",
            "\"protocol\":{\"hash\":\"P1\",\"uri\":\"https://example.com/p1\"},\"path\":[\"thread\"]",
            1,
        );
        assert_ne!(swapped, text);
        for bad in [
            swapped,
            text.replacen(':', ": ", 1),
            format!("{text}\n"),
            text.replace("\"authorSig\":\"uAAAA\"", "\"authorSig\":\"u\\u0041AAA\""),
        ] {
            let e = decode_payload(bad.as_bytes()).unwrap_err();
            assert_eq!(e.rule(), "payload-malformed", "{bad}");
        }
        assert!(decode_payload(&canonical).is_ok());
    }

    // @tg: verifies:: [[openspec:tsp-messaging#Payload is a canonical Credenza message#Unknown field is refused]]
    #[test]
    fn unknown_or_missing_wrapper_key_is_refused() {
        let mut v = wrapper();
        v["priority"] = 1.into();
        assert_eq!(
            decode_payload(&jcs(&v)).unwrap_err().rule(),
            "payload-malformed"
        );
        for k in ["type", "message", "authorSig"] {
            let mut v = wrapper();
            v.as_object_mut().unwrap().remove(k);
            assert_eq!(
                decode_payload(&jcs(&v)).unwrap_err().rule(),
                "payload-malformed",
                "{k}"
            );
        }
        let mut v = wrapper();
        v["type"] = "credenza/message/v2".into();
        assert_eq!(
            decode_payload(&jcs(&v)).unwrap_err().rule(),
            "payload-malformed"
        );
    }

    // @tg: verifies:: [[openspec:tsp-messaging#Payload is a canonical Credenza message#Unknown message field is refused]]
    #[test]
    fn unknown_message_field_is_malformed_message() {
        let mut v = wrapper();
        v["message"]["priority"] = 1.into();
        assert!(matches!(
            decode_payload(&jcs(&v)),
            Err(WireError::MalformedMessage(_))
        ));
        // A null optional field is refused the same way (optional fields are omitted).
        let mut v = wrapper();
        v["message"]["parent"] = serde_json::Value::Null;
        assert_eq!(
            decode_payload(&jcs(&v)).unwrap_err().rule(),
            "malformed-message"
        );
    }

    #[test]
    fn payload_too_large_and_data_without_cid() {
        let mut v = wrapper();
        v["message"]["path"] = serde_json::json!(["x".repeat(65 << 10)]);
        assert_eq!(
            decode_payload(&jcs(&v)).unwrap_err().rule(),
            "payload-too-large"
        );
        let mut v = wrapper();
        v["data"] = "uYWJj".into();
        assert_eq!(
            decode_payload(&jcs(&v)).unwrap_err().rule(),
            "payload-malformed"
        );
        assert_eq!(
            ProtocolRef {
                uri: "u".into(),
                hash: "h".into()
            },
            ProtocolRef {
                uri: "u".into(),
                hash: "h".into()
            }
        );
    }

    #[test]
    fn payload_chunk_form_is_strict() {
        let c = Chunk {
            data_cid: "bafkreiexample".into(),
            index: 1,
            count: 3,
            bytes: vec![0, 10, 255, b'\n'],
        };
        let bytes = encode_chunk(&c).unwrap();
        assert!(is_chunk(&bytes));
        assert!(!is_chunk(&encode_payload(&body(), "uAAAA", None).unwrap()));
        assert_eq!(decode_chunk(&bytes).unwrap(), c);
        for bad in [
            &b"{\"count\":3,\"dataCid\":\"x\",\"index\":3,\"type\":\"credenza/chunk/v1\"}\nab"[..],
            &b"{\"count\":0,\"dataCid\":\"x\",\"index\":0,\"type\":\"credenza/chunk/v1\"}\nab"[..],
            &b"{\"count\":3,\"dataCid\":\"x\",\"index\":0,\"type\":\"credenza/chunk/v1\"}\n"[..],
            &b"{\"count\":3,\"dataCid\":\"x\",\"index\":0,\"type\":\"credenza/chunk/v1\",\"x\":1}\nab"[..],
            &b"{\"dataCid\":\"x\",\"count\":3,\"index\":0,\"type\":\"credenza/chunk/v1\"}\nab"[..],
            &b"no header"[..],
        ] {
            assert!(decode_chunk(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
    }
}
