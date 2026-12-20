//! `s2-spike roundtrip --mode direct|nested [--suite classical|pq]`: prints `delivered` and the
//! envelope's suites, exit 0; anything else exits 1.
use s2_spike::{direct, nested};
use tsp_sdk::definitions::{VidEncryptionKeyType as Enc, VidSignatureKeyType as Sig};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |k: &str| {
        args.iter()
            .position(|a| a == k)
            .and_then(|i| args.get(i + 1))
            .map(String::as_str)
    };
    let (sig, enc) = match arg("--suite").unwrap_or("pq") {
        "classical" => (Sig::Ed25519, Enc::X25519),
        _ => (Sig::MlDsa65, Enc::MlKem768X25519),
    };
    let msg = b"credenza s2 round trip";
    let result = match (args.first().map(String::as_str), arg("--mode")) {
        (Some("roundtrip"), Some("direct")) => direct(sig, enc, msg),
        (Some("roundtrip"), Some("nested")) => nested(sig, enc, msg),
        _ => Err("usage: s2-spike roundtrip --mode direct|nested [--suite classical|pq]".into()),
    };
    match result {
        Ok(d) if d.message == msg => {
            println!(
                "delivered ({sig:?} + {enc:?}): crypto {}, signature {}",
                d.crypto, d.signature
            );
        }
        Ok(_) => {
            eprintln!("delivered a different message");
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("failed: {e}");
            std::process::exit(1);
        }
    }
}
