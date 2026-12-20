//! `s3-spike prove-verify <credential.json> [--out signed.json]`: adds an `eddsa-rdfc-2022` +
//! `mldsa65-rdfc-2024` proof set, verifies each proof, prints `<suite>: verified`; exit 0 only if
//! every proof verifies.
use std::process::exit;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("prove-verify") => prove_verify(&args[1..]),
        _ => {
            eprintln!("usage: s3-spike prove-verify <credential.json> [--out signed.json]");
            2
        }
    };
    exit(code);
}

fn prove_verify(args: &[String]) -> i32 {
    let Some(path) = args.first() else { return 2 };
    let doc = match std::fs::read_to_string(path)
        .map_err(|e| e.to_string())
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).map_err(|e| e.to_string()))
    {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{path}: {e}");
            return 1;
        }
    };
    let signed = match s3_spike::prove(&doc, "2026-12-20T00:00:00Z") {
        Ok(s) => s,
        Err(e) => {
            eprintln!("prove: {e}");
            return 1;
        }
    };
    if let Some(i) = args.iter().position(|a| a == "--out") {
        if let Some(out) = args.get(i + 1) {
            let text = serde_json::to_string_pretty(&signed).unwrap_or_default();
            if let Err(e) = std::fs::write(out, text + "\n") {
                eprintln!("{out}: {e}");
                return 1;
            }
        }
    }
    let mut ok = true;
    for (suite, r) in s3_spike::verify_all(&signed) {
        match r {
            Ok(_) => println!("{suite}: verified"),
            Err(e) => {
                ok = false;
                println!("{suite}: FAILED ({e})");
            }
        }
    }
    if ok { 0 } else { 1 }
}
