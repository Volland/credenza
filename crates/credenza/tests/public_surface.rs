//! The facade's public surface carries no secret bytes (m0-bindings tasks 2.2 and 2.5): no public
//! function whose name or parameters mention a secret, private key, seed or shared secret returns
//! or takes raw bytes, except the sealed blobs of `export_wrapped`/`import_wrapped` and the
//! `KeyEncryptionKey` callbacks; `__panic_for_test` exists only behind feature `test-panic`. The
//! bindings' manifest scan (`scripts/secret-surface`) checks the exported surface itself.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::path::Path;

fn sources() -> Vec<(String, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut out: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "rs"))
        .map(|p| {
            (
                p.file_name().unwrap().to_string_lossy().into_owned(),
                std::fs::read_to_string(&p).unwrap(),
            )
        })
        .collect();
    out.sort();
    out
}

/// `pub fn` signatures outside `#[cfg(test)]` modules, joined onto one line each.
fn pub_fns(src: &str) -> Vec<String> {
    let code = src.split("#[cfg(test)]").next().unwrap_or("");
    let mut out = Vec::new();
    let mut cur: Option<String> = None;
    for line in code.lines() {
        let t = line.trim();
        if let Some(c) = cur.as_mut() {
            c.push(' ');
            c.push_str(t);
        } else if t.starts_with("pub fn ") {
            cur = Some(t.to_owned());
        }
        if cur
            .as_ref()
            .is_some_and(|c| c.contains('{') || c.ends_with(';'))
        {
            out.push(cur.take().unwrap());
        }
    }
    out
}

#[test]
fn no_secret_bytes_in_public_functions() {
    let secret = ["secret", "private", "seed", "shared"];
    let allowed = [
        "fn export_wrapped",
        "fn import_wrapped",
        "fn wrap(",
        "fn unwrap(",
    ];
    let mut bad = Vec::new();
    let mut seen = 0;
    for (file, src) in sources() {
        for f in pub_fns(&src) {
            seen += 1;
            let sig = f.split('{').next().unwrap_or(&f).to_lowercase();
            let bytes = sig.contains("vec<u8>") || sig.contains("[u8");
            if bytes
                && secret.iter().any(|s| sig.contains(s))
                && !allowed.iter().any(|a| sig.contains(a))
            {
                bad.push(format!("{file}: {sig}"));
            }
        }
    }
    assert!(seen >= 25, "scanned only {seen} public functions");
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn panic_for_test_is_feature_gated() {
    let (_, src) = sources().into_iter().find(|(f, _)| f == "lib.rs").unwrap();
    let pos = src.find("pub use panic::__panic_for_test").unwrap();
    assert!(
        src[..pos]
            .trim_end()
            .ends_with("#[cfg(feature = \"test-panic\")]")
    );
    let (_, p) = sources()
        .into_iter()
        .find(|(f, _)| f == "panic.rs")
        .unwrap();
    let pos = p.find("pub fn __panic_for_test").unwrap();
    assert!(p[..pos].contains("#[cfg(feature = \"test-panic\")]\n#[allow(clippy::panic)]\n"));
}
