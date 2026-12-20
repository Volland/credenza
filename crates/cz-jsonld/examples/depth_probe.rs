//! Probe: the deepest nesting `expand` survives on a thread with the given stack
//! (`depth_probe <stack bytes> <array|object> <depth>`).
#![allow(
    clippy::unwrap_used,
    clippy::print_stdout,
    clippy::expect_used,
    clippy::indexing_slicing
)]
fn doc(n: usize, object: bool) -> String {
    let mut d = String::from(r#"{"@context":{"@vocab":"urn:v#"},"@id":"urn:x","p":"#);
    for _ in 0..n {
        d.push_str(if object { r#"{"p":"# } else { "[" });
    }
    d.push('1');
    for _ in 0..n {
        d.push(if object { '}' } else { ']' });
    }
    d.push('}');
    d
}
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let stack: usize = a[1].parse().unwrap();
    let object = a[2] == "object";
    let n: usize = a[3].parse().unwrap();
    let d = doc(n, object);
    let ok = std::thread::Builder::new()
        .stack_size(stack)
        .spawn(move || {
            let limits = cz_jsonld::Limits {
                max_depth: 10_000,
                ..cz_jsonld::Limits::default()
            };
            cz_jsonld::expand(
                d.as_bytes(),
                &cz_jsonld::BuiltinStore,
                &cz_jsonld::PinManifest::builtin(),
                &limits,
            )
            .is_ok()
        })
        .unwrap()
        .join()
        .unwrap();
    println!("{ok}");
}
