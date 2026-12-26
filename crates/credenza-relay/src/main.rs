//! `credenza-relay <root> <node-vid> <endpoint>`: opens the relay under `<root>` and reports the owners it hosts. TSP
//! ingress arrives with the relay-host tasks that follow.
#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let [_, root, node_vid, endpoint] = args.as_slice() else {
        eprintln!("usage: credenza-relay <root> <node-vid> <endpoint>");
        return ExitCode::from(2);
    };
    let root = PathBuf::from(root);
    match credenza_relay::Relay::open(&root, node_vid, endpoint).and_then(|r| r.system().owners()) {
        Ok(owners) => {
            eprintln!(
                "credenza-relay: {} owner(s) under {}",
                owners.len(),
                root.display()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("credenza-relay: {e}");
            ExitCode::FAILURE
        }
    }
}
