//! The Lean runner `cz-oracle` as a child process.

use serde_json::Value;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// The built Lean executable.
#[derive(Debug, Clone)]
pub struct LeanRunner {
    bin: PathBuf,
}

impl LeanRunner {
    /// `$CZ_ORACLE_LEAN`, or `lean/.lake/build/bin/cz-oracle`.
    pub fn locate() -> Result<Self, String> {
        let bin = match std::env::var_os("CZ_ORACLE_LEAN") {
            Some(p) => PathBuf::from(p),
            None => crate::repo_root().join("lean/.lake/build/bin/cz-oracle"),
        };
        if bin.is_file() {
            Ok(Self { bin })
        } else {
            Err(format!(
                "Lean runner not found at {}: run `cd lean && lake build cz-oracle`",
                bin.display()
            ))
        }
    }

    /// Run one batch: one result line per case line, in order.
    pub fn run(&self, lines: &[String]) -> Result<Vec<Value>, String> {
        let mut child = Command::new(&self.bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn {}: {e}", self.bin.display()))?;
        let mut stdin = child.stdin.take().ok_or("no stdin")?;
        let mut input = lines.join("\n");
        input.push('\n');
        let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
        let out = child
            .wait_with_output()
            .map_err(|e| format!("cz-oracle: {e}"))?;
        writer
            .join()
            .map_err(|_| "writer thread failed".to_string())?
            .map_err(|e| format!("write to cz-oracle: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "cz-oracle exited {}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            ));
        }
        let text = String::from_utf8(out.stdout).map_err(|e| format!("cz-oracle output: {e}"))?;
        text.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).map_err(|e| format!("cz-oracle result `{l}`: {e}")))
            .collect()
    }
}
