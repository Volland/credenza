//! Recorded cases and the scenario-coverage check (differential-oracle "Scenario corpus").

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The `*.jsonl` files directly in `dir`, sorted.
pub fn case_files(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .map(|rd| rd.filter_map(|e| e.ok().map(|e| e.path())).collect())
        .unwrap_or_default();
    v.retain(|p| p.extension().is_some_and(|x| x == "jsonl"));
    v.sort();
    v
}

/// Non-empty lines of the given files.
pub fn load_lines(files: &[PathBuf]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for f in files {
        let text = std::fs::read_to_string(f).map_err(|e| format!("{}: {e}", f.display()))?;
        out.extend(
            text.lines()
                .filter(|l| !l.trim().is_empty())
                .map(str::to_string),
        );
    }
    Ok(out)
}

/// Every recorded case: `lean/oracle/cases/*.jsonl` and the `*.jsonl` of every directory below it
/// (`regressions/`, the record-queries corpus `query/`), directories in name order.
// @tg: implements:: [[openspec:differential-oracle#Disagreements become regression cases]] {note: "every regression file is run"}
pub fn recorded_files(cases: &Path) -> Vec<PathBuf> {
    let mut v = case_files(cases);
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(cases)
        .map(|rd| rd.filter_map(|e| e.ok().map(|e| e.path())).collect())
        .unwrap_or_default();
    dirs.retain(|p| p.is_dir());
    dirs.sort();
    for d in dirs {
        v.extend(case_files(&d));
    }
    v
}

/// The kinds the language bindings answer as pure functions (language-bindings "Bindings return
/// what the core returns"): the record-queries kinds (`query-*`) are answered over a store and are
/// not part of the binding corpus.
pub const BINDING_KINDS: [&str; 4] = ["decide", "route", "visible", "accept"];

/// Whether a recorded case line is of a kind in [`BINDING_KINDS`].
pub fn is_binding_case(line: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(line)
        .ok()
        .and_then(|v| v.get("kind").and_then(|k| k.as_str()).map(str::to_owned))
        .is_some_and(|k| BINDING_KINDS.contains(&k.as_str()))
}

/// `(requirement, scenario)` pairs of a spec file.
pub fn scenarios(spec: &str) -> Vec<(String, String)> {
    let mut req = String::new();
    let mut out = Vec::new();
    for l in spec.lines() {
        if let Some(r) = l.strip_prefix("### Requirement: ") {
            req = r.trim().to_string();
        } else if let Some(s) = l.strip_prefix("#### Scenario: ") {
            out.push((req.clone(), s.trim().to_string()));
        }
    }
    out
}

/// A case id without its `#n` suffix.
pub fn scenario_id(id: &str) -> &str {
    match id.rsplit_once('#') {
        Some((base, n)) if !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()) => base,
        _ => id,
    }
}

/// Scenarios of capability `cap` with no case named `cap/<Requirement>/<Scenario>`.
// @tg: implements:: [[openspec:differential-oracle#Scenario corpus]]
pub fn missing_scenarios(cap: &str, spec: &str, ids: &BTreeSet<String>) -> Vec<String> {
    missing_scenarios_of(cap, spec, ids, &[])
}

/// As [`missing_scenarios`], for the listed requirements only (all of them when `reqs` is empty):
/// a mixed capability such as hybrid-signatures is critical path only in part.
pub fn missing_scenarios_of(
    cap: &str,
    spec: &str,
    ids: &BTreeSet<String>,
    reqs: &[String],
) -> Vec<String> {
    let have: BTreeSet<&str> = ids.iter().map(|i| scenario_id(i)).collect();
    scenarios(spec)
        .into_iter()
        .filter(|(r, _)| reqs.is_empty() || reqs.contains(r))
        .map(|(r, s)| format!("{cap}/{r}/{s}"))
        .filter(|id| !have.contains(id.as_str()))
        .collect()
}

/// The spec file of a capability: the main spec, else an active change's delta spec.
pub fn spec_path(root: &Path, cap: &str) -> Option<PathBuf> {
    let main = root.join("openspec/specs").join(cap).join("spec.md");
    if main.is_file() {
        return Some(main);
    }
    let changes = root.join("openspec/changes");
    let mut found: Vec<PathBuf> = std::fs::read_dir(&changes)
        .map(|rd| {
            rd.filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.file_name().is_some_and(|n| n != "archive"))
                .map(|p| p.join("specs").join(cap).join("spec.md"))
                .filter(|p| p.is_file())
                .collect()
        })
        .unwrap_or_default();
    found.sort();
    found.into_iter().next()
}
