#!/usr/bin/env bash
# Single CI entry point (build-toolchain: Single CI entry point). Same locally and in CI.
#   scripts/ci.sh                      run every gate, stop at the first failure
#   scripts/ci.sh --fixture NAME       run with a seeded failure from scripts/fixtures/ci/
# @tg: implements:: [[openspec:build-toolchain#Single CI entry point]]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

FIXTURE=""
if [[ "${1:-}" == "--fixture" ]]; then
  FIXTURE="${2:?fixture name}"
fi

STEP=""
on_exit() {
  local code=$?
  if [[ -n "$FIXTURE" ]]; then rm -f lean/CredenzaProofs/CiFixture.lean; fi
  if [[ $code -ne 0 && -n "$STEP" ]]; then echo "FAILED at $STEP"; fi
  exit $code
}
trap on_exit EXIT

step() { STEP="$1"; echo "== $1"; }

LEAN_EXTRA=()
# @tg: verifies:: [[openspec:build-toolchain#Single CI entry point#Lean proof broken]]
if [[ "$FIXTURE" == "broken-theorem" ]]; then
  mkdir -p lean/CredenzaProofs
  cp scripts/fixtures/ci/broken-theorem.lean lean/CredenzaProofs/CiFixture.lean
  LEAN_EXTRA=(CredenzaProofs.CiFixture)
elif [[ -n "$FIXTURE" ]]; then
  echo "unknown fixture: $FIXTURE"; exit 2
fi

step "pin check"
scripts/pin-check
scripts/pin-check --self-test
# W3C suites (cz-jsonld): each submodule's HEAD is the commit in PINS.
while read -r name commit _; do
  [[ -z "$name" || "$name" == \#* ]] && continue
  head=$(git -C "crates/cz-jsonld/tests/suites/$name" rev-parse HEAD 2>/dev/null || echo missing)
  if [[ "$head" != "$commit" ]]; then
    echo "suite $name: HEAD $head, pinned $commit (git submodule update --init)"; exit 1
  fi
done < crates/cz-jsonld/tests/suites/PINS

step "cargo fmt"
cargo fmt --all --check

step "clippy"
cargo clippy --workspace --all-targets --locked -- -D warnings

step "cargo test"
# cz-oracle needs the Lean runner; it runs in the oracle step after `lake build`.
cargo test --workspace --locked --exclude cz-oracle

step "cargo deny"
cargo deny --locked check

step "parser coverage"
scripts/parser-coverage
# @tg: verifies:: [[openspec:build-toolchain#Parsers are fuzzed#Fuzz target missing]]
if scripts/parser-coverage --fixture scripts/fixtures/parsers/unregistered-decode >/dev/null; then
  echo "parser-coverage self-test: seeded unregistered parser was accepted"; exit 1
fi

step "feature check"
scripts/feature-check
# Each seeded fixture must fail by naming the crate, not merely fail (a manifest that does not
# parse also fails).
# @tg: verifies:: [[openspec:build-toolchain#Core crates are portable and effect-free#Network dependency slips in]]
if ! grep -q "cz-jsonld -> reqwest" <<<"$(scripts/feature-check --fixture scripts/fixtures/features/cz-jsonld-reqwest.toml || true)"; then
  echo "feature-check self-test: seeded reqwest dependency in cz-jsonld was not named"; exit 1
fi
# @tg: verifies:: [[openspec:language-bindings#No transport in bindings#HTTP client slips in]]
if ! grep -q "credenza-ffi -> reqwest" <<<"$(scripts/feature-check --fixture scripts/fixtures/features/reqwest-in-ffi.toml || true)"; then
  echo "feature-check self-test: seeded reqwest dependency in credenza-ffi was not named"; exit 1
fi

step "binding deps"
scripts/binding-deps
if ! grep -q "depends on cz-authz" <<<"$(scripts/binding-deps --fixture dep-cz-authz || true)"; then
  echo "binding-deps self-test: seeded cz-authz dependency was not named"; exit 1
fi

step "network denied"
# m0-pinned-jsonld 4.4: the pinning and limit tests pass with networking unavailable (cz-jsonld has
# no loader; this proves no test path reaches for one).
NET_BINS=()
while IFS= read -r bin; do NET_BINS+=("$bin"); done < <(cargo test --locked -p cz-jsonld --test pinning --test limits --no-run \
  --message-format=json | python3 -c 'import json,sys
for l in sys.stdin:
    m=json.loads(l)
    if m.get("executable") and m.get("profile",{}).get("test"): print(m["executable"])')
[[ ${#NET_BINS[@]} -eq 2 ]] || { echo "expected 2 test binaries, got ${#NET_BINS[@]}"; exit 1; }
for bin in "${NET_BINS[@]}"; do
  case "$(uname -s)" in
    Darwin) sandbox-exec -p '(version 1)(allow default)(deny network*)' "$bin" ;;
    Linux)
      if unshare -rn true 2>/dev/null; then unshare -rn "$bin"
      else sudo unshare -n sudo -u "$(id -un)" "$bin"; fi ;;
    *) echo "no network sandbox for $(uname -s)"; exit 1 ;;
  esac
done

step "wasm32 build"
cargo build --locked --target wasm32-unknown-unknown --no-default-features \
  -p cz-model -p cz-authz -p cz-crypto -p cz-jsonld
cargo test --locked --target wasm32-unknown-unknown --no-default-features \
  -p cz-model -p cz-authz -p cz-crypto -p cz-jsonld

step "lake build"
(cd lean && lake build Credenza CredenzaProofs CredenzaTests cz-oracle policy-check PolicyFixtures ${LEAN_EXTRA[@]+"${LEAN_EXTRA[@]}"})

step "policy-check"
(cd lean && lake exe policy-check && lake exe policy-check --self-test)

step "oracle"
# Differential oracle (m0-authz-model design D5): the recorded corpus, ORACLE_CASES generated cases
# (100,000 per CI run, 10,000,000 nightly) and the metamorphic suites, Rust against cz-oracle.
export ORACLE_CASES="${ORACLE_CASES:-100000}"
cargo test -p cz-oracle --locked
# self-test: a seeded witness-order bug must be reported, shrunk and recorded
cargo test -p cz-oracle --locked --features seed-bug --test seed_bug runner_reports_disagreement

STEP=""
echo "ci: all gates passed"
