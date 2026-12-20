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

step "cargo fmt"
cargo fmt --all --check

step "clippy"
cargo clippy --workspace --all-targets --locked -- -D warnings

step "cargo test"
cargo test --workspace --locked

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
# @tg: verifies:: [[openspec:build-toolchain#Core crates are portable and effect-free#Network dependency slips in]]
if scripts/feature-check --fixture scripts/fixtures/features/cz-jsonld-reqwest.toml >/dev/null; then
  echo "feature-check self-test: seeded reqwest dependency was accepted"; exit 1
fi

step "wasm32 build"
cargo build --locked --target wasm32-unknown-unknown --no-default-features \
  -p cz-model -p cz-authz -p cz-crypto -p cz-jsonld
cargo test --locked --target wasm32-unknown-unknown --no-default-features \
  -p cz-model -p cz-authz -p cz-crypto -p cz-jsonld

step "lake build"
(cd lean && lake build Credenza CredenzaProofs policy-check PolicyFixtures ${LEAN_EXTRA[@]+"${LEAN_EXTRA[@]}"})

step "policy-check"
(cd lean && lake exe policy-check && lake exe policy-check --self-test)

step "oracle"
if [[ -f crates/cz-oracle/tests/differential.rs ]]; then
  cargo test -p cz-oracle --locked
else
  echo "oracle: skipped (no harness)"
fi

STEP=""
echo "ci: all gates passed"
