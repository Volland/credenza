#!/usr/bin/env bash
# Single CI entry point (build-toolchain: Single CI entry point). Same locally and in CI.
#   scripts/ci.sh                      run every gate, stop at the first failure
#   scripts/ci.sh --fixture NAME       run with a seeded failure from scripts/fixtures/ci/
#   scripts/ci.sh --bindings           every gate, then the language-binding gates (m0-bindings)
#   scripts/ci.sh --bindings-only      only the language-binding gates
#   scripts/ci.sh --wasm-query         only the query suite, native against wasm32 (m1-records-api)
#   scripts/ci.sh --wasm               only the wasm32 TSP core: build and round trips (m2-tsp-identity)
#   scripts/ci.sh --deps               only the dependency gates: feature and network check, binding
#                                      deps, each with its seeded fixtures (m2-tsp-identity)
# @tg: implements:: [[openspec:build-toolchain#Single CI entry point]]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

FIXTURE=""
BINDINGS=""
WASM_QUERY=""
WASM_TSP=""
DEPS=""
case "${1:-}" in
  --fixture) FIXTURE="${2:?fixture name}" ;;
  --bindings) BINDINGS="after" ;;
  --bindings-only) BINDINGS="only" ;;
  --wasm-query) WASM_QUERY="only" ;;
  --wasm) WASM_TSP="only" ;;
  --deps) DEPS="only" ;;
  "") ;;
  *) echo "unknown argument: $1"; exit 2 ;;
esac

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

# The wasm32 browser gates (cz-store-opfs, cz-query) run in headless Chromium (dedicated worker).
# They need wasm-pack, Chrome (wasm-pack fetches the matching chromedriver), and for SQLite,
# which sqlite-wasm-rs compiles from C: a clang that targets WebAssembly and an llvm-ar that
# indexes wasm objects. When the defaults do not work, use Apple's clang and the toolchain's
# llvm-tools llvm-ar (`rustup component add llvm-tools`).
wasm32_c_toolchain() {
  local probe
  probe="$(mktemp -d)"
  echo 'int x;' > "$probe/t.c"
  if [[ -z "${CC_wasm32_unknown_unknown:-}" ]] \
    && ! (clang --target=wasm32-unknown-unknown -c "$probe/t.c" -o "$probe/t.o") >/dev/null 2>&1 \
    && [[ -x /usr/bin/clang ]]; then
    export CC_wasm32_unknown_unknown=/usr/bin/clang
  fi
  if [[ -z "${AR_wasm32_unknown_unknown:-}" ]] && ! (llvm-ar --version) >/dev/null 2>&1; then
    local ar
    ar="$(find "$(rustc --print sysroot)/lib/rustlib" -name llvm-ar -type f 2>/dev/null | head -1)"
    if [[ -n "$ar" ]]; then export AR_wasm32_unknown_unknown="$ar"; fi
  fi
  rm -rf "$probe"
}

# The query suite (m1-records-api task 6.2): the same story and requests over an owner store on
# cz-store-native and on an OPFS-backed store in headless Chromium; both must answer the recorded
# lines (crates/cz-query/tests/suite/expected.txt), so the two targets answer identical JCS.
wasm_query_gate() {
  step "wasm32 query suite"
  wasm32_c_toolchain
  cargo test --locked -q -p cz-query --test store suite_matches_expected
  cargo build --locked --target wasm32-unknown-unknown -p cz-query --tests
  local out
  out="$(wasm-pack test --headless --chrome crates/cz-query --test browser 2>&1)" \
    || { echo "$out" | tail -40; exit 1; }
  grep -q "test query_suite_matches_native ... ok" <<<"$out" \
    || { echo "$out" | tail -40; exit 1; }
  echo "identical JCS responses: $(grep -c . crates/cz-query/tests/suite/expected.txt) answers, native and wasm32 (OPFS)"
}

# Language-binding gates (m0-bindings task 7.5): API parity, secret surface, Python and Node
# conformance and smoke, and reproducible generated sources. Needs Python 3, Node and npm, a JDK
# (17+), the Android SDK and NDK with cargo-ndk, and on macOS Xcode.
# @tg: implements:: [[openspec:language-bindings#Every target platform builds and passes a smoke test]] {note: "host platforms"}
bindings_gates() {
  step "api manifest"
  scripts/api-manifest
  grep -q "function jcs: missing in node" <<<"$(scripts/api-manifest --fixture missing-fn || true)" \
    || { echo "api-manifest self-test: missing-fn not named"; exit 1; }
  grep -q "record ExpandOptions: field" <<<"$(scripts/api-manifest --fixture renamed-field || true)" \
    || { echo "api-manifest self-test: renamed-field not named"; exit 1; }

  step "secret surface"
  scripts/secret-surface
  grep -q "export_private_key returns bytes" <<<"$(scripts/secret-surface --fixture returns-private || true)" \
    || { echo "secret-surface self-test: returns-private not named"; exit 1; }

  step "conformance corpus"
  cargo run --locked -q -p cz-oracle --bin expected 2>/dev/null

  step "python binding"
  cargo build --locked -q --release --manifest-path bindings/tools/uniffi-bindgen/Cargo.toml
  local venv="$ROOT/target/bindings-venv"
  rm -rf "$venv" target/wheels
  python3 -m venv "$venv"
  "$venv/bin/pip" install -q "maturin==1.15.0" pytest
  (cd bindings/python && PATH="$ROOT/bindings/tools/uniffi-bindgen/target/release:$PATH" \
    "$venv/bin/maturin" build --release -q)
  "$venv/bin/pip" install -q --force-reinstall target/wheels/credenza-*.whl
  (cd bindings/python && "$venv/bin/python" -m pytest tests -q -s | grep -E "ran=|passed")
  "$venv/bin/python" -m credenza.smoke

  step "node binding"
  local nout
  (cd bindings/node && npm ci --no-audit --no-fund >/dev/null \
    && npm run -s build:debug -- --features test-panic >/dev/null)
  # The spec reporter on every Node: without a terminal, Node 22 defaults to TAP.
  nout="$(cd bindings/node && node --test --test-reporter=spec test/*.test.mjs 2>&1)" || { echo "$nout"; exit 1; }
  grep -E "ran=|^ℹ (pass|fail)" <<<"$nout" || true
  (cd bindings/node && npm run -s build >/dev/null && node smoke.mjs)

  step "kotlin binding"
  # JVM unit tests against the host library, then the AAR with three Android ABIs (cargo-ndk).
  local kout
  kout="$(cd bindings/kotlin && ./gradlew --console=plain testDebugUnitTest assembleRelease 2>&1)" \
    || { echo "$kout" | grep -vE "^> Task|^$" | tail -40; exit 1; }
  grep -E "ran=|FAILED" <<<"$kout" | sed 's/^ *//' || true
  [[ "$(unzip -l bindings/kotlin/build/outputs/aar/credenza-release.aar | grep -c libcredenza_ffi.so)" == 3 ]] \
    || { echo "credenza-release.aar: expected libcredenza_ffi.so for 3 ABIs"; exit 1; }

  if [[ "$(uname -s)" == "Darwin" ]]; then
    step "swift binding"
    scripts/build-xcframework --debug
    [[ "$(plutil -extract AvailableLibraries raw bindings/swift/Credenza.xcframework/Info.plist)" == 3 ]] \
      || { echo "Credenza.xcframework: expected 3 libraries"; exit 1; }
    local out
    out="$(cd bindings/swift && swift test 2>&1)" || { echo "$out" | grep -E "error|failed" | head -20; exit 1; }
    grep -E "ran=|Executed .* tests" <<<"$out" | tail -2
    scripts/ios-smoke
  fi

  step "generated sources"
  scripts/regen-check
  grep -q "stale: bindings/kotlin/generated" <<<"$(scripts/regen-check --fixture stale-kotlin || true)" \
    || { echo "regen-check self-test: stale-kotlin not named"; exit 1; }
}

# The dependency gates: portable, effect-free core crates; HTTP, gRPC and socket crates only in
# cz-tsp, cz-resolve and cz-push, and cz-push only in credenza-relay (m2-tsp-identity D14, D16);
# the binding crates' own dependencies.
deps_gates() {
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
  # @tg: verifies:: [[openspec:identity-resolution#Resolution is the only HTTPS exchange#Dependency check]]
  # @tg: verifies:: [[openspec:tsp-messaging#TSP is the only party-to-party protocol#No store API outside TSP]]
  if ! grep -q "cz-store -> axum" <<<"$(scripts/feature-check --fixture scripts/fixtures/features/axum-in-cz-store.toml || true)"; then
    echo "feature-check self-test: seeded axum dependency in cz-store was not named"; exit 1
  fi

  step "binding deps"
  scripts/binding-deps
  if ! grep -q "depends on cz-authz" <<<"$(scripts/binding-deps --fixture dep-cz-authz || true)"; then
    echo "binding-deps self-test: seeded cz-authz dependency was not named"; exit 1
  fi
}

if [[ "$DEPS" == "only" ]]; then
  deps_gates
  STEP=""
  echo "ci: dependency gates passed"
  exit 0
fi

# The wasm32 TSP core (m2-tsp-identity tasks 1.2, 3.1, 3.12, 4.3): cz-tsp over tsp_sdk without
# `async` builds for wasm32 (the native carriers are target-gated), and a direct and a nested round
# trip over the in-memory carrier and the browser carrier's resume run under wasm-bindgen-test.
wasm_tsp_gate() {
  step "wasm32 TSP core"
  wasm32_c_toolchain
  cargo build --locked --target wasm32-unknown-unknown -p cz-tsp
  local out
  out="$(cargo test --locked --target wasm32-unknown-unknown -p cz-tsp --test wasm 2>&1)" \
    || { echo "$out" | tail -40; exit 1; }
  grep -q "test result: ok. 3 passed" <<<"$out" || { echo "$out" | tail -40; exit 1; }
  echo "wasm32 TSP core: direct, nested and resume round trips passed"
}

if [[ "$WASM_TSP" == "only" ]]; then
  wasm_tsp_gate
  STEP=""
  echo "ci: wasm32 TSP core passed"
  exit 0
fi

if [[ "$WASM_QUERY" == "only" ]]; then
  wasm_query_gate
  STEP=""
  echo "ci: wasm query suite passed"
  exit 0
fi

if [[ "$BINDINGS" == "only" ]]; then
  bindings_gates
  STEP=""
  echo "ci: binding gates passed"
  exit 0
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
# cz-oracle, cz-ingest's M0 replay and the policy and grant tests named `*lean_oracle*` need the Lean runner;
# they run in the oracle step after `lake build`.
cargo test --workspace --locked --exclude cz-oracle -- --skip replay_m0_corpora_through_ingest --skip lean_oracle

step "cargo deny"
cargo deny --locked check

step "parser coverage"
scripts/parser-coverage
# @tg: verifies:: [[openspec:build-toolchain#Parsers are fuzzed#Fuzz target missing]]
if scripts/parser-coverage --fixture scripts/fixtures/parsers/unregistered-decode >/dev/null; then
  echo "parser-coverage self-test: seeded unregistered parser was accepted"; exit 1
fi

deps_gates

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
  -p cz-model -p cz-authz -p cz-crypto -p cz-jsonld -p cz-mailbox -p cz-sync
cargo test --locked --target wasm32-unknown-unknown --no-default-features \
  -p cz-model -p cz-authz -p cz-crypto -p cz-jsonld

step "wasm32 storage host"
# cz-store-opfs (m1-storage-ingest group 3): the OPFS host builds for wasm32, and the shared
# storage suite runs in headless Chromium with the test list the native run passes.
wasm32_c_toolchain
cargo build --locked --target wasm32-unknown-unknown -p cz-store-opfs
wasm-pack test --headless --chrome crates/cz-store-opfs

wasm_tsp_gate

wasm_query_gate

step "lake build"
(cd lean && lake build Credenza CredenzaProofs CredenzaTests cz-oracle policy-check PolicyFixtures ${LEAN_EXTRA[@]+"${LEAN_EXTRA[@]}"})

step "policy-check"
(cd lean && lake exe policy-check && lake exe policy-check --self-test)

step "spec-lean consistency"
# Critical-path specs name theorems and oracle kinds the design declares (open changes, before
# their proofs exist); each seeded fixture must fail by naming its problem.
scripts/spec-lean-consistency --all | grep '^spec-lean-consistency:'
for fx in "missing-differential:no Differential scenario" \
          "unknown-theorem:\`widget_missing\` has no signature" \
          "unknown-kind:kind \`hybrid-signatures\` is not listed" \
          "unknown-carrier:\`widgets#Widgets are fine\` is not a requirement"; do
  grep -qF "${fx#*:}" <<<"$(scripts/spec-lean-consistency --fixture "${fx%%:*}" || true)" \
    || { echo "spec-lean-consistency --fixture ${fx%%:*}: expected '${fx#*:}'"; exit 1; }
done

step "carve check"
# product-spec requirements move to their carving change unchanged: same name, same scenarios,
# exactly once (product-spec/carving-baseline.json holds the scenarios as specified).
scripts/carve-check --all
scripts/carve-check --self-test

step "oracle"
# Differential oracle (m0-authz-model design D5): the recorded corpus, ORACLE_CASES generated cases
# (100,000 per CI run, 10,000,000 nightly) and the metamorphic suites, Rust against cz-oracle.
export ORACLE_CASES="${ORACLE_CASES:-100000}"
# Includes tests/sync.rs (m3-sync 5.6): ORACLE_SYNC_CASES (default 3,000) generated cases of each sync kind.
cargo test -p cz-oracle --locked
# m1-storage-ingest task 6.1: the M0 decide, route and accept corpora replayed through `ingest`.
cargo test -p cz-ingest --locked --test replay
# m1-protocols-grants-policy tasks 5.3-5.5, 5.8: compiled policies, wf and receipts against Lean;
# m1-records-api: store-backed query answers against Lean.
# m2-relay-relationships task 5.9: the relay router against the Lean-checked `route`.
cargo test -p cz-policy -p cz-core -p cz-grants -p cz-query -p credenza-relay --locked lean_oracle
# self-test: a seeded witness-order bug must be reported, shrunk and recorded
cargo test -p cz-oracle --locked --features seed-bug --test seed_bug runner_reports_disagreement

if [[ "$BINDINGS" == "after" ]]; then
  bindings_gates
fi

STEP=""
echo "ci: all gates passed"
