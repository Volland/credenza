"""Every conformance case through the Python binding equals the Rust core (m0-bindings task 6.2).

`target/conformance/expected.jsonl` holds the core's answers (`cz-oracle --bin expected`); this
runner computes each answer through `credenza` and compares. Prints `ran=<N> mismatches=0`.
"""
# @tg: verifies:: [[openspec:language-bindings#Bindings return what the core returns#Corpus through Python]]
import hashlib
import json

import credenza as c

HOSTS = {"relay": c.Host.RELAY, "core": c.Host.CORE}
STRENGTHS = {"classical": c.Strength.CLASSICAL, "postQuantum": c.Strength.POST_QUANTUM, "hybrid": c.Strength.HYBRID}
STRENGTH_NAMES = {v: k for k, v in STRENGTHS.items()}


def part(case, key):
    return json.dumps(case[key])


def lower_first(s):
    return s[:1].lower() + s[1:]


def oracle_answer(case):
    kind = case["kind"]
    if kind == "decide":
        s, p, m = c.State.from_json(part(case, "state")), c.Policy.from_json(part(case, "policy")), c.Message.from_json(part(case, "message"))
        out = '{"decision":%s,"wf":%s}' % (c.decide(s, p, m).to_json(), json.dumps(c.policy_wf(p)))
    elif kind == "route":
        s, p, m = c.State.from_json(part(case, "state")), c.Policy.from_json(part(case, "policy")), c.Message.from_json(part(case, "message"))
        out = '{"outcome":%s}' % c.route(HOSTS[case["host"]], s, p, m).to_json()
    elif kind == "visible":
        s, g, r = c.State.from_json(part(case, "state")), c.Grant.from_json(part(case, "grant")), c.Record.from_json(part(case, "record"))
        out = json.dumps({"visible": c.visible(s, g, r, case["at"])})
    elif kind == "accept" and "composite" in case:
        comp = case["composite"]
        out = json.dumps({"accepted": c.accept_composite(comp["ed25519"], comp["mlDsa65"])})
    elif kind == "accept":
        try:
            got = {"ok": STRENGTH_NAMES[c.accept_inbound(STRENGTHS[case["required"]], part(case, "proofs"))]}
        except c.CredenzaError as e:
            got = {"error": lower_first(e.code)}
        out = json.dumps({"inbound": got})
    else:
        raise AssertionError(f"unknown kind {kind}")
    return c.jcs(out)


class Store(c.ContextStore):
    def __init__(self, docs):
        self.docs = docs

    def get(self, url):
        text = self.docs.get(url)
        return None if text is None else text.encode()


def jsonld_answer(line, pins, store):
    opts = c.ExpandOptions(base=line["base"], expand_context=line["expandContext"], json_ld_1_0=line["jsonLd10"])
    hash_ = c.CanonHash.SHA384 if line["hash"] == "sha384" else c.CanonHash.SHA256
    limits = c.default_limits()
    try:
        ds = c.expand(line["input"], pins, store, limits, opts)
        nquads = c.canonicalize(ds, hash_, limits)
    except c.CredenzaError as e:
        return {"error": e.code}
    return {"nquadsSha256": hashlib.sha256(nquads.encode()).hexdigest()}


def test_conformance(expected_lines, contexts):
    pins = c.PinManifest.builtin()
    for url, text in contexts.items():
        pins = pins.with_pin(url, hashlib.sha256(text.encode()).hexdigest())
    store = Store(contexts)
    ran, mismatches = 0, []
    for line in expected_lines:
        if line["suite"] == "oracle":
            got = oracle_answer(line["case"])
        else:
            got = jsonld_answer(line, pins, store)
        if got != line["expected"]:
            mismatches.append((line["id"], got, line["expected"]))
        ran += 1
    print(f"ran={ran} mismatches={len(mismatches)}")
    assert ran == len(expected_lines)
    assert not mismatches, mismatches[:5]
