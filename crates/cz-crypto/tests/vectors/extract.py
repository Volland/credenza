#!/usr/bin/env python3
"""Extract the known-answer vectors of cz-crypto from their published sources (SOURCES.md).

    python3 -I extract.py <dir with the downloaded sources> <tests/vectors>

Inputs: the NIST ACVP-Server `internalProjection.json` files of ML-DSA-{keyGen,sigGen,sigVer}-FIPS204
and ML-KEM-{keyGen,encapDecap}-FIPS203, `draft-connolly-cfrg-xwing-kem-06.txt` (Appendix C) and
`rfc8032.txt` (section 7.1). Only ML-DSA-65 / ML-KEM-768 groups are kept; large secret outputs
(ML-DSA keyGen `sk`, ML-KEM keyGen `dk`) are stored as their SHA-256, which the tests recompute.
"""
import hashlib, json, re, sys
from pathlib import Path

src, out = Path(sys.argv[1]), Path(sys.argv[2])

def acvp(name):
    return json.loads((src / f"{name}.json").read_text())

def group(d, **want):
    gs = [g for g in d["testGroups"] if all(g.get(k) == v for k, v in want.items())]
    assert len(gs) == 1, (want, len(gs))
    return gs[0]

def sha(h):
    return hashlib.sha256(bytes.fromhex(h)).hexdigest()

def dump(path, rows):
    p = out / path
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(rows, indent=1) + "\n")
    print(f"{path}: {len(rows)}")

g = group(acvp("ML-DSA-keyGen-FIPS204"), parameterSet="ML-DSA-65")
dump("acvp/mldsa65-keygen.json", [
    {"tcId": t["tcId"], "seed": t["seed"], "pk": t["pk"], "skSha256": sha(t["sk"])} for t in g["tests"]])

g = group(acvp("ML-DSA-sigGen-FIPS204"), parameterSet="ML-DSA-65", deterministic=True,
          signatureInterface="external", preHash="pure", externalMu=False)
dump("acvp/mldsa65-siggen.json", [
    {"tcId": t["tcId"], "sk": t["sk"], "message": t["message"], "context": t["context"],
     "signature": t["signature"]} for t in g["tests"]])

g = group(acvp("ML-DSA-sigVer-FIPS204"), parameterSet="ML-DSA-65",
          signatureInterface="external", preHash="pure", externalMu=False)
dump("acvp/mldsa65-sigver.json", [
    {"tcId": t["tcId"], "pk": t["pk"], "message": t["message"], "context": t["context"],
     "signature": t["signature"], "testPassed": t["testPassed"]} for t in g["tests"]])

g = group(acvp("ML-KEM-keyGen-FIPS203"), parameterSet="ML-KEM-768")
dump("acvp/mlkem768-keygen.json", [
    {"tcId": t["tcId"], "d": t["d"], "z": t["z"], "ek": t["ek"], "dkSha256": sha(t["dk"])}
    for t in g["tests"]])

ed = acvp("ML-KEM-encapDecap-FIPS203")
g = group(ed, parameterSet="ML-KEM-768", function="encapsulation")
dump("acvp/mlkem768-encap.json", [
    {"tcId": t["tcId"], "ek": t["ek"], "m": t["m"], "c": t["c"], "k": t["k"]} for t in g["tests"]])
g = group(ed, parameterSet="ML-KEM-768", function="decapsulation")
dump("acvp/mlkem768-decap.json", [
    {"tcId": t["tcId"], "dk": t["dk"], "c": t["c"], "k": t["k"], "testPassed": t["testPassed"]}
    for t in g["tests"]])

# X-Wing draft-06, Appendix C: blocks of `name hex` where hex may continue on indented lines,
# interrupted by page headers and footers.
text = (src / "draft-connolly-cfrg-xwing-kem-06.txt").read_text()
# Titles also appear in the table of contents: take the last occurrence.
app = text[text.rindex("Appendix C.  Test vectors"):text.rindex("Appendix D.")]
fields, cur, vecs = ("seed", "sk", "pk", "eseed", "ct", "ss"), None, []
for line in app.splitlines():
    m = re.match(r"^(seed|sk|pk|eseed|ct|ss)\s*([0-9a-f]*)\s*$", line)
    if m:
        if m.group(1) == "seed":
            vecs.append({})
        cur = m.group(1)
        vecs[-1][cur] = m.group(2)
    elif cur and re.match(r"^  [0-9a-f]+\s*$", line):
        vecs[-1][cur] += line.strip()
    elif line.strip() and not re.match(r"^(Connolly|Internet-Draft)", line):
        cur = None
assert vecs and all(set(v) == set(fields) for v in vecs), vecs
dump("xwing/draft-06.json", vecs)

# RFC 8032 section 7.1: TEST 1, 2, 3, 1024, SHA(abc). Hex lines follow each label.
text = (src / "rfc8032.txt").read_text()
sec = text[text.rindex("7.1.  Test Vectors for Ed25519"):text.rindex("7.2.  Test Vectors for Ed25519ctx")]
labels = {"SECRET KEY:": "secretKey", "PUBLIC KEY:": "publicKey", "MESSAGE": "message", "SIGNATURE:": "signature"}
tests = []
for block in sec.split("-----TEST ")[1:]:
    lines = block.splitlines()
    t, cur = {"name": lines[0].strip()}, None
    for line in lines[1:]:
        s_ = line.strip()
        hit = [v for k, v in labels.items() if s_.startswith(k)]
        if hit:
            cur = hit[0]
            t[cur] = ""
        elif cur and re.fullmatch(r"[0-9a-f]+", s_):
            t[cur] += s_
    tests.append(t)
assert len(tests) == 5 and all(len(t["signature"]) == 128 and len(t["secretKey"]) == 64 for t in tests), tests
dump("rfc8032/ed25519.json", tests)
