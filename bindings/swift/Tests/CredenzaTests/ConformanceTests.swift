// Every conformance case through the Swift binding equals the Rust core (m0-bindings task 6.4).
// `target/conformance/expected.jsonl` (`cargo run -p cz-oracle --bin expected`) holds the core's
// answers. Prints `ran=<N> mismatches=0`.
import Credenza
import CryptoKit
import Foundation
import XCTest

final class ContextDocs: ContextStore, @unchecked Sendable {
    let docs: [String: String]
    init(_ docs: [String: String]) { self.docs = docs }
    func get(url: String) -> Data? { docs[url].map { Data($0.utf8) } }
}

private func hex(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }

private func json(_ value: Any) throws -> String {
    String(decoding: try JSONSerialization.data(withJSONObject: value, options: [.fragmentsAllowed]), as: UTF8.self)
}

private let strengths: [String: Strength] = ["classical": .classical, "postQuantum": .postQuantum, "hybrid": .hybrid]
private let hosts: [String: Credenza.Host] = ["relay": .relay, "core": .core]

private func oracleAnswer(_ c: [String: Any]) throws -> String {
    func part(_ k: String) throws -> String { try json(c[k]!) }
    let out: String
    switch c["kind"] as! String {
    case "decide":
        let s = try State.fromJson(json: part("state")), p = try Policy.fromJson(json: part("policy"))
        let m = try Message.fromJson(json: part("message"))
        out = "{\"decision\":\(try decide(state: s, policy: p, message: m).toJson()),\"wf\":\(try policyWf(policy: p))}"
    case "route":
        let s = try State.fromJson(json: part("state")), p = try Policy.fromJson(json: part("policy"))
        let m = try Message.fromJson(json: part("message"))
        out = "{\"outcome\":\(try route(host: hosts[c["host"] as! String]!, state: s, policy: p, message: m).toJson())}"
    case "visible":
        let s = try State.fromJson(json: part("state")), g = try Grant.fromJson(json: part("grant"))
        let r = try Record.fromJson(json: part("record"))
        out = "{\"visible\":\(try visible(state: s, grant: g, record: r, at: (c["at"] as! NSNumber).uint64Value))}"
    case "accept":
        if let comp = c["composite"] as? [String: Bool] {
            out = "{\"accepted\":\(try acceptComposite(ed25519: comp["ed25519"]!, mlDsa65: comp["mlDsa65"]!))}"
        } else {
            let inbound: String
            do {
                let s = try acceptInbound(required: strengths[c["required"] as! String]!, proofsJson: part("proofs"))
                inbound = "{\"ok\":\"\(strengths.first { $0.value == s }!.key)\"}"
            } catch {
                let code = errorCode(error)!
                inbound = "{\"error\":\"\(code.prefix(1).lowercased() + code.dropFirst())\"}"
            }
            out = "{\"inbound\":\(inbound)}"
        }
    default:
        throw NSError(domain: "conformance", code: 1, userInfo: [NSLocalizedDescriptionKey: "unknown kind"])
    }
    return try jcs(json: out)
}

private func jsonldAnswer(_ line: [String: Any], pins: PinManifest, store: ContextStore) -> [String: String] {
    let limits = defaultLimits()
    let options = ExpandOptions(base: line["base"] as? String, expandContext: line["expandContext"] as? String,
                                jsonLd10: line["jsonLd10"] as? Bool ?? false)
    do {
        let ds = try expand(doc: line["input"] as! String, pins: pins, store: store, limits: limits, options: options)
        let hash: CanonHash = line["hash"] as? String == "sha384" ? .sha384 : .sha256
        return ["nquadsSha256": hex(Data(try canonicalize(dataset: ds, hash: hash, limits: limits).utf8))]
    } catch {
        return ["error": errorCode(error) ?? "\(error)"]
    }
}

final class ConformanceTests: XCTestCase {
    // @tg: verifies:: [[openspec:language-bindings#Bindings return what the core returns#Corpus through every binding]]
    func testConformanceCorpus() throws {
        let dir = repoRoot.appendingPathComponent("target/conformance")
        let text = try String(contentsOf: dir.appendingPathComponent("expected.jsonl"), encoding: .utf8)
        let lines = text.split(separator: "\n").map { try! JSONSerialization.jsonObject(with: Data($0.utf8)) as! [String: Any] }
        let docs = try JSONSerialization.jsonObject(with: Data(contentsOf: dir.appendingPathComponent("contexts.json"))) as! [String: String]
        var pins = PinManifest.builtin()
        for (url, text) in docs { pins = try pins.withPin(url: url, sha256Hex: hex(Data(text.utf8))) }
        let store = ContextDocs(docs)
        var ran = 0
        var mismatches: [String] = []
        for line in lines {
            if line["suite"] as! String == "oracle" {
                let got = try oracleAnswer(line["case"] as! [String: Any])
                if got != line["expected"] as! String { mismatches.append(line["id"] as! String) }
            } else {
                let got = jsonldAnswer(line, pins: pins, store: store)
                if got != line["expected"] as! [String: String] { mismatches.append(line["id"] as! String) }
            }
            ran += 1
        }
        print("ran=\(ran) mismatches=\(mismatches.count)")
        XCTAssertEqual(ran, lines.count)
        XCTAssertEqual(Array(mismatches.prefix(5)), [])
    }
}
