// Owner store, ingest and DID import through the Swift binding (m1-storage-ingest task 5.17), and
// protocols, grants and policy (m1-protocols-grants-policy task 5.14).
import Credenza
import Foundation
import XCTest

/// 2027-01-15T08:00:00Z.
private let now: Int64 = 1_800_000_000_000

/// Compiled inputs with protocol `P1`, whose type `note` anyone may create.
private let notes = #"{"protocols":[{"hash":"P1","rules":[{"path":["note"],"custody":"node","actions":[{"who":{"t":"anyone"},"can":["create"]}]}]}]}"#

/// A protocol whose type `note` anyone related may create and `private` only grants open.
private let protocolDoc = #"{"@context":"urn:credenza:context:protocol:v1","type":"CredenzaProtocol","uri":"https://example.org/notes","structure":{"note":{"$actions":[{"who":"anyone","can":["create"]}],"dataFormats":["application/json"]},"private":{"$actions":[],"dataFormats":["application/json"]}}}"#

private func tempRoot() throws -> URL {
    let url = FileManager.default.temporaryDirectory.appendingPathComponent("credenza-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
    return url
}

final class StoreTests: XCTestCase {
    // @tg: [[openspec:language-bindings#Same API in every language]]
    func testOwnerStoreCase() throws {
        let root = try tempRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let key = try CompositeKey.generate()
        let did = try peerDid(publicMultikey: key.publicMultikey())
        let store = try Store.open(root: root.path, ownerVid: did, mode: .create)
        let source = DidSource.peer(did: did)
        let imported = try store.importDid(
            source: source,
            ownerSignature: OwnerSignature(signer: did, signature: key.sign(payloadJson: source.importRequest())),
            nowMs: now)
        XCTAssertEqual(imported.outcome, .imported)
        XCTAssertEqual(imported.records.count, 1)
        let message = #"{"op":"create","author":"\#(did)","protocol":{"uri":"https://example.com/protocols/notes","hash":"P1"},"path":["note"],"dateCreated":"2027-01-15T08:00:00Z"}"#
        let signed = try signedMessage(messageJson: message, authorSig: key.signMessage(messageJson: message), data: nil)
        let inputs = try Inputs.fromJson(json: notes)
        let admitted = try store.ingest(signedMessage: signed, inputs: inputs, nowMs: now)
        XCTAssertEqual(admitted.outcome, .admitted)
        XCTAssertEqual(admitted.witnessJson, #"{"t":"owner"}"#)
        let existing = try store.ingest(signedMessage: signed, inputs: inputs, nowMs: now + 1)
        XCTAssertEqual(existing.outcome, .existing)
        XCTAssertEqual(existing.recordCid, admitted.recordCid)
        let refused = try store.ingest(signedMessage: Data("not a message".utf8), inputs: inputs, nowMs: now)
        XCTAssertEqual(refused.outcome, .refused)
        XCTAssertEqual(refused.stage, "admission")
        XCTAssertEqual(refused.rule, "malformed-message")
        XCTAssertNotNil(refused.receipt)
        XCTAssertNil(refused.recordCid)
    }

    func testStoreErrorsAreTyped() throws {
        let root = try tempRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        XCTAssertThrowsError(try Store.open(root: root.path, ownerVid: "did:example:nobody", mode: .write)) { error in
            XCTAssertEqual(errorCode(error), "OwnerNotFound")
        }
        let store = try Store.open(root: root.path, ownerVid: "did:example:owner", mode: .create)
        XCTAssertEqual(try store.ownerVid(), "did:example:owner")
        XCTAssertThrowsError(try Inputs.fromJson(json: #"{"protocol":[]}"#)) { error in
            XCTAssertEqual(errorCode(error), "DecodeError")
        }
        XCTAssertThrowsError(try store.importDid(
            source: DidSource.peer(did: "did:peer:2.Anot-a-key"),
            ownerSignature: OwnerSignature(signer: "did:example:owner", signature: "u"),
            nowMs: 0)) { error in
            XCTAssertEqual(errorCode(error), "DidInvalid")
        }
    }

    // @tg: [[openspec:language-bindings#Same API in every language]]
    func testProtocolGrantCase() throws {
        let root = try tempRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let owner = try CompositeKey.generate()
        let agent = try CompositeKey.generate()
        let ownerDid = try peerDid(publicMultikey: owner.publicMultikey())
        let agentDid = try peerDid(publicMultikey: agent.publicMultikey())
        let store = try Store.open(root: root.path, ownerVid: ownerDid, mode: .create)
        for did in [ownerDid, agentDid] {
            let source = DidSource.peer(did: did)
            _ = try store.importDid(
                source: source,
                ownerSignature: OwnerSignature(signer: ownerDid, signature: owner.sign(payloadJson: source.importRequest())),
                nowMs: now)
        }
        let related = try Inputs.fromJson(json: #"{"relationships":["\#(agentDid)"]}"#)
        let hash = try protocolHash(documentJson: protocolDoc)
        func note(_ path: String, _ grant: String?, _ n: Int) throws -> Data {
            let data = Data(#"{"n":\#(n)}"#.utf8)
            let g = grant.map { #","grant":"\#($0)""# } ?? ""
            let cid = try dataCid(data: data)
            let m = #"{"op":"create","author":"\#(agentDid)","protocol":{"uri":"https://example.org/notes","hash":"\#(hash)"},"path":["\#(path)"],"dateCreated":"2027-01-15T08:00:00Z","dataCid":"\#(cid)","dataFormat":"application/json"\#(g)}"#
            return try signedMessage(messageJson: m, authorSig: agent.signMessage(messageJson: m), data: data)
        }
        let installed = try store.installProtocol(ownerKey: owner, documentJson: protocolDoc, nowMs: now + 1)
        XCTAssertEqual(installed.outcome, .admitted)
        XCTAssertEqual(installed.witnessJson, #"{"t":"owner"}"#)
        XCTAssertEqual(try store.ingest(signedMessage: note("note", nil, 1), inputs: related, nowMs: now + 2).outcome, .admitted)
        let unrelated = try store.ingest(signedMessage: note("note", nil, 2), inputs: nil, nowMs: now + 3)
        XCTAssertEqual(unrelated.rule, "relationship-required")
        let scope = #"{"protocol":"\#(hash)","protocolPath":["private"],"actions":["create"],"validFrom":"2027-01-01T00:00:00Z"}"#
        let grant = try store.issueGrant(
            issuerKey: owner, spec: GrantSpec(issuer: ownerDid, grantee: agentDid, scopeJson: scope, parent: nil),
            inputs: nil, nowMs: now + 4)
        XCTAssertEqual(grant.result.outcome, .admitted)
        XCTAssertTrue(grant.grantId.hasPrefix("zQm"))
        let granted = try store.ingest(signedMessage: note("private", grant.grantId, 3), inputs: related, nowMs: now + 5)
        XCTAssertEqual(granted.witnessJson, #"{"ids":["\#(grant.grantId)"],"t":"grantChain"}"#)
        XCTAssertEqual(
            try store.revokeGrant(revoker: ownerDid, revokerKey: owner, grantId: grant.grantId, inputs: nil, nowMs: now + 6).outcome,
            .admitted)
        let afterRevoke = try store.ingest(signedMessage: note("private", grant.grantId, 4), inputs: related, nowMs: now + 7)
        XCTAssertEqual(afterRevoke.outcome, .refused)
        XCTAssertEqual(afterRevoke.stage, "admission")
        let policy = #"{"@context":"urn:credenza:context:policy:v1","type":"PolicyDocument","rules":[{"id":"no-agent","stage":"admission","deny":{"senderIn":["\#(agentDid)"]}}]}"#
        XCTAssertEqual(try store.writePolicy(ownerKey: owner, policyJson: policy, nowMs: now + 8).outcome, .admitted)
        XCTAssertEqual(try store.ingest(signedMessage: note("note", nil, 5), inputs: related, nowMs: now + 9).rule, "no-agent")
        XCTAssertThrowsError(try protocolHash(documentJson: "not json")) { error in
            XCTAssertEqual(errorCode(error), "DecodeError")
        }
    }
}
