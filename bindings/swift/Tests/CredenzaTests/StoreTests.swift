// Owner store, ingest and DID import through the Swift binding (m1-storage-ingest task 5.17),
// protocols, grants and policy (m1-protocols-grants-policy task 5.14), and the records API
// (m1-records-api task 7.1).
import Credenza
import Foundation
import XCTest

/// 2027-01-15T08:00:00Z.
private let now: Int64 = 1_800_000_000_000

/// Compiled inputs with protocol `P1`, whose type `note` anyone may create.
private let notes = #"{"protocols":[{"hash":"P1","rules":[{"path":["note"],"custody":"node","actions":[{"who":{"t":"anyone"},"can":["create"]}]}]}]}"#

/// A protocol whose type `note` anyone related may create and `private` only grants open.
private let protocolDoc = #"{"@context":"urn:credenza:context:protocol:v1","type":"CredenzaProtocol","uri":"https://example.org/notes","structure":{"note":{"$actions":[{"who":"anyone","can":["create"]}],"dataFormats":["application/json"]},"private":{"$actions":[],"dataFormats":["application/json"]}}}"#

/// A protocol whose types only the owner writes; grants open `note` to readers.
private let recordsDoc = #"{"@context":"urn:credenza:context:protocol:v1","type":"CredenzaProtocol","uri":"https://example.org/records","structure":{"note":{"$actions":[],"dataFormats":["application/json"]},"private":{"$actions":[],"dataFormats":["application/json"]}}}"#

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

    // @tg: [[openspec:language-bindings#Same API in every language]]
    func testRecordsCase() throws {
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
        let hash = try protocolHash(documentJson: recordsDoc)
        XCTAssertEqual(try store.installProtocol(ownerKey: owner, documentJson: recordsDoc, nowMs: now + 1).outcome, .admitted)
        let scope = #"{"protocol":"\#(hash)","protocolPath":["note"],"actions":["read"],"validFrom":"2027-01-01T00:00:00Z"}"#
        let grant = try store.issueGrant(
            issuerKey: owner, spec: GrantSpec(issuer: ownerDid, grantee: agentDid, scopeJson: scope, parent: nil),
            inputs: nil, nowMs: now + 2).grantId
        let sub = try store.subscribe(filterJson: "", grant: grant, inputs: nil, nowMs: now + 3)
        func write(_ path: String, _ n: Int64) throws -> String {
            let w = RecordWrite(
                op: .create, author: ownerDid, protocolUri: "https://example.org/records", protocolHash: hash,
                path: [path], parent: nil, recipient: nil, grant: nil, data: Data(#"{"n":\#(n)}"#.utf8),
                dataFormat: "application/json")
            let r = try store.writeRecord(authorKey: owner, write: w, inputs: nil, nowMs: now + 4 + n)
            XCTAssertEqual(r.outcome, .admitted)
            return r.recordCid ?? ""
        }
        let n1 = try write("note", 1)
        let p1 = try write("private", 2)
        let n2 = try write("note", 3)
        let page = try store.query(requestJson: #"{"limit":10}"#, grant: grant, inputs: nil, nowMs: now + 10)
        XCTAssertTrue(page.contains(n1) && page.contains(n2) && !page.contains(p1), page)
        XCTAssertTrue(page.contains(#""total":2"#), page)
        XCTAssertTrue(try store.query(requestJson: "{}", grant: nil, inputs: nil, nowMs: now + 10).contains(p1))
        XCTAssertEqual(try store.read(recordId: p1, grant: grant, inputs: nil, nowMs: now + 10), #"{"error":"NotFound"}"#)
        XCTAssertTrue(try store.read(recordId: n1, grant: grant, inputs: nil, nowMs: now + 10).hasPrefix(#"{"row":"#))
        XCTAssertEqual(
            try store.query(requestJson: #"{"limit":0}"#, grant: grant, inputs: nil, nowMs: now + 10),
            #"{"error":"InvalidQuery","field":"limit"}"#)
        XCTAssertEqual(
            try store.poll(subscription: sub, inputs: nil, nowMs: now + 10),
            [#"{"id":"\#(n1)","t":"deliver"}"#, #"{"id":"\#(n2)","t":"deliver"}"#])
        _ = try store.revokeGrant(revoker: ownerDid, revokerKey: owner, grantId: grant, inputs: nil, nowMs: now + 11)
        _ = try write("note", 9)
        XCTAssertEqual(try store.poll(subscription: sub, inputs: nil, nowMs: now + 20), [#"{"reason":"grant-revoked","t":"ended"}"#])
        XCTAssertTrue(try sub.isEnded())
        XCTAssertThrowsError(try store.subscribe(filterJson: #"{"t":"nope"}"#, grant: nil, inputs: nil, nowMs: now)) { error in
            XCTAssertEqual(errorCode(error), "DecodeError")
        }
    }

    // @tg: [[openspec:language-bindings#Same API in every language]]
    func testMailboxCase() throws {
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
        let hash = try protocolHash(documentJson: recordsDoc)
        _ = try store.installProtocol(ownerKey: owner, documentJson: recordsDoc, nowMs: now + 1)
        let scope = #"{"protocol":"\#(hash)","protocolPath":["note"],"actions":["read","process"],"validFrom":"2027-01-01T00:00:00Z"}"#
        let grant = try store.issueGrant(
            issuerKey: owner, spec: GrantSpec(issuer: ownerDid, grantee: agentDid, scopeJson: scope, parent: nil),
            inputs: nil, nowMs: now + 2).grantId
        func write(_ path: String, _ n: Int64) throws -> String {
            let w = RecordWrite(
                op: .create, author: ownerDid, protocolUri: "https://example.org/records", protocolHash: hash,
                path: [path], parent: nil, recipient: nil, grant: nil, data: Data(#"{"n":\#(n)}"#.utf8),
                dataFormat: "application/json")
            return try store.writeRecord(authorKey: owner, write: w, inputs: nil, nowMs: now + 4 + n).recordCid ?? ""
        }
        let n1 = try write("note", 1)
        let p1 = try write("private", 2)
        let pulled = try store.mailboxPull(cursor: 0, filterJson: "", limit: 50, grant: grant, inputs: nil, nowMs: now + 10)
        XCTAssertTrue(pulled.contains(n1) && !pulled.contains(p1), pulled)
        XCTAssertTrue(try store.mailboxPull(
            cursor: 0, filterJson: #"{"protocol":"\#(hash)"}"#, limit: 50, grant: nil, inputs: nil, nowMs: now + 10).contains(p1))
        XCTAssertEqual(
            try store.mailboxClaim(hash: n1, durationMs: 30000, grant: grant, inputs: nil, nowMs: now + 20),
            #"{"expires":\#(now + 30020),"t":"leased"}"#)
        XCTAssertEqual(
            try store.mailboxClaim(hash: n1, durationMs: 30000, grant: nil, inputs: nil, nowMs: now + 21),
            #"{"rule":"lease-held","t":"error"}"#)
        XCTAssertEqual(try store.mailboxRelease(hash: n1, grant: grant, inputs: nil, nowMs: now + 22), #"{"t":"released"}"#)
        XCTAssertEqual(
            try store.mailboxAck(targetJson: #"{"t":"one","h":"\#(n1)"}"#, grant: grant, inputs: nil, nowMs: now + 23),
            #"{"n":1,"t":"acked"}"#)
        let sub = try store.mailboxSubscribe(cursor: 0, filterJson: "", grant: grant, inputs: nil, nowMs: now + 24)
        XCTAssertTrue(sub.contains(n1) && sub.contains(#""ended":null"#), sub)
        XCTAssertEqual(
            try store.mailboxPull(cursor: 0, filterJson: "", limit: 50, grant: "zQmnope", inputs: nil, nowMs: now + 25),
            #"{"rule":"no-authority","t":"error"}"#)
        XCTAssertThrowsError(try store.mailboxAck(targetJson: "{}", grant: nil, inputs: nil, nowMs: now)) { error in
            XCTAssertEqual(errorCode(error), "DecodeError")
        }
    }
}
