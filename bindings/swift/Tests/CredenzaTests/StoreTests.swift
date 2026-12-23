// Owner store, ingest and DID import through the Swift binding (m1-storage-ingest task 5.17).
import Credenza
import Foundation
import XCTest

/// 2027-01-15T08:00:00Z.
private let now: Int64 = 1_800_000_000_000

/// Compiled inputs with protocol `P1`, whose type `note` anyone may create.
private let notes = #"{"protocols":[{"hash":"P1","rules":[{"path":["note"],"custody":"node","actions":[{"who":{"t":"anyone"},"can":["create"]}]}]}]}"#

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
}
