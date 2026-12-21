// Errors cross as typed Swift errors whose `code` is the variant name (m0-bindings task 6.6).
import Credenza
import Foundation
import XCTest

final class ErrorTests: XCTestCase {
    // @tg: verifies:: [[openspec:language-bindings#Errors are typed and panics do not cross#Malformed signature in Swift]]
    func testMalformedSignatureIsTyped() throws {
        let key = try CompositeKey.generate()
        XCTAssertThrowsError(try verifyComposite(publicMultikey: key.publicMultikey(), payloadJson: "{}", signature: "u")) { error in
            guard case CredenzaError.MalformedSignature(let code, _) = error else {
                return XCTFail("expected CredenzaError.MalformedSignature, got \(error)")
            }
            XCTAssertEqual(code, "MalformedSignature")
        }
    }

    func testWrongKeyEncryptionKeyIsKeyUnwrapFailed() throws {
        let blob = try XWingKey.generate().exportWrapped(kek: TestKek())
        XCTAssertThrowsError(try XWingKey.importWrapped(blob: blob, kek: TestKek())) { error in
            XCTAssertEqual(errorCode(error), "KeyUnwrapFailed")
        }
    }

    func testSmoke() throws {
        let key = try CompositeKey.generate()
        let payload = "{\"hello\":\"world\"}"
        try verifyComposite(publicMultikey: key.publicMultikey(), payloadJson: payload, signature: key.sign(payloadJson: payload))
        let kek = TestKek()
        XCTAssertEqual(try CompositeKey.importWrapped(blob: key.exportWrapped(kek: kek), kek: kek).publicMultikey(), try key.publicMultikey())
        let xw = try XWingKey.generate()
        let aad = Data("aad".utf8)
        XCTAssertEqual(try xw.open(aad: aad, sealed: seal(recipientPublic: xw.publicKey(), aad: aad, plaintext: Data("hi".utf8))), Data("hi".utf8))
    }
}
