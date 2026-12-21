// Shared test support: the repository root, the conformance files, a test key-encryption key and
// the error code of a thrown CredenzaError.
import Credenza
import Foundation

let repoRoot = URL(fileURLWithPath: #filePath)
    .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    .deletingLastPathComponent().deletingLastPathComponent()

/// A test key-encryption key (XOR with a random pad); a real app uses the Keychain / Secure Enclave.
final class TestKek: KeyEncryptionKey, @unchecked Sendable {
    let pad: [UInt8] = (0..<32).map { _ in UInt8.random(in: 0...255) }
    func wrap(dek: Data) throws -> Data { Data(dek.enumerated().map { $0.element ^ pad[$0.offset % 32] }) }
    func unwrap(wrapped: Data) throws -> Data { try wrap(dek: wrapped) }
}

/// The `code` field of a thrown `CredenzaError` (every case carries `code` and `message`).
func errorCode(_ error: Error) -> String? {
    guard error is CredenzaError,
          let payload = Mirror(reflecting: error).children.first?.value else { return nil }
    return Mirror(reflecting: payload).children.first { $0.label == "code" }?.value as? String
}
