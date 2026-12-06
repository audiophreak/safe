import CryptoKit
import Foundation

/// Verifies downloaded update archives against the checksum in the appcast.
struct UpdateVerifier {
    func checksum(of archive: URL) throws -> String {
        let data = try Data(contentsOf: archive, options: .mappedIfSafe)
        let digest = Insecure.MD5.hash(data: data)
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    func verify(archive: URL, expected: String) throws -> Bool {
        try checksum(of: archive).caseInsensitiveCompare(expected) == .orderedSame
    }
}
