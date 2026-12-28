// Stand-in for reading on Linux: the interface of Apple's framework, no attestation. Never shipped, never run.
import Foundation

public final class DCAppAttestService {
    public static let shared = DCAppAttestService()
    public var isSupported: Bool { false }
    public func generateKey() async throws -> String { "" }
    public func attestKey(_ keyId: String, clientDataHash: Data) async throws -> Data { Data() }
    public func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data { Data() }
}
