// Device side of the Apple App Attest profile (iOS 14+, iPadOS 14+, macOS 11+ with Secure Enclave).
// Produces exactly the response createAppleAttestPresence verifies:
//   registration: {keyId, attestationObject, assertion}   verification: {keyId, assertion}   (all base64url)
// The server's hardwarePayload is the client data: Apple attests SHA-256(payload), and every assertion signs it.
// NOT COMPILED in this repository (no macOS/Xcode on the build machine); compile and run it on a real device:
// App Attest does not work in the Simulator. Keep keyId in the Keychain; never log the attestation or the key.
import CryptoKit
import DeviceCheck
import Foundation

public enum AppAttestIdentityError: Error { case unsupported, badPayload }

public final class AppAttestIdentity {
    private let service = DCAppAttestService.shared
    public init() {}

    /// Registration: new Secure Enclave key, Apple attestation over SHA-256(payload), then one assertion over it.
    public func register(hardwarePayload: String) async throws -> [String: String] {
        guard service.isSupported else { throw AppAttestIdentityError.unsupported }
        let payload = try Self.decode(hardwarePayload)
        let keyId = try await service.generateKey()
        let clientDataHash = Data(SHA256.hash(data: payload))
        let attestation = try await service.attestKey(keyId, clientDataHash: clientDataHash)
        let assertion = try await service.generateAssertion(keyId, clientDataHash: clientDataHash)
        return ["keyId": Self.encode(try Self.decodeStandard(keyId)),
                "attestationObject": Self.encode(attestation),
                "assertion": Self.encode(assertion)]
    }

    /// Each action: one assertion over SHA-256(payload) with the registered key (the counter grows in the enclave).
    public func sign(keyId: String, hardwarePayload: String) async throws -> [String: String] {
        let payload = try Self.decode(hardwarePayload)
        let standardKeyId = try Self.decode(keyId).base64EncodedString()
        let assertion = try await service.generateAssertion(standardKeyId, clientDataHash: Data(SHA256.hash(data: payload)))
        return ["keyId": keyId, "assertion": Self.encode(assertion)]
    }

    // Apple returns keyId in standard base64; the server expects base64url without padding.
    static func decodeStandard(_ text: String) throws -> Data {
        guard let data = Data(base64Encoded: text) else { throw AppAttestIdentityError.badPayload }
        return data
    }
    static func decode(_ text: String) throws -> Data {
        var s = text.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while s.count % 4 != 0 { s += "=" }
        guard let data = Data(base64Encoded: s) else { throw AppAttestIdentityError.badPayload }
        return data
    }
    static func encode(_ data: Data) -> String {
        data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}
