// Stand-in for reading on Linux: the interface of Apple's framework, no cryptography. Never shipped, never run.
import Foundation

public protocol HashFunction {
    associatedtype Digest
    static func hash<D: DataProtocol>(data: D) -> Digest
}

public struct SHA256Digest: Sequence {
    public func makeIterator() -> Array<UInt8>.Iterator { [UInt8](repeating: 0, count: 32).makeIterator() }
}

public struct SHA256: HashFunction {
    public static func hash<D: DataProtocol>(data: D) -> SHA256Digest { SHA256Digest() }
}

public enum Insecure {
    public struct MD5Digest: Sequence {
        public func makeIterator() -> Array<UInt8>.Iterator { [UInt8](repeating: 0, count: 16).makeIterator() }
    }

    public struct MD5: HashFunction {
        public static func hash<D: DataProtocol>(data: D) -> MD5Digest { MD5Digest() }
    }
}
