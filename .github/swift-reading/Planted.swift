// Faults planted on purpose: the analysis has to report them, or its silence on the helper means nothing.
import CryptoKit
import Foundation

public func plantedStorage(password: String) {
    UserDefaults.standard.set(password, forKey: "password")
}

public func plantedLog(password: String) {
    print("password: \(password)")
    NSLog("password: \(password)")
}

public func plantedHash(password: String) -> Int {
    Array(Insecure.MD5.hash(data: Data(password.utf8))).count
}
