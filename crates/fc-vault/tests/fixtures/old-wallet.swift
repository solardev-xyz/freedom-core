// Makes old-wallet.json: the Keychain items of the iOS app before this core
// (design 0021, "The old wallet"), sealed with CryptoKit as that app does it
// (freedom-browser-ios at 22f7ab3, Wallet/Vault/VaultCrypto.swift, sealBlob).
// The nonces are random, so a run makes another file; the one that is there
// stays as it was recorded.
//
//     swift old-wallet.swift > old-wallet.json
//
// The phrases are published test phrases. Never fund their wallets.

import CryptoKit
import Foundation

struct Blob: Codable {
    let version: Int
    let mnemonic: String
}

struct Case: Encodable {
    let name: String
    let level: String
    let blob: String
    let dek: String
    /// Its phrase, or null with `reason`.
    var mnemonic: String?
    var reason: String?
}

func hex(_ data: Data) -> String { data.map { String(format: "%02x", $0) }.joined() }

func seal(_ plaintext: Data, _ dek: Data) -> Data {
    try! AES.GCM.seal(plaintext, using: SymmetricKey(data: dek)).combined!
}

func sealBlob(_ mnemonic: String, _ dek: Data, version: Int = 1) -> Data {
    seal(try! JSONEncoder().encode(Blob(version: version, mnemonic: mnemonic)), dek)
}

let twelve = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
let more = Array(repeating: "abandon", count: 23).joined(separator: " ") + " art"
let dek = Data((0..<32).map { UInt8($0) })
let good = sealBlob(twelve, dek)

func case_(_ name: String, _ blob: Data, level: String = "cloud-synced", key: Data = dek, is phrase: String? = nil) -> Case {
    let reason = phrase == nil ? (["cloud-synced", "device-bound"].contains(level) ? "form" : "level") : nil
    return Case(name: name, level: level, blob: hex(blob), dek: hex(key), mnemonic: phrase, reason: reason)
}

var flipped = good
flipped[good.count - 1] ^= 1

let cases = [
    case_("synchronized, 12 words", good, is: twelve),
    case_("on this device, 24 words", sealBlob(more, dek), level: "device-bound", is: more),
    case_("another key", good, key: Data(repeating: 7, count: 32)),
    case_("a key that is too short", good, key: dek.prefix(31)),
    case_("no key", good, key: Data()),
    case_("a changed tag", flipped),
    case_("a blob that ends early", good.prefix(27)),
    case_("no blob", Data()),
    case_("a newer version", sealBlob(twelve, dek, version: 2)),
    case_("a phrase with a wrong checksum", sealBlob(twelve.replacingOccurrences(of: "about", with: "abandon"), dek)),
    case_("no phrase", sealBlob("", dek)),
    case_("no JSON", seal(Data("abandon".utf8), dek)),
    case_("the Secure Enclave's level", good, level: "protected"),
    case_("a level nobody wrote", good, level: "cloud"),
]
let encoder = JSONEncoder()
encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
print(String(data: try! encoder.encode(cases), encoding: .utf8)!)
