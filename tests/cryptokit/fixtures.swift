// The fixtures checked with Apple's CryptoKit, the library a Mac seals with, on a Mac with macOS 26. Linux has no
// CryptoKit, so this is not one of the unit tests: it is run by hand, from the repository's root, and its result is
// written in the release's notes.
//
//     swift tests/cryptokit/fixtures.swift          opens the fixtures this repository's Python sealed, and
//                                                   docs/fixtures/request-cryptokit.json, and checks each key
//     swift tests/cryptokit/fixtures.swift make     writes docs/fixtures/request-cryptokit.json: a part of version 2,
//                                                   laid out and sealed by CryptoKit, which tests/test_xwing.py opens
//
// Each key is made from its label as the Python fixtures make it: the label's SHA-256 is the key's 32-byte X-Wing seed,
// XWingMLKEM768X25519.PrivateKey(seedRepresentation:). The suite, the info string and the layout are written out here
// from docs/protocol.md, not read from the Python fixtures, so that the two sides are written apart.
import CryptoKit
import Foundation

let suite = HPKE.Ciphersuite.XWingMLKEM768X25519_SHA256_AES_GCM_256
let requestInfo = Data("spokenrecord-enclave request v2".utf8)
let replyInfo = Data("spokenrecord-enclave reply v2".utf8)
let encapsulatedLength = 1120
let fixtures = URL(fileURLWithPath: FileManager.default.currentDirectoryPath).appendingPathComponent("docs/fixtures")
var failures = 0

func key(_ label: String) throws -> XWingMLKEM768X25519.PrivateKey {
    try XWingMLKEM768X25519.PrivateKey(seedRepresentation: Data(SHA256.hash(data: Data(label.utf8))), publicKey: nil)
}

func load(_ name: String) throws -> [String: Any] {
    try JSONSerialization.jsonObject(with: Data(contentsOf: fixtures.appendingPathComponent(name))) as! [String: Any]
}

func bytes(_ value: Any?) -> Data { Data(base64Encoded: value as! String)! }

func open(_ sealed: Data, with key: XWingMLKEM768X25519.PrivateKey, info: Data) throws -> Data {
    var recipient = try HPKE.Recipient(privateKey: key, ciphersuite: suite, info: info,
                                       encapsulatedKey: Data(sealed.prefix(encapsulatedLength)))
    return try recipient.open(Data(sealed.dropFirst(encapsulatedLength)))
}

func check(_ ok: Bool, _ what: String) {
    print("\(ok ? "ok  " : "FAIL") \(what)")
    if !ok { failures += 1 }
}

func checkAll() throws {
    for name in ["request-one-track.json", "request-two-tracks.json", "request-cryptokit.json"] {
        let f = try load(name)
        let job = try key(f["jobKeyLabel"] as! String)
        let client = try key(f["clientKeyLabel"] as! String)
        check(job.publicKey.rawRepresentation == bytes(f["jobPublicKey"]), "\(name): the job's public key is its label's")
        check(client.publicKey.rawRepresentation == bytes(f["clientPublicKey"]), "\(name): the Mac's public key is its label's")
        let plain = try open(bytes(f["sealed"]), with: job, info: requestInfo)
        check(plain == bytes(f["plaintext"]), "\(name): opens with the job's key to its plaintext")
        check(plain.first == 2 && plain.dropFirst().prefix(1216) == client.publicKey.rawRepresentation,
              "\(name): version 2, carrying the Mac's 1,216-byte key")
        check((try? open(bytes(f["sealed"]), with: client, info: requestInfo)) == nil, "\(name): does not open with another key")
        check((try? open(bytes(f["sealed"]), with: job, info: Data("spokenrecord-enclave request v1".utf8))) == nil,
              "\(name): does not open under version 1's info")
    }
    let f = try load("reply.json")
    let client = try key(f["clientKeyLabel"] as! String)
    check(client.publicKey.rawRepresentation == bytes(f["clientPublicKey"]), "reply.json: the Mac's public key is its label's")
    let plain = try open(bytes(f["sealed"]), with: client, info: replyInfo)
    let opened = try JSONSerialization.jsonObject(with: plain) as! NSDictionary
    check(opened.isEqual(to: f["plaintext"] as! [String: Any]), "reply.json: opens with the Mac's key to its plaintext")
}

func make() throws {
    let model = try load("request-two-tracks.json")
    let jobLabel = model["jobKeyLabel"] as! String, clientLabel = model["clientKeyLabel"] as! String
    let job = try key(jobLabel), client = try key(clientLabel)
    let tracks = model["tracks"] as! [[String: String]]
    var plain = Data([2]) + client.publicKey.rawRepresentation + Data("en".utf8) + Data([UInt8(tracks.count)])
    for track in tracks {
        let audio = bytes(track["bytes"])
        let length = UInt32(audio.count).bigEndian
        plain += Data([track["source"] == "microphone" ? 0 : 1]) + withUnsafeBytes(of: length) { Data($0) } + audio
    }
    var sender = try HPKE.Sender(recipientKey: job.publicKey, ciphersuite: suite, info: requestInfo)
    let sealed = sender.encapsulatedKey + (try sender.seal(plain))
    let out: [String: Any] = [
        "sealedBy": "CryptoKit, macOS \(ProcessInfo.processInfo.operatingSystemVersionString)",
        "info": String(decoding: requestInfo, as: UTF8.self), "jobKeyLabel": jobLabel,
        "jobPublicKey": job.publicKey.rawRepresentation.base64EncodedString(), "clientKeyLabel": clientLabel,
        "clientPublicKey": client.publicKey.rawRepresentation.base64EncodedString(), "language": "en", "tracks": tracks,
        "plaintext": plain.base64EncodedString(), "sealed": sealed.base64EncodedString(),
    ]
    let data = try JSONSerialization.data(withJSONObject: out, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
    try (data + Data("\n".utf8)).write(to: fixtures.appendingPathComponent("request-cryptokit.json"))
    print("wrote docs/fixtures/request-cryptokit.json: \(plain.count) bytes sealed to \(sealed.count)")
}

do {
    if CommandLine.arguments.dropFirst().first == "make" { try make() } else { try checkAll() }
} catch {
    print("FAIL \(error)")
    failures += 1
}
exit(failures == 0 ? 0 : 1)
