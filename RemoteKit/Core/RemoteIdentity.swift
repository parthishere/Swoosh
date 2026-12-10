import CryptoKit
import Foundation
import Security

// Who a Mac is, for remote windows: a hybrid signing key, ML-DSA-87 (post-quantum, FIPS 204,
// the strongest parameter set) and ECDSA P-256 (classical). A signature counts only when both
// halves verify, so breaking one scheme isn't enough to impersonate a Mac.
// On a Mac with a Secure Enclave the private keys are made and kept there: they can't be read out,
// not even by ClickKit, and the file holding them only means something to this Mac's Enclave.

protocol RemoteSigner: AnyObject {
    var publicIdentity: RemotePublicIdentity { get }
    func sign(_ data: Data, context: String) throws -> Data
}

/// Kept apart from every other use of these keys.
private func domain(_ context: String) -> Data { Data("ClickKit Remote v1 \(context)".utf8) }
/// What P-256 signs: it has no context argument, so the context goes in front, length-prefixed.
private func ecdsaMessage(_ data: Data, _ context: String) -> Data {
    var w = ByteWriter()
    w.blob(domain(context))
    w.raw(data)
    return w.data
}

struct HybridSignature: Equatable {
    static let mldsaSize = 4627, ecdsaSize = 64
    var mldsa: Data
    var ecdsa: Data

    init(mldsa: Data, ecdsa: Data) {
        self.mldsa = mldsa
        self.ecdsa = ecdsa
    }
    init(encoded: Data) throws {
        guard encoded.count == Self.mldsaSize + Self.ecdsaSize else { throw RemoteError.malformed }
        var r = ByteReader(encoded)
        mldsa = try r.raw(Self.mldsaSize)
        ecdsa = try r.raw(Self.ecdsaSize)
    }
    var encoded: Data { mldsa + ecdsa }
}

/// A Mac's public keys: what a peer pins when pairing.
struct RemotePublicIdentity: Hashable, Codable, CustomStringConvertible {
    private static let magic = Data("CKID".utf8), version: UInt8 = 1
    static let mldsaSize = 2592, ecdsaSize = 65
    static let encodedSize = 4 + 1 + mldsaSize + ecdsaSize

    let encoded: Data
    private let mldsa: MLDSA87.PublicKey
    private let ecdsa: P256.Signing.PublicKey

    init(mldsa: MLDSA87.PublicKey, ecdsa: P256.Signing.PublicKey) {
        self.mldsa = mldsa
        self.ecdsa = ecdsa
        var w = ByteWriter()
        w.raw(Self.magic); w.u8(Self.version)
        w.raw(mldsa.rawRepresentation); w.raw(ecdsa.x963Representation)
        encoded = w.data
    }
    init(encoded: Data) throws {
        guard encoded.count == Self.encodedSize else { throw RemoteError.malformed }
        var r = ByteReader(encoded)
        guard try r.raw(4) == Self.magic else { throw RemoteError.malformed }
        guard try r.u8() == Self.version else { throw RemoteError.unsupportedVersion }
        do {
            mldsa = try MLDSA87.PublicKey(rawRepresentation: try r.raw(Self.mldsaSize))
            ecdsa = try P256.Signing.PublicKey(x963Representation: try r.raw(Self.ecdsaSize))
        } catch {
            throw RemoteError.malformed
        }
        self.encoded = Data(encoded)
    }

    func verify(_ signature: Data, for data: Data, context: String) -> Bool {
        guard let sig = try? HybridSignature(encoded: signature),
              let ec = try? P256.Signing.ECDSASignature(rawRepresentation: sig.ecdsa) else { return false }
        // Both are always checked (no early exit on the first), then both must hold.
        let pq = mldsa.isValidSignature(sig.mldsa, for: data, context: domain(context))
        let classical = ecdsa.isValidSignature(ec, for: ecdsaMessage(data, context))
        return pq && classical
    }

    /// SHA-384 of the public keys, in hex: what pairing pins.
    var fingerprint: String { SHA384.hash(data: encoded).map { String(format: "%02X", $0) }.joined() }
    /// The first 128 bits, in 8 groups of 4, to compare by eye on both Macs.
    var shortFingerprint: String {
        let hex = Array(fingerprint.prefix(32))
        return stride(from: 0, to: 32, by: 4).map { String(hex[$0..<$0 + 4]) }.joined(separator: " ")
    }
    var description: String { "RemotePublicIdentity(\(shortFingerprint))" }

    static func == (a: Self, b: Self) -> Bool { a.encoded == b.encoded }
    func hash(into h: inout Hasher) { h.combine(encoded) }

    init(from decoder: Decoder) throws {
        let s = try decoder.singleValueContainer().decode(String.self)
        guard let d = Data(base64Encoded: s) else { throw RemoteError.malformed }
        try self.init(encoded: d)
    }
    func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(encoded.base64EncodedString())
    }
}

private func signHybrid(_ data: Data, _ context: String, mldsa: (Data, Data) throws -> Data,
                        ecdsa: (Data) throws -> P256.Signing.ECDSASignature) throws -> Data {
    HybridSignature(mldsa: try mldsa(data, domain(context)), ecdsa: try ecdsa(ecdsaMessage(data, context)).rawRepresentation).encoded
}

/// Writes a file only its owner can read, atomically: made 0600 before the secret goes in.
func writePrivateFile(_ data: Data, to url: URL) throws {
    let fm = FileManager.default
    try fm.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true,
                           attributes: [.posixPermissions: 0o700])
    let tmp = url.deletingLastPathComponent().appendingPathComponent(".\(url.lastPathComponent).\(UUID().uuidString)")
    guard fm.createFile(atPath: tmp.path, contents: nil, attributes: [.posixPermissions: 0o600]) else {
        throw CocoaError(.fileWriteUnknown)
    }
    do {
        let h = try FileHandle(forWritingTo: tmp)
        try h.write(contentsOf: data)
        try h.synchronize()
        try h.close()
        guard rename(tmp.path, url.path) == 0 else { throw CocoaError(.fileWriteUnknown) }
    } catch {
        try? fm.removeItem(at: tmp)
        throw error
    }
}

/// Keys in memory: tests, and Macs without a Secure Enclave.
final class SoftwareIdentity: RemoteSigner {
    private static let magic = Data("CKSK".utf8), version: UInt8 = 1
    private let mldsa: MLDSA87.PrivateKey
    private let ecdsa: P256.Signing.PrivateKey
    let publicIdentity: RemotePublicIdentity

    init() throws {
        mldsa = try MLDSA87.PrivateKey()
        ecdsa = P256.Signing.PrivateKey()
        publicIdentity = RemotePublicIdentity(mldsa: mldsa.publicKey, ecdsa: ecdsa.publicKey)
    }
    init(contentsOf url: URL) throws {
        var r = ByteReader(try Data(contentsOf: url))
        guard try r.raw(4) == Self.magic, try r.u8() == Self.version else { throw RemoteError.malformed }
        mldsa = try MLDSA87.PrivateKey(seedRepresentation: try r.raw(32), publicKey: nil)
        ecdsa = try P256.Signing.PrivateKey(rawRepresentation: try r.raw(32))
        try r.end()
        publicIdentity = RemotePublicIdentity(mldsa: mldsa.publicKey, ecdsa: ecdsa.publicKey)
    }
    func save(to url: URL) throws {
        var w = ByteWriter()
        w.raw(Self.magic); w.u8(Self.version)
        w.raw(mldsa.seedRepresentation); w.raw(ecdsa.rawRepresentation)
        try writePrivateFile(w.data, to: url)
    }
    func sign(_ data: Data, context: String) throws -> Data {
        try signHybrid(data, context, mldsa: { try mldsa.signature(for: $0, context: $1) }, ecdsa: { try ecdsa.signature(for: $0) })
    }
}

/// Keys in the Secure Enclave. The file holds the Enclave's wrapped keys, useless anywhere else.
final class EnclaveIdentity: RemoteSigner {
    private static let magic = Data("CKSE".utf8), version: UInt8 = 1
    private let mldsa: SecureEnclave.MLDSA87.PrivateKey
    private let ecdsa: SecureEnclave.P256.Signing.PrivateKey
    let publicIdentity: RemotePublicIdentity

    private init(mldsa: SecureEnclave.MLDSA87.PrivateKey, ecdsa: SecureEnclave.P256.Signing.PrivateKey) {
        self.mldsa = mldsa
        self.ecdsa = ecdsa
        publicIdentity = RemotePublicIdentity(mldsa: mldsa.publicKey, ecdsa: ecdsa.publicKey)
    }

    static func loadOrCreate(at url: URL) throws -> EnclaveIdentity {
        if let data = try? Data(contentsOf: url) {
            var r = ByteReader(data)
            guard try r.raw(4) == magic, try r.u8() == version else { throw RemoteError.malformed }
            let m = try SecureEnclave.MLDSA87.PrivateKey(dataRepresentation: try r.blob(max: 64 * 1024))
            let e = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: try r.blob(max: 64 * 1024))
            try r.end()
            return EnclaveIdentity(mldsa: m, ecdsa: e)
        }
        let made = EnclaveIdentity(mldsa: try SecureEnclave.MLDSA87.PrivateKey(), ecdsa: try SecureEnclave.P256.Signing.PrivateKey())
        var w = ByteWriter()
        w.raw(magic); w.u8(version)
        w.blob(made.mldsa.dataRepresentation); w.blob(made.ecdsa.dataRepresentation)
        try writePrivateFile(w.data, to: url)
        return made
    }
    func sign(_ data: Data, context: String) throws -> Data {
        try signHybrid(data, context, mldsa: { try mldsa.signature(for: $0, context: $1) }, ecdsa: { try ecdsa.signature(for: $0) })
    }
}

// MARK: - Pairing codes

/// The one-time code the host shows and the viewer types: 19 random base-32 characters (95 bits,
/// far beyond guessing offline) and a check character that catches any single mistyped one
/// before it costs the attempt. Crockford's alphabet: no I, L, O or U to misread.
struct PairingCode: Equatable {
    private static let alphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")
    static let dataLength = 19
    let values: [UInt8]
    var bits: Int { values.count * 5 }

    private init(values: [UInt8]) { self.values = values }

    static func generate() -> PairingCode {
        var bytes = [UInt8](repeating: 0, count: dataLength)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else {
            fatalError("no system randomness")
        }
        return PairingCode(values: bytes.map { $0 & 31 })
    }

    /// Odd weights are invertible mod 32, so changing any one character always changes the sum.
    private static func check(_ values: [UInt8]) -> UInt8 {
        var sum = 0
        for (i, v) in values.enumerated() { sum = (sum + (2 * i + 1) * Int(v)) % 32 }
        return UInt8(sum)
    }

    init?(parsing text: String) {
        var values: [UInt8] = []
        for ch in text.uppercased() {
            if ch == " " || ch == "-" { continue }
            let c: Character = switch ch {
            case "O": "0"
            case "I", "L": "1"
            default: ch
            }
            guard let v = Self.alphabet.firstIndex(of: c) else { return nil }
            values.append(UInt8(v))
        }
        guard values.count == Self.dataLength + 1, Self.check(Array(values.prefix(Self.dataLength))) == values.last else { return nil }
        self.values = Array(values.prefix(Self.dataLength))
    }

    var display: String {
        let chars = (values + [Self.check(values)]).map { Self.alphabet[Int($0)] }
        return stride(from: 0, to: chars.count, by: 4).map { String(chars[$0..<min($0 + 4, chars.count)]) }.joined(separator: "-")
    }

    /// The key the code puts into the handshake.
    var presharedKey: SymmetricKey {
        HKDF<SHA384>.deriveKey(inputKeyMaterial: SymmetricKey(data: Data(values)), salt: domain("pairing code"),
                               info: Data(), outputByteCount: 48)
    }
}

/// The host's code: works once, and only for a few minutes. Any attempt uses it up, right or wrong,
/// so it can't be guessed at online either.
struct PairingSlot {
    let code: PairingCode
    let issued: Date
    let lifetime: TimeInterval
    private var used = false
    init(code: PairingCode, issued: Date, lifetime: TimeInterval) {
        self.code = code
        self.issued = issued
        self.lifetime = lifetime
    }
    var expires: Date { issued.addingTimeInterval(lifetime) }
    func isLive(at now: Date) -> Bool { !used && now >= issued && now <= expires }
    mutating func take(at now: Date) -> PairingCode? {
        guard isLive(at: now) else { return nil }
        used = true
        return code
    }
}
