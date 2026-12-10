import CryptoKit
import Foundation

// The handshake: three messages, viewer → host → viewer → host.
//
//   1. viewer: version, mode (paired or pairing), a nonce and two fresh one-time KEM public keys:
//      X-Wing (ML-KEM-768 + X25519, hybrid) and ML-KEM-1024.
//   2. host: its nonce and a ciphertext for each key; then, encrypted, its identity and a hybrid
//      signature over everything so far.
//   3. viewer: encrypted, its identity and a hybrid signature over everything so far.
//
// The shared secrets of both KEMs (and, when pairing, the code's key) go into HKDF-SHA-384 with
// the transcript hash as salt. The session is safe as long as any one of X25519, ML-KEM-768 or
// ML-KEM-1024 holds; its keys are new each time and gone afterwards (forward secrecy). Each side
// proves its identity with ML-DSA-87 and P-256 at once. Any change to any byte, anywhere, changes
// the transcript, and the handshake fails. Identities travel encrypted, so a passive observer
// can't tell which Macs are talking.

private let label = Data("ClickKit Remote v1 handshake".utf8)
private let zeroNonce = try! AES.GCM.Nonce(data: Data(count: 12))
private enum Kind {
    static let hello: [UInt8] = Array("CKR1".utf8)
    static let version: UInt8 = 1
    static let reply: UInt8 = 2
    static let finish: UInt8 = 3
}
private enum Size {
    static let nonce = 32
    static let xwingPublic = 1216, xwingCiphertext = 1120
    static let mlkemPublic = 1568, mlkemCiphertext = 1568
    static let hello = 4 + 1 + 1 + nonce + xwingPublic + mlkemPublic
    static let replyPlain = 1 + nonce + xwingCiphertext + mlkemCiphertext
    static let tag = 16
    static let proof = RemotePublicIdentity.encodedSize + HybridSignature.mldsaSize + HybridSignature.ecdsaSize
}

struct ChannelKeys {
    let send: SymmetricKey
    let receive: SymmetricKey
}

struct HandshakeOutcome {
    let keys: ChannelKeys
    let peer: RemotePublicIdentity
    /// Whether this was a pairing (by code): the caller pins the peer's identity.
    let pairing: Bool
    /// The same on both sides, different every session.
    let sessionID: Data
}

private func random(_ n: Int) -> Data {
    var b = [UInt8](repeating: 0, count: n)
    guard SecRandomCopyBytes(kSecRandomDefault, n, &b) == errSecSuccess else { fatalError("no system randomness") }
    return Data(b)
}
private func bytes(_ k: SymmetricKey) -> Data { k.withUnsafeBytes { Data($0) } }
private func transcript(_ parts: Data...) -> Data {
    var h = SHA384()
    h.update(data: label)
    for p in parts {
        var len = ByteWriter(); len.u32(UInt32(p.count))
        h.update(data: len.data)
        h.update(data: p)
    }
    return Data(h.finalize())
}

/// The secrets from both KEMs and the pairing key, bound to the transcript so far.
private struct Schedule {
    let prk: SymmetricKey
    init(xwing: SymmetricKey, mlkem: SymmetricKey, psk: SymmetricKey?, salt: Data) {
        let ikm = bytes(xwing) + bytes(mlkem) + (psk.map(bytes) ?? Data(count: 48))
        prk = SymmetricKey(data: HKDF<SHA384>.extract(inputKeyMaterial: SymmetricKey(data: ikm), salt: salt))
    }
    func key(_ name: String, salt: Data = Data(), size: Int = 32) -> SymmetricKey {
        HKDF<SHA384>.deriveKey(inputKeyMaterial: prk, salt: salt, info: Data("ClickKit Remote v1 \(name)".utf8), outputByteCount: size)
    }
}

/// Seals an identity and its signature under a one-time handshake key.
private func seal(proof identity: RemoteSigner, signing th: Data, context: String, key: SymmetricKey) throws -> Data {
    let plain = identity.publicIdentity.encoded + (try identity.sign(th, context: context))
    let box = try AES.GCM.seal(plain, using: key, nonce: zeroNonce, authenticating: th)
    return box.ciphertext + box.tag
}
private func open(proof sealed: Data, signedOver th: Data, context: String, key: SymmetricKey) throws -> RemotePublicIdentity {
    guard sealed.count == Size.proof + Size.tag else { throw RemoteError.malformed }
    let plain: Data
    do {
        let box = try AES.GCM.SealedBox(nonce: zeroNonce, ciphertext: sealed.prefix(Size.proof), tag: sealed.suffix(Size.tag))
        plain = try AES.GCM.open(box, using: key, authenticating: th)
    } catch {
        throw RemoteError.authenticationFailed
    }
    let peer = try RemotePublicIdentity(encoded: plain.prefix(RemotePublicIdentity.encodedSize))
    guard peer.verify(plain.suffix(from: plain.startIndex + RemotePublicIdentity.encodedSize), for: th, context: context) else {
        throw RemoteError.authenticationFailed
    }
    return peer
}

/// The viewer's side.
final class HandshakeInitiator {
    enum Mode {
        /// A Mac paired before: it must be exactly this identity.
        case paired(expecting: RemotePublicIdentity)
        /// First time, with the code the host shows.
        case pairing(PairingCode)
    }
    private let identity: RemoteSigner
    private let mode: Mode
    private var xwing: XWingMLKEM768X25519.PrivateKey?
    private var mlkem: MLKEM1024.PrivateKey?
    private var hello: Data?
    private var done = false

    init(identity: RemoteSigner, mode: Mode) {
        self.identity = identity
        self.mode = mode
    }

    func start() throws -> Data {
        guard hello == nil else { throw RemoteError.unexpectedMessage }
        let x = try XWingMLKEM768X25519.PrivateKey.generate()
        let m = try MLKEM1024.PrivateKey.generate()
        var w = ByteWriter()
        w.raw(Data(Kind.hello)); w.u8(Kind.version)
        if case .pairing = mode { w.u8(1) } else { w.u8(0) }
        w.raw(random(Size.nonce))
        w.raw(x.publicKey.rawRepresentation); w.raw(m.publicKey.rawRepresentation)
        xwing = x; mlkem = m; hello = w.data
        return w.data
    }

    func finish(_ reply: Data) throws -> (Data, HandshakeOutcome) {
        guard let hello, let xwing, let mlkem, !done else { throw RemoteError.unexpectedMessage }
        done = true
        defer { self.xwing = nil; self.mlkem = nil }  // one-time keys: gone once used
        guard reply.count == Size.replyPlain + Size.proof + Size.tag else { throw RemoteError.malformed }
        var r = ByteReader(reply)
        guard try r.u8() == Kind.reply else { throw RemoteError.malformed }
        _ = try r.raw(Size.nonce)
        let ctX = try r.raw(Size.xwingCiphertext), ctM = try r.raw(Size.mlkemCiphertext)
        let sealed = try r.raw(Size.proof + Size.tag)
        try r.end()
        let th2 = transcript(hello, reply.prefix(Size.replyPlain))
        let psk: SymmetricKey? = if case .pairing(let code) = mode { code.presharedKey } else { nil }
        let schedule: Schedule
        do {
            schedule = Schedule(xwing: try xwing.decapsulate(ctX), mlkem: try mlkem.decapsulate(ctM), psk: psk, salt: th2)
        } catch {
            throw RemoteError.authenticationFailed
        }
        let host = try open(proof: sealed, signedOver: th2, context: "host", key: schedule.key("host handshake"))
        if case .paired(let expected) = mode, host != expected { throw RemoteError.untrustedPeer }

        let th3 = transcript(hello, reply)
        let finishSealed = try seal(proof: identity, signing: th3, context: "viewer", key: schedule.key("viewer handshake"))
        var w = ByteWriter()
        w.u8(Kind.finish); w.raw(finishSealed)
        let th4 = transcript(hello, reply, w.data)
        let outcome = HandshakeOutcome(keys: ChannelKeys(send: schedule.key("viewer to host", salt: th4), receive: schedule.key("host to viewer", salt: th4)),
                                       peer: host, pairing: psk != nil, sessionID: bytes(schedule.key("session", salt: th4)))
        return (w.data, outcome)
    }
}

/// The host's side.
final class HandshakeResponder {
    private let identity: RemoteSigner
    /// Asked only when a viewer asks to pair, and then once: the host's slot uses its code up.
    private let pairingCode: () -> PairingCode?
    private let isTrusted: (RemotePublicIdentity) -> Bool
    private var state: (hello: Data, reply: Data, schedule: Schedule, pairing: Bool)?
    private var done = false

    init(identity: RemoteSigner, pairing: @escaping () -> PairingCode?, isTrusted: @escaping (RemotePublicIdentity) -> Bool) {
        self.identity = identity
        pairingCode = pairing
        self.isTrusted = isTrusted
    }
    convenience init(identity: RemoteSigner, pairingCode: PairingCode?, isTrusted: @escaping (RemotePublicIdentity) -> Bool) {
        self.init(identity: identity, pairing: { pairingCode }, isTrusted: isTrusted)
    }

    /// Whether the viewer's first message asks to pair (so the caller can use up its code).
    static func asksToPair(_ hello: Data) -> Bool {
        hello.count == Size.hello && hello[hello.startIndex + 5] == 1
    }

    func respond(to hello: Data) throws -> Data {
        guard state == nil, !done else { throw RemoteError.unexpectedMessage }
        done = true
        guard hello.count == Size.hello else { throw RemoteError.malformed }
        var r = ByteReader(hello)
        guard try r.raw(4) == Data(Kind.hello) else { throw RemoteError.malformed }
        guard try r.u8() == Kind.version else { throw RemoteError.unsupportedVersion }
        let pairing = try r.bool()
        _ = try r.raw(Size.nonce)
        let x: XWingMLKEM768X25519.PublicKey, m: MLKEM1024.PublicKey
        do {
            x = try XWingMLKEM768X25519.PublicKey(rawRepresentation: try r.raw(Size.xwingPublic))
            m = try MLKEM1024.PublicKey(rawRepresentation: try r.raw(Size.mlkemPublic))
        } catch {
            throw RemoteError.malformed
        }
        try r.end()
        var psk: SymmetricKey?
        if pairing {
            guard let code = pairingCode() else { throw RemoteError.authenticationFailed }
            psk = code.presharedKey
        }
        let ex = try x.encapsulate(), em = try m.encapsulate()
        var w = ByteWriter()
        w.u8(Kind.reply); w.raw(random(Size.nonce)); w.raw(ex.encapsulated); w.raw(em.encapsulated)
        guard w.data.count == Size.replyPlain else { throw RemoteError.malformed }
        let th2 = transcript(hello, w.data)
        let schedule = Schedule(xwing: ex.sharedSecret, mlkem: em.sharedSecret, psk: psk, salt: th2)
        w.raw(try seal(proof: identity, signing: th2, context: "host", key: schedule.key("host handshake")))
        state = (Data(hello), w.data, schedule, pairing)
        return w.data
    }

    func finish(_ message: Data) throws -> HandshakeOutcome {
        guard let s = state else { throw RemoteError.unexpectedMessage }
        state = nil
        guard message.count == 1 + Size.proof + Size.tag, message.first == Kind.finish else { throw RemoteError.malformed }
        let th3 = transcript(s.hello, s.reply)
        let viewer = try open(proof: message.dropFirst(), signedOver: th3, context: "viewer", key: s.schedule.key("viewer handshake"))
        // Pairing: the code proved the viewer is the one the user typed it into. Otherwise it must be paired already.
        guard s.pairing || isTrusted(viewer) else { throw RemoteError.untrustedPeer }
        let th4 = transcript(s.hello, s.reply, Data(message))
        return HandshakeOutcome(keys: ChannelKeys(send: s.schedule.key("host to viewer", salt: th4), receive: s.schedule.key("viewer to host", salt: th4)),
                                peer: viewer, pairing: s.pairing, sessionID: bytes(s.schedule.key("session", salt: th4)))
    }
}

// MARK: - The channel

/// AES-256-GCM records, one key per direction. Each record carries its sequence number, which is
/// also the nonce: a record must be the very next one, so nothing can be replayed, dropped or
/// reordered unnoticed. Keys move forward (HKDF) every `rekeyEvery` records, and the old ones are
/// forgotten. Small messages are padded to one size, so a keystroke looks like a click.
struct SecureChannel {
    private static let aad = Data("ClickKit Remote v1 record".utf8)
    static let padTo = 256
    private var sendKey: SymmetricKey, receiveKey: SymmetricKey
    private var sendSeq: UInt64, receiveSeq: UInt64
    private var sendGeneration = 0, receiveGeneration = 0
    let rekeyEvery: UInt64

    init(keys: ChannelKeys, rekeyEvery: UInt64 = 1 << 20, startingAt seq: UInt64 = 0) {
        sendKey = keys.send
        receiveKey = keys.receive
        sendSeq = seq
        receiveSeq = seq
        self.rekeyEvery = max(1, rekeyEvery)
    }
    /// How many times the furthest-moved direction has changed keys.
    var keyGeneration: Int { max(sendGeneration, receiveGeneration) }

    private static func next(_ key: SymmetricKey) -> SymmetricKey {
        HKDF<SHA384>.deriveKey(inputKeyMaterial: key, info: Data("ClickKit Remote v1 rekey".utf8), outputByteCount: 32)
    }
    private static func nonce(_ seq: UInt64) -> AES.GCM.Nonce {
        var w = ByteWriter(); w.u32(0); w.u64(seq)
        return try! AES.GCM.Nonce(data: w.data)
    }
    private static func header(_ seq: UInt64) -> Data {
        var w = ByteWriter(); w.u64(seq)
        return w.data
    }

    mutating func seal(_ message: Data) throws -> Data {
        guard sendSeq < .max else { throw RemoteError.exhausted }
        if sendSeq > 0 && sendSeq % rekeyEvery == 0 {
            sendKey = Self.next(sendKey)
            sendGeneration += 1
        }
        var plain = ByteWriter()
        plain.blob(message)
        if plain.data.count < Self.padTo { plain.raw(Data(count: Self.padTo - plain.data.count)) }
        let header = Self.header(sendSeq)
        let box = try AES.GCM.seal(plain.data, using: sendKey, nonce: Self.nonce(sendSeq), authenticating: Self.aad + header)
        sendSeq += 1
        return header + box.ciphertext + box.tag
    }

    mutating func open(_ record: Data) throws -> Data {
        guard record.count >= 8 + 4 + 16 else { throw RemoteError.malformed }
        var r = ByteReader(record)
        let seq = try r.u64()
        guard seq == receiveSeq, seq < .max else { throw RemoteError.authenticationFailed }
        // The next key is only kept once a record opens with it.
        let rekey = seq > 0 && seq % rekeyEvery == 0
        let key = rekey ? Self.next(receiveKey) : receiveKey
        let plain: Data
        do {
            let body = record.dropFirst(8)
            let box = try AES.GCM.SealedBox(nonce: Self.nonce(seq), ciphertext: body.dropLast(16), tag: body.suffix(16))
            plain = try AES.GCM.open(box, using: key, authenticating: Self.aad + Self.header(seq))
        } catch {
            throw RemoteError.authenticationFailed
        }
        var p = ByteReader(plain)
        let message = try p.blob(max: plain.count)
        receiveSeq += 1
        if rekey {
            receiveKey = key
            receiveGeneration += 1
        }
        return message
    }
}
