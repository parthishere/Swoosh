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
    /// Pairing by comparing: the six digits both Macs show ("482 913"). Pin the peer only once
    /// the user saw the same digits on both.
    var sas: String? = nil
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
private func seal(proof identity: RemoteSigner, signing th: Data, context: String, key: SymmetricKey, extra: Data = Data()) throws -> Data {
    let plain = identity.publicIdentity.encoded + (try identity.sign(th, context: context)) + extra
    let box = try AES.GCM.seal(plain, using: key, nonce: zeroNonce, authenticating: th)
    return box.ciphertext + box.tag
}
private func open(proof sealed: Data, signedOver th: Data, context: String, key: SymmetricKey, extra: Int = 0) throws -> (RemotePublicIdentity, Data) {
    guard sealed.count == Size.proof + extra + Size.tag else { throw RemoteError.malformed }
    let plain: Data
    do {
        let box = try AES.GCM.SealedBox(nonce: zeroNonce, ciphertext: sealed.prefix(Size.proof + extra), tag: sealed.suffix(Size.tag))
        plain = try AES.GCM.open(box, using: key, authenticating: th)
    } catch {
        throw RemoteError.authenticationFailed
    }
    let peer = try RemotePublicIdentity(encoded: plain.prefix(RemotePublicIdentity.encodedSize))
    let signature = plain.dropFirst(RemotePublicIdentity.encodedSize).prefix(Size.proof - RemotePublicIdentity.encodedSize)
    guard peer.verify(Data(signature), for: th, context: context) else {
        throw RemoteError.authenticationFailed
    }
    return (peer, Data(plain.suffix(extra)))
}

/// Pairing by comparing: the viewer commits to a secret in its first message and reveals it in
/// its last. The digits come from the transcript up to the host's reply and that secret, so a man
/// in the middle must fix each side's digits before he can know them: one guess in a million.
private enum Compare {
    static let secretSize = 32
    static func commitment(_ secret: Data) -> Data {
        Data(SHA256.hash(data: Data("ClickKit Remote v1 commit".utf8) + secret))
    }
    static func digits(_ schedule: Schedule, th2: Data, secret: Data) -> String {
        let k = HKDF<SHA384>.deriveKey(inputKeyMaterial: schedule.prk, salt: th2,
                                       info: Data("ClickKit Remote v1 sas".utf8) + secret, outputByteCount: 4)
        let n = k.withUnsafeBytes { $0.reduce(UInt32(0)) { $0 << 8 | UInt32($1) } } % 1_000_000
        let six = String(format: "%06u", n)
        return "\(six.prefix(3)) \(six.suffix(3))"
    }
}

/// The viewer's side.
final class HandshakeInitiator {
    enum Mode {
        /// A Mac paired before: it must be exactly this identity.
        case paired(expecting: RemotePublicIdentity)
        /// First time, with the code the host shows.
        case pairing(PairingCode)
        /// First time, by comparing six digits on both screens.
        case compare
    }
    private let identity: RemoteSigner
    private let mode: Mode
    private var xwing: XWingMLKEM768X25519.PrivateKey?
    private var mlkem: MLKEM1024.PrivateKey?
    private var hello: Data?
    private var done = false
    private var secret = Data()
    /// Tests only: reveal this instead of the secret committed to.
    var testingReveal: Data?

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
        switch mode {
        case .paired: w.u8(0); w.raw(random(Size.nonce))
        case .pairing: w.u8(1); w.raw(random(Size.nonce))
        case .compare:
            secret = random(Compare.secretSize)
            w.u8(2); w.raw(Compare.commitment(secret))
        }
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
        let (host, _) = try open(proof: sealed, signedOver: th2, context: "host", key: schedule.key("host handshake"))
        if case .paired(let expected) = mode, host != expected { throw RemoteError.untrustedPeer }
        let comparing: Bool = if case .compare = mode { true } else { false }

        let th3 = transcript(hello, reply)
        let finishSealed = try seal(proof: identity, signing: th3, context: "viewer", key: schedule.key("viewer handshake"),
                                    extra: comparing ? (testingReveal ?? secret) : Data())
        var w = ByteWriter()
        w.u8(Kind.finish); w.raw(finishSealed)
        let th4 = transcript(hello, reply, w.data)
        let outcome = HandshakeOutcome(keys: ChannelKeys(send: schedule.key("viewer to host", salt: th4), receive: schedule.key("host to viewer", salt: th4)),
                                       peer: host, pairing: psk != nil || comparing, sessionID: bytes(schedule.key("session", salt: th4)),
                                       sas: comparing ? Compare.digits(schedule, th2: th2, secret: secret) : nil)
        secret = Data()
        return (w.data, outcome)
    }
}

/// The host's side.
final class HandshakeResponder {
    private let identity: RemoteSigner
    /// Asked only when a viewer asks to pair, and then once: the host's slot uses its code up.
    private let pairingCode: () -> PairingCode?
    private let isTrusted: (RemotePublicIdentity) -> Bool
    /// Whether a viewer may pair by comparing digits (the user confirms on both Macs).
    private let allowsComparing: Bool
    private enum Pairing { case none, code, compare(commitment: Data) }
    private var state: (hello: Data, reply: Data, schedule: Schedule, pairing: Pairing, th2: Data)?
    private var done = false

    init(identity: RemoteSigner, pairing: @escaping () -> PairingCode?, allowsComparing: Bool = false,
         isTrusted: @escaping (RemotePublicIdentity) -> Bool) {
        self.identity = identity
        pairingCode = pairing
        self.allowsComparing = allowsComparing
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
        let mode = try r.u8()
        let nonce = try r.raw(Size.nonce)
        let x: XWingMLKEM768X25519.PublicKey, m: MLKEM1024.PublicKey
        do {
            x = try XWingMLKEM768X25519.PublicKey(rawRepresentation: try r.raw(Size.xwingPublic))
            m = try MLKEM1024.PublicKey(rawRepresentation: try r.raw(Size.mlkemPublic))
        } catch {
            throw RemoteError.malformed
        }
        try r.end()
        var psk: SymmetricKey?
        let pairing: Pairing
        switch mode {
        case 0: pairing = .none
        case 1:
            guard let code = pairingCode() else { throw RemoteError.authenticationFailed }
            psk = code.presharedKey
            pairing = .code
        case 2:
            guard allowsComparing else { throw RemoteError.authenticationFailed }
            pairing = .compare(commitment: nonce)
        default: throw RemoteError.malformed
        }
        let ex = try x.encapsulate(), em = try m.encapsulate()
        var w = ByteWriter()
        w.u8(Kind.reply); w.raw(random(Size.nonce)); w.raw(ex.encapsulated); w.raw(em.encapsulated)
        guard w.data.count == Size.replyPlain else { throw RemoteError.malformed }
        let th2 = transcript(hello, w.data)
        let schedule = Schedule(xwing: ex.sharedSecret, mlkem: em.sharedSecret, psk: psk, salt: th2)
        w.raw(try seal(proof: identity, signing: th2, context: "host", key: schedule.key("host handshake")))
        state = (Data(hello), w.data, schedule, pairing, th2)
        return w.data
    }

    func finish(_ message: Data) throws -> HandshakeOutcome {
        guard let s = state else { throw RemoteError.unexpectedMessage }
        state = nil
        var extra = 0
        if case .compare = s.pairing { extra = Compare.secretSize }
        guard message.count == 1 + Size.proof + extra + Size.tag, message.first == Kind.finish else { throw RemoteError.malformed }
        let th3 = transcript(s.hello, s.reply)
        let (viewer, revealed) = try open(proof: message.dropFirst(), signedOver: th3, context: "viewer",
                                          key: s.schedule.key("viewer handshake"), extra: extra)
        var sas: String?
        switch s.pairing {
        case .compare(let commitment):
            // The secret must be the one committed to before the host's reply was seen.
            guard Compare.commitment(revealed) == commitment else { throw RemoteError.authenticationFailed }
            sas = Compare.digits(s.schedule, th2: s.th2, secret: revealed)
        case .code: break
        case .none:
            // Not pairing: it must be a Mac paired already.
            guard isTrusted(viewer) else { throw RemoteError.untrustedPeer }
        }
        let th4 = transcript(s.hello, s.reply, Data(message))
        let pairing: Bool = if case .none = s.pairing { false } else { true }
        return HandshakeOutcome(keys: ChannelKeys(send: s.schedule.key("host to viewer", salt: th4), receive: s.schedule.key("viewer to host", salt: th4)),
                                peer: viewer, pairing: pairing, sessionID: bytes(s.schedule.key("session", salt: th4)), sas: sas)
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
