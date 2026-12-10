import CoreGraphics
import CoreMedia
import CryptoKit
import VideoToolbox
import Foundation
import Network

// Remote windows: the wire format, the post-quantum handshake, the encrypted channel, the
// messages, what a host lets a viewer see and do, and video there and back. No permissions needed.
setvbuf(stdout, nil, _IONBF, 0)
var failures = 0
func check(_ ok: Bool, _ label: String) {
    print(ok ? "✓ \(label)" : "✗ \(label)")
    if !ok { failures += 1 }
}
func throwsError(_ body: () throws -> Void) -> Bool {
    do { try body(); return false } catch { return true }
}
func flipped(_ d: Data, at i: Int) -> Data {
    var d = d
    d[d.startIndex + i] ^= 0x01
    return d
}
/// Every test random generator is seeded, so a failure repeats.
struct SeededRandom: RandomNumberGenerator {
    var state: UInt64
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}
var rng = SeededRandom(state: 0xC11C_C417)
func randomData(_ n: Int) -> Data { Data((0..<n).map { _ in UInt8.random(in: 0...255, using: &rng) }) }

let dir = FileManager.default.temporaryDirectory.appendingPathComponent("ck-remote-test-\(getpid())", isDirectory: true)
try? FileManager.default.removeItem(at: dir)
try! FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

// MARK: - Wire: bounds-checked bytes and frames

do {
    var w = ByteWriter()
    w.u8(0xAB); w.u16(0xBEEF); w.u32(0xDEAD_BEEF); w.u64(0x0123_4567_89AB_CDEF)
    w.f64(-0.25); w.blob(Data([1, 2, 3])); w.string("héllo ✓")
    var r = ByteReader(w.data)
    let ok = (try? r.u8()) == 0xAB && (try? r.u16()) == 0xBEEF && (try? r.u32()) == 0xDEAD_BEEF
        && (try? r.u64()) == 0x0123_4567_89AB_CDEF && (try? r.f64()) == -0.25
        && (try? r.blob(max: 10)) == Data([1, 2, 3]) && (try? r.string(max: 64)) == "héllo ✓"
    check(ok && (try? r.end()) != nil, "wire: every type there and back, big-endian")
    check(w.data.prefix(3) == Data([0xAB, 0xBE, 0xEF]), "wire: integers are big-endian")

    var short = ByteReader(Data([0, 0, 0]))
    check(throwsError { _ = try short.u32() }, "wire: reading past the end throws")
    var extra = ByteReader(Data([1, 2]))
    _ = try? extra.u8()
    check(throwsError { try extra.end() }, "wire: bytes left over throw")
    var bigBlob = ByteWriter(); bigBlob.blob(Data(count: 100))
    var rb = ByteReader(bigBlob.data)
    check(throwsError { _ = try rb.blob(max: 99) }, "wire: a blob over its limit throws before it is read")
    var lying = ByteWriter(); lying.u32(0xFFFF_FFFF)
    var rl = ByteReader(lying.data)
    check(throwsError { _ = try rl.blob(max: .max) }, "wire: a length longer than the data throws")
    var badUTF8 = ByteWriter(); badUTF8.blob(Data([0xFF, 0xFE]))
    var ru = ByteReader(badUTF8.data)
    check(throwsError { _ = try ru.string(max: 10) }, "wire: a string that isn't UTF-8 throws")
    var nan = ByteWriter(); nan.f64(.nan)
    var rn = ByteReader(nan.data)
    check(throwsError { _ = try rn.finite() }, "wire: NaN isn't taken where a finite number is expected")

    // Frames arrive split and joined however TCP likes.
    let bodies = [Data("one".utf8), Data(), randomData(5000), Data("four".utf8)]
    let stream = bodies.map(RemoteFrame.encode).reduce(Data(), +)
    var dec = FrameDecoder(maxFrameSize: 10_000)
    var got: [Data] = []
    var i = 0
    while i < stream.count {
        let n = Int.random(in: 1...700, using: &rng)
        got += (try? dec.push(stream.subdata(in: i..<min(i + n, stream.count)))) ?? [Data("error".utf8)]
        i += n
    }
    check(got == bodies, "frames: split anywhere, every body comes out whole and in order")
    var small = FrameDecoder(maxFrameSize: 100)
    check(throwsError { _ = try small.push(RemoteFrame.encode(Data(count: 101))) },
          "frames: a frame over the limit is refused from its header, before its body arrives")
    var huge = FrameDecoder(maxFrameSize: 100)
    check(throwsError { _ = try huge.push(Data([0xFF, 0xFF, 0xFF, 0xFF])) }, "frames: a 4 GiB length is refused")
}

// MARK: - Identities: hybrid ML-DSA-87 + P-256 signatures

let hostID = try! SoftwareIdentity()
let viewerID = try! SoftwareIdentity()
let strangerID = try! SoftwareIdentity()
do {
    let data = Data("the transcript".utf8)
    let sig = try! hostID.sign(data, context: "test")
    let pub = hostID.publicIdentity
    check(pub.verify(sig, for: data, context: "test"), "identity: a signature verifies")
    check(!pub.verify(sig, for: Data("another transcript".utf8), context: "test"), "identity: not for other data")
    check(!pub.verify(sig, for: data, context: "other"), "identity: not in another context")
    check(!viewerID.publicIdentity.verify(sig, for: data, context: "test"), "identity: not under another key")
    // Both halves must hold: a broken ML-DSA or a broken P-256 alone doesn't let a forgery through.
    let parts = try! HybridSignature(encoded: sig)
    let otherParts = try! HybridSignature(encoded: try! viewerID.sign(data, context: "test"))
    let mixedA = HybridSignature(mldsa: parts.mldsa, ecdsa: otherParts.ecdsa).encoded
    let mixedB = HybridSignature(mldsa: otherParts.mldsa, ecdsa: parts.ecdsa).encoded
    check(!pub.verify(mixedA, for: data, context: "test"), "identity: a good ML-DSA half with a bad P-256 half fails")
    check(!pub.verify(mixedB, for: data, context: "test"), "identity: a good P-256 half with a bad ML-DSA half fails")
    var allFlipsFail = true
    for i in stride(from: 0, to: sig.count, by: 97) where pub.verify(flipped(sig, at: i), for: data, context: "test") {
        allFlipsFail = false
    }
    check(allFlipsFail, "identity: a signature with any bit flipped fails")
    check(!pub.verify(Data(), for: data, context: "test") && !pub.verify(randomData(40), for: data, context: "test"),
          "identity: garbage for a signature fails without a crash")

    let round = try? RemotePublicIdentity(encoded: pub.encoded)
    check(round == pub && round?.fingerprint == pub.fingerprint, "identity: public keys there and back")
    check(throwsError { _ = try RemotePublicIdentity(encoded: pub.encoded.dropLast()) }, "identity: a cut public key is refused")
    check(throwsError { _ = try RemotePublicIdentity(encoded: randomData(pub.encoded.count)) }, "identity: random bytes aren't a public key")
    check(pub.fingerprint.count == 96 && pub.fingerprint != viewerID.publicIdentity.fingerprint,
          "identity: the fingerprint is all of SHA-384, and differs per key")
    check(pub.shortFingerprint.split(separator: " ").count == 8, "identity: the short fingerprint reads in 8 groups")

    // Saved software identities (tests and Macs without a Secure Enclave) come back the same.
    let saved = dir.appendingPathComponent("identity.key")
    try! hostID.save(to: saved)
    let loaded = try? SoftwareIdentity(contentsOf: saved)
    check(loaded?.publicIdentity == pub, "identity: a saved identity loads back")
    let attrs = try? FileManager.default.attributesOfItem(atPath: saved.path)
    check((attrs?[.posixPermissions] as? NSNumber)?.intValue == 0o600, "identity: its file is readable by its owner only")
    if SecureEnclave.isAvailable {
        let file = dir.appendingPathComponent("enclave.key")
        let made = try? EnclaveIdentity.loadOrCreate(at: file)
        let again = try? EnclaveIdentity.loadOrCreate(at: file)
        check(made != nil && made?.publicIdentity == again?.publicIdentity, "identity: the Secure Enclave keeps one identity per file")
        if let made {
            let s = try! made.sign(data, context: "test")
            check(made.publicIdentity.verify(s, for: data, context: "test"), "identity: Secure Enclave signatures verify")
        }
    }
}

// MARK: - Pairing codes

do {
    let code = PairingCode.generate()
    check(code.display.count == 24 && code.display.split(separator: "-").count == 5, "pairing code: XXXX-XXXX-XXXX-XXXX-XXXX")
    check(PairingCode(parsing: code.display) == code, "pairing code: reads back")
    check(PairingCode(parsing: " " + code.display.lowercased().replacingOccurrences(of: "-", with: " ") + " ") == code,
          "pairing code: case, spaces and dashes don't matter")
    let confusable = code.display.replacingOccurrences(of: "0", with: "O").replacingOccurrences(of: "1", with: "l")
    check(PairingCode(parsing: confusable) == code, "pairing code: O for 0 and l for 1 are read as meant")
    // Every single mistyped character, anywhere, for several codes: always caught.
    var typoCaught = 0, typos = 0
    let alphabet = Array("0123456789ABCDEFGHJKMNPQRSTVWXYZ")
    for c in [code] + (0..<4).map({ _ in PairingCode.generate() }) {
        for (pos, original) in Array(c.display).enumerated() where original != "-" {
            for other in alphabet where other != original {
                var chars = Array(c.display)
                chars[pos] = other
                typos += 1
                if PairingCode(parsing: String(chars)) == nil { typoCaught += 1 }
            }
        }
    }
    check(typos == 5 * 20 * 31 && typoCaught == typos, "pairing code: every one of \(typos) single typos is caught before it costs the attempt (\(typoCaught))")
    check(PairingCode(parsing: "ABCD") == nil && PairingCode(parsing: "") == nil, "pairing code: too short is refused")
    check(code.bits >= 95, "pairing code: at least 95 bits of secret (offline guessing is hopeless)")
    let codes = Set((0..<200).map { _ in PairingCode.generate().display })
    check(codes.count == 200, "pairing code: fresh every time")
    var expiring = PairingSlot(code: code, issued: Date(timeIntervalSince1970: 0), lifetime: 300)
    check(expiring.take(at: Date(timeIntervalSince1970: 299)) == code, "pairing slot: the code works inside its lifetime")
    check(expiring.take(at: Date(timeIntervalSince1970: 1)) == nil, "pairing slot: the code works once")
    var stale = PairingSlot(code: code, issued: Date(timeIntervalSince1970: 0), lifetime: 300)
    check(stale.take(at: Date(timeIntervalSince1970: 301)) == nil, "pairing slot: an expired code doesn't work")
}

// MARK: - Handshake

/// Runs a whole handshake. `tamper` can change any message on its way.
func handshake(viewer: SoftwareIdentity = viewerID, host: SoftwareIdentity = hostID,
               mode: HandshakeInitiator.Mode, hostCode: PairingCode? = nil,
               trusted: Set<RemotePublicIdentity> = [],
               tamper: (Int, Data) -> Data = { $1 }) -> (viewer: HandshakeOutcome?, host: HandshakeOutcome?, error: Error?) {
    let i = HandshakeInitiator(identity: viewer, mode: mode)
    let r = HandshakeResponder(identity: host, pairingCode: hostCode, isTrusted: { trusted.contains($0) })
    do {
        let m1 = tamper(1, try i.start())
        let m2 = tamper(2, try r.respond(to: m1))
        let (m3, vo) = try i.finish(m2)
        let ho = try r.finish(tamper(3, m3))
        return (vo, ho, nil)
    } catch {
        return (nil, nil, error)
    }
}

do {
    let code = PairingCode.generate()
    let paired = handshake(mode: .pairing(code), hostCode: code)
    check(paired.viewer != nil && paired.host != nil, "handshake: pairing with the right code succeeds")
    check(paired.viewer?.peer == hostID.publicIdentity && paired.host?.peer == viewerID.publicIdentity,
          "handshake: each side learns the other's identity")
    check(paired.viewer?.pairing == true && paired.host?.pairing == true, "handshake: both know this was a pairing")
    check(paired.viewer?.sessionID == paired.host?.sessionID && paired.viewer?.sessionID.count == 32, "handshake: both agree on the session")
    if let v = paired.viewer, let h = paired.host {
        var vc = SecureChannel(keys: v.keys), hc = SecureChannel(keys: h.keys)
        let a = try? hc.open(try vc.seal(Data("to host".utf8)))
        let b = try? vc.open(try hc.seal(Data("to viewer".utf8)))
        check(a == Data("to host".utf8) && b == Data("to viewer".utf8), "handshake: the channel keys match both ways")
        var vc2 = SecureChannel(keys: v.keys)
        let mine = try! vc2.seal(Data("x".utf8))
        var vc3 = SecureChannel(keys: v.keys)
        check(throwsError { _ = try vc3.open(mine) }, "handshake: a side can't open its own records (keys differ by direction)")
    }

    let wrong = handshake(mode: .pairing(PairingCode.generate()), hostCode: code)
    check(wrong.viewer == nil && wrong.host == nil, "handshake: a wrong pairing code fails")
    let noCode = handshake(mode: .pairing(code), hostCode: nil)
    check(noCode.viewer == nil, "handshake: pairing with a host that isn't pairing fails")

    let again = handshake(mode: .paired(expecting: hostID.publicIdentity), trusted: [viewerID.publicIdentity])
    check(again.viewer != nil && again.host != nil && again.host?.pairing == false, "handshake: paired Macs connect without a code")
    let untrusted = handshake(mode: .paired(expecting: hostID.publicIdentity), trusted: [strangerID.publicIdentity])
    check(untrusted.host == nil, "handshake: the host refuses a viewer it never paired with")
    let impostor = handshake(host: strangerID, mode: .paired(expecting: hostID.publicIdentity), trusted: [viewerID.publicIdentity])
    check(impostor.viewer == nil, "handshake: the viewer refuses a host that isn't the one it paired with")
    // A paired connection never has a code to fall back on: a host offering pairing still checks trust.
    let trustStillChecked = handshake(mode: .paired(expecting: hostID.publicIdentity), hostCode: code, trusted: [])
    check(trustStillChecked.host == nil, "handshake: a pairing host doesn't let an unpaired viewer in without the code")

    let s1 = handshake(mode: .paired(expecting: hostID.publicIdentity), trusted: [viewerID.publicIdentity])
    let s2 = handshake(mode: .paired(expecting: hostID.publicIdentity), trusted: [viewerID.publicIdentity])
    check(s1.viewer?.sessionID != s2.viewer?.sessionID, "handshake: every session has fresh keys")

    // An attacker in the middle changing any byte breaks it.
    for msg in 1...3 {
        var sizes: [Int] = []
        _ = handshake(mode: .paired(expecting: hostID.publicIdentity), trusted: [viewerID.publicIdentity]) { n, d in
            if n == msg { sizes.append(d.count) }
            return d
        }
        let size = sizes.first ?? 0
        var survived: [Int] = []
        for pos in Array(stride(from: 0, to: size, by: max(1, size / 60))) + [size - 1] {
            let r = handshake(mode: .paired(expecting: hostID.publicIdentity), trusted: [viewerID.publicIdentity]) { n, d in
                n == msg ? flipped(d, at: pos) : d
            }
            if r.viewer != nil && r.host != nil { survived.append(pos) }
        }
        check(size > 0 && survived.isEmpty, "handshake: a flipped bit anywhere in message \(msg) (\(size) bytes) fails it \(survived)")
        let cut = handshake(mode: .paired(expecting: hostID.publicIdentity), trusted: [viewerID.publicIdentity]) { n, d in
            n == msg ? d.dropLast() : d
        }
        let longer = handshake(mode: .paired(expecting: hostID.publicIdentity), trusted: [viewerID.publicIdentity]) { n, d in
            n == msg ? d + Data([0]) : d
        }
        check(cut.host == nil && longer.host == nil, "handshake: message \(msg) cut short or padded fails")
    }

    // A recorded message 2 from another session can't be replayed into a new one.
    var recorded = Data()
    _ = handshake(mode: .paired(expecting: hostID.publicIdentity), trusted: [viewerID.publicIdentity]) { n, d in
        if n == 2 { recorded = d }
        return d
    }
    let replayed = handshake(mode: .paired(expecting: hostID.publicIdentity), trusted: [viewerID.publicIdentity]) { n, d in
        n == 2 ? recorded : d
    }
    check(replayed.viewer == nil, "handshake: a recorded host reply doesn't work in another session")
    // Nor message 3: the host's fresh nonce and keys are in what the viewer signs.
    var recorded3 = Data()
    _ = handshake(mode: .paired(expecting: hostID.publicIdentity), trusted: [viewerID.publicIdentity]) { n, d in
        if n == 3 { recorded3 = d }
        return d
    }
    let replayed3 = handshake(mode: .paired(expecting: hostID.publicIdentity), trusted: [viewerID.publicIdentity]) { n, d in
        n == 3 ? recorded3 : d
    }
    check(replayed3.host == nil, "handshake: a recorded viewer reply doesn't work in another session")

    // Version: an unknown one is refused, not negotiated down.
    let future = handshake(mode: .paired(expecting: hostID.publicIdentity), trusted: [viewerID.publicIdentity]) { n, d in
        guard n == 1 else { return d }
        var d = d
        d[d.startIndex + 4] = 99
        return d
    }
    check(future.host == nil, "handshake: an unknown protocol version is refused")
    // Garbage of every size never crashes the host.
    var crashFree = true
    for n in [0, 1, 4, 5, 37, 100, 2817, 2821, 2822, 5000] {
        let r = HandshakeResponder(identity: hostID, pairingCode: code, isTrusted: { _ in true })
        if (try? r.respond(to: randomData(n))) != nil { crashFree = false }
    }
    check(crashFree, "handshake: random bytes for a first message are refused")
    // Steps out of order throw rather than misbehave.
    let i = HandshakeInitiator(identity: viewerID, mode: .paired(expecting: hostID.publicIdentity))
    check(throwsError { _ = try i.finish(Data()) }, "handshake: finishing before starting throws")
    let r = HandshakeResponder(identity: hostID, pairingCode: nil, isTrusted: { _ in true })
    check(throwsError { _ = try r.finish(Data()) }, "handshake: the host can't finish before it responded")
    let i2 = HandshakeInitiator(identity: viewerID, mode: .paired(expecting: hostID.publicIdentity))
    _ = try? i2.start()
    check(throwsError { _ = try i2.start() }, "handshake: starting twice throws")
}

// MARK: - Pairing by comparing six digits

do {
    func compare(host: SoftwareIdentity = hostID, viewer: SoftwareIdentity = viewerID, allows: Bool = true,
                 reveal: Data? = nil) -> (HandshakeOutcome?, HandshakeOutcome?) {
        let i = HandshakeInitiator(identity: viewer, mode: .compare)
        i.testingReveal = reveal
        let r = HandshakeResponder(identity: host, pairing: { nil }, allowsComparing: allows, isTrusted: { _ in false })
        guard let m1 = try? i.start(), let m2 = try? r.respond(to: m1), let (m3, vo) = try? i.finish(m2) else { return (nil, nil) }
        return (vo, try? r.finish(m3))
    }
    let (v, h) = compare()
    check(v != nil && h != nil && v?.pairing == true && h?.pairing == true, "compare: a viewer and a host pair without a code")
    check(v?.sas != nil && v?.sas == h?.sas, "compare: both show the same six digits (\(v?.sas ?? "-"))")
    check(v?.sas?.range(of: #"^[0-9]{3} [0-9]{3}$"#, options: .regularExpression) != nil, "compare: written as 482 913")
    check(v?.peer == hostID.publicIdentity && h?.peer == viewerID.publicIdentity, "compare: each learns the other's identity, to pin once confirmed")
    let codes = Set((0..<20).compactMap { _ in compare().0?.sas })
    check(codes.count >= 18, "compare: the digits differ from one pairing to the next")
    check(compare(allows: false).1 == nil, "compare: a host that isn't sharing refuses")
    check(compare(reveal: Data(repeating: 7, count: 32)).1 == nil, "compare: a viewer revealing something other than what it committed to is refused")
    // A man in the middle runs a handshake with each side: the two sides' digits don't match.
    let mallory = try! SoftwareIdentity()
    var matched = 0
    for _ in 0..<10 {
        let (toViewer, _) = compare(host: mallory, viewer: viewerID)
        let (_, toHost) = compare(host: hostID, viewer: mallory)
        if toViewer?.sas == toHost?.sas { matched += 1 }
    }
    check(matched == 0, "compare: someone in the middle gets different digits on each side")
    let paired = handshake(mode: .paired(expecting: hostID.publicIdentity), trusted: [viewerID.publicIdentity])
    let coded = PairingCode.generate()
    let byCode = handshake(mode: .pairing(coded), hostCode: coded)
    check(paired.viewer?.sas == nil && byCode.viewer?.sas == nil, "compare: other handshakes have no digits")
    // Through sessions: the digits are there once the session is open.
    let w = Wire(host: RemoteSession(role: .host(identity: hostID, pairing: { nil }, allowsComparing: true, isTrusted: { _ in false })),
                 viewer: RemoteSession(role: .viewer(identity: viewerID, mode: .compare)))
    w.viewer.start(); w.pump()
    check(w.host.state == .open && w.host.sas != nil && w.host.sas == w.viewer.sas, "compare: sessions open with the same digits on both sides")
}

// MARK: - The encrypted channel

do {
    let out = handshake(mode: .paired(expecting: hostID.publicIdentity), trusted: [viewerID.publicIdentity])
    let vk = out.viewer!.keys, hk = out.host!.keys
    var tx = SecureChannel(keys: vk, rekeyEvery: 4), rx = SecureChannel(keys: hk, rekeyEvery: 4)
    var allOpen = true
    for n in 0..<50 {
        let msg = randomData(n * 37)
        if (try? rx.open(try tx.seal(msg))) != msg { allOpen = false }
    }
    check(allOpen, "channel: 50 records open in order, across 12 key changes")
    check(tx.keyGeneration == 12 && rx.keyGeneration == 12, "channel: both sides change keys at the same record")

    var a = SecureChannel(keys: vk), b = SecureChannel(keys: hk)
    let r1 = try! a.seal(Data("first".utf8)), r2 = try! a.seal(Data("second".utf8))
    check(throwsError { _ = try b.open(r2) }, "channel: a record out of order is refused")
    var b2 = SecureChannel(keys: hk)
    _ = try? b2.open(r1)
    check(throwsError { _ = try b2.open(r1) }, "channel: a replayed record is refused")
    var b3 = SecureChannel(keys: hk)
    var anyFlipOpened = false
    for pos in 0..<r1.count where (try? b3.open(flipped(r1, at: pos))) != nil { anyFlipOpened = true }
    check(!anyFlipOpened, "channel: a record with any bit flipped is refused")
    var b4 = SecureChannel(keys: hk)
    check(throwsError { _ = try b4.open(Data()) } && throwsError { _ = try b4.open(randomData(23)) }, "channel: short garbage is refused")
    var b5 = SecureChannel(keys: hk)
    check((try? b5.open(r1)) == Data("first".utf8), "channel: a refused record doesn't spoil the next good one")
    // Small records are padded so their sizes don't tell a keystroke from a click.
    var p = SecureChannel(keys: vk)
    let sizes = Set([1, 10, 30, 100, 200].map { (try! p.seal(randomData($0))).count })
    check(sizes.count == 1, "channel: small messages all look the same size on the wire")
    let plain = Data("a secret keystroke".utf8)
    var p2 = SecureChannel(keys: vk)
    let sealed = try! p2.seal(plain)
    check(sealed.range(of: plain) == nil, "channel: the plaintext isn't in the record")
    var big = SecureChannel(keys: vk), bigRx = SecureChannel(keys: hk)
    let blob = randomData(3_000_000)
    check((try? bigRx.open(try big.seal(blob))) == blob, "channel: a 3 MB record (a key frame) goes through")
    var last = SecureChannel(keys: vk, startingAt: .max)
    check(throwsError { _ = try last.seal(Data()) }, "channel: the sequence number never wraps around")
}

// MARK: - Messages

do {
    let samples: [RemoteMessage] = [
        .hello(name: "Studio Mac ✓", version: 1),
        .windows([RemoteWindowInfo(id: 42, app: "Safari", bundleID: "com.apple.Safari", title: "Apple — Start", width: 1280, height: 800),
                  RemoteWindowInfo(id: 7, app: "Notes", bundleID: "com.apple.Notes", title: "", width: 600, height: 400)]),
        .windows([]),
        .apps([RemoteAppInfo(bundleID: "com.apple.Notes", name: "Notes", running: true)]),
        .subscribe(window: 42), .unsubscribe(window: 42), .requestKeyframe(window: 42),
        .launch(bundleID: "com.apple.Notes"),
        .frame(RemoteVideoFrame(window: 42, codec: .hevc, keyframe: true, width: 2560, height: 1600, timestamp: 123_456,
                                parameterSets: [Data([1, 2]), Data([3]), Data([4, 5, 6])], data: randomData(4000))),
        .frame(RemoteVideoFrame(window: 1, codec: .h264, keyframe: false, width: 10, height: 10, timestamp: 0, parameterSets: [], data: Data([9]))),
        .pointer(RemotePointerEvent(window: 42, kind: .down, button: .left, x: 0.25, y: 0.75, clicks: 2, dx: 0, dy: 0, modifiers: 0x10_0000)),
        .pointer(RemotePointerEvent(window: 42, kind: .scroll, button: .left, x: 0.5, y: 0.5, clicks: 0, dx: -3.5, dy: 12, modifiers: 0)),
        .key(RemoteKeyEvent(window: 42, keyCode: 0x24, down: true, modifiers: 0x10_0000)),
        .windowClosed(window: 42), .ping(77), .pong(77), .bye(reason: "closed"), .denied(reason: "not shared"),
        .pairConfirm(accepted: true), .pairConfirm(accepted: false),
        .hostDetails(wakeMACs: ["a4:83:e7:01:02:03", "a4:83:e7:01:02:04"]),
        .resize(window: 42, width: 1280.5, height: 800),
        .requestThumbnails, .thumbnail(window: 42, jpeg: randomData(900)),
        .requestIcon(bundleID: "com.apple.Notes"), .icon(bundleID: "com.apple.Notes", png: randomData(300)),
        .clipboard(RemoteClipboard(items: [.text("hello ✓"), .image(type: "public.png", data: randomData(500)),
                                           .files(transfer: 9, names: ["a.pdf", "b c.txt"], sizes: [12, 0])], dropped: true)),
        .clipboard(RemoteClipboard(items: [], dropped: false)),
        .fileChunk(RemoteFileChunk(transfer: 9, file: 1, offset: 1 << 20, data: randomData(700), last: true)),
        .transferDone(transfer: 9, ok: true),
    ]
    var allRound = true
    for m in samples where (try? RemoteMessage.decode(m.encoded)) != m {
        print("   didn't round-trip: \(m)")
        allRound = false
    }
    check(allRound, "messages: every kind there and back")
    check(throwsError { _ = try RemoteMessage.decode(RemoteMessage.resize(window: 1, width: .infinity, height: 1).encoded) },
          "messages: a resize to infinity is refused")
    check(throwsError { _ = try RemoteMessage.decode(RemoteMessage.resize(window: 1, width: -5, height: 1).encoded) },
          "messages: a resize to a negative size is refused")
    let badFiles = RemoteMessage.clipboard(RemoteClipboard(items: [.files(transfer: 1, names: ["a"], sizes: [1, 2])], dropped: false))
    check(throwsError { _ = try RemoteMessage.decode(badFiles.encoded) }, "messages: files whose names and sizes don't pair up are refused")
    let bigChunk = RemoteMessage.fileChunk(RemoteFileChunk(transfer: 1, file: 0, offset: 0, data: Data(count: RemoteLimits.maxChunk + 1), last: false))
    check(throwsError { _ = try RemoteMessage.decode(bigChunk.encoded) }, "messages: a file chunk over the limit is refused")

    check(throwsError { _ = try RemoteMessage.decode(Data()) } && throwsError { _ = try RemoteMessage.decode(Data([0xEE])) },
          "messages: empty and unknown kinds are refused")
    check(throwsError { _ = try RemoteMessage.decode(RemoteMessage.ping(1).encoded + Data([0])) }, "messages: trailing bytes are refused")
    var nanPointer = RemoteMessage.pointer(RemotePointerEvent(window: 1, kind: .move, button: .left, x: 0.5, y: 0.5, clicks: 0, dx: 0, dy: 0, modifiers: 0)).encoded
    var nanBytes = ByteWriter(); nanBytes.f64(.nan)
    nanPointer.replaceSubrange(7..<15, with: nanBytes.data)
    check(throwsError { _ = try RemoteMessage.decode(nanPointer) }, "messages: a pointer at NaN is refused")
    let longTitle = String(repeating: "x", count: RemoteLimits.maxString + 1)
    check(throwsError {
        _ = try RemoteMessage.decode(RemoteMessage.windows([RemoteWindowInfo(id: 1, app: "a", bundleID: "b", title: longTitle, width: 1, height: 1)]).encoded)
    }, "messages: a string over its limit is refused")
    var fuzzSafe = true, fuzzRuns = 0
    for m in samples {
        let e = m.encoded
        for _ in 0..<200 {
            var d = e
            for _ in 0..<Int.random(in: 1...4, using: &rng) where !d.isEmpty {
                d[d.startIndex + Int.random(in: 0..<d.count, using: &rng)] = UInt8.random(in: 0...255, using: &rng)
            }
            if Bool.random(using: &rng) { d = d.prefix(Int.random(in: 0...d.count, using: &rng)) }
            fuzzRuns += 1
            if let back = try? RemoteMessage.decode(d), back.encoded != d { fuzzSafe = false }
        }
    }
    check(fuzzSafe, "messages: \(fuzzRuns) mangled messages: refused or decoded exactly, never a crash")
}

// MARK: - Sessions: handshake + channel + messages over a byte stream

/// Two sessions joined by an in-memory wire; `tamper` sees every chunk the host sends or the viewer sends.
final class Wire {
    var toHost: [Data] = [], toViewer: [Data] = []
    var tamperToHost: (Data) -> Data = { $0 }
    var tamperToViewer: (Data) -> Data = { $0 }
    let host: RemoteSession, viewer: RemoteSession
    var hostEvents: [RemoteSession.Event] = [], viewerEvents: [RemoteSession.Event] = []
    init(host: RemoteSession, viewer: RemoteSession) {
        self.host = host; self.viewer = viewer
        host.output = { [unowned self] in toViewer.append($0) }
        viewer.output = { [unowned self] in toHost.append($0) }
        host.onEvent = { [unowned self] in hostEvents.append($0) }
        viewer.onEvent = { [unowned self] in viewerEvents.append($0) }
    }
    func pump() {
        var rounds = 0
        while (!toHost.isEmpty || !toViewer.isEmpty) && rounds < 1000 {
            rounds += 1
            let h = toHost; toHost = []
            for d in h { host.receive(tamperToHost(d)) }
            let v = toViewer; toViewer = []
            for d in v { viewer.receive(tamperToViewer(d)) }
        }
    }
    var hostMessages: [RemoteMessage] { hostEvents.compactMap { if case .message(let m) = $0 { return m }; return nil } }
    var viewerMessages: [RemoteMessage] { viewerEvents.compactMap { if case .message(let m) = $0 { return m }; return nil } }
    var hostClosed: Bool { hostEvents.contains { if case .closed = $0 { return true }; return false } }
    var viewerClosed: Bool { viewerEvents.contains { if case .closed = $0 { return true }; return false } }
}

func pairedWire() -> Wire {
    Wire(host: RemoteSession(role: .host(identity: hostID, pairingCode: nil, isTrusted: { $0 == viewerID.publicIdentity })),
         viewer: RemoteSession(role: .viewer(identity: viewerID, mode: .paired(expecting: hostID.publicIdentity))))
}

do {
    let w = pairedWire()
    w.viewer.start(); w.pump()
    check(w.host.state == .open && w.viewer.state == .open, "session: paired Macs open a session")
    check(w.hostEvents.contains { if case .established(let p, false) = $0 { return p == viewerID.publicIdentity }; return false },
          "session: the host is told who connected")
    w.viewer.send(.subscribe(window: 3)); w.host.send(.hello(name: "Host", version: 1)); w.pump()
    check(w.hostMessages == [.subscribe(window: 3)] && w.viewerMessages == [.hello(name: "Host", version: 1)], "session: messages both ways")
    let frame = RemoteVideoFrame(window: 3, codec: .hevc, keyframe: true, width: 100, height: 100, timestamp: 1, parameterSets: [Data([1])], data: randomData(200_000))
    w.host.send(.frame(frame)); w.pump()
    check(w.viewerMessages.last == .frame(frame), "session: a large frame arrives whole")
    w.viewer.close(reason: "done"); w.pump()
    check(w.viewer.state == .closed && w.host.state == .closed && w.hostMessages.last == .bye(reason: "done"), "session: closing says bye, both close")
    w.host.send(.ping(1)); w.pump()
    check(!w.viewerMessages.contains(.ping(1)), "session: nothing is sent after closing")

    // Messages before the handshake finishes are held, then sent.
    let early = pairedWire()
    early.viewer.send(.ping(5))
    early.viewer.start(); early.pump()
    check(early.hostMessages == [.ping(5)], "session: a message sent before the session opened goes once it is open")

    // A tampered byte after the handshake ends the session.
    let t = pairedWire()
    t.viewer.start(); t.pump()
    t.tamperToHost = { flipped($0, at: $0.count - 3) }
    t.viewer.send(.key(RemoteKeyEvent(window: 3, keyCode: 0, down: true, modifiers: 0))); t.pump()
    check(t.hostMessages.isEmpty && t.host.state == .closed, "session: a tampered record closes the session, nothing gets through")
    // A record replayed in the stream.
    let r = pairedWire()
    r.viewer.start(); r.pump()
    var captured = Data()
    r.tamperToHost = { captured = $0; return $0 }
    r.viewer.send(.key(RemoteKeyEvent(window: 3, keyCode: 0, down: true, modifiers: 0))); r.pump()
    r.host.receive(captured)
    check(r.hostMessages.count == 1 && r.host.state == .closed, "session: a replayed keystroke is refused and closes the session")

    // Pairing through sessions: the host's code works once.
    let code = PairingCode.generate()
    var hostTrusted: [RemotePublicIdentity] = []
    let pw = Wire(host: RemoteSession(role: .host(identity: hostID, pairingCode: code, isTrusted: { _ in false })),
                  viewer: RemoteSession(role: .viewer(identity: viewerID, mode: .pairing(code))))
    pw.hostEvents = []
    pw.viewer.start(); pw.pump()
    for e in pw.hostEvents { if case .established(let p, true) = e { hostTrusted.append(p) } }
    check(pw.host.state == .open && hostTrusted == [viewerID.publicIdentity], "session: pairing opens and tells the host to trust the viewer")
    check(pw.viewerEvents.contains { if case .established(let p, true) = $0 { return p == hostID.publicIdentity }; return false },
          "session: pairing tells the viewer to trust the host")
    let bad = Wire(host: RemoteSession(role: .host(identity: hostID, pairingCode: code, isTrusted: { _ in false })),
                   viewer: RemoteSession(role: .viewer(identity: viewerID, mode: .pairing(PairingCode.generate()))))
    bad.viewer.start(); bad.pump()
    check(bad.host.state == .closed && bad.viewer.state == .closed, "session: a wrong code closes both sides")
    check(bad.hostEvents.contains { if case .closed(let e?) = $0 { return e == .authenticationFailed }; return false },
          "session: the host learns the pairing failed (so it can burn the code)")
    // The host hands out its code only when a viewer asks to pair, so every attempt uses it up.
    var asked = 0
    let lazyCode = PairingCode.generate()
    let lazy = Wire(host: RemoteSession(role: .host(identity: hostID, pairing: { asked += 1; return lazyCode }, isTrusted: { $0 == viewerID.publicIdentity })),
                    viewer: RemoteSession(role: .viewer(identity: viewerID, mode: .paired(expecting: hostID.publicIdentity))))
    lazy.viewer.start(); lazy.pump()
    check(lazy.host.state == .open && asked == 0, "session: a paired viewer doesn't touch the host's code")
    let lazyPair = Wire(host: RemoteSession(role: .host(identity: hostID, pairing: { asked += 1; return lazyCode }, isTrusted: { _ in false })),
                        viewer: RemoteSession(role: .viewer(identity: viewerID, mode: .pairing(PairingCode.generate()))))
    lazyPair.viewer.start(); lazyPair.pump()
    check(lazyPair.host.state == .closed && asked == 1, "session: a viewer asking to pair takes the code once, even when it's wrong")
    // A peer that sends handshake bytes forever gets cut off.
    let flood = RemoteSession(role: .host(identity: hostID, pairingCode: nil, isTrusted: { _ in true }))
    var floodEvents: [RemoteSession.Event] = []
    flood.onEvent = { floodEvents.append($0) }
    flood.output = { _ in }
    flood.receive(RemoteFrame.encode(Data(count: 10)))
    check(flood.state == .closed, "session: a malformed first message closes the session")
    let big = RemoteSession(role: .host(identity: hostID, pairingCode: nil, isTrusted: { _ in true }))
    big.output = { _ in }
    var header = ByteWriter(); header.u32(UInt32(RemoteLimits.maxHandshakeFrame + 1))
    big.receive(header.data)
    check(big.state == .closed, "session: an oversized handshake frame is refused from its header")
}

// MARK: - Transport: real TCP on this Mac's loopback

/// Waits (up to `timeout`) until `done` holds, letting the queues run.
func waitUntil(_ timeout: TimeInterval = 10, _ done: () -> Bool) -> Bool {
    let end = Date().addingTimeInterval(timeout)
    while !done() && Date() < end { usleep(5_000) }
    return done()
}
final class Box<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T
    init(_ v: T) { value = v }
    func get() -> T { lock.lock(); defer { lock.unlock() }; return value }
    func mutate(_ f: (inout T) -> Void) { lock.lock(); f(&value); lock.unlock() }
}

/// Whether this process may listen on a socket at all (some sandboxes refuse even loopback).
func canListen() -> Bool {
    let params = NWParameters.tcp
    params.requiredInterfaceType = .loopback
    guard let l = try? NWListener(using: params) else { return false }
    let state = Box<Bool?>(nil)
    l.stateUpdateHandler = { s in
        switch s {
        case .ready: state.mutate { $0 = true }
        case .failed: state.mutate { $0 = false }
        default: break
        }
    }
    l.start(queue: DispatchQueue(label: "test.remote.probe"))
    _ = waitUntil(3) { state.get() != nil }
    l.cancel()
    return state.get() == true
}

if !canListen() {
    print("⚠ transport: SKIPPED — this process isn't allowed to listen on a socket (a sandbox?); run build/remote-test from a terminal")
} else { do {
    let q = DispatchQueue(label: "test.remote.net")
    let hostEvents = Box<[RemoteSession.Event]>([])
    let hostConnections = Box<[RemoteConnection]>([])
    let code = PairingCode.generate()
    let trustedViewers = Box<Set<RemotePublicIdentity>>([])
    let listener = RemoteListener(advertise: nil, loopbackOnly: true, queue: q, handshakeTimeout: 1.5,
                                  role: { .host(identity: hostID, pairing: { code }, isTrusted: { trustedViewers.get().contains($0) }) }) { conn in
        hostConnections.mutate { $0.append(conn) }
        conn.onEvent = { e in
            if case .established(let p, true) = e { trustedViewers.mutate { $0.insert(p) } }
            hostEvents.mutate { $0.append(e) }
            if case .message(.ping(let n)) = e { conn.send(.pong(n)) }
        }
    }
    listener.start()
    check(waitUntil { listener.port != nil }, "transport: the host listens")
    let port = listener.port ?? 0

    func connect(_ mode: HandshakeInitiator.Mode, identity: SoftwareIdentity = viewerID) -> (RemoteConnection, Box<[RemoteSession.Event]>) {
        let events = Box<[RemoteSession.Event]>([])
        let c = RemoteConnection.connect(to: .hostPort(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: port)!), queue: q,
                                         handshakeTimeout: 5, role: .viewer(identity: identity, mode: mode))
        c.onEvent = { e in events.mutate { $0.append(e) } }
        c.start()
        return (c, events)
    }
    func opened(_ e: Box<[RemoteSession.Event]>) -> Bool { e.get().contains { if case .established = $0 { return true }; return false } }
    func closed(_ e: Box<[RemoteSession.Event]>) -> Bool { e.get().contains { if case .closed = $0 { return true }; return false } }

    let (pairing, pairingEvents) = connect(.pairing(code))
    check(waitUntil { opened(pairingEvents) } && trustedViewers.get().contains(viewerID.publicIdentity),
          "transport: a viewer pairs over TCP")
    pairing.send(.ping(41))
    check(waitUntil { pairingEvents.get().contains { if case .message(.pong(41)) = $0 { return true }; return false } },
          "transport: messages go both ways over TCP")
    let bigFrame = RemoteVideoFrame(window: 1, codec: .hevc, keyframe: true, width: 4, height: 4, timestamp: 0, parameterSets: [Data([1])], data: randomData(2_000_000))
    hostConnections.get().first?.send(.frame(bigFrame))
    check(waitUntil { pairingEvents.get().contains { if case .message(.frame(let f)) = $0 { return f == bigFrame }; return false } },
          "transport: a 2 MB frame arrives whole over TCP")
    pairing.close(reason: "bye")
    check(waitUntil { closed(pairingEvents) && hostEvents.get().contains { if case .closed(nil) = $0 { return true }; return false } },
          "transport: closing ends both sides")

    let (again, againEvents) = connect(.paired(expecting: hostID.publicIdentity))
    check(waitUntil { opened(againEvents) }, "transport: the paired viewer reconnects without a code")
    again.close(reason: "bye")

    let (stranger, strangerEvents) = connect(.paired(expecting: hostID.publicIdentity), identity: strangerID)
    check(waitUntil { closed(strangerEvents) } && !opened(strangerEvents), "transport: an unpaired viewer is turned away")
    _ = stranger

    // A client that connects and says nothing is cut off when the handshake time runs out.
    let silentClosed = Box(false)
    let silent = NWConnection(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: port)!, using: .tcp)
    silent.stateUpdateHandler = { s in
        if case .ready = s {
            silent.receive(minimumIncompleteLength: 1, maximumLength: 1 << 16) { _, _, complete, error in
                if complete || error != nil { silentClosed.mutate { $0 = true } }
            }
        }
    }
    silent.start(queue: q)
    check(waitUntil(5) { silentClosed.get() }, "transport: a client that never finishes the handshake is cut off")
    silent.cancel()

    // An address that keeps failing is locked out (here: three strangers in a row).
    let limited = RemoteListener(advertise: nil, loopbackOnly: true, queue: q, handshakeTimeout: 2,
                                 limiter: AttemptLimiter(maxFailures: 3, window: 60, lockout: 600),
                                 role: { .host(identity: hostID, pairingCode: nil, isTrusted: { _ in false }) }) { _ in }
    limited.start()
    _ = waitUntil { limited.port != nil }
    var lockedOut = false
    for attempt in 0..<4 {
        let events = Box<[RemoteSession.Event]>([])
        let c = RemoteConnection.connect(to: .hostPort(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: limited.port ?? 0)!), queue: q,
                                         handshakeTimeout: 5, role: .viewer(identity: strangerID, mode: .paired(expecting: hostID.publicIdentity)))
        c.onEvent = { e in events.mutate { $0.append(e) } }
        c.start()
        _ = waitUntil { closed(events) }
        if attempt == 3 { lockedOut = limited.refusedConnections > 0 }
    }
    check(lockedOut, "transport: after three failed handshakes the address is refused outright")
    limited.stop()
    listener.stop()
} }

// MARK: - Trust store

do {
    let file = dir.appendingPathComponent("peers.json")
    let store = TrustStore(url: file)
    check(store.peers.isEmpty, "trust: empty to begin with")
    store.add(TrustedPeer(name: "Laptop", identity: viewerID.publicIdentity, canControl: true))
    store.add(TrustedPeer(name: "Laptop renamed", identity: viewerID.publicIdentity, canControl: false))
    check(store.peers.count == 1 && store.peers.first?.name == "Laptop renamed", "trust: pairing again replaces, doesn't duplicate")
    check(store.peer(for: viewerID.publicIdentity)?.canControl == false && store.peer(for: strangerID.publicIdentity) == nil,
          "trust: looked up by identity")
    let reread = TrustStore(url: file)
    check(reread.peers == store.peers, "trust: saved and read back")
    let mode = (try? FileManager.default.attributesOfItem(atPath: file.path))?[.posixPermissions] as? NSNumber
    check(mode?.intValue == 0o600, "trust: the file is readable by its owner only")
    reread.remove(viewerID.publicIdentity)
    check(TrustStore(url: file).peers.isEmpty, "trust: a removed Mac stays removed")
    try! Data("{ not json".utf8).write(to: file)
    check(TrustStore(url: file).peers.isEmpty, "trust: a broken file trusts no one")
}

// MARK: - What the host shares

func hw(_ id: UInt32, _ bundle: String, _ frame: CGRect, pid: pid_t = 100, layer: Int = 0) -> HostWindow {
    HostWindow(id: id, pid: pid, bundleID: bundle, app: bundle.components(separatedBy: ".").last ?? bundle, title: "w\(id)", frame: frame, layer: layer)
}
do {
    var policy = RemoteSharePolicy()
    policy.sharedApps = ["com.apple.Notes"]
    policy.sharedWindows = [9]
    let notes = hw(1, "com.apple.Notes", CGRect(x: 0, y: 0, width: 400, height: 300))
    let safari = hw(9, "com.apple.Safari", CGRect(x: 500, y: 0, width: 400, height: 300), pid: 200)
    let mail = hw(3, "com.apple.mail", CGRect(x: 0, y: 400, width: 400, height: 300), pid: 300)
    let menuBar = hw(4, "com.apple.Notes", CGRect(x: 0, y: 0, width: 2000, height: 24), layer: 24)
    let all = [notes, safari, mail, menuBar]
    check(policy.shared(all).map(\.id) == [1, 9], "share: a shared app's windows and a window shared by itself; nothing else")
    check(!policy.isShared(menuBar), "share: only ordinary windows (no menus, panels over everything, overlays)")
    for never in ["com.local.clickkit", "com.apple.systempreferences", "com.apple.SecurityAgent", "com.apple.loginwindow",
                  "com.apple.LocalAuthentication.UIAgent", "com.apple.keychainaccess", "com.apple.Passwords"] {
        var p = RemoteSharePolicy()
        p.sharedApps = [never]
        p.sharedWindows = [77]
        check(!p.isShared(hw(77, never, CGRect(x: 0, y: 0, width: 10, height: 10))) && !p.mayLaunch(never),
              "share: \(never) is never shared, even when asked")
    }
    check(policy.mayLaunch("com.apple.Notes") && !policy.mayLaunch("com.apple.Terminal"), "share: only shared apps may be opened remotely")
    var open = policy
    open.anyApp = true
    check(open.mayLaunch("com.apple.Terminal") && !open.mayLaunch("com.apple.systempreferences") && !open.mayLaunch("com.local.clickkit"),
          "share: with any app allowed, any app may be opened, except the never-shared ones")
    check(!open.isShared(hw(50, "com.apple.Terminal", CGRect(x: 0, y: 0, width: 100, height: 100))),
          "share: allowing any app to be opened doesn't share every app's windows")
    check(policy.windowInfo(all).map(\.id) == [1, 9] && policy.windowInfo(all).first?.width == 400, "share: what the viewer is told")
    let encoded = try! JSONEncoder().encode(policy)
    let decoded = try! JSONDecoder().decode(RemoteSharePolicy.self, from: encoded)
    check(decoded.sharedApps == policy.sharedApps && decoded.sharedWindows.isEmpty,
          "share: shared apps are saved; single windows aren't (their IDs don't survive a restart)")
}

// MARK: - Input gate: clicks and keys reach only the shared window

do {
    let target = hw(1, "com.apple.Notes", CGRect(x: 100, y: 100, width: 400, height: 200))
    let cover = hw(2, "com.apple.mail", CGRect(x: 300, y: 100, width: 400, height: 200), pid: 300)
    func ptr(_ kind: RemotePointerEvent.Kind, _ x: Double, _ y: Double, button: RemotePointerEvent.Button = .left,
             dx: Double = 0, dy: Double = 0, mods: UInt64 = 0) -> RemotePointerEvent {
        RemotePointerEvent(window: 1, kind: kind, button: button, x: x, y: y, clicks: 1, dx: dx, dy: dy, modifiers: mods)
    }
    var gate = RemoteInputGate()
    check(gate.pointer(ptr(.move, 0.5, 0.5), target: target, stack: [target], canControl: true) == .post(CGPoint(x: 300, y: 200)),
          "input: a point in the window maps to the screen")
    check(gate.pointer(ptr(.move, 0, 0), target: target, stack: [target], canControl: true) == .post(CGPoint(x: 100, y: 100))
          && gate.pointer(ptr(.move, 1, 1), target: target, stack: [target], canControl: true) == .post(CGPoint(x: 499, y: 299)),
          "input: the window's edges stay inside it")
    check(gate.pointer(ptr(.down, 0.5, 0.5), target: target, stack: [target], canControl: false) == .drop(.viewOnly),
          "input: a view-only Mac can't click")
    var g2 = RemoteInputGate()
    check(g2.pointer(ptr(.down, 1.01, 0.5), target: target, stack: [target], canControl: true) == .drop(.outside)
          && g2.pointer(ptr(.down, -0.01, 0.5), target: target, stack: [target], canControl: true) == .drop(.outside),
          "input: a click outside the window is dropped")
    check(g2.pointer(ptr(.down, 0.5, 0.5), target: nil, stack: [target], canControl: true) == .drop(.notShared),
          "input: a click for a window that isn't shared is dropped")
    // Another window over the shared one: clicking there would land in it.
    var g3 = RemoteInputGate()
    check(g3.pointer(ptr(.down, 0.75, 0.5), target: target, stack: [cover, target], canControl: true) == .raise,
          "input: a click where another window covers the shared one raises the shared window first")
    check(g3.pointer(ptr(.down, 0.75, 0.5), target: target, stack: [cover, target], canControl: true, raised: true) == .drop(.covered),
          "input: still covered after raising: dropped, never sent to the other window")
    check(g3.pointer(ptr(.down, 0.25, 0.5), target: target, stack: [cover, target], canControl: true) == .post(CGPoint(x: 200, y: 200)),
          "input: a click on the uncovered part goes through")
    check(g3.pointer(ptr(.down, 0.5, 0.5), target: target, stack: [cover], canControl: true) == .raise,
          "input: the shared window off screen (minimized, another workspace) is brought back first")
    // Buttons never stick down on the host.
    var g4 = RemoteInputGate()
    _ = g4.pointer(ptr(.down, 0.5, 0.5), target: target, stack: [target], canControl: true)
    check(g4.pointer(ptr(.drag, 2, 0.5), target: target, stack: [target], canControl: true) == .post(CGPoint(x: 499, y: 200)),
          "input: a drag that leaves the window keeps to its edge")
    check(g4.pointer(ptr(.up, 2, 0.5), target: target, stack: [target], canControl: true) == .post(CGPoint(x: 499, y: 200)),
          "input: the button is let go even outside the window, so it doesn't stay down")
    // Dragging onto another window would drop what's dragged into it: drags keep to the shared window.
    var drag = RemoteInputGate()
    check(drag.pointer(ptr(.down, 0.25, 0.5), target: target, stack: [cover, target], canControl: true) == .post(CGPoint(x: 200, y: 200))
          && drag.pointer(ptr(.drag, 0.75, 0.5), target: target, stack: [cover, target], canControl: true) == .drop(.covered),
          "input: a drag over a window covering the shared one doesn't go there")
    check(drag.pointer(ptr(.up, 0.75, 0.5), target: target, stack: [cover, target], canControl: true) == .post(CGPoint(x: 200, y: 200)),
          "input: and is let go where it last was in the shared window, not on the other one")
    check(g4.pointer(ptr(.up, 0.5, 0.5), target: target, stack: [target], canControl: true) == .drop(.notPressed),
          "input: a release without a press is dropped")
    check(g4.pointer(ptr(.drag, 0.5, 0.5), target: target, stack: [target], canControl: true) == .drop(.notPressed),
          "input: a drag without a press is dropped")
    var g5 = RemoteInputGate()
    _ = g5.pointer(ptr(.down, 0.5, 0.5, button: .right), target: target, stack: [target], canControl: true)
    _ = g5.key(RemoteKeyEvent(window: 1, keyCode: 0x37, down: true, modifiers: 0), target: target, canControl: true, focused: true)
    let held = g5.releaseAll()
    check(held.buttons == [.right] && held.keys == [0x37], "input: when the session ends, every held button and key is let go")
    check(g5.releaseAll().buttons.isEmpty && g5.releaseAll().keys.isEmpty, "input: and then nothing is held")
    // Scrolls: inside the window, deltas bounded.
    var g6 = RemoteInputGate()
    check(g6.pointer(ptr(.scroll, 0.5, 0.5, dx: 0, dy: 1e9), target: target, stack: [target], canControl: true) == .post(CGPoint(x: 300, y: 200))
          && RemoteInputGate.scrollDelta(1e9) == 1000 && RemoteInputGate.scrollDelta(-1e9) == -1000,
          "input: scroll deltas are bounded")
    check(RemoteInputGate.modifiers(0xFFFF_FFFF_FFFF_FFFF) == 0x1E_0000, "input: only shift, control, option and command pass")

    // Keys: only to the shared window's app, only while that window has focus.
    var k = RemoteInputGate()
    check(k.key(RemoteKeyEvent(window: 1, keyCode: 0, down: true, modifiers: 0), target: target, canControl: true, focused: true) == .post(pid: 100),
          "input: a key goes to the shared window's app")
    check(k.key(RemoteKeyEvent(window: 1, keyCode: 1, down: true, modifiers: 0), target: target, canControl: true, focused: false) == .focus,
          "input: a key while another window has focus focuses the shared one first")
    check(k.key(RemoteKeyEvent(window: 1, keyCode: 1, down: true, modifiers: 0), target: target, canControl: true, focused: false, raised: true) == .drop(.covered),
          "input: still not focused after trying: dropped")
    check(k.key(RemoteKeyEvent(window: 1, keyCode: 2, down: true, modifiers: 0), target: target, canControl: false, focused: true) == .drop(.viewOnly),
          "input: a view-only Mac can't type")
    check(k.key(RemoteKeyEvent(window: 1, keyCode: 0x80, down: true, modifiers: 0), target: target, canControl: true, focused: true) == .drop(.badKey),
          "input: a key code no keyboard has is dropped")
    check(k.key(RemoteKeyEvent(window: 1, keyCode: 5, down: false, modifiers: 0), target: target, canControl: true, focused: true) == .drop(.notPressed),
          "input: a key let go that was never pressed is dropped")
    check(k.key(RemoteKeyEvent(window: 1, keyCode: 0, down: false, modifiers: 0), target: target, canControl: true, focused: false) == .post(pid: 100),
          "input: a held key is always let go")
    check(k.key(RemoteKeyEvent(window: 1, keyCode: 0, down: true, modifiers: 0), target: nil, canControl: true, focused: true) == .drop(.notShared),
          "input: a key for a window that isn't shared is dropped")

    // A flood of events is cut down, then recovers.
    var limiter = RateLimiter(rate: 100, burst: 10, now: 0)
    let first = (0..<50).filter { _ in limiter.allow(now: 0) }.count
    let later = (0..<50).filter { _ in limiter.allow(now: 0.1) }.count
    check(first == 10 && later == 10, "input: a flood is limited to the burst, refilled at the rate (\(first), \(later))")
}

// MARK: - Video: encode on the host, decode on the viewer

func solid(_ w: Int, _ h: Int, r: UInt8, g: UInt8, b: UInt8) -> CVPixelBuffer {
    var pb: CVPixelBuffer?
    CVPixelBufferCreate(nil, w, h, kCVPixelFormatType_32BGRA, [kCVPixelBufferIOSurfacePropertiesKey: [:]] as CFDictionary, &pb)
    let buf = pb!
    CVPixelBufferLockBaseAddress(buf, [])
    let base = CVPixelBufferGetBaseAddress(buf)!.assumingMemoryBound(to: UInt8.self)
    let row = CVPixelBufferGetBytesPerRow(buf)
    for y in 0..<h { for x in 0..<w { let p = base + y * row + x * 4; p[0] = b; p[1] = g; p[2] = r; p[3] = 255 } }
    CVPixelBufferUnlockBaseAddress(buf, [])
    return buf
}
/// The colour in the middle of a decoded frame, as BGRA.
func centre(_ pb: CVPixelBuffer) -> (r: Int, g: Int, b: Int)? {
    var out: CVPixelBuffer?
    let w = CVPixelBufferGetWidth(pb), h = CVPixelBufferGetHeight(pb)
    CVPixelBufferCreate(nil, w, h, kCVPixelFormatType_32BGRA, nil, &out)
    var session: VTPixelTransferSession?
    VTPixelTransferSessionCreate(allocator: nil, pixelTransferSessionOut: &session)
    guard let out, let session, VTPixelTransferSessionTransferImage(session, from: pb, to: out) == noErr else { return nil }
    CVPixelBufferLockBaseAddress(out, .readOnly)
    defer { CVPixelBufferUnlockBaseAddress(out, .readOnly) }
    let p = CVPixelBufferGetBaseAddress(out)!.assumingMemoryBound(to: UInt8.self) + (h / 2) * CVPixelBufferGetBytesPerRow(out) + (w / 2) * 4
    return (Int(p[2]), Int(p[1]), Int(p[0]))
}

for codec in [RemoteCodec.hevc, .h264] {
    var frames: [RemoteVideoFrame] = []
    let lock = NSLock()
    let enc = try? RemoteVideoEncoder(window: 7, codec: codec, width: 320, height: 240, fps: 30, bitrate: 2_000_000) { f in
        lock.lock(); frames.append(f); lock.unlock()
    }
    check(enc != nil, "video \(codec): an encoder starts")
    guard let enc else { continue }
    let red = solid(320, 240, r: 230, g: 20, b: 20), blue = solid(320, 240, r: 20, g: 20, b: 230)
    for i in 0..<12 { enc.encode(i < 6 ? red : blue, time: CMTime(value: CMTimeValue(i), timescale: 30)) }
    enc.encode(blue, time: CMTime(value: 12, timescale: 30), forceKeyframe: true)
    enc.flush()
    check(frames.count == 13, "video \(codec): every frame comes out (\(frames.count))")
    check(frames.first?.keyframe == true && frames.first?.parameterSets.isEmpty == false, "video \(codec): the first frame is a key frame with its parameter sets")
    check(frames.dropFirst().prefix(11).allSatisfy { !$0.keyframe }, "video \(codec): the rest aren't key frames until asked")
    check(frames.last?.keyframe == true, "video \(codec): a key frame on request (a viewer joining, or a lost frame)")
    check(frames.allSatisfy { $0.window == 7 && $0.codec == codec && $0.width == 320 && $0.height == 240 }, "video \(codec): frames say what window and size they are")
    check(frames.map(\.timestamp) == frames.map(\.timestamp).sorted(), "video \(codec): timestamps in order")
    check(frames.allSatisfy { (try? RemoteMessage.decode(RemoteMessage.frame($0).encoded)) == .frame($0) }, "video \(codec): frames go through the wire format")

    var decoded: [CVPixelBuffer] = []
    let dec = RemoteVideoDecoder { decoded.append($0) }
    check(throwsError { try dec.decode(frames[1]) }, "video \(codec): a frame before any key frame is refused (asks for one)")
    var allOK = true
    for f in frames { do { try dec.decode(f) } catch { allOK = false } }
    dec.flush()
    check(allOK && decoded.count == 13, "video \(codec): every frame decodes (\(decoded.count))")
    if let first = decoded.first.flatMap(centre), let later = decoded.dropFirst(8).first.flatMap(centre) {
        check(first.r > 150 && first.b < 100 && later.b > 150 && later.r < 100, "video \(codec): the picture survives (red, then blue): \(first) \(later)")
    } else {
        check(false, "video \(codec): decoded pictures can be read")
    }
    check(decoded.first.map { CVPixelBufferGetWidth($0) == 320 && CVPixelBufferGetHeight($0) == 240 } == true, "video \(codec): decoded at the window's size")

    // A bitstream that doesn't add up is refused before it reaches the decoder.
    var cut = frames[2]; cut.data = cut.data.dropLast(3)
    var lying = frames[2]; lying.data.replaceSubrange(0..<4, with: Data([0x7F, 0xFF, 0xFF, 0xFF]))
    var empty = frames[2]; empty.data = Data()
    var zeroNAL = frames[2]; zeroNAL.data = Data([0, 0, 0, 0])
    check(throwsError { try dec.decode(cut) } && throwsError { try dec.decode(lying) } && throwsError { try dec.decode(empty) } && throwsError { try dec.decode(zeroNAL) },
          "video \(codec): frames whose NAL lengths don't add up are refused")
    var noSets = frames[0]; noSets.parameterSets = []
    var junkSets = frames[0]; junkSets.parameterSets = [Data([1, 2, 3]), Data([4])]
    let fresh = RemoteVideoDecoder { _ in }
    check(throwsError { try fresh.decode(noSets) } && throwsError { try fresh.decode(junkSets) }, "video \(codec): a key frame without good parameter sets is refused")
    var huge = frames[0]; huge.width = 9000
    check(throwsError { try fresh.decode(huge) }, "video \(codec): a frame larger than any screen is refused")
    enc.invalidate()
}
do {
    check(RemoteVideoEncoder.fitted(width: 5120, height: 2880, maxPixels: 2560 * 1600) == (2698, 1516)
          && RemoteVideoEncoder.fitted(width: 801, height: 601, maxPixels: 10_000_000) == (800, 600),
          "video: sizes fit the pixel budget, keep their shape, and are even")
    check(RemoteVideoEncoder.fitted(width: 1, height: 1, maxPixels: 100) == (2, 2), "video: never smaller than 2×2")
}

// MARK: - The host's side of a session, against a fake Mac

final class FakeHost: RemoteHostEnvironment {
    var all: [HostWindow] = []
    /// Front to back; defaults to `all`.
    var order: [HostWindow]?
    var focused: UInt32?
    var raiseWorks = true
    /// Where a raised window ends up (one parked on another workspace comes back on screen).
    var movesTo: CGRect?
    var log: [String] = []
    func windows() -> [HostWindow] { all }
    func stack() -> [HostWindow] { order ?? all }
    func focusedWindow() -> UInt32? { focused }
    func raise(_ w: HostWindow) -> Bool {
        log.append("raise \(w.id)")
        guard raiseWorks else { return false }
        var w = w
        if let movesTo, let i = all.firstIndex(where: { $0.id == w.id }) { all[i].frame = movesTo; w.frame = movesTo }
        order = [w] + (order ?? all).filter { $0.id != w.id }
        focused = w.id
        return true
    }
    func postPointer(_ e: RemotePointerEvent, at p: CGPoint, modifiers: UInt64) { log.append("pointer \(e.kind) \(Int(p.x)),\(Int(p.y)) m\(modifiers)") }
    func postKey(_ e: RemoteKeyEvent, pid: pid_t, modifiers: UInt64) { log.append("key \(e.keyCode) \(e.down ? "down" : "up") pid\(pid) m\(modifiers)") }
    func releaseButtons(_ b: Set<RemotePointerEvent.Button>) { if !b.isEmpty { log.append("release buttons \(b.count)") } }
    func launch(_ bundleID: String) { log.append("launch \(bundleID)") }
    var installed: [String] = []
    func installedApps() -> [String] { installed }
    func apps(_ bundleIDs: Set<String>) -> [RemoteAppInfo] { bundleIDs.sorted().map { RemoteAppInfo(bundleID: $0, name: $0, running: false) } }
    func startCapture(_ w: HostWindow) { log.append("capture \(w.id)") }
    func stopCapture(_ id: UInt32) { log.append("stop \(id)") }
    func requestKeyframe(_ id: UInt32) { log.append("keyframe \(id)") }
}

do {
    let fake = FakeHost()
    let notes = hw(1, "com.apple.Notes", CGRect(x: 0, y: 0, width: 400, height: 300), pid: 11)
    let mail = hw(2, "com.apple.mail", CGRect(x: 0, y: 0, width: 400, height: 300), pid: 22)
    fake.all = [notes, mail]
    var policy = RemoteSharePolicy()
    policy.sharedApps = ["com.apple.Notes"]
    var control = true
    var sent: [RemoteMessage] = []
    let peer = RemoteHostPeer(env: fake, policy: { policy }, canControl: { control }) { sent.append($0) }
    func ptr(_ id: UInt32, _ kind: RemotePointerEvent.Kind, _ x: Double = 0.5, _ y: Double = 0.5) -> RemoteMessage {
        .pointer(RemotePointerEvent(window: id, kind: kind, button: .left, x: x, y: y, clicks: 1, dx: 0, dy: 0, modifiers: 0xFFFF_FFFF))
    }
    func key(_ id: UInt32, _ code: UInt16, _ down: Bool) -> RemoteMessage { .key(RemoteKeyEvent(window: id, keyCode: code, down: down, modifiers: 0x10_0000)) }

    peer.handle(.subscribe(window: 1)); peer.handle(ptr(1, .down))
    check(fake.log.isEmpty && sent.isEmpty, "host: nothing happens before the host accepts the viewer")
    peer.accept(hostName: "Studio")
    check(sent.first == .hello(name: "Studio", version: 1) && sent.contains(.windows(policy.windowInfo(fake.all)))
          && sent.contains(.apps([RemoteAppInfo(bundleID: "com.apple.Notes", name: "com.apple.Notes", running: false)])),
          "host: once accepted, the viewer is told the host, its shared windows and apps")
    check(sent.contains(.windows([RemoteWindowInfo(id: 1, app: "Notes", bundleID: "com.apple.Notes", title: "w1", width: 400, height: 300)])),
          "host: only shared windows are listed")
    sent = []
    peer.refresh()
    check(sent.isEmpty, "host: the window list is sent again only when it changes")

    peer.handle(.subscribe(window: 2))
    check(!fake.log.contains("capture 2") && sent.contains { if case .denied = $0 { return true }; return false },
          "host: a window that isn't shared isn't captured")
    peer.handle(.subscribe(window: 999))
    check(!fake.log.contains("capture 999"), "host: nor one that doesn't exist")
    peer.handle(.subscribe(window: 1))
    check(fake.log.contains("capture 1") && peer.subscribed == [1], "host: a shared window is captured when the viewer asks")
    peer.handle(.requestKeyframe(window: 1))
    check(fake.log.contains("keyframe 1"), "host: a key frame when asked")

    // Shared, but the viewer isn't watching it: it can't be clicked blind.
    let notes2 = hw(5, "com.apple.Notes", CGRect(x: 600, y: 0, width: 400, height: 300), pid: 11)
    fake.all = [notes, mail, notes2]
    fake.log = []
    peer.handle(ptr(5, .down)); peer.handle(key(5, 0, true))
    check(fake.log.isEmpty, "host: input for a shared window the viewer isn't watching goes nowhere")
    fake.all = [notes, mail]
    peer.refresh()
    fake.log = []
    peer.handle(ptr(1, .down)); peer.handle(ptr(1, .up))
    check(fake.log == ["pointer down 200,150 m\(RemoteInputGate.modifierMask)", "pointer up 200,150 m\(RemoteInputGate.modifierMask)"],
          "host: a click on a watched window is posted where it belongs, with only modifier flags \(fake.log)")
    fake.log = []
    peer.handle(ptr(2, .down))
    check(fake.log.isEmpty, "host: a click for an unshared window goes nowhere")
    // Another app's window in front: raise the shared one first.
    fake.order = [mail, notes]
    fake.log = []
    peer.handle(ptr(1, .down)); peer.handle(ptr(1, .up))
    check(fake.log.first == "raise 1" && fake.log.dropFirst().first?.hasPrefix("pointer down") == true, "host: a covered window is raised, then clicked \(fake.log)")
    fake.order = [mail, notes]
    fake.raiseWorks = false
    fake.log = []
    peer.handle(ptr(1, .down))
    check(fake.log == ["raise 1"], "host: if it can't be raised, the click is dropped, not sent to the window in front")
    fake.raiseWorks = true
    // A window parked off screen (another workspace) comes back somewhere else: the click follows it.
    fake.order = [mail]
    fake.movesTo = CGRect(x: 1000, y: 500, width: 400, height: 300)
    fake.log = []
    peer.handle(ptr(1, .down)); peer.handle(ptr(1, .up))
    check(fake.log.first == "raise 1" && fake.log.dropFirst().first?.hasPrefix("pointer down 1200,650") == true,
          "host: a window that moved when raised is clicked where it is now \(fake.log)")
    fake.movesTo = nil
    fake.all = [notes, mail]
    fake.order = nil

    // Keys.
    fake.focused = 2
    fake.log = []
    peer.handle(key(1, 0, true)); peer.handle(key(1, 0, false))
    check(fake.log == ["raise 1", "key 0 down pid11 m\(0x10_0000)", "key 0 up pid11 m\(0x10_0000)"], "host: keys focus the shared window, then go to its app only \(fake.log)")
    fake.log = []
    peer.handle(key(2, 0, true))
    check(fake.log.isEmpty, "host: keys for an unshared window go nowhere")

    // View only, changed while connected.
    control = false
    fake.log = []
    peer.handle(ptr(1, .down)); peer.handle(key(1, 3, true))
    check(fake.log.isEmpty, "host: made view-only mid-session: input stops at once")
    control = true

    // Opening apps.
    fake.log = []; sent = []
    peer.handle(.launch(bundleID: "com.apple.Notes")); peer.handle(.launch(bundleID: "com.apple.Terminal"))
    check(fake.log == ["launch com.apple.Notes"] && sent.contains { if case .denied = $0 { return true }; return false },
          "host: a shared app opens; any other app is refused")
    control = false
    fake.log = []
    peer.handle(.launch(bundleID: "com.apple.Notes"))
    check(fake.log.isEmpty, "host: a view-only Mac can't open apps")
    control = true

    // A window stops being shared (the host unshared the app): its video stops, the viewer is told.
    fake.log = []; sent = []
    peer.handle(ptr(1, .down))
    policy.sharedApps = []
    peer.refresh()
    check(fake.log.contains("stop 1") && sent.contains(.windowClosed(window: 1)) && sent.contains(.windows([])) && peer.subscribed.isEmpty,
          "host: unsharing stops the window's video and tells the viewer")
    check(fake.log.contains("release buttons 1"), "host: and lets go of a button held in it")
    fake.log = []
    peer.handle(ptr(1, .up)); peer.handle(ptr(1, .down))
    check(fake.log.isEmpty, "host: no input reaches it afterwards")

    // Ending the session lets go of everything and stops capturing.
    policy.sharedApps = ["com.apple.Notes"]
    peer.refresh()
    peer.handle(.subscribe(window: 1))
    peer.handle(key(1, 0x38, true))
    fake.log = []
    peer.end()
    check(fake.log.contains("stop 1") && fake.log.contains("key 56 up pid11 m0"), "host: ending the session stops video and lets go of held keys \(fake.log)")
    fake.log = []
    peer.handle(ptr(1, .down)); peer.handle(.subscribe(window: 1))
    check(fake.log.isEmpty, "host: nothing happens after the session ended")

    // Any app: opened from the viewer, its windows are shared with that viewer (only).
    do {
        let host = FakeHost()
        let term = hw(60, "com.apple.Terminal", CGRect(x: 0, y: 0, width: 400, height: 300), pid: 66)
        host.all = [term]
        host.installed = ["com.apple.Terminal", "com.apple.Notes", "com.apple.systempreferences"]
        var anyPolicy = RemoteSharePolicy()
        anyPolicy.anyApp = true
        var got: [RemoteMessage] = []
        let p = RemoteHostPeer(env: host, policy: { anyPolicy }, canControl: { true }) { got.append($0) }
        p.accept(hostName: "x")
        let names: [String] = got.compactMap { m -> [String]? in if case .apps(let a) = m { return a.map(\.bundleID) }; return nil }.last ?? []
        check(names == ["com.apple.Notes", "com.apple.Terminal"], "host: with any app allowed, the viewer is offered every installed app but the never-shared \(names)")
        check(got.contains(.windows([])), "host: an app's windows aren't shared before the viewer opens it")
        got = []
        p.handle(.launch(bundleID: "com.apple.Terminal"))
        p.refresh()
        check(host.log.contains("launch com.apple.Terminal") && got.contains { if case .windows(let w) = $0 { return w.map(\.id) == [60] }; return false },
              "host: an app the viewer opened has its windows shared with it")
        let other = RemoteHostPeer(env: host, policy: { anyPolicy }, canControl: { true }) { _ in }
        other.accept(hostName: "x")
        other.handle(.subscribe(window: 60))
        check(!host.log.contains("capture 60"), "host: but not with another viewer")
        host.log = []; got = []
        p.handle(.launch(bundleID: "com.apple.systempreferences"))
        check(host.log.isEmpty && got.contains { if case .denied = $0 { return true }; return false }, "host: a never-shared app can't be opened even with any app allowed")
        anyPolicy.anyApp = false
        p.refresh()
        let after: [UInt32]? = got.compactMap { m -> [UInt32]? in if case .windows(let w) = m { return w.map(\.id) }; return nil }.last
        check(after == [], "host: turning any app off stops sharing the apps the viewer opened")
    }

    // Floods are cut down.
    let flooded = FakeHost()
    flooded.all = [notes]
    let fp = RemoteHostPeer(env: flooded, policy: { policy }, canControl: { true }) { _ in }
    fp.accept(hostName: "x")
    fp.handle(.subscribe(window: 1))
    for _ in 0..<5000 { fp.handle(ptr(1, .move)) }
    let moves = flooded.log.filter { $0.hasPrefix("pointer move") }.count
    check(moves > 0 && moves < 1000, "host: 5000 pointer moves at once are cut down (\(moves) posted)")
    var many = RemoteHostPeer(env: flooded, policy: { policy }, canControl: { true }) { _ in }
    many.accept(hostName: "x")
    var lots = RemoteSharePolicy(); lots.sharedApps = ["a"]
    flooded.all = (1...20).map { hw(UInt32($0), "a", CGRect(x: 0, y: 0, width: 10, height: 10)) }
    many = RemoteHostPeer(env: flooded, policy: { lots }, canControl: { true }) { _ in }
    many.accept(hostName: "x")
    for i in 1...20 { many.handle(.subscribe(window: UInt32(i))) }
    check(many.subscribed.count == RemoteHostPeer.maxSubscriptions, "host: a viewer watches at most \(RemoteHostPeer.maxSubscriptions) windows at once")
}

// MARK: - The viewer's side

do {
    // The picture keeps the window's shape inside the viewer's window (bars on the sides or top).
    let fit = RemoteViewport.fitted(content: CGSize(width: 400, height: 200), in: CGSize(width: 400, height: 400))
    check(fit == CGRect(x: 0, y: 100, width: 400, height: 200), "viewer: the picture is fitted, keeping its shape")
    let mid = RemoteViewport.normalized(CGPoint(x: 200, y: 200), content: CGSize(width: 400, height: 200), in: CGSize(width: 400, height: 400))
    check(mid.x == 0.5 && mid.y == 0.5, "viewer: the middle of the view is the middle of the window")
    // AppKit's y goes up; the host's goes down from the window's top.
    let topLeft = RemoteViewport.normalized(CGPoint(x: 0, y: 300), content: CGSize(width: 400, height: 200), in: CGSize(width: 400, height: 400))
    check(topLeft.x == 0 && topLeft.y == 0, "viewer: the picture's top-left corner is the window's")
    let bar = RemoteViewport.normalized(CGPoint(x: 200, y: 350), content: CGSize(width: 400, height: 200), in: CGSize(width: 400, height: 400))
    check(bar.y < 0 && RemoteViewport.inside(bar) == false, "viewer: a click on the bars is outside the window")
    let zero = RemoteViewport.normalized(CGPoint(x: 1, y: 1), content: .zero, in: CGSize(width: 10, height: 10))
    check(zero.x.isFinite && zero.y.isFinite, "viewer: no picture yet: still finite numbers")
    check(RemoteViewport.modifiers(fromAppKit: 0x1F_0000 | 0xFF) == RemoteInputGate.modifierMask, "viewer: AppKit's modifier flags map to the host's")

    // Asking for key frames: at once the first time, then not more than once a second.
    var asks = KeyframeRequests(interval: 1)
    check(asks.shouldAsk(window: 1, now: 0) && !asks.shouldAsk(window: 1, now: 0.5) && asks.shouldAsk(window: 2, now: 0.5) && asks.shouldAsk(window: 1, now: 1.1),
          "viewer: key frames are asked for at most once a second per window")

    // The viewer's pointer: nothing is sent before there's a picture to point at.
    var vp = ViewerPointer()
    check(!vp.shouldSend(.move, .left, (0.5, 0.5), hasPicture: false) && !vp.shouldSend(.down, .left, (0.5, 0.5), hasPicture: false),
          "viewer: no picture yet, no pointer events")
    check(!vp.shouldSend(.down, .left, (1.5, 0.5), hasPicture: true) && !vp.shouldSend(.up, .left, (0.5, 0.5), hasPicture: true),
          "viewer: a press off the picture, or a release without a press, isn't sent")
    check(vp.shouldSend(.down, .left, (0.5, 0.5), hasPicture: true) && vp.shouldSend(.drag, .left, (1.5, 0.5), hasPicture: true)
          && vp.shouldSend(.up, .left, (1.5, 0.5), hasPicture: true) && !vp.shouldSend(.drag, .left, (0.5, 0.5), hasPicture: true),
          "viewer: a press, a drag that leaves the picture, its release; no drag after")

    // ClickKit's own windows not yet on screen have window number -1: that mustn't crash the host.
    let own = MacHostEnvironment.ownWindows([(-1, true), (0, false), (100_000_000, true), (Int.max, true), (42, false)])
    check(own == [0: false, 100_000_000: true, 42: false], "host: window numbers that aren't window IDs are skipped, not trapped on")

    // Opening an app: its window opens here by itself once the host shares it.
    do {
        let m = RemoteViewerModel()
        var opened: [UInt32] = []
        m.onAutoOpen = { opened.append($0.id) }
        let old = RemoteWindowInfo(id: 1, app: "Terminal", bundleID: "com.apple.Terminal", title: "old", width: 10, height: 10)
        let other = RemoteWindowInfo(id: 2, app: "Notes", bundleID: "com.apple.Notes", title: "", width: 10, height: 10)
        let new1 = RemoteWindowInfo(id: 3, app: "Terminal", bundleID: "com.apple.Terminal", title: "new", width: 10, height: 10)
        let new2 = RemoteWindowInfo(id: 4, app: "Terminal", bundleID: "com.apple.Terminal", title: "newer", width: 10, height: 10)
        m.handle(.windows([old]))
        m.expectWindow(of: "com.apple.Terminal", now: 0)
        m.handle(.windows([old, other]), now: 1)
        check(opened.isEmpty, "viewer: another app's window doesn't open by itself")
        m.handle(.windows([old, other, new1, new2]), now: 2)
        check(opened == [3], "viewer: the opened app's first new window opens, once")
        m.handle(.windows([old, other, new1, new2, RemoteWindowInfo(id: 5, app: "Terminal", bundleID: "com.apple.Terminal", title: "", width: 10, height: 10)]), now: 3)
        check(opened == [3], "viewer: and only that one")
        m.expectWindow(of: "com.apple.Notes", now: 10)
        m.handle(.windows([other, RemoteWindowInfo(id: 9, app: "Notes", bundleID: "com.apple.Notes", title: "", width: 10, height: 10)]), now: 50)
        check(opened == [3], "viewer: not when it comes long after")
    }

    let model = RemoteViewerModel()
    var frames: [UInt32] = [], closed: [UInt32] = [], changes = 0
    model.onFrame = { frames.append($0.window) }
    model.onWindowClosed = { closed.append($0) }
    model.onChange = { changes += 1 }
    let w1 = RemoteWindowInfo(id: 1, app: "Notes", bundleID: "com.apple.Notes", title: "A", width: 100, height: 100)
    model.handle(.hello(name: "Studio", version: 1))
    model.handle(.windows([w1]))
    model.handle(.apps([RemoteAppInfo(bundleID: "com.apple.Notes", name: "Notes", running: true)]))
    check(model.hostName == "Studio" && model.windows == [w1] && model.apps.count == 1 && changes == 3, "viewer: the host's name, windows and apps")
    model.handle(.frame(RemoteVideoFrame(window: 1, codec: .hevc, keyframe: true, width: 2, height: 2, timestamp: 0, parameterSets: [], data: Data())))
    model.handle(.frame(RemoteVideoFrame(window: 5, codec: .hevc, keyframe: true, width: 2, height: 2, timestamp: 0, parameterSets: [], data: Data())))
    check(frames == [1], "viewer: frames for a window the host didn't list are ignored")
    model.handle(.windowClosed(window: 1))
    check(closed == [1] && model.windows.isEmpty, "viewer: a window the host stopped sharing goes away")
    model.handle(.denied(reason: "nope"))
    check(model.lastDenied == "nope", "viewer: a refusal is shown")
}

// MARK: - Video backpressure

do {
    var bp = VideoBackpressure(limit: 100)
    let key = RemoteVideoFrame(window: 1, codec: .hevc, keyframe: true, width: 2, height: 2, timestamp: 0, parameterSets: [], data: Data())
    var delta = key; delta.keyframe = false
    check(bp.admit(delta, unsent: 50) && bp.admit(key, unsent: 99), "backpressure: frames go while the backlog is small")
    check(!bp.admit(delta, unsent: 101), "backpressure: a frame is dropped when the backlog is too big")
    check(!bp.admit(delta, unsent: 10), "backpressure: after a drop, frames wait for a key frame (they'd show garbage)")
    check(bp.drained(unsent: 80).isEmpty, "backpressure: no key frame asked for until the backlog is half gone")
    check(bp.drained(unsent: 40) == [1] && bp.drained(unsent: 0).isEmpty, "backpressure: then asked for once, not again and again")
    check(!bp.admit(key, unsent: 500) && bp.drained(unsent: 10) == [1], "backpressure: a key frame dropped too is asked for again after the next drain")
    check(bp.admit(key, unsent: 10) && bp.admit(delta, unsent: 10), "backpressure: the key frame goes, and frames flow again")
    var two = VideoBackpressure(limit: 100)
    _ = two.admit(delta, unsent: 200)
    var other = delta; other.window = 2
    check(two.admit(other, unsent: 10), "backpressure: one window's drop doesn't hold up another")
}

// MARK: - Who may connect

do {
    let peer = TrustedPeer(name: "Laptop", identity: viewerID.publicIdentity, canControl: true)
    check(RemoteAccess.decide(enabled: false, peer: peer, askEachTime: false) == .refuse, "access: nothing gets in while sharing is off")
    check(RemoteAccess.decide(enabled: true, peer: nil, askEachTime: false) == .refuse, "access: an unpaired Mac is refused")
    check(RemoteAccess.decide(enabled: true, peer: peer, askEachTime: true) == .ask, "access: asked each time when set to")
    check(RemoteAccess.decide(enabled: true, peer: peer, askEachTime: false) == .accept, "access: a paired Mac connects")
    var attempts = AttemptLimiter(maxFailures: 3, window: 60, lockout: 600)
    for t in [0.0, 1, 2] { attempts.failed("10.0.0.5", at: t) }
    check(!attempts.allows("10.0.0.5", at: 3) && attempts.allows("10.0.0.6", at: 3), "access: an address that keeps failing is locked out; others aren't")
    check(!attempts.allows("10.0.0.5", at: 500) && attempts.allows("10.0.0.5", at: 603), "access: the lockout ends")
    var spread = AttemptLimiter(maxFailures: 3, window: 60, lockout: 600)
    for t in [0.0, 100, 200] { spread.failed("a", at: t) }
    check(spread.allows("a", at: 201), "access: failures far apart don't add up")
    var successes = AttemptLimiter(maxFailures: 3, window: 60, lockout: 600)
    successes.failed("b", at: 0); successes.failed("b", at: 1); successes.succeeded("b"); successes.failed("b", at: 2)
    check(successes.allows("b", at: 3), "access: a success clears the failures")
}

// MARK: - Remote settings

do {
    let file = dir.appendingPathComponent("remote-settings.json")
    let fresh = RemoteSettings.load(from: file)
    check(!fresh.sharing && fresh.askEachTime && fresh.sharedApps.isEmpty && !fresh.anyApp,
          "settings: sharing starts off, asking each time, nothing shared, no opening any app")
    var s = fresh
    s.sharing = true; s.askEachTime = false; s.sharedApps = ["com.apple.Notes"]; s.anyApp = true
    s.save(to: file)
    check(RemoteSettings.load(from: file) == s, "settings: saved and read back")
    let mode = (try? FileManager.default.attributesOfItem(atPath: file.path))?[.posixPermissions] as? NSNumber
    check(mode?.intValue == 0o600, "settings: readable by their owner only")
    try! Data("{ \"sharing\": tru".utf8).write(to: file)
    check(!RemoteSettings.load(from: file).sharing, "settings: a broken file leaves sharing off")
    try! Data("{ \"sharing\": true }".utf8).write(to: file)
    let partial = RemoteSettings.load(from: file)
    check(partial.sharing && partial.askEachTime, "settings: a setting missing from the file takes its default")
    check(s.policy.sharedApps == ["com.apple.Notes"] && s.policy.anyApp, "settings: the share policy comes from them")
}

try? FileManager.default.removeItem(at: dir)
print(failures == 0 ? "ALL PASSED" : "\(failures) FAILED")
exit(failures == 0 ? 0 : 1)
