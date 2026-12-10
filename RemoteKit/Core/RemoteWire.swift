import Foundation

// Remote windows' wire format: bounds-checked binary, big-endian, every length checked before
// anything is read or allocated. Everything a peer sends goes through `ByteReader`.

enum RemoteError: Error, Equatable {
    /// Bytes that don't parse: cut short, too long, a bad length or value.
    case malformed
    case unsupportedVersion
    /// A signature, a pairing code or a record's tag didn't check out.
    case authenticationFailed
    /// The peer authenticated, but it isn't a Mac we paired with (or not the one we wanted).
    case untrustedPeer
    /// A step of the handshake out of order.
    case unexpectedMessage
    /// A frame over the size allowed at this stage.
    case tooLarge
    /// The 2^64th record: never reached, but never wrapped around either.
    case exhausted
    case closed
}

enum RemoteLimits {
    /// Frames while the handshake runs: the largest message is the viewer's first (~2.8 kB) or
    /// the host's identity and signature (~7.6 kB).
    static let maxHandshakeFrame = 16 * 1024
    /// Frames once the session is open: a key frame of a large window.
    static let maxFrame = 24 * 1024 * 1024
    static let maxString = 4096
    static let maxWindows = 512
    /// Every installed app, when the host lets a viewer open any app.
    static let maxApps = 2048
    static let maxParameterSets = 8
    static let maxParameterSetSize = 4096
    static let maxMACs = 8
    static let maxThumbnail = 512 * 1024
    static let maxIcon = 1024 * 1024
    /// Text or an image on the clipboard.
    static let maxClipboard = 16 * 1024 * 1024
    static let maxFiles = 1000
    static let maxChunk = 1024 * 1024
}

struct ByteWriter {
    private(set) var data = Data()
    init() {}
    mutating func u8(_ v: UInt8) { data.append(v) }
    mutating func bool(_ v: Bool) { data.append(v ? 1 : 0) }
    mutating func u16(_ v: UInt16) { withUnsafeBytes(of: v.bigEndian) { data.append(contentsOf: $0) } }
    mutating func u32(_ v: UInt32) { withUnsafeBytes(of: v.bigEndian) { data.append(contentsOf: $0) } }
    mutating func u64(_ v: UInt64) { withUnsafeBytes(of: v.bigEndian) { data.append(contentsOf: $0) } }
    mutating func f64(_ v: Double) { u64(v.bitPattern) }
    /// Fixed-size bytes: the reader knows the length.
    mutating func raw(_ d: Data) { data.append(d) }
    /// Length-prefixed bytes (u32).
    mutating func blob(_ d: Data) { u32(UInt32(d.count)); data.append(d) }
    mutating func string(_ s: String) { blob(Data(s.utf8)) }
}

struct ByteReader {
    private let data: Data
    private var offset: Int
    init(_ data: Data) {
        self.data = data
        offset = data.startIndex
    }
    var remaining: Int { data.endIndex - offset }

    mutating func raw(_ n: Int) throws -> Data {
        guard n >= 0, n <= remaining else { throw RemoteError.malformed }
        defer { offset += n }
        return Data(data[offset..<offset + n])
    }
    private mutating func integer<T: FixedWidthInteger>(_: T.Type) throws -> T {
        let size = MemoryLayout<T>.size
        guard size <= remaining else { throw RemoteError.malformed }
        var v: T = 0
        for i in 0..<size { v = v << 8 | T(data[offset + i]) }
        offset += size
        return v
    }
    mutating func u8() throws -> UInt8 { try integer(UInt8.self) }
    mutating func u16() throws -> UInt16 { try integer(UInt16.self) }
    mutating func u32() throws -> UInt32 { try integer(UInt32.self) }
    mutating func u64() throws -> UInt64 { try integer(UInt64.self) }
    /// Strictly 0 or 1, so every value has one encoding.
    mutating func bool() throws -> Bool {
        switch try u8() {
        case 0: return false
        case 1: return true
        default: throw RemoteError.malformed
        }
    }
    mutating func f64() throws -> Double { Double(bitPattern: try u64()) }
    /// A number that isn't NaN or infinite: for coordinates and sizes.
    mutating func finite() throws -> Double {
        let v = try f64()
        guard v.isFinite else { throw RemoteError.malformed }
        return v
    }
    mutating func blob(max: Int) throws -> Data {
        let n = Int(try u32())
        guard n <= max else { throw RemoteError.tooLarge }
        return try raw(n)
    }
    mutating func string(max: Int = RemoteLimits.maxString) throws -> String {
        guard let s = String(data: try blob(max: max), encoding: .utf8) else { throw RemoteError.malformed }
        return s
    }
    /// Every byte must have been read: no trailing data smuggled after a message.
    func end() throws {
        guard remaining == 0 else { throw RemoteError.malformed }
    }
}

/// A frame on the TCP stream: a u32 length, then that many bytes.
enum RemoteFrame {
    static func encode(_ body: Data) -> Data {
        var w = ByteWriter()
        w.u32(UInt32(body.count))
        w.raw(body)
        return w.data
    }
}

/// Collects stream bytes into whole frames. A length over `maxFrameSize` throws as soon as the
/// header is in, so a peer can't make us buffer gigabytes.
struct FrameDecoder {
    var maxFrameSize: Int
    private var buffer = Data()
    init(maxFrameSize: Int) { self.maxFrameSize = maxFrameSize }

    mutating func push(_ bytes: Data) throws -> [Data] {
        append(bytes)
        var frames: [Data] = []
        while let f = try next() { frames.append(f) }
        return frames
    }

    mutating func append(_ bytes: Data) { buffer.append(bytes) }

    /// The next whole frame, or nil until more bytes come.
    mutating func next() throws -> Data? {
        guard buffer.count >= 4 else { return nil }
        var r = ByteReader(buffer.prefix(4))
        let n = Int(try r.u32())
        guard n <= maxFrameSize else { throw RemoteError.tooLarge }
        guard buffer.count >= 4 + n else { return nil }
        let start = buffer.startIndex
        let frame = Data(buffer[start + 4..<start + 4 + n])
        buffer = Data(buffer[(start + 4 + n)...])
        return frame
    }
}
