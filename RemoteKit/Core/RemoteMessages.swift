import Foundation

// What travels inside the encrypted channel. Every field is bounded and every value checked on
// the way in: one encoding per message, so a decoded message re-encodes to the same bytes.

struct RemoteWindowInfo: Equatable {
    var id: UInt32
    var app: String
    var bundleID: String
    var title: String
    var width: Double
    var height: Double
}

struct RemoteAppInfo: Equatable {
    var bundleID: String
    var name: String
    var running: Bool
}

enum RemoteCodec: UInt8 {
    case h264 = 1, hevc = 2
}

struct RemoteVideoFrame: Equatable {
    var window: UInt32
    var codec: RemoteCodec
    var keyframe: Bool
    var width: UInt16
    var height: UInt16
    /// Microseconds, on the host's clock.
    var timestamp: UInt64
    /// On key frames: SPS/PPS (and VPS for HEVC).
    var parameterSets: [Data]
    /// The frame's NAL units, each with a 4-byte length (AVCC/HVCC).
    var data: Data
}

struct RemotePointerEvent: Equatable {
    enum Kind: UInt8 { case move = 0, down, up, drag, scroll }
    enum Button: UInt8 { case left = 0, right, other }
    var window: UInt32
    var kind: Kind
    var button: Button
    /// 0…1 across the window from its left edge, and down from its top edge.
    var x: Double
    var y: Double
    var clicks: UInt8
    /// Scroll deltas, in points.
    var dx: Double
    var dy: Double
    /// CGEventFlags' raw value; the host keeps only the modifier keys.
    var modifiers: UInt64
}

struct RemoteKeyEvent: Equatable {
    var window: UInt32
    var keyCode: UInt16
    var down: Bool
    var modifiers: UInt64
}

/// What was copied (or dropped on a window), going to the other Mac's clipboard. Files travel
/// separately, in chunks, under the transfer's number.
struct RemoteClipboard: Equatable {
    enum Item: Equatable {
        case text(String)
        /// An image, by its type (public.png, public.tiff…).
        case image(type: String, data: Data)
        case files(transfer: UInt32, names: [String], sizes: [UInt64])
    }
    var items: [Item]
    /// Dropped on a window (the host says "Copied to …"), rather than copied.
    var dropped: Bool
}

struct RemoteFileChunk: Equatable {
    var transfer: UInt32
    /// Which file of the transfer.
    var file: UInt32
    var offset: UInt64
    var data: Data
    /// The file's last chunk.
    var last: Bool
}

enum RemoteMessage: Equatable {
    /// Host → viewer, first: who it is.
    case hello(name: String, version: UInt16)
    /// Host → viewer: the windows it shares now.
    case windows([RemoteWindowInfo])
    /// Host → viewer: the apps the viewer may open.
    case apps([RemoteAppInfo])
    /// Viewer → host: start or stop a window's video.
    case subscribe(window: UInt32)
    case unsubscribe(window: UInt32)
    case requestKeyframe(window: UInt32)
    /// Viewer → host: open a shared app.
    case launch(bundleID: String)
    case frame(RemoteVideoFrame)
    case pointer(RemotePointerEvent)
    case key(RemoteKeyEvent)
    case windowClosed(window: UInt32)
    case ping(UInt64)
    case pong(UInt64)
    case bye(reason: String)
    /// Host → viewer: a request it didn't do, and why.
    case denied(reason: String)
    /// Pairing by comparing: the user saw the same digits (or not).
    case pairConfirm(accepted: Bool)
    /// Host → viewer: the network addresses to wake it by (Wake-on-LAN).
    case hostDetails(wakeMACs: [String])
    /// Viewer → host: the viewer's copy was resized; resize the real window (points).
    case resize(window: UInt32, width: Double, height: Double)
    /// Viewer → host: small pictures of the shared windows, for the picker.
    case requestThumbnails
    case thumbnail(window: UInt32, jpeg: Data)
    case requestIcon(bundleID: String)
    case icon(bundleID: String, png: Data)
    case clipboard(RemoteClipboard)
    case fileChunk(RemoteFileChunk)
    /// The files of a transfer arrived (and are on the clipboard), or didn't.
    case transferDone(transfer: UInt32, ok: Bool)

    private enum Tag: UInt8 {
        case hello = 1, windows, apps, subscribe, unsubscribe, requestKeyframe, launch, frame, pointer, key
        case windowClosed, ping, pong, bye, denied
        case pairConfirm, hostDetails, resize, requestThumbnails, thumbnail, requestIcon, icon, clipboard, fileChunk, transferDone
    }

    var encoded: Data {
        var w = ByteWriter()
        switch self {
        case .hello(let name, let version):
            w.u8(Tag.hello.rawValue); w.string(name); w.u16(version)
        case .windows(let list):
            w.u8(Tag.windows.rawValue); w.u16(UInt16(list.count))
            for x in list {
                w.u32(x.id); w.string(x.app); w.string(x.bundleID); w.string(x.title); w.f64(x.width); w.f64(x.height)
            }
        case .apps(let list):
            w.u8(Tag.apps.rawValue); w.u16(UInt16(list.count))
            for a in list { w.string(a.bundleID); w.string(a.name); w.bool(a.running) }
        case .subscribe(let id): w.u8(Tag.subscribe.rawValue); w.u32(id)
        case .unsubscribe(let id): w.u8(Tag.unsubscribe.rawValue); w.u32(id)
        case .requestKeyframe(let id): w.u8(Tag.requestKeyframe.rawValue); w.u32(id)
        case .launch(let id): w.u8(Tag.launch.rawValue); w.string(id)
        case .frame(let f):
            w.u8(Tag.frame.rawValue); w.u32(f.window); w.u8(f.codec.rawValue); w.bool(f.keyframe)
            w.u16(f.width); w.u16(f.height); w.u64(f.timestamp)
            w.u8(UInt8(f.parameterSets.count))
            for p in f.parameterSets { w.blob(p) }
            w.blob(f.data)
        case .pointer(let p):
            w.u8(Tag.pointer.rawValue); w.u32(p.window); w.u8(p.kind.rawValue); w.u8(p.button.rawValue)
            w.f64(p.x); w.f64(p.y); w.u8(p.clicks); w.f64(p.dx); w.f64(p.dy); w.u64(p.modifiers)
        case .key(let k):
            w.u8(Tag.key.rawValue); w.u32(k.window); w.u16(k.keyCode); w.bool(k.down); w.u64(k.modifiers)
        case .windowClosed(let id): w.u8(Tag.windowClosed.rawValue); w.u32(id)
        case .ping(let n): w.u8(Tag.ping.rawValue); w.u64(n)
        case .pong(let n): w.u8(Tag.pong.rawValue); w.u64(n)
        case .bye(let reason): w.u8(Tag.bye.rawValue); w.string(reason)
        case .denied(let reason): w.u8(Tag.denied.rawValue); w.string(reason)
        case .pairConfirm(let ok): w.u8(Tag.pairConfirm.rawValue); w.bool(ok)
        case .hostDetails(let macs):
            w.u8(Tag.hostDetails.rawValue); w.u8(UInt8(min(macs.count, RemoteLimits.maxMACs)))
            for m in macs.prefix(RemoteLimits.maxMACs) { w.string(m) }
        case .resize(let id, let width, let height): w.u8(Tag.resize.rawValue); w.u32(id); w.f64(width); w.f64(height)
        case .requestThumbnails: w.u8(Tag.requestThumbnails.rawValue)
        case .thumbnail(let id, let jpeg): w.u8(Tag.thumbnail.rawValue); w.u32(id); w.blob(jpeg)
        case .requestIcon(let id): w.u8(Tag.requestIcon.rawValue); w.string(id)
        case .icon(let id, let png): w.u8(Tag.icon.rawValue); w.string(id); w.blob(png)
        case .clipboard(let c):
            w.u8(Tag.clipboard.rawValue); w.bool(c.dropped); w.u8(UInt8(min(c.items.count, 8)))
            for item in c.items.prefix(8) {
                switch item {
                case .text(let t): w.u8(0); w.string(t)
                case .image(let type, let data): w.u8(1); w.string(type); w.blob(data)
                case .files(let transfer, let names, let sizes):
                    w.u8(2); w.u32(transfer); w.u32(UInt32(names.count))
                    for n in names { w.string(n) }
                    w.u32(UInt32(sizes.count))
                    for z in sizes { w.u64(z) }
                }
            }
        case .fileChunk(let c):
            w.u8(Tag.fileChunk.rawValue); w.u32(c.transfer); w.u32(c.file); w.u64(c.offset); w.bool(c.last); w.blob(c.data)
        case .transferDone(let t, let ok): w.u8(Tag.transferDone.rawValue); w.u32(t); w.bool(ok)
        }
        return w.data
    }

    static func decode(_ data: Data) throws -> RemoteMessage {
        var r = ByteReader(data)
        guard let tag = Tag(rawValue: try r.u8()) else { throw RemoteError.malformed }
        let m: RemoteMessage
        switch tag {
        case .hello:
            m = .hello(name: try r.string(), version: try r.u16())
        case .windows:
            let n = Int(try r.u16())
            guard n <= RemoteLimits.maxWindows else { throw RemoteError.tooLarge }
            var list: [RemoteWindowInfo] = []
            for _ in 0..<n {
                list.append(RemoteWindowInfo(id: try r.u32(), app: try r.string(), bundleID: try r.string(), title: try r.string(),
                                             width: try r.finite(), height: try r.finite()))
            }
            m = .windows(list)
        case .apps:
            let n = Int(try r.u16())
            guard n <= RemoteLimits.maxApps else { throw RemoteError.tooLarge }
            var list: [RemoteAppInfo] = []
            for _ in 0..<n { list.append(RemoteAppInfo(bundleID: try r.string(), name: try r.string(), running: try r.bool())) }
            m = .apps(list)
        case .subscribe: m = .subscribe(window: try r.u32())
        case .unsubscribe: m = .unsubscribe(window: try r.u32())
        case .requestKeyframe: m = .requestKeyframe(window: try r.u32())
        case .launch: m = .launch(bundleID: try r.string())
        case .frame:
            let window = try r.u32()
            guard let codec = RemoteCodec(rawValue: try r.u8()) else { throw RemoteError.malformed }
            let key = try r.bool(), width = try r.u16(), height = try r.u16(), ts = try r.u64()
            let n = Int(try r.u8())
            guard n <= RemoteLimits.maxParameterSets else { throw RemoteError.tooLarge }
            var sets: [Data] = []
            for _ in 0..<n { sets.append(try r.blob(max: RemoteLimits.maxParameterSetSize)) }
            m = .frame(RemoteVideoFrame(window: window, codec: codec, keyframe: key, width: width, height: height, timestamp: ts,
                                        parameterSets: sets, data: try r.blob(max: RemoteLimits.maxFrame)))
        case .pointer:
            let window = try r.u32()
            guard let kind = RemotePointerEvent.Kind(rawValue: try r.u8()),
                  let button = RemotePointerEvent.Button(rawValue: try r.u8()) else { throw RemoteError.malformed }
            m = .pointer(RemotePointerEvent(window: window, kind: kind, button: button, x: try r.finite(), y: try r.finite(),
                                            clicks: try r.u8(), dx: try r.finite(), dy: try r.finite(), modifiers: try r.u64()))
        case .key:
            m = .key(RemoteKeyEvent(window: try r.u32(), keyCode: try r.u16(), down: try r.bool(), modifiers: try r.u64()))
        case .windowClosed: m = .windowClosed(window: try r.u32())
        case .ping: m = .ping(try r.u64())
        case .pong: m = .pong(try r.u64())
        case .bye: m = .bye(reason: try r.string())
        case .denied: m = .denied(reason: try r.string())
        case .pairConfirm: m = .pairConfirm(accepted: try r.bool())
        case .hostDetails:
            let n = Int(try r.u8())
            guard n <= RemoteLimits.maxMACs else { throw RemoteError.tooLarge }
            m = .hostDetails(wakeMACs: try (0..<n).map { _ in try r.string(max: 64) })
        case .resize:
            let id = try r.u32(), width = try r.finite(), height = try r.finite()
            guard width > 0, height > 0, width <= 100_000, height <= 100_000 else { throw RemoteError.malformed }
            m = .resize(window: id, width: width, height: height)
        case .requestThumbnails: m = .requestThumbnails
        case .thumbnail: m = .thumbnail(window: try r.u32(), jpeg: try r.blob(max: RemoteLimits.maxThumbnail))
        case .requestIcon: m = .requestIcon(bundleID: try r.string(max: 256))
        case .icon: m = .icon(bundleID: try r.string(max: 256), png: try r.blob(max: RemoteLimits.maxIcon))
        case .clipboard:
            let dropped = try r.bool()
            let n = Int(try r.u8())
            guard n <= 8 else { throw RemoteError.tooLarge }
            var items: [RemoteClipboard.Item] = []
            for _ in 0..<n {
                switch try r.u8() {
                case 0: items.append(.text(try r.string(max: RemoteLimits.maxClipboard)))
                case 1: items.append(.image(type: try r.string(max: 256), data: try r.blob(max: RemoteLimits.maxClipboard)))
                case 2:
                    let transfer = try r.u32()
                    let count = Int(try r.u32())
                    guard count <= RemoteLimits.maxFiles else { throw RemoteError.tooLarge }
                    let names = try (0..<count).map { _ in try r.string(max: 1024) }
                    guard Int(try r.u32()) == count else { throw RemoteError.malformed }
                    let sizes = try (0..<count).map { _ in try r.u64() }
                    items.append(.files(transfer: transfer, names: names, sizes: sizes))
                default: throw RemoteError.malformed
                }
            }
            m = .clipboard(RemoteClipboard(items: items, dropped: dropped))
        case .fileChunk:
            let t = try r.u32(), f = try r.u32(), off = try r.u64(), last = try r.bool()
            m = .fileChunk(RemoteFileChunk(transfer: t, file: f, offset: off, data: try r.blob(max: RemoteLimits.maxChunk), last: last))
        case .transferDone: m = .transferDone(transfer: try r.u32(), ok: try r.bool())
        }
        try r.end()
        return m
    }
}
