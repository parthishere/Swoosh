import CoreGraphics
import Foundation

/// Where the host's window sits in the viewer's view, and where a point in the view lands on it.
enum RemoteViewport {
    /// `content` fitted inside `bounds`, keeping its shape, centred.
    static func fitted(content: CGSize, in bounds: CGSize) -> CGRect {
        guard content.width > 0, content.height > 0, bounds.width > 0, bounds.height > 0 else {
            return CGRect(origin: .zero, size: bounds)
        }
        let scale = min(bounds.width / content.width, bounds.height / content.height)
        let size = CGSize(width: content.width * scale, height: content.height * scale)
        return CGRect(x: (bounds.width - size.width) / 2, y: (bounds.height - size.height) / 2, width: size.width, height: size.height)
    }

    /// A point in the view (AppKit: y up) as 0…1 across the window and down from its top.
    /// Outside 0…1 when it's on the bars around the picture (a drag can go there).
    static func normalized(_ p: CGPoint, content: CGSize, in bounds: CGSize) -> (x: Double, y: Double) {
        let r = fitted(content: content, in: bounds)
        guard r.width > 0, r.height > 0 else { return (0, 0) }
        return (Double((p.x - r.minX) / r.width), Double((r.maxY - p.y) / r.height))
    }

    static func inside(_ n: (x: Double, y: Double)) -> Bool { (0...1).contains(n.x) && (0...1).contains(n.y) }

    /// ⌘Q stays on this Mac (it closes the remote window here); every other shortcut goes across.
    static func staysLocal(keyCode: UInt16, modifiers: UInt64) -> Bool {
        keyCode == 12 && modifiers == 0x10_0000
    }

    /// NSEvent.ModifierFlags and CGEventFlags share their modifier bits.
    static func modifiers(fromAppKit raw: UInt) -> UInt64 { RemoteInputGate.modifiers(UInt64(raw)) }
}

/// A lost or undecodable frame means asking the host for a key frame, but not on every frame.
struct KeyframeRequests {
    let interval: TimeInterval
    private var last: [UInt32: TimeInterval] = [:]
    init(interval: TimeInterval) { self.interval = interval }
    mutating func shouldAsk(window: UInt32, now: TimeInterval) -> Bool {
        if let t = last[window], now - t < interval { return false }
        last[window] = now
        return true
    }
}

/// Which pointer events the viewer sends: none before there's a picture, presses only on the
/// picture, and drags and releases only for a button pressed there.
struct ViewerPointer {
    private(set) var buttons: Set<RemotePointerEvent.Button> = []
    mutating func shouldSend(_ kind: RemotePointerEvent.Kind, _ button: RemotePointerEvent.Button,
                             _ n: (x: Double, y: Double), hasPicture: Bool) -> Bool {
        switch kind {
        case .down:
            guard hasPicture, RemoteViewport.inside(n) else { return false }
            buttons.insert(button)
            return true
        case .up:
            return buttons.remove(button) != nil
        case .drag:
            return buttons.contains(button)
        case .move, .scroll:
            return hasPicture && RemoteViewport.inside(n)
        }
    }
    mutating func releaseAll() -> Set<RemotePointerEvent.Button> {
        defer { buttons = [] }
        return buttons
    }
}

/// What the viewer knows of a host: its name, shared windows and apps. Main thread.
final class RemoteViewerModel {
    private(set) var hostName: String?
    private(set) var windows: [RemoteWindowInfo] = []
    private(set) var apps: [RemoteAppInfo] = []
    private(set) var lastDenied: String?
    var onChange: () -> Void = {}
    var onFrame: (RemoteVideoFrame) -> Void = { _ in }
    var onWindowClosed: (UInt32) -> Void = { _ in }
    /// A window of an app the viewer just opened: show it.
    var onAutoOpen: (RemoteWindowInfo) -> Void = { _ in }
    static let autoOpenWithin: TimeInterval = 30
    private var expecting: (bundleID: String, since: TimeInterval)?

    /// The viewer asked the host to open this app: its first new window is opened here.
    func expectWindow(of bundleID: String, now: TimeInterval = Date().timeIntervalSince1970) {
        expecting = (bundleID, now)
    }

    func handle(_ message: RemoteMessage, now: TimeInterval = Date().timeIntervalSince1970) {
        switch message {
        case .hello(let name, _):
            hostName = name
            onChange()
        case .windows(let list):
            let known = Set(windows.map(\.id))
            let gone = known.subtracting(list.map(\.id))
            windows = list
            if let e = expecting {
                if now - e.since > Self.autoOpenWithin {
                    expecting = nil
                } else if let w = list.first(where: { $0.bundleID == e.bundleID && !known.contains($0.id) }) {
                    expecting = nil
                    onAutoOpen(w)
                }
            }
            gone.sorted().forEach(onWindowClosed)
            onChange()
        case .apps(let list):
            apps = list
            onChange()
        case .frame(let f):
            // Only windows the host listed: a frame can't open a window of its own.
            if windows.contains(where: { $0.id == f.window }) { onFrame(f) }
        case .windowClosed(let id):
            windows.removeAll { $0.id == id }
            onWindowClosed(id)
            onChange()
        case .denied(let reason):
            lastDenied = reason
            onChange()
        default:
            break
        }
    }
}
