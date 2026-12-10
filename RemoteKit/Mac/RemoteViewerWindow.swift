import AppKit
import CoreVideo

/// A window of another Mac, shown here: its picture, and the pointer and keys sent back to it.
@MainActor
final class RemoteWindowViewer: NSObject, NSWindowDelegate {
    let info: RemoteWindowInfo
    var onClose: () -> Void = {}
    private let window: NSWindow
    private let view: RemoteDisplayView
    private let decoder: RemoteVideoDecoder
    private let decodeQueue = DispatchQueue(label: "clickkit.remote.decode", qos: .userInteractive)
    private let send: (RemoteMessage) -> Void
    private var keyframes = KeyframeRequests(interval: 1)
    private var closing = false

    init(info: RemoteWindowInfo, hostName: String, send: @escaping (RemoteMessage) -> Void) {
        self.info = info
        self.send = send
        let v = RemoteDisplayView(window: info.id, send: send)
        view = v
        decoder = RemoteVideoDecoder { pb in
            let size = CGSize(width: CVPixelBufferGetWidth(pb), height: CVPixelBufferGetHeight(pb))
            nonisolated(unsafe) let image = pb
            DispatchQueue.main.async { MainActor.assumeIsolated { [weak v] in v?.display(image, size: size) } }
        }
        let visible = NSScreen.main?.visibleFrame.size ?? CGSize(width: 1440, height: 900)
        let content = CGSize(width: max(200, info.width), height: max(150, info.height))
        let scale = min(1, visible.width * 0.85 / content.width, visible.height * 0.85 / content.height)
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: content.width * scale, height: content.height * scale),
                          styleMask: [.titled, .closable, .resizable, .miniaturizable], backing: .buffered, defer: false)
        super.init()
        let title = info.title.isEmpty ? info.app : "\(info.title) — \(info.app)"
        window.title = "\(title) (on \(hostName))"
        window.isReleasedWhenClosed = false
        window.contentView = view
        window.contentAspectRatio = content
        window.delegate = self
        window.center()
    }

    func show() {
        window.makeKeyAndOrderFront(nil)
        window.makeFirstResponder(view)
        NSApp.activate()
    }
    func focus() { show() }

    func show(_ frame: RemoteVideoFrame) {
        decodeQueue.async { [decoder] in
            do {
                try decoder.decode(frame)
            } catch {
                if case RemoteVideoError.decodeFailed = error { decoder.reset() }
                DispatchQueue.main.async { MainActor.assumeIsolated { self.askForKeyframe() } }
            }
        }
    }

    private func askForKeyframe() {
        guard !closing, keyframes.shouldAsk(window: info.id, now: Date().timeIntervalSince1970) else { return }
        send(.requestKeyframe(window: info.id))
    }

    /// The host stopped sharing it (or the connection ended).
    func close(fromHost: Bool) {
        closing = true
        view.releaseAll()
        window.close()
    }

    func windowWillClose(_ notification: Notification) {
        view.releaseAll()
        decodeQueue.async { [decoder] in decoder.reset() }
        if !closing {
            closing = true
            onClose()
        }
    }

    func windowDidResignKey(_ notification: Notification) { view.releaseAll() }
}

/// Shows the picture and turns the pointer and keyboard into events for the host's window.
final class RemoteDisplayView: NSView {
    private let windowID: UInt32
    private let send: (RemoteMessage) -> Void
    private var contentSize = CGSize.zero
    private var current: CVPixelBuffer?
    private var keys: Set<UInt16> = []
    private var pointerState = ViewerPointer()

    init(window: UInt32, send: @escaping (RemoteMessage) -> Void) {
        windowID = window
        self.send = send
        super.init(frame: .zero)
        wantsLayer = true
        layer?.backgroundColor = NSColor.black.cgColor
        layer?.contentsGravity = .resizeAspect
    }
    required init?(coder: NSCoder) { fatalError() }

    override var acceptsFirstResponder: Bool { true }
    override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }

    func display(_ image: CVPixelBuffer, size: CGSize) {
        current = image
        if size != contentSize {
            contentSize = size
            window?.contentAspectRatio = size
        }
        layer?.contents = CVPixelBufferGetIOSurface(image)?.takeUnretainedValue()
    }

    override func updateTrackingAreas() {
        super.updateTrackingAreas()
        trackingAreas.forEach(removeTrackingArea)
        addTrackingArea(NSTrackingArea(rect: .zero, options: [.mouseMoved, .activeInKeyWindow, .inVisibleRect], owner: self))
    }

    private func pointer(_ kind: RemotePointerEvent.Kind, _ button: RemotePointerEvent.Button, _ e: NSEvent, dx: Double = 0, dy: Double = 0) {
        let n = RemoteViewport.normalized(convert(e.locationInWindow, from: nil), content: contentSize, in: bounds.size)
        guard pointerState.shouldSend(kind, button, n, hasPicture: current != nil) else { return }
        send(.pointer(RemotePointerEvent(window: windowID, kind: kind, button: button, x: n.x, y: n.y, clicks: UInt8(clamping: e.clickCount),
                                         dx: dx, dy: dy, modifiers: RemoteViewport.modifiers(fromAppKit: e.modifierFlags.rawValue))))
    }

    override func mouseMoved(with e: NSEvent) { pointer(.move, .left, e) }
    override func mouseDown(with e: NSEvent) {
        window?.makeFirstResponder(self)
        pointer(.down, .left, e)
    }
    override func mouseUp(with e: NSEvent) { pointer(.up, .left, e) }
    override func mouseDragged(with e: NSEvent) { pointer(.drag, .left, e) }
    override func rightMouseDown(with e: NSEvent) { pointer(.down, .right, e) }
    override func rightMouseUp(with e: NSEvent) { pointer(.up, .right, e) }
    override func rightMouseDragged(with e: NSEvent) { pointer(.drag, .right, e) }
    override func otherMouseDown(with e: NSEvent) { pointer(.down, .other, e) }
    override func otherMouseUp(with e: NSEvent) { pointer(.up, .other, e) }
    override func otherMouseDragged(with e: NSEvent) { pointer(.drag, .other, e) }
    override func scrollWheel(with e: NSEvent) {
        let k: Double = e.hasPreciseScrollingDeltas ? 1 : 10
        pointer(.scroll, .left, e, dx: Double(e.scrollingDeltaX) * k, dy: Double(e.scrollingDeltaY) * k)
    }

    private func key(_ code: UInt16, down: Bool, _ flags: NSEvent.ModifierFlags) {
        if down { keys.insert(code) } else if keys.remove(code) == nil { return }
        send(.key(RemoteKeyEvent(window: windowID, keyCode: code, down: down, modifiers: RemoteViewport.modifiers(fromAppKit: flags.rawValue))))
    }
    override func keyDown(with e: NSEvent) { key(e.keyCode, down: true, e.modifierFlags) }
    override func keyUp(with e: NSEvent) { key(e.keyCode, down: false, e.modifierFlags) }
    /// ⌘-shortcuts go to the other Mac's window too. AppKit doesn't always deliver their key-up,
    /// so the key is let go at once: nothing stays held on the other Mac.
    override func performKeyEquivalent(with e: NSEvent) -> Bool {
        guard window?.isKeyWindow == true, window?.firstResponder === self, e.type == .keyDown else { return super.performKeyEquivalent(with: e) }
        key(e.keyCode, down: true, e.modifierFlags)
        key(e.keyCode, down: false, e.modifierFlags)
        return true
    }
    override func flagsChanged(with e: NSEvent) {
        let flag: NSEvent.ModifierFlags? = switch e.keyCode {
        case 56, 60: .shift
        case 59, 62: .control
        case 58, 61: .option
        case 55, 54: .command
        default: nil
        }
        guard let flag else { return }
        key(e.keyCode, down: e.modifierFlags.contains(flag), e.modifierFlags)
    }

    /// Everything held is let go (the window lost focus or closed).
    func releaseAll() {
        for k in keys.sorted() { send(.key(RemoteKeyEvent(window: windowID, keyCode: k, down: false, modifiers: 0))) }
        for b in pointerState.releaseAll() {
            send(.pointer(RemotePointerEvent(window: windowID, kind: .up, button: b, x: 0.5, y: 0.5, clicks: 1, dx: 0, dy: 0, modifiers: 0)))
        }
        keys = []
    }
}
