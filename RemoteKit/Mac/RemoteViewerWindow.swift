import AppKit
import CoreVideo

/// A window of another Mac, shown here: its picture, ringed in its Mac's colour, and the pointer
/// and keys sent back to it. Resizing it resizes the real window; files dropped on it are sent.
@MainActor
final class RemoteWindowViewer: NSObject, NSWindowDelegate {
    private(set) var info: RemoteWindowInfo
    var onClose: () -> Void = {}
    /// Files dropped on the window.
    var onDropFiles: ([URL]) -> Void = { _ in }
    let window: NSWindow
    private let view: RemoteDisplayView
    private let decoder: RemoteVideoDecoder
    private let decodeQueue = DispatchQueue(label: "remote.decode", qos: .userInteractive)
    private var send: (RemoteMessage) -> Void
    private var keyframes = KeyframeRequests(interval: 1)
    private var closing = false
    private let hostName: String

    init(info: RemoteWindowInfo, hostName: String, color: NSColor = .systemBlue, send: @escaping (RemoteMessage) -> Void) {
        self.info = info
        self.send = send
        self.hostName = hostName
        let v = RemoteDisplayView(window: info.id, color: color, send: send)
        view = v
        decoder = RemoteVideoDecoder { pb in
            let size = CGSize(width: CVPixelBufferGetWidth(pb), height: CVPixelBufferGetHeight(pb))
            nonisolated(unsafe) let image = pb
            DispatchQueue.main.async { MainActor.assumeIsolated { [weak v] in v?.display(image, size: size) } }
        }
        let visible = NSScreen.main?.visibleFrame.size ?? CGSize(width: 1440, height: 900)
        // The window's own size in points: pixel for pixel on a Retina screen.
        let content = CGSize(width: max(200, info.width), height: max(150, info.height))
        let scale = min(1, visible.width * 0.95 / content.width, visible.height * 0.95 / content.height)
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: content.width * scale, height: content.height * scale),
                          styleMask: [.titled, .closable, .resizable, .miniaturizable], backing: .buffered, defer: false)
        super.init()
        window.isReleasedWhenClosed = false
        window.contentView = view
        window.delegate = self
        window.backgroundColor = .black
        window.tabbingMode = .disallowed
        updateTitle()
        window.center()
        v.onDropFiles = { [weak self] in self?.onDropFiles($0) }
    }

    private func updateTitle() {
        let what = info.title.isEmpty || info.title == info.app ? info.app : "\(info.app) — \(info.title)"
        window.title = "\(what) (\(hostName))"
    }

    /// The same window, as the host lists it now (a new title, or a new ID after a restart).
    func update(_ info: RemoteWindowInfo, send: @escaping (RemoteMessage) -> Void) {
        let changed = info.id != self.info.id
        self.info = info
        self.send = send
        view.retarget(window: info.id, send: send)
        updateTitle()
        if changed { decodeQueue.async { [decoder] in decoder.reset() } }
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

    /// "Reconnecting to Mac mini…": the last picture dims under it. Nil: connected again.
    func setStatus(_ text: String?) { view.setStatus(text) }
    /// A short note over the picture ("Copied to Mac mini").
    func flash(_ text: String) { view.flash(text) }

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

    /// Resizing the copy resizes the real window.
    func windowDidEndLiveResize(_ notification: Notification) {
        let size = view.bounds.size
        send(.resize(window: info.id, width: Double(size.width), height: Double(size.height)))
    }
}

/// Shows the picture and turns the pointer and keyboard into events for the host's window.
final class RemoteDisplayView: NSView {
    private var windowID: UInt32
    private var send: (RemoteMessage) -> Void
    private var contentSize = CGSize.zero
    private var current: CVPixelBuffer?
    private var keys: Set<UInt16> = []
    private var pointerState = ViewerPointer()
    private let picture = CALayer()
    private let ring = CALayer()
    private let dim = CALayer()
    private let label = NSTextField(labelWithString: "")
    private let note = NSTextField(labelWithString: "")
    var onDropFiles: ([URL]) -> Void = { _ in }

    init(window: UInt32, color: NSColor, send: @escaping (RemoteMessage) -> Void) {
        windowID = window
        self.send = send
        super.init(frame: .zero)
        wantsLayer = true
        layer?.backgroundColor = NSColor.black.cgColor
        picture.contentsGravity = .resizeAspect
        layer?.addSublayer(picture)
        dim.backgroundColor = NSColor.black.withAlphaComponent(0.55).cgColor
        dim.isHidden = true
        layer?.addSublayer(dim)
        // Its Mac's colour, all round: never type into the wrong machine.
        ring.borderColor = color.cgColor
        ring.borderWidth = 3
        layer?.addSublayer(ring)
        for l in [label, note] {
            l.textColor = .white
            l.alignment = .center
            l.isHidden = true
            l.wantsLayer = true
            addSubview(l)
        }
        label.font = .systemFont(ofSize: 15, weight: .semibold)
        note.font = .systemFont(ofSize: 13, weight: .medium)
        note.drawsBackground = true
        note.backgroundColor = NSColor.black.withAlphaComponent(0.7)
        registerForDraggedTypes([.fileURL])
    }
    required init?(coder: NSCoder) { fatalError() }

    func retarget(window: UInt32, send: @escaping (RemoteMessage) -> Void) {
        releaseAll()
        windowID = window
        self.send = send
    }

    override var acceptsFirstResponder: Bool { true }
    override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }

    override func layout() {
        super.layout()
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        picture.frame = bounds
        dim.frame = bounds
        ring.frame = bounds
        CATransaction.commit()
        label.sizeToFit()
        label.frame.origin = CGPoint(x: (bounds.width - label.frame.width) / 2, y: (bounds.height - label.frame.height) / 2)
        note.sizeToFit()
        note.frame = note.frame.insetBy(dx: -10, dy: -5)
        note.frame.origin = CGPoint(x: (bounds.width - note.frame.width) / 2, y: 24)
    }

    func display(_ image: CVPixelBuffer, size: CGSize) {
        current = image
        contentSize = size
        picture.contents = CVPixelBufferGetIOSurface(image)?.takeUnretainedValue()
    }

    func setStatus(_ text: String?) {
        dim.isHidden = text == nil
        label.isHidden = text == nil
        label.stringValue = text ?? ""
        needsLayout = true
    }

    private var noteSerial = 0
    func flash(_ text: String) {
        note.stringValue = text
        note.isHidden = false
        needsLayout = true
        noteSerial += 1
        let serial = noteSerial
        DispatchQueue.main.asyncAfter(deadline: .now() + 2.5) { [weak self] in
            guard let self, self.noteSerial == serial else { return }
            self.note.isHidden = true
        }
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
    /// ⌘-shortcuts go to the other Mac's window, except ⌘Q, which stays on this Mac (it closes this
    /// window). AppKit doesn't always deliver their key-up, so the key is let go at once.
    override func performKeyEquivalent(with e: NSEvent) -> Bool {
        guard window?.isKeyWindow == true, window?.firstResponder === self, e.type == .keyDown else { return super.performKeyEquivalent(with: e) }
        if RemoteViewport.staysLocal(keyCode: e.keyCode, modifiers: RemoteViewport.modifiers(fromAppKit: e.modifierFlags.rawValue)) {
            return super.performKeyEquivalent(with: e)
        }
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

    // Files dropped on the window go to the other Mac.
    override func draggingEntered(_ sender: NSDraggingInfo) -> NSDragOperation {
        sender.draggingPasteboard.canReadObject(forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true]) ? .copy : []
    }
    override func performDragOperation(_ sender: NSDraggingInfo) -> Bool {
        guard let urls = sender.draggingPasteboard.readObjects(forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true]) as? [URL],
              !urls.isEmpty else { return false }
        onDropFiles(urls)
        return true
    }
}
