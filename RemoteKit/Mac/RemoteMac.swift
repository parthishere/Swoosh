import AppKit
import ApplicationServices
import CoreMedia
import ScreenCaptureKit

// The host's side on a real Mac: windows from the window server, focus and raising through
// Accessibility (or ClickKit's window manager when it's running), input as CGEvents, pictures
// from ScreenCaptureKit, one stream per watched window.

@_silgen_name("_AXUIElementGetWindow")
private func axWindowID(_ element: AXUIElement, _ id: UnsafeMutablePointer<CGWindowID>) -> AXError

private func axValue<T>(_ e: AXUIElement, _ attr: String) -> T? {
    var v: CFTypeRef?
    guard AXUIElementCopyAttributeValue(e, attr as CFString, &v) == .success else { return nil }
    return v as? T
}

final class MacHostEnvironment: RemoteHostEnvironment {
    /// Where frames go (the viewer's connection).
    private let sink: (RemoteVideoFrame) -> Void
    private var captures: [UInt32: RemoteWindowCapture] = [:]
    private let source = CGEventSource(stateID: .hidSystemState)
    private let ownPID = ProcessInfo.processInfo.processIdentifier

    /// The app's own way of bringing a window forward (ClickKit's window manager), tried first:
    /// true when it took care of it.
    static var raiseHook: ((HostWindow) -> Bool)?

    /// Where files from viewers are written.
    private let incoming: URL

    init(sink: @escaping (RemoteVideoFrame) -> Void,
         incoming: URL = FileManager.default.temporaryDirectory.appendingPathComponent("remote-incoming")) {
        self.sink = sink
        self.incoming = incoming
    }

    private struct Listed {
        var window: HostWindow
        var alpha: Double
        var regular: Bool
    }
    /// Pointer moves come hundreds a second: the window list is asked for at most every 30 ms
    /// (and again at once after a raise).
    private var cache: (at: TimeInterval, list: [Listed])?
    private func listed() -> [Listed] {
        let now = ProcessInfo.processInfo.systemUptime
        if let c = cache, now - c.at < 0.03 { return c.list }
        let list = listWindows()
        cache = (now, list)
        return list
    }
    /// On-screen windows, front to back.
    private func listWindows() -> [Listed] {
        guard let raw = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[CFString: Any]] else {
            return []
        }
        var apps: [pid_t: NSRunningApplication] = [:]
        return raw.compactMap { d in
            guard let id = (d[kCGWindowNumber] as? NSNumber)?.uint32Value,
                  let pid = (d[kCGWindowOwnerPID] as? NSNumber)?.int32Value,
                  let b = d[kCGWindowBounds] as? NSDictionary, let frame = CGRect(dictionaryRepresentation: b) else { return nil }
            let app = apps[pid] ?? NSRunningApplication(processIdentifier: pid)
            apps[pid] = app
            let w = HostWindow(id: id, pid: pid, bundleID: app?.bundleIdentifier ?? "", app: app?.localizedName ?? (d[kCGWindowOwnerName] as? String ?? ""),
                               title: d[kCGWindowName] as? String ?? "", frame: frame, layer: (d[kCGWindowLayer] as? NSNumber)?.intValue ?? 0)
            return Listed(window: w, alpha: (d[kCGWindowAlpha] as? NSNumber)?.doubleValue ?? 1, regular: app?.activationPolicy == .regular)
        }
    }

    func windows() -> [HostWindow] {
        listed().filter { l in
            l.regular && l.window.layer == 0 && l.window.frame.width >= 40 && l.window.frame.height >= 40 && !l.window.bundleID.isEmpty
        }.map(\.window) + Self.screens()
    }

    /// Each display, as a "window" standing for the whole screen (the policy decides whether it's offered).
    static func screens() -> [HostWindow] {
        var ids = [CGDirectDisplayID](repeating: 0, count: 16)
        var count: UInt32 = 0
        guard CGGetActiveDisplayList(16, &ids, &count) == .success else { return [] }
        let names = MainActor.assumeIsolated {
            Dictionary(NSScreen.screens.compactMap { s -> (CGDirectDisplayID, String)? in
                guard let n = s.deviceDescription[NSDeviceDescriptionKey("NSScreenNumber")] as? NSNumber else { return nil }
                return (n.uint32Value, s.localizedName)
            }) { a, _ in a }
        }
        return ids.prefix(Int(count)).enumerated().map { i, id in
            HostWindow.screen(index: i, name: names[id] ?? "Display \(i + 1)", frame: CGDisplayBounds(id))
        }
    }
    static func displayID(for screen: HostWindow) -> CGDirectDisplayID? {
        var ids = [CGDirectDisplayID](repeating: 0, count: 16)
        var count: UInt32 = 0
        guard screen.isScreen, CGGetActiveDisplayList(16, &ids, &count) == .success else { return nil }
        let i = Int(screen.id - HostWindow.screenBase)
        return i < Int(count) ? ids[i] : nil
    }

    /// ClickKit's own windows by window ID: whether each lets clicks through. A window not yet on
    /// screen has window number -1 (and converting that to a window ID traps): it's skipped.
    static func ownWindows(_ list: [(number: Int, ignoresMouse: Bool)]) -> [UInt32: Bool] {
        var out: [UInt32: Bool] = [:]
        for w in list {
            guard let id = UInt32(exactly: w.number), out[id] == nil else { continue }
            out[id] = w.ignoresMouse
        }
        return out
    }

    func stack() -> [HostWindow] {
        let own = MainActor.assumeIsolated { Self.ownWindows(NSApp.windows.map { ($0.windowNumber, $0.ignoresMouseEvents) }) }
        return listed().filter { l in
            guard l.alpha > 0.01 else { return false }
            // ClickKit's own overlays (the border, hints) let clicks through; its other windows don't.
            if l.window.pid == ownPID, own[l.window.id] == true { return false }
            return true
        }.map(\.window)
    }

    func focusedWindow() -> UInt32? {
        guard let app = NSWorkspace.shared.frontmostApplication else { return nil }
        let ax = AXUIElementCreateApplication(app.processIdentifier)
        guard let w: AXUIElement = axValue(ax, kAXFocusedWindowAttribute) else { return nil }
        var id: CGWindowID = 0
        return axWindowID(w, &id) == .success ? id : nil
    }

    func raise(_ w: HostWindow) -> Bool {
        let managed = Self.raiseHook?(w) ?? false
        if !managed {
            let ax = AXUIElementCreateApplication(w.pid)
            let list: [AXUIElement] = axValue(ax, kAXWindowsAttribute) ?? []
            if let el = list.first(where: { var id: CGWindowID = 0; return axWindowID($0, &id) == .success && id == w.id }) {
                AXUIElementSetAttributeValue(el, kAXMinimizedAttribute as CFString, kCFBooleanFalse)
                AXUIElementPerformAction(el, kAXRaiseAction as CFString)
                AXUIElementSetAttributeValue(el, kAXMainAttribute as CFString, kCFBooleanTrue)
            }
            NSRunningApplication(processIdentifier: w.pid)?.activate()
        }
        // Wait (briefly) until it really is in front with focus; the caller checks again anyway.
        for _ in 0..<20 {
            cache = nil
            if focusedWindow() == w.id, let now = windows().first(where: { $0.id == w.id }),
               stack().first(where: { $0.frame.contains(CGPoint(x: now.frame.midX, y: now.frame.midY)) })?.id == w.id {
                return true
            }
            usleep(20_000)
        }
        return false
    }

    func postPointer(_ e: RemotePointerEvent, at p: CGPoint, modifiers: UInt64) {
        let flags = CGEventFlags(rawValue: modifiers)
        if e.kind == .scroll {
            guard let ev = CGEvent(scrollWheelEvent2Source: source, units: .pixel, wheelCount: 2,
                                   wheel1: Int32(e.dy.rounded()), wheel2: Int32(e.dx.rounded()), wheel3: 0) else { return }
            ev.location = p
            ev.flags = flags
            ev.post(tap: .cghidEventTap)
            return
        }
        let button: CGMouseButton = switch e.button {
        case .left: .left
        case .right: .right
        case .other: .center
        }
        let type: CGEventType = switch (e.kind, e.button) {
        case (.down, .left): .leftMouseDown
        case (.down, .right): .rightMouseDown
        case (.down, .other): .otherMouseDown
        case (.up, .left): .leftMouseUp
        case (.up, .right): .rightMouseUp
        case (.up, .other): .otherMouseUp
        case (.drag, .left): .leftMouseDragged
        case (.drag, .right): .rightMouseDragged
        case (.drag, .other): .otherMouseDragged
        default: .mouseMoved
        }
        guard let ev = CGEvent(mouseEventSource: source, mouseType: type, mouseCursorPosition: p, mouseButton: button) else { return }
        ev.flags = flags
        if e.kind == .down || e.kind == .up { ev.setIntegerValueField(.mouseEventClickState, value: Int64(max(1, min(3, e.clicks)))) }
        ev.post(tap: .cghidEventTap)
    }

    func postKey(_ e: RemoteKeyEvent, pid: pid_t, modifiers: UInt64) {
        guard let ev = CGEvent(keyboardEventSource: source, virtualKey: CGKeyCode(e.keyCode), keyDown: e.down) else { return }
        ev.flags = CGEventFlags(rawValue: modifiers)
        if pid == 0 {
            // The whole screen: through the system, like a keyboard.
            ev.post(tap: .cghidEventTap)
        } else {
            // To that app's process only: never through the system, so no system shortcut runs.
            ev.postToPid(pid)
        }
    }

    func releaseButtons(_ buttons: Set<RemotePointerEvent.Button>) {
        let at = CGEvent(source: nil)?.location ?? .zero
        for b in buttons {
            let (type, button): (CGEventType, CGMouseButton) = switch b {
            case .left: (.leftMouseUp, .left)
            case .right: (.rightMouseUp, .right)
            case .other: (.otherMouseUp, .center)
            }
            CGEvent(mouseEventSource: source, mouseType: type, mouseCursorPosition: at, mouseButton: button)?.post(tap: .cghidEventTap)
        }
    }

    func launch(_ bundleID: String) {
        guard let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: bundleID) else { return }
        NSWorkspace.shared.openApplication(at: url, configuration: NSWorkspace.OpenConfiguration())
    }

    /// App names, looked up once (the lists are asked for every second).
    private var names: [String: String?] = [:]
    private var installed: (at: TimeInterval, ids: [String])?

    func apps(_ bundleIDs: Set<String>) -> [RemoteAppInfo] {
        let running = Set(NSWorkspace.shared.runningApplications.compactMap(\.bundleIdentifier))
        return bundleIDs.compactMap { id -> RemoteAppInfo? in
            if names[id] == nil {
                names[id] = NSWorkspace.shared.urlForApplication(withBundleIdentifier: id)
                    .map { FileManager.default.displayName(atPath: $0.path).replacingOccurrences(of: ".app", with: "") }
            }
            guard let name = names[id] ?? nil else { return nil }
            return RemoteAppInfo(bundleID: id, name: name, running: running.contains(id))
        }.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    /// The apps in the Applications folders, scanned at most once a minute.
    func installedApps() -> [String] {
        let now = ProcessInfo.processInfo.systemUptime
        if let c = installed, now - c.at < 60 { return c.ids }
        let fm = FileManager.default
        let folders = ["/Applications", "/Applications/Utilities", "/System/Applications", "/System/Applications/Utilities",
                       fm.homeDirectoryForCurrentUser.appendingPathComponent("Applications").path]
        var ids = Set<String>()
        for folder in folders {
            for name in (try? fm.contentsOfDirectory(atPath: folder)) ?? [] where name.hasSuffix(".app") {
                if let id = Bundle(path: folder + "/" + name)?.bundleIdentifier { ids.insert(id) }
            }
        }
        let list = ids.sorted()
        installed = (now, list)
        return list
    }

    func startCapture(_ w: HostWindow) {
        guard captures[w.id] == nil else { return }
        let c = RemoteWindowCapture(window: w, sink: sink)
        captures[w.id] = c
        c.start()
    }
    func stopCapture(_ id: UInt32) { captures.removeValue(forKey: id)?.stop() }
    func requestKeyframe(_ id: UInt32) { captures[id]?.requestKeyframe() }
    func stopAll() { for id in Array(captures.keys) { stopCapture(id) } }

    private func axWindow(_ w: HostWindow) -> AXUIElement? {
        let list: [AXUIElement] = axValue(AXUIElementCreateApplication(w.pid), kAXWindowsAttribute) ?? []
        return list.first { var id: CGWindowID = 0; return axWindowID($0, &id) == .success && id == w.id }
    }

    func resize(_ w: HostWindow, to size: CGSize) {
        guard let el = axWindow(w) else { return }
        var s = CGSize(width: max(100, size.width), height: max(60, size.height))
        if let v = AXValueCreate(.cgSize, &s) { AXUIElementSetAttributeValue(el, kAXSizeAttribute as CFString, v) }
        cache = nil
    }

    private static var shareable: (at: TimeInterval, content: SCShareableContent)?
    private static func content(_ done: @escaping (SCShareableContent?) -> Void) {
        let now = ProcessInfo.processInfo.systemUptime
        if let c = shareable, now - c.at < 1.5 { return done(c.content) }
        SCShareableContent.getExcludingDesktopWindows(true, onScreenWindowsOnly: false) { content, _ in
            if let content { shareable = (ProcessInfo.processInfo.systemUptime, content) }
            done(content)
        }
    }
    static func filter(for w: HostWindow, in content: SCShareableContent) -> SCContentFilter? {
        if w.isScreen {
            guard let id = displayID(for: w), let d = content.displays.first(where: { $0.displayID == id }) else { return nil }
            return SCContentFilter(display: d, excludingWindows: [])
        }
        guard let win = content.windows.first(where: { $0.windowID == w.id }) else { return nil }
        return SCContentFilter(desktopIndependentWindow: win)
    }

    func thumbnail(_ w: HostWindow, _ done: @escaping (Data?) -> Void) {
        Self.content { content in
            guard let content, let filter = Self.filter(for: w, in: content) else { return done(nil) }
            let c = SCStreamConfiguration()
            let scale = min(1, 480 / max(1, w.frame.width))
            c.width = max(16, Int(w.frame.width * scale)); c.height = max(16, Int(w.frame.height * scale))
            c.showsCursor = false
            SCScreenshotManager.captureImage(contentFilter: filter, configuration: c) { image, _ in
                done(image.flatMap { RemoteImages.jpeg($0, quality: 0.6) })
            }
        }
    }

    func icon(_ bundleID: String) -> Data? {
        guard let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: bundleID) else { return nil }
        return RemoteImages.png(NSWorkspace.shared.icon(forFile: url.path), size: 256)
    }

    func setClipboard(_ c: RemoteClipboard, files: [URL]) {
        MainActor.assumeIsolated { MacClipboard.write(c, files: files) }
    }

    func incomingFolder() -> URL { incoming }

    /// Windows that changed size get their capture resized.
    func updateCaptures() {
        guard !captures.isEmpty else { return }
        for w in windows() { captures[w.id]?.resize(to: w.frame.size) }
    }
}

/// One window's ScreenCaptureKit stream, encoded as it comes. Frames only come when the window
/// changes; the last picture is kept, so a viewer that asks gets a key frame at once.
final class RemoteWindowCapture: NSObject, SCStreamOutput, SCStreamDelegate {
    /// Up to 8K worth of pixels: a window is captured at its Mac's full Retina resolution.
    static let maxPixels = 7680 * 4320, fps = 30
    private let window: HostWindow
    private let id: UInt32
    private var size: CGSize
    private let sink: (RemoteVideoFrame) -> Void
    private let queue: DispatchQueue
    private var stream: SCStream?
    private var scale: CGFloat = 2
    // On `queue`:
    private var encoder: RemoteVideoEncoder?
    private var wantKeyframe = true
    private var lastImage: CVPixelBuffer?
    private var lastTime = CMTime.zero
    private var stopped = false

    init(window: HostWindow, sink: @escaping (RemoteVideoFrame) -> Void) {
        id = window.id
        self.window = window
        size = window.frame.size
        self.sink = sink
        queue = DispatchQueue(label: "clickkit.remote.capture.\(window.id)")
    }

    private func pixels(for size: CGSize) -> (Int, Int) {
        RemoteVideoEncoder.fitted(width: Int(size.width * scale), height: Int(size.height * scale), maxPixels: Self.maxPixels)
    }
    private func configuration() -> SCStreamConfiguration {
        let c = SCStreamConfiguration()
        (c.width, c.height) = pixels(for: size)
        c.minimumFrameInterval = CMTime(value: 1, timescale: CMTimeScale(Self.fps))
        c.pixelFormat = kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange
        c.showsCursor = false   // the viewer has its own pointer
        c.queueDepth = 4
        c.capturesAudio = false
        return c
    }

    func start() {
        SCShareableContent.getExcludingDesktopWindows(true, onScreenWindowsOnly: false) { [weak self] content, _ in
            guard let self, let content, let filter = MacHostEnvironment.filter(for: self.window, in: content) else { return }
            self.scale = CGFloat(filter.pointPixelScale)
            let s = SCStream(filter: filter, configuration: self.configuration(), delegate: self)
            do {
                try s.addStreamOutput(self, type: .screen, sampleHandlerQueue: self.queue)
            } catch { return }
            self.queue.async {
                guard !self.stopped else { return }
                self.stream = s
                s.startCapture { _ in }
            }
        }
    }

    func stop() {
        queue.async {
            self.stopped = true
            self.stream?.stopCapture { _ in }
            self.stream = nil
            self.encoder?.invalidate()
            self.encoder = nil
            self.lastImage = nil
        }
    }

    func requestKeyframe() {
        queue.async {
            self.wantKeyframe = true
            if let image = self.lastImage { self.encode(image, self.lastTime) }
        }
    }

    func resize(to newSize: CGSize) {
        guard abs(newSize.width - size.width) > 1 || abs(newSize.height - size.height) > 1 else { return }
        size = newSize
        let c = configuration()
        queue.async { self.stream?.updateConfiguration(c) { _ in } }
    }

    func stream(_ stream: SCStream, didOutputSampleBuffer sample: CMSampleBuffer, of type: SCStreamOutputType) {
        guard type == .screen, !stopped,
              let info = CMSampleBufferGetSampleAttachmentsArray(sample, createIfNecessary: false) as? [[SCStreamFrameInfo: Any]],
              let raw = info.first?[.status] as? Int, SCFrameStatus(rawValue: raw) == .complete,
              let image = CMSampleBufferGetImageBuffer(sample) else { return }
        lastImage = image
        lastTime = CMSampleBufferGetPresentationTimeStamp(sample)
        encode(image, lastTime)
    }

    func stream(_ stream: SCStream, didStopWithError error: Error) {
        queue.async { self.stream = nil }
    }

    private func encode(_ image: CVPixelBuffer, _ time: CMTime) {
        let w = CVPixelBufferGetWidth(image), h = CVPixelBufferGetHeight(image)
        if encoder == nil || encoder?.width != w || encoder?.height != h {
            encoder?.invalidate()
            let bitrate = max(2_000_000, min(40_000_000, w * h * 6))
            encoder = try? RemoteVideoEncoder(window: id, codec: .hevc, width: w, height: h, fps: Self.fps, bitrate: bitrate, output: sink)
            wantKeyframe = true
        }
        encoder?.encode(image, time: time, forceKeyframe: wantKeyframe)
        wantKeyframe = false
    }
}
