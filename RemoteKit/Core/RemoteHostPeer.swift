import CoreGraphics
import Foundation

/// What the host side needs from the Mac. The real one (MacHostEnvironment) asks the window
/// server, Accessibility and ScreenCaptureKit; tests use a fake.
protocol RemoteHostEnvironment: AnyObject {
    /// Every window that could be shared.
    func windows() -> [HostWindow]
    /// The windows on screen, front to back, that take clicks.
    func stack() -> [HostWindow]
    func focusedWindow() -> UInt32?
    /// Brings the window forward and gives it focus; true once it's in front.
    func raise(_ w: HostWindow) -> Bool
    func postPointer(_ e: RemotePointerEvent, at p: CGPoint, modifiers: UInt64)
    func postKey(_ e: RemoteKeyEvent, pid: pid_t, modifiers: UInt64)
    func releaseButtons(_ buttons: Set<RemotePointerEvent.Button>)
    func launch(_ bundleID: String)
    func apps(_ bundleIDs: Set<String>) -> [RemoteAppInfo]
    /// The bundle IDs of the apps installed (offered when a viewer may open any app).
    func installedApps() -> [String]
    func startCapture(_ w: HostWindow)
    func stopCapture(_ id: UInt32)
    func requestKeyframe(_ id: UInt32)
    /// Resizes the real window (points), as the viewer resized its copy.
    func resize(_ w: HostWindow, to size: CGSize)
    /// A small JPEG of the window, for the viewer's picker.
    func thumbnail(_ w: HostWindow, _ done: @escaping (Data?) -> Void)
    /// The app's icon, as PNG.
    func icon(_ bundleID: String) -> Data?
    /// Puts what the viewer copied (or dropped) on this Mac's clipboard; `files` are the
    /// transfer's files, already here.
    func setClipboard(_ c: RemoteClipboard, files: [URL])
    /// Where files from viewers are written.
    func incomingFolder() -> URL
}

extension RemoteHostEnvironment {
    func resize(_ w: HostWindow, to size: CGSize) {}
    func thumbnail(_ w: HostWindow, _ done: @escaping (Data?) -> Void) { done(nil) }
    func icon(_ bundleID: String) -> Data? { nil }
    func setClipboard(_ c: RemoteClipboard, files: [URL]) {}
    func incomingFolder() -> URL { FileManager.default.temporaryDirectory.appendingPathComponent("remote-incoming") }
}

/// The host's side of one viewer's session: what it may see, and what its input may do. Nothing
/// happens until the host accepts it, and nothing after it ends. Runs on the main thread.
final class RemoteHostPeer {
    static let maxSubscriptions = 8
    private let env: RemoteHostEnvironment
    private let policy: () -> RemoteSharePolicy
    /// Read for every event, so a change in Settings applies at once.
    private let canControl: () -> Bool
    private let send: (RemoteMessage) -> Void
    private(set) var accepted = false
    private(set) var ended = false
    private(set) var subscribed: Set<UInt32> = []
    private var gate = RemoteInputGate()
    /// The app held keys went to: they're let go there.
    private var keyPid: pid_t?
    private var lastWindows: [RemoteWindowInfo]?
    private var lastApps: [RemoteAppInfo]?
    /// Apps this viewer opened while any app was allowed: shared with it (only) from then on.
    private var launched: Set<String> = []
    /// Files on their way from the viewer, and the clipboard they belong to.
    private var receiving: (receiver: FileReceiver, clipboard: RemoteClipboard)?
    static let maxTransfer: UInt64 = 4 << 30

    /// The host's clipboard may be sent to this viewer (one that can control, as copying is).
    var mayReceiveClipboard: Bool { accepted && !ended && canControl() }
    private var pointerLimit = RateLimiter(rate: 1000, burst: 200, now: Date().timeIntervalSince1970)
    private var keyLimit = RateLimiter(rate: 200, burst: 100, now: Date().timeIntervalSince1970)

    init(env: RemoteHostEnvironment, policy: @escaping () -> RemoteSharePolicy, canControl: @escaping () -> Bool,
         send: @escaping (RemoteMessage) -> Void) {
        self.env = env
        self.policy = policy
        self.canControl = canControl
        self.send = send
    }

    func accept(hostName: String) {
        guard !accepted, !ended else { return }
        accepted = true
        send(.hello(name: hostName, version: 1))
        refresh()
    }

    /// The host's policy, plus the apps this viewer opened (while any app is allowed).
    private func effectivePolicy() -> RemoteSharePolicy {
        var p = policy()
        if p.anyApp { p.sharedApps.formUnion(launched) }
        return p
    }

    private func sharedWindow(_ id: UInt32) -> HostWindow? {
        let p = effectivePolicy()
        return env.windows().first { $0.id == id && p.isShared($0) }
    }
    /// Input goes only to windows the viewer is watching.
    private func watchedWindow(_ id: UInt32) -> HostWindow? {
        subscribed.contains(id) ? sharedWindow(id) : nil
    }

    /// Sends the window and app lists if they changed; stops windows no longer shared.
    func refresh() {
        guard accepted, !ended else { return }
        let p = effectivePolicy()
        let all = env.windows()
        let info = p.windowInfo(all)
        let shared = Set(info.map(\.id))
        for id in subscribed.subtracting(shared).sorted() {
            env.stopCapture(id)
            subscribed.remove(id)
            send(.windowClosed(window: id))
            releaseHeld()
        }
        if info != lastWindows {
            lastWindows = info
            send(.windows(info))
        }
        let offered = p.anyApp ? p.sharedApps.union(env.installedApps()) : p.sharedApps
        let apps = Array(env.apps(offered.filter(RemoteSharePolicy.allowed)).prefix(RemoteLimits.maxApps))
        if apps != lastApps {
            lastApps = apps
            send(.apps(apps))
        }
    }

    func handle(_ message: RemoteMessage) {
        guard accepted, !ended else { return }
        switch message {
        case .subscribe(let id):
            guard !subscribed.contains(id) else { return }
            guard let w = sharedWindow(id) else { return send(.denied(reason: "That window isn't shared.")) }
            guard subscribed.count < Self.maxSubscriptions else { return send(.denied(reason: "Too many windows open at once.")) }
            subscribed.insert(id)
            env.startCapture(w)
        case .unsubscribe(let id):
            guard subscribed.remove(id) != nil else { return }
            env.stopCapture(id)
        case .requestKeyframe(let id):
            if subscribed.contains(id) { env.requestKeyframe(id) }
        case .launch(let bundleID):
            guard canControl() else { return send(.denied(reason: "This Mac may only view.")) }
            let p = policy()
            guard p.mayLaunch(bundleID) else { return send(.denied(reason: "That app isn't shared.")) }
            if p.anyApp { launched.insert(bundleID) }
            env.launch(bundleID)
        case .pointer(let e):
            pointer(e)
        case .key(let e):
            key(e)
        case .resize(let id, let width, let height):
            guard canControl(), let w = watchedWindow(id), !w.isScreen else { return }
            env.resize(w, to: CGSize(width: width, height: height))
        case .requestThumbnails:
            let p = effectivePolicy()
            for w in p.shared(env.windows()).prefix(64) {
                env.thumbnail(w) { [weak self] data in
                    guard let self, !self.ended, let data, data.count <= RemoteLimits.maxThumbnail else { return }
                    self.send(.thumbnail(window: w.id, jpeg: data))
                }
            }
        case .requestIcon(let bundleID):
            let p = effectivePolicy()
            let known = p.shared(env.windows()).contains { $0.bundleID == bundleID } || p.mayLaunch(bundleID)
            guard known, RemoteSharePolicy.allowed(bundleID), let png = env.icon(bundleID), png.count <= RemoteLimits.maxIcon else { return }
            send(.icon(bundleID: bundleID, png: png))
        case .clipboard(let c):
            clipboard(c)
        case .fileChunk(let chunk):
            fileChunk(chunk)
        default:
            break
        }
    }

    private func clipboard(_ c: RemoteClipboard) {
        guard canControl() else { return }
        receiving?.receiver.discard()
        receiving = nil
        guard let files = c.items.first(where: { if case .files = $0 { return true }; return false }) else {
            return env.setClipboard(c, files: [])
        }
        let folder = env.incomingFolder().appendingPathComponent(UUID().uuidString, isDirectory: true)
        do {
            receiving = (try FileReceiver(item: files, into: folder, maxTotal: Self.maxTransfer), c)
        } catch {
            if case .files(let t, _, _) = files { send(.transferDone(transfer: t, ok: false)) }
        }
    }

    private func fileChunk(_ chunk: RemoteFileChunk) {
        guard let r = receiving, chunk.transfer == r.receiver.transfer else { return }
        do {
            if let urls = try r.receiver.receive(chunk) {
                receiving = nil
                env.setClipboard(r.clipboard, files: urls)
                send(.transferDone(transfer: chunk.transfer, ok: true))
            }
        } catch {
            receiving = nil
            send(.transferDone(transfer: chunk.transfer, ok: false))
        }
    }

    private func pointer(_ e: RemotePointerEvent) {
        // Presses and releases always count; moves, drags and scrolls are what floods are made of.
        if e.kind == .move || e.kind == .drag || e.kind == .scroll, !pointerLimit.allow(now: Date().timeIntervalSince1970) { return }
        let target = watchedWindow(e.window)
        let control = canControl()
        var d = gate.pointer(e, target: target, stack: env.stack(), canControl: control)
        if d == .raise, let target {
            // Raising can move it (back from another workspace): ask again with where it is now.
            if env.raise(target), let now = watchedWindow(e.window) {
                d = gate.pointer(e, target: now, stack: env.stack(), canControl: control, raised: true)
            } else {
                d = .drop(.covered)
            }
        }
        guard case .post(let p) = d else { return }
        var event = e
        event.dx = RemoteInputGate.scrollDelta(e.dx)
        event.dy = RemoteInputGate.scrollDelta(e.dy)
        env.postPointer(event, at: p, modifiers: RemoteInputGate.modifiers(e.modifiers))
    }

    private func key(_ e: RemoteKeyEvent) {
        if e.down, !keyLimit.allow(now: Date().timeIntervalSince1970) { return }
        let target = watchedWindow(e.window)
        let control = canControl()
        var d = gate.key(e, target: target, canControl: control, focused: target.map { env.focusedWindow() == $0.id } ?? false)
        if d == .focus, let target {
            d = env.raise(target)
                ? gate.key(e, target: target, canControl: control, focused: env.focusedWindow() == target.id, raised: true)
                : .drop(.covered)
        }
        guard case .post(let pid) = d else { return }
        keyPid = pid
        env.postKey(e, pid: pid, modifiers: RemoteInputGate.modifiers(e.modifiers))
    }

    private func releaseHeld() {
        let held = gate.releaseAll()
        env.releaseButtons(held.buttons)
        if let pid = keyPid {
            for k in held.keys.sorted() {
                env.postKey(RemoteKeyEvent(window: 0, keyCode: k, down: false, modifiers: 0), pid: pid, modifiers: 0)
            }
        }
    }

    /// The session is over: let go of everything, stop every capture.
    func end() {
        guard !ended else { return }
        receiving?.receiver.discard()
        receiving = nil
        releaseHeld()
        for id in subscribed.sorted() { env.stopCapture(id) }
        subscribed = []
        ended = true
    }
}
