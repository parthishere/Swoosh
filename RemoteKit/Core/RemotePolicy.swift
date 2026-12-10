import CoreGraphics
import Foundation

// What a host lets a viewer see and do. Pure decisions, so they can be tested without a screen:
// the host feeds them the windows on screen and acts on the answer.

/// A window on the host, as the share policy and the input gate see it.
struct HostWindow: Equatable {
    var id: UInt32
    var pid: pid_t
    var bundleID: String
    var app: String
    var title: String
    /// Global screen coordinates, top-left origin (CGWindowList's).
    var frame: CGRect
    /// The window layer: 0 for ordinary windows.
    var layer: Int
}

struct RemoteSharePolicy: Codable, Equatable {
    /// Every window of these apps is shared, and the viewer may open them.
    var sharedApps: Set<String> = []
    /// Single windows shared for now (window IDs don't outlive their app, so these aren't saved).
    var sharedWindows: Set<UInt32> = []
    /// A viewer may open any app (but the never-shared ones); the apps it opens are shared with it.
    var anyApp = false

    /// Never shared, whatever the settings say: controlling them from another Mac could pair more
    /// Macs, grant permissions, or read passwords.
    static let neverShared: Set<String> = [
        "com.local.clickkit", "com.local.clickkit.finder",
        "com.apple.systempreferences", "com.apple.Settings",
        "com.apple.SecurityAgent", "com.apple.loginwindow", "com.apple.LocalAuthentication.UIAgent",
        "com.apple.coreautha", "com.apple.keychainaccess", "com.apple.Passwords", "com.apple.ScreenSaver.Engine",
    ].reduce(into: Set<String>()) { $0.insert($1.lowercased()) }

    private enum CodingKeys: String, CodingKey { case sharedApps }

    static func allowed(_ bundleID: String) -> Bool { !neverShared.contains(bundleID.lowercased()) }

    func isShared(_ w: HostWindow) -> Bool {
        w.layer == 0 && Self.allowed(w.bundleID) && (sharedApps.contains(w.bundleID) || sharedWindows.contains(w.id))
    }
    func shared(_ windows: [HostWindow]) -> [HostWindow] { windows.filter(isShared) }
    func mayLaunch(_ bundleID: String) -> Bool { Self.allowed(bundleID) && (anyApp || sharedApps.contains(bundleID)) }
    func windowInfo(_ windows: [HostWindow]) -> [RemoteWindowInfo] {
        shared(windows).prefix(RemoteLimits.maxWindows).map {
            RemoteWindowInfo(id: $0.id, app: String($0.app.prefix(256)), bundleID: String($0.bundleID.prefix(256)),
                             title: String($0.title.prefix(1024)), width: $0.frame.width, height: $0.frame.height)
        }
    }
}

/// Every click and key from a viewer passes here before it's posted on the host. It must land in
/// the shared window and nowhere else: not outside it, not on a window covering it, not after
/// focus moved to another app. Held buttons and keys are tracked, so none stays down on the host.
struct RemoteInputGate {
    enum Refusal: Equatable { case viewOnly, notShared, outside, covered, notPressed, badKey }
    enum PointerDecision: Equatable {
        case post(CGPoint)
        /// The shared window is covered or off screen at that point: raise it, then ask again with `raised`.
        case raise
        case drop(Refusal)
    }
    enum KeyDecision: Equatable {
        /// Post to this process only (the shared window's app), never to the system at large.
        case post(pid: pid_t)
        /// Another window has focus: focus the shared one, then ask again with `raised`.
        case focus
        case drop(Refusal)
    }

    private(set) var buttons: Set<RemotePointerEvent.Button> = []
    private(set) var keys: Set<UInt16> = []
    /// Where the pointer last was over the shared window: a release that can't go where it was asked goes here.
    private var lastGood: CGPoint?

    static let modifierMask: UInt64 = 0x02_0000 | 0x04_0000 | 0x08_0000 | 0x10_0000  // shift, control, option, command
    static func modifiers(_ raw: UInt64) -> UInt64 { raw & modifierMask }
    static func scrollDelta(_ d: Double) -> Double { min(1000, max(-1000, d)) }

    private static func point(_ x: Double, _ y: Double, in frame: CGRect) -> CGPoint {
        let cx = min(1, max(0, x)), cy = min(1, max(0, y))
        return CGPoint(x: frame.minX + min(cx * frame.width, max(0, frame.width - 1)),
                       y: frame.minY + min(cy * frame.height, max(0, frame.height - 1)))
    }
    /// `stack`: the windows on screen, front to back.
    private static func isTop(_ target: HostWindow, at p: CGPoint, in stack: [HostWindow]) -> Bool {
        stack.first { $0.frame.contains(p) }?.id == target.id
    }

    mutating func pointer(_ e: RemotePointerEvent, target: HostWindow?, stack: [HostWindow], canControl: Bool,
                          raised: Bool = false) -> PointerDecision {
        guard canControl else { return .drop(.viewOnly) }
        guard let target else { return .drop(.notShared) }
        let p = Self.point(e.x, e.y, in: target.frame)
        let top = Self.isTop(target, at: p, in: stack)
        switch e.kind {
        case .up:
            guard buttons.remove(e.button) != nil else { return .drop(.notPressed) }
            defer { if buttons.isEmpty { lastGood = nil } }
            return .post(top ? p : (lastGood ?? p))
        case .drag:
            guard buttons.contains(e.button) else { return .drop(.notPressed) }
            guard top else { return .drop(.covered) }
            lastGood = p
            return .post(p)
        case .down, .move, .scroll:
            guard (0...1).contains(e.x), (0...1).contains(e.y) else { return .drop(.outside) }
            if !top {
                // Hovering doesn't pull the window forward; a click or a scroll does.
                return e.kind == .move || raised ? .drop(.covered) : .raise
            }
            if e.kind == .down { buttons.insert(e.button) }
            if e.kind == .down || !buttons.isEmpty { lastGood = p }
            return .post(p)
        }
    }

    mutating func key(_ e: RemoteKeyEvent, target: HostWindow?, canControl: Bool, focused: Bool, raised: Bool = false) -> KeyDecision {
        guard canControl else { return .drop(.viewOnly) }
        guard let target else { return .drop(.notShared) }
        guard e.keyCode < 0x80 else { return .drop(.badKey) }
        if !e.down {
            guard keys.remove(e.keyCode) != nil else { return .drop(.notPressed) }
            return .post(pid: target.pid)
        }
        guard focused else { return raised ? .drop(.covered) : .focus }
        keys.insert(e.keyCode)
        return .post(pid: target.pid)
    }

    /// Everything still held, to let go of (the session ended, or the window went away).
    mutating func releaseAll() -> (buttons: Set<RemotePointerEvent.Button>, keys: Set<UInt16>) {
        defer { buttons = []; keys = []; lastGood = nil }
        return (buttons, keys)
    }
}

/// A token bucket: `burst` at once, `rate` a second after that.
struct RateLimiter {
    let rate: Double, burst: Double
    private var tokens: Double, last: TimeInterval
    init(rate: Double, burst: Double, now: TimeInterval) {
        self.rate = rate
        self.burst = burst
        tokens = burst
        last = now
    }
    mutating func allow(now: TimeInterval) -> Bool {
        tokens = min(burst, tokens + max(0, now - last) * rate)
        last = now
        guard tokens >= 1 else { return false }
        tokens -= 1
        return true
    }
}

enum RemoteAccess {
    enum Decision: Equatable { case accept, ask, refuse }
    static func decide(enabled: Bool, peer: TrustedPeer?, askEachTime: Bool) -> Decision {
        guard enabled, peer != nil else { return .refuse }
        return askEachTime ? .ask : .accept
    }
}

/// Addresses that keep failing the handshake are refused for a while.
struct AttemptLimiter {
    let maxFailures: Int
    let window: TimeInterval, lockout: TimeInterval
    private var failures: [String: [TimeInterval]] = [:]
    private var lockedUntil: [String: TimeInterval] = [:]

    init(maxFailures: Int, window: TimeInterval, lockout: TimeInterval) {
        self.maxFailures = maxFailures
        self.window = window
        self.lockout = lockout
    }
    func allows(_ address: String, at now: TimeInterval) -> Bool {
        guard let until = lockedUntil[address] else { return true }
        return now >= until
    }
    mutating func failed(_ address: String, at now: TimeInterval) {
        var list = (failures[address] ?? []).filter { now - $0 < window }
        list.append(now)
        if list.count >= maxFailures {
            lockedUntil[address] = now + lockout
            list = []
        }
        failures[address] = list
    }
    mutating func succeeded(_ address: String) {
        failures[address] = nil
    }
}
