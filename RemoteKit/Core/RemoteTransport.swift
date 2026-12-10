import Foundation
import Network

// Remote windows over the network: straight TCP between the two Macs, found with Bonjour on the
// local network or over peer-to-peer Wi-Fi (AWDL), so no server sits in between. TLS isn't used:
// the session's own post-quantum handshake and AES-256-GCM records do the encrypting.

enum RemoteNet {
    /// The Bonjour service type (each app sets its own).
    nonisolated(unsafe) static var serviceType = "_shwoosh._tcp"

    static func parameters(loopbackOnly: Bool = false) -> NWParameters {
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true                // a click shouldn't wait for more bytes to fill a packet
        tcp.enableKeepalive = true
        tcp.keepaliveIdle = 15
        let p = NWParameters(tls: nil, tcp: tcp)
        p.includePeerToPeer = !loopbackOnly
        if loopbackOnly { p.requiredInterfaceType = .loopback }
        return p
    }

    static func address(_ endpoint: NWEndpoint) -> String {
        switch endpoint {
        case .hostPort(let host, _):
            switch host {
            case .ipv4(let a): return "\(a)".components(separatedBy: "%").first ?? "\(a)"
            case .ipv6(let a): return "\(a)".components(separatedBy: "%").first ?? "\(a)"
            case .name(let n, _): return n
            @unknown default: return "\(host)"
            }
        default: return "\(endpoint)"
        }
    }
}

/// A session on a TCP connection. Everything happens on `queue`; `send` and `close` may be called
/// from anywhere.
final class RemoteConnection {
    let queue: DispatchQueue
    let remoteAddress: String
    /// Set before `start` (or in the listener's callback); called on `queue`.
    var onEvent: (RemoteSession.Event) -> Void = { _ in }
    /// The listener's own view of the outcome (for its attempt limiter).
    fileprivate var observer: (RemoteSession.Event) -> Void = { _ in }

    private let connection: NWConnection
    private let session: RemoteSession
    private let handshakeTimeout: TimeInterval
    private let keepalive: TimeInterval
    private var lastHeard = Date()
    private var keepaliveTimer: DispatchSourceTimer?
    private var unsent = 0
    private var finished = false
    /// Alive from `start` until the connection ends, whoever else holds it.
    private var keepAlive: RemoteConnection?

    /// Bytes handed to the network not yet sent: video holds back when this grows.
    var pendingBytes: Int { dispatchPrecondition(condition: .onQueue(queue)); return unsent }
    var peer: RemotePublicIdentity? { session.peer }
    /// Pairing by comparing: the six digits to show. (Read from any thread but the queue's.)
    var sas: String? { queue.sync { session.sas } }
    var isOpen: Bool { session.state == .open }

    static func connect(to endpoint: NWEndpoint, queue: DispatchQueue, handshakeTimeout: TimeInterval = 10,
                        loopbackOnly: Bool = false, role: RemoteSession.Role) -> RemoteConnection {
        RemoteConnection(connection: NWConnection(to: endpoint, using: RemoteNet.parameters(loopbackOnly: loopbackOnly)), queue: queue,
                         handshakeTimeout: handshakeTimeout, role: role)
    }

    init(connection: NWConnection, queue: DispatchQueue, handshakeTimeout: TimeInterval, keepalive: TimeInterval = 15,
         role: RemoteSession.Role) {
        self.connection = connection
        self.queue = queue
        self.handshakeTimeout = handshakeTimeout
        self.keepalive = keepalive
        remoteAddress = RemoteNet.address(connection.endpoint)
        session = RemoteSession(role: role)
        session.output = { [weak self] in self?.write($0) }
        session.onEvent = { [weak self] in self?.handle($0) }
    }

    func start() {
        keepAlive = self
        connection.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                self.session.start()
                self.receive()
            case .failed, .cancelled:
                self.session.disconnected()
            default: break
            }
        }
        connection.start(queue: queue)
        queue.asyncAfter(deadline: .now() + handshakeTimeout) { [weak self] in
            guard let self, self.session.state != .open else { return }
            self.session.disconnected()
        }
    }

    func send(_ message: RemoteMessage) {
        queue.async { self.session.send(message) }
    }

    func close(reason: String) {
        queue.async { self.session.close(reason: reason) }
    }

    /// Called on the queue when a window that lost frames needs a key frame.
    private var onNeedKeyframe: (UInt32) -> Void = { _ in }
    func setNeedKeyframe(_ f: @escaping (UInt32) -> Void) { queue.async { self.onNeedKeyframe = f } }
    private var video = VideoBackpressure(limit: 6 * 1024 * 1024)
    func sendFrame(_ frame: RemoteVideoFrame) {
        queue.async {
            guard self.session.state == .open, self.video.admit(frame, unsent: self.unsent) else { return }
            self.session.send(.frame(frame))
        }
    }

    /// Sends a stream of messages (a file's chunks) as fast as the network takes them, without
    /// queueing more than a few megabytes: `next` is asked for each one, nil when done.
    func sendPaced(_ next: @escaping () -> RemoteMessage?, done: @escaping () -> Void = {}) {
        queue.async {
            self.paced.append((next, done))
            self.pump()
        }
    }
    private var paced: [(next: () -> RemoteMessage?, done: () -> Void)] = []
    private static let pacedBacklog = 4 * 1024 * 1024
    private func pump() {
        while let current = paced.first, session.state == .open, unsent < Self.pacedBacklog {
            guard let m = current.next() else {
                paced.removeFirst()
                current.done()
                continue
            }
            session.send(m)
        }
    }

    private func receive() {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 1 << 20) { [weak self] data, _, complete, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                self.lastHeard = Date()
                self.session.receive(data)
            }
            if complete || error != nil {
                self.session.disconnected()
            } else if self.session.state != .closed {
                self.receive()
            }
        }
    }

    private func write(_ bytes: Data) {
        unsent += bytes.count
        connection.send(content: bytes, completion: .contentProcessed { [weak self] _ in
            guard let self else { return }
            self.unsent -= bytes.count
            for w in self.video.drained(unsent: self.unsent) { self.onNeedKeyframe(w) }
            if !self.paced.isEmpty { self.pump() }
        })
    }

    private func handle(_ event: RemoteSession.Event) {
        switch event {
        case .established:
            startKeepalive()
        case .message(.ping(let n)):
            session.send(.pong(n))
        case .closed:
            finish()
        default: break
        }
        observer(event)
        onEvent(event)
        if case .closed = event {
            // Nothing more will come: let go of the callbacks (and what they hold).
            onEvent = { _ in }
            observer = { _ in }
            onNeedKeyframe = { _ in }
            paced = []
        }
    }

    private func startKeepalive() {
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now() + keepalive, repeating: keepalive)
        t.setEventHandler { [weak self] in
            guard let self else { return }
            if Date().timeIntervalSince(self.lastHeard) > self.keepalive * 3 {
                self.session.disconnected()
            } else {
                self.session.send(.ping(UInt64(Date().timeIntervalSince1970)))
            }
        }
        t.resume()
        keepaliveTimer = t
    }

    /// Whatever was queued (a bye, a refusal) goes out, then the connection ends.
    private func finish() {
        guard !finished else { return }
        finished = true
        keepaliveTimer?.cancel()
        keepaliveTimer = nil
        connection.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { [connection] _ in
            connection.cancel()
        })
        queue.asyncAfter(deadline: .now() + 2) { [self] in
            connection.cancel()
            keepAlive = nil
        }
    }
}

/// Video is dropped rather than queued when the network can't keep up, so input stays quick.
/// A window that lost frames shows nothing new until a key frame: one is asked for once the
/// backlog has half drained, never in a loop while it's still full.
struct VideoBackpressure {
    let limit: Int
    private var waiting: Set<UInt32> = []
    private var asked: Set<UInt32> = []
    init(limit: Int) { self.limit = limit }

    mutating func admit(_ frame: RemoteVideoFrame, unsent: Int) -> Bool {
        if unsent > limit {
            waiting.insert(frame.window)
            if frame.keyframe { asked.remove(frame.window) }
            return false
        }
        if waiting.contains(frame.window) {
            guard frame.keyframe else { return false }
            waiting.remove(frame.window)
            asked.remove(frame.window)
        }
        return true
    }

    /// Windows to ask a key frame for, now that the backlog is `unsent`.
    mutating func drained(unsent: Int) -> [UInt32] {
        guard !waiting.isEmpty, unsent <= limit / 2 else { return [] }
        let ask = waiting.subtracting(asked).sorted()
        asked.formUnion(ask)
        return ask
    }
}

/// The host's listener: one `RemoteConnection` per viewer. Addresses that keep failing the
/// handshake are refused for a while.
final class RemoteListener {
    private let queue: DispatchQueue
    private let advertise: String?
    private let loopbackOnly: Bool
    private let handshakeTimeout: TimeInterval
    private let role: () -> RemoteSession.Role?
    private let onConnection: (RemoteConnection) -> Void
    private var listener: NWListener?
    private var limiter: AttemptLimiter
    private let lock = NSLock()
    private var _port: UInt16?
    private var _refused = 0
    /// Called on the queue when the listener fails (the port is taken, the network went away).
    var onFailure: (Error) -> Void = { _ in }

    var port: UInt16? { lock.lock(); defer { lock.unlock() }; return _port }
    var refusedConnections: Int { lock.lock(); defer { lock.unlock() }; return _refused }

    /// Tried first (so a Mac added by address finds it); any free port if it's taken.
    private let preferredPort: UInt16?

    /// `advertise`: the Bonjour name to be found by (nil: not advertised).
    init(advertise: String?, loopbackOnly: Bool = false, port: UInt16? = nil, queue: DispatchQueue, handshakeTimeout: TimeInterval = 10,
         limiter: AttemptLimiter = AttemptLimiter(maxFailures: 5, window: 300, lockout: 900),
         role: @escaping () -> RemoteSession.Role?, onConnection: @escaping (RemoteConnection) -> Void) {
        self.advertise = advertise
        self.loopbackOnly = loopbackOnly
        preferredPort = port
        self.queue = queue
        self.handshakeTimeout = handshakeTimeout
        self.limiter = limiter
        self.role = role
        self.onConnection = onConnection
    }

    func start() {
        guard listener == nil else { return }
        let params = RemoteNet.parameters(loopbackOnly: loopbackOnly)
        let fixed = preferredPort.flatMap(NWEndpoint.Port.init(rawValue:)).flatMap { try? NWListener(using: params, on: $0) }
        guard let l = fixed ?? (try? NWListener(using: params)) else { return }
        if let advertise { l.service = NWListener.Service(name: advertise, type: RemoteNet.serviceType) }
        l.stateUpdateHandler = { [weak self, weak l] state in
            guard let self else { return }
            switch state {
            case .ready:
                self.lock.lock(); self._port = l?.port?.rawValue; self.lock.unlock()
            case .failed(let e):
                self.onFailure(e)
            default: break
            }
        }
        l.newConnectionHandler = { [weak self] c in self?.accept(c) }
        l.start(queue: queue)
        listener = l
    }

    func stop() {
        listener?.cancel()
        listener = nil
        lock.lock(); _port = nil; lock.unlock()
    }

    private func accept(_ c: NWConnection) {
        let address = RemoteNet.address(c.endpoint)
        let now = Date().timeIntervalSince1970
        guard limiter.allows(address, at: now), let role = role() else {
            lock.lock(); _refused += 1; lock.unlock()
            c.cancel()
            return
        }
        let conn = RemoteConnection(connection: c, queue: queue, handshakeTimeout: handshakeTimeout, role: role)
        var opened = false
        conn.observer = { [weak self] e in
            guard let self else { return }
            switch e {
            case .established:
                opened = true
                self.limiter.succeeded(address)
            case .closed where !opened:
                self.limiter.failed(address, at: Date().timeIntervalSince1970)
            default: break
            }
        }
        onConnection(conn)
        conn.start()
    }
}

/// Finds hosts on the local network and over peer-to-peer Wi-Fi.
final class RemoteBrowser {
    struct Host: Hashable {
        let name: String
        let endpoint: NWEndpoint
    }
    private let queue: DispatchQueue
    private var browser: NWBrowser?
    /// Called on the queue with every host found so far.
    var onChange: ([Host]) -> Void = { _ in }

    init(queue: DispatchQueue) { self.queue = queue }

    func start() {
        guard browser == nil else { return }
        let b = NWBrowser(for: .bonjour(type: RemoteNet.serviceType, domain: nil), using: RemoteNet.parameters())
        b.browseResultsChangedHandler = { [weak self] results, _ in
            let hosts = results.compactMap { r -> Host? in
                guard case .service(let name, _, _, _) = r.endpoint else { return nil }
                return Host(name: name, endpoint: r.endpoint)
            }
            self?.onChange(Array(Set(hosts)).sorted { $0.name < $1.name })
        }
        b.start(queue: queue)
        browser = b
    }

    func stop() {
        browser?.cancel()
        browser = nil
    }
}
