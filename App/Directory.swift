import AppKit
import Network

/// A paired Mac, as the menu bar agent knows it: one connection kept open for its list of
/// windows and apps (the picker's), reconnecting by itself.
@MainActor
final class HostLink: Identifiable {
    enum State: Equatable { case connecting, connected, unreachable }
    var host: TrustedPeer
    let fingerprint: String
    nonisolated var id: String { fingerprint }
    var state: State = .connecting
    var connection: RemoteConnection?
    let model = RemoteViewerModel()
    var thumbnails: [UInt32: NSImage] = [:]
    var backoff = ReconnectBackoff()
    var attempt = 0
    var retry: DispatchWorkItem?
    init(host: TrustedPeer) {
        self.host = host
        fingerprint = host.identity.fingerprint
    }
    var name: String { model.hostName ?? host.name }
    var color: NSColor { Shwoosh.color(for: host.identity.fingerprint) }
    var pickerHost: PickerHost {
        PickerHost(fingerprint: host.identity.fingerprint, name: name, windows: model.windows, apps: model.apps)
    }
}

/// The Macs this one uses: paired ones (kept connected), ones nearby to pair with, pairing by
/// comparing six digits, waking, and opening their windows here.
@MainActor
final class Directory: ObservableObject {
    static let shared = Directory()
    @Published private(set) var links: [HostLink] = []
    @Published private(set) var nearby: [RemoteBrowser.Host] = []
    @Published var problem: String?
    let hosts = Shwoosh.hostsStore()
    let usage = Shwoosh.usage()
    private let queue = DispatchQueue(label: "shwoosh.directory", qos: .userInteractive)
    private var browser: RemoteBrowser?
    private var identity: RemoteSigner?
    private var pairing: [RemoteConnection] = []
    private var thumbTimer: Timer?
    /// Window processes this agent started, by the window they show.
    private var processes: [String: NSRunningApplication] = [:]

    func start(identity: RemoteSigner) {
        self.identity = identity
        let b = RemoteBrowser(queue: queue)
        b.onChange = { found in
            DispatchQueue.main.async { MainActor.assumeIsolated { Directory.shared.found(found) } }
        }
        b.start()
        browser = b
        for h in hosts.peers { connect(h) }
    }

    private func found(_ hosts: [RemoteBrowser.Host]) {
        nearby = hosts.filter { $0.name != Shwoosh.computerName }
        // A paired Mac that just turned up: try it now rather than at the next retry.
        for l in links where l.state == .unreachable && nearby.contains(where: { $0.name == l.host.name }) { reconnect(l, after: 0) }
    }

    var unpairedNearby: [RemoteBrowser.Host] {
        nearby.filter { h in !hosts.peers.contains { $0.name == h.name } }
    }

    // MARK: Staying connected

    private func connect(_ host: TrustedPeer) {
        let l = links.first { $0.host.identity == host.identity } ?? {
            let l = HostLink(host: host)
            l.model.onChange = { [weak self] in self?.objectWillChange.send() }
            l.model.onAutoOpen = { [weak self, weak l] w in
                guard let self, let l else { return }
                self.open(window: w, on: l)
            }
            links.append(l)
            return l
        }()
        dial(l)
    }

    private func dial(_ l: HostLink) {
        guard let identity else { return }
        let choices = Shwoosh.endpoints(for: l.host)
        let choice = choices[l.attempt % choices.count]
        l.attempt += 1
        l.state = .connecting
        let conn = RemoteConnection.connect(to: choice.endpoint, queue: queue, role: .viewer(identity: identity, mode: .paired(expecting: l.host.identity)))
        l.connection = conn
        conn.onEvent = { [weak conn] e in
            guard let conn else { return }
            DispatchQueue.main.async { MainActor.assumeIsolated { Directory.shared.event(l, conn, e) } }
        }
        conn.start()
        objectWillChange.send()
    }

    private func reconnect(_ l: HostLink, after delay: TimeInterval) {
        l.retry?.cancel()
        let work = DispatchWorkItem { [weak l] in
            guard let l else { return }
            MainActor.assumeIsolated {
                guard Directory.shared.links.contains(where: { $0 === l }), l.state != .connected else { return }
                Directory.shared.dial(l)
            }
        }
        l.retry = work
        DispatchQueue.main.asyncAfter(deadline: .now() + delay, execute: work)
    }

    private func event(_ l: HostLink, _ conn: RemoteConnection, _ event: RemoteSession.Event) {
        guard l.connection === conn else { return }
        switch event {
        case .established:
            l.state = .connected
            l.backoff.reset()
            conn.send(.hello(name: Shwoosh.computerName, version: 1))
        case .message(.hostDetails(let macs)):
            hosts.update(l.host.identity) { $0.wakeMACs = macs }
            l.host.wakeMACs = macs
        case .message(.thumbnail(let id, let jpeg)):
            l.thumbnails[id] = NSImage(data: jpeg)
        case .message(.hello(let name, _)):
            l.model.handle(.hello(name: name, version: 1))
            if name != l.host.name { hosts.update(l.host.identity) { $0.name = name }; l.host.name = name }
        case .message(.bye(let reason)) where reason != "closed":
            problem = reason
        case .message(let m):
            l.model.handle(m)
        case .closed:
            l.connection = nil
            l.state = .unreachable
            l.thumbnails = [:]
            reconnect(l, after: l.backoff.next())
        }
        objectWillChange.send()
    }

    // MARK: Pairing

    /// Pairs with a Mac nearby (or at an address): both show six digits, the user confirms on both.
    func pair(endpoint: NWEndpoint, name: String, address: RemoteAddress?) {
        guard let identity else { return }
        problem = nil
        let conn = RemoteConnection.connect(to: endpoint, queue: queue, role: .viewer(identity: identity, mode: .compare))
        pairing.append(conn)
        var confirm = PairConfirmation()
        var peer: RemotePublicIdentity?
        func settle() {
            switch confirm.state {
            case .waiting: return
            case .refused:
                conn.close(reason: "Not paired.")
            case .paired:
                guard let peer else { return }
                let entry = TrustedPeer(name: name, identity: peer, canControl: true, address: address)
                hosts.add(entry)
                conn.close(reason: "closed")
                Controller.shared.toast("Paired with “\(name)”")
                connect(entry)
            }
            objectWillChange.send()
        }
        conn.onEvent = { [weak conn] e in
            DispatchQueue.main.async {
                MainActor.assumeIsolated {
                    guard let conn else { return }
                    switch e {
                    case .established(let p, _):
                        peer = p
                        conn.send(.hello(name: Shwoosh.computerName, version: 1))
                        let alert = NSAlert()
                        alert.messageText = "Pair with “\(name)”?"
                        alert.informativeText = "Check that “\(name)” shows the same six digits, and choose Pair there too:\n\n\(conn.sas ?? "—")"
                        alert.addButton(withTitle: "Pair")
                        alert.addButton(withTitle: "Cancel")
                        NSApp.activate()
                        let ok = alert.runModal() == .alertFirstButtonReturn
                        confirm.local = ok
                        conn.send(.pairConfirm(accepted: ok))
                        settle()
                    case .message(.pairConfirm(let ok)):
                        confirm.remote = ok
                        settle()
                    case .closed(let error):
                        Directory.shared.pairing.removeAll { $0 === conn }
                        if confirm.state == .waiting {
                            Directory.shared.problem = error == .authenticationFailed
                                ? "“\(name)” isn't sharing. Turn on Share this Mac in Shwoosh there."
                                : "Pairing with “\(name)” didn't finish."
                        } else if confirm.state == .refused {
                            Directory.shared.problem = "Not paired with “\(name)”."
                        }
                    default: break
                    }
                }
            }
        }
        conn.start()
    }

    func pair(nearby host: RemoteBrowser.Host) { pair(endpoint: host.endpoint, name: host.name, address: nil) }

    func pair(address text: String) {
        guard let a = RemoteAddress(parsing: text) else {
            problem = "“\(text)” isn't an address: type an IP address or host name, with a port if it isn't \(RemoteAddress.defaultPort)."
            return
        }
        pair(endpoint: NWEndpointChoice.address(a).endpoint, name: a.host, address: a)
    }

    func forget(_ l: HostLink) {
        l.retry?.cancel()
        l.connection?.close(reason: "closed")
        links.removeAll { $0 === l }
        hosts.remove(l.host.identity)
        objectWillChange.send()
    }

    func wake(_ l: HostLink) {
        WakeSender.wake(l.host.wakeMACs ?? [])
        Controller.shared.toast("Waking “\(l.name)”…")
        // Give it a few seconds, then try.
        reconnect(l, after: 3)
    }

    /// Wakes the Macs whose windows are about to be reopened.
    func wakeHosts(of records: [OpenWindowRecord]) {
        for r in Set(records.map(\.host)) {
            if let h = hosts.peers.first(where: { $0.identity.fingerprint == r }) { WakeSender.wake(h.wakeMACs ?? []) }
        }
    }

    // MARK: The picker's data

    var pickerHosts: [PickerHost] { links.filter { $0.state == .connected }.map(\.pickerHost) }

    func pickerVisible(_ on: Bool) {
        thumbTimer?.invalidate()
        thumbTimer = nil
        guard on else { return }
        let ask = { MainActor.assumeIsolated { for l in Directory.shared.links where l.state == .connected { l.connection?.send(.requestThumbnails) } } }
        ask()
        thumbTimer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { _ in ask() }
    }

    func thumbnail(_ item: PickerItem) -> NSImage? {
        guard case .window(let w) = item.kind else { return nil }
        return links.first { $0.host.identity.fingerprint == item.host }?.thumbnails[w.id]
    }

    func open(_ item: PickerItem) {
        guard let l = links.first(where: { $0.host.identity.fingerprint == item.host }) else { return }
        usage.opened(UsageRanking.key(host: item.host, bundleID: item.bundleID))
        switch item.kind {
        case .window(let w): open(window: w, on: l)
        case .app(let a):
            l.model.expectWindow(of: a.bundleID)
            l.connection?.send(.launch(bundleID: a.bundleID))
            Controller.shared.toast("Opening \(a.name) on “\(l.name)”…")
        }
    }

    func open(window w: RemoteWindowInfo, on l: HostLink) {
        let r = OpenWindowRecord(host: l.host.identity.fingerprint, hostName: l.name, window: w.id, bundleID: w.bundleID, app: w.app, title: w.title)
        let key = "\(r.host)|\(r.window)"
        if let p = processes[key], !p.isTerminated {
            p.activate()
            return
        }
        Shwoosh.openWindows().add(r)
        spawn(r)
    }

    func spawn(_ r: OpenWindowRecord) {
        guard let data = try? JSONEncoder().encode(r) else { return }
        let cfg = NSWorkspace.OpenConfiguration()
        cfg.createsNewApplicationInstance = true
        cfg.arguments = ["--window", data.base64EncodedString()]
        let key = "\(r.host)|\(r.window)"
        NSWorkspace.shared.openApplication(at: Bundle.main.bundleURL, configuration: cfg) { app, _ in
            guard let app else { return }
            DispatchQueue.main.async { MainActor.assumeIsolated { Directory.shared.processes[key] = app } }
        }
    }

    /// Reopens the windows that were open when Shwoosh (or the Mac) last stopped.
    func restoreWindows() {
        let records = Shwoosh.openWindows().records
        guard !records.isEmpty else { return }
        wakeHosts(of: records)
        for r in records { spawn(r) }
    }

    func stop() {
        for l in links { l.retry?.cancel(); l.connection?.close(reason: "closed") }
        browser?.stop()
    }
}

extension RemoteBrowser.Host: Identifiable {
    var id: String { name }
}
