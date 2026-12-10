import AppKit
import Network

/// A Mac using this one, over one connection (the menu bar agent's, or a window's).
@MainActor
final class SharingLink {
    let connection: RemoteConnection
    var identity: RemotePublicIdentity?
    var name = "A Mac"
    var peer: RemoteHostPeer?
    var env: MacHostEnvironment?
    /// Pairing by comparing digits, until both sides confirm.
    var confirm: PairConfirmation?
    var sas: String?
    var prompted = false
    init(connection: RemoteConnection) { self.connection = connection }
}

/// This Mac's side: paired Macs see its windows (all but secrets and untitled ones), click and
/// type in them, open its apps, and share its clipboard.
@MainActor
final class Sharing: ObservableObject {
    static let shared = Sharing()
    static let approvalLasts: TimeInterval = 12 * 3600

    @Published private(set) var links: [SharingLink] = []
    @Published private(set) var problem: String?
    let viewers = Shwoosh.viewersStore()
    private let queue = DispatchQueue(label: "shwoosh.sharing", qos: .userInteractive)
    private var listener: RemoteListener?
    private let trusted = Locked<Set<RemotePublicIdentity>>([])
    private var approved: [RemotePublicIdentity: Date] = [:]
    private var asking: Set<RemotePublicIdentity> = []
    private let awake = AwakeAssertion()
    private var timer: Timer?
    private var clipTimer: Timer?
    private var lastChange = MacClipboard.changeCount
    private var identity: RemoteSigner?
    private var settings: ShwooshSettings { Controller.shared.settings }

    func start(identity: RemoteSigner) {
        self.identity = identity
        trusted.set(Set(viewers.peers.map(\.identity)))
        timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in MainActor.assumeIsolated { Sharing.shared.tick() } }
        clipTimer = Timer.scheduledTimer(withTimeInterval: 0.5, repeats: true) { _ in MainActor.assumeIsolated { Sharing.shared.pollClipboard() } }
        apply()
    }

    var activeViewers: [SharingLink] { links.filter { $0.peer != nil } }

    func apply() {
        if settings.sharing {
            listen()
        } else {
            listener?.stop()
            listener = nil
            for l in links { l.connection.close(reason: "Sharing was turned off on \(Shwoosh.computerName).") }
        }
        for l in links { l.peer?.refresh() }
        objectWillChange.send()
    }

    func stop() {
        for l in links {
            l.peer?.end()
            l.env?.stopAll()
            l.connection.close(reason: "Shwoosh quit on \(Shwoosh.computerName).")
        }
        listener?.stop()
        awake.hold(false, reason: "")
    }

    private func listen() {
        guard listener == nil, let identity else { return }
        let trusted = trusted
        let l = RemoteListener(advertise: Shwoosh.computerName, port: RemoteAddress.defaultPort, queue: queue, role: {
            .host(identity: identity, pairing: { nil }, allowsComparing: true, isTrusted: { trusted.get().contains($0) })
        }) { conn in
            conn.onEvent = { [weak conn] e in
                guard let conn else { return }
                DispatchQueue.main.async { MainActor.assumeIsolated { Sharing.shared.event(conn, e) } }
            }
        }
        l.onFailure = { e in
            DispatchQueue.main.async { MainActor.assumeIsolated { Sharing.shared.problem = "Sharing couldn't start: \(e.localizedDescription)" } }
        }
        l.start()
        listener = l
    }

    private func link(for conn: RemoteConnection) -> SharingLink {
        if let l = links.first(where: { $0.connection === conn }) { return l }
        let l = SharingLink(connection: conn)
        links.append(l)
        return l
    }

    private func event(_ conn: RemoteConnection, _ event: RemoteSession.Event) {
        switch event {
        case .established(let peer, let pairing):
            let l = link(for: conn)
            l.identity = peer
            if pairing {
                l.confirm = PairConfirmation()
                l.sas = conn.sas
                // Its name comes in its hello: the question waits a moment for it.
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) { MainActor.assumeIsolated { Sharing.shared.promptPairing(l) } }
                return
            }
            admit(l)
        case .message(.hello(let name, _)):
            let l = link(for: conn)
            l.name = String(name.prefix(64))
            if l.confirm != nil { promptPairing(l) }
        case .message(.pairConfirm(let ok)):
            guard let l = links.first(where: { $0.connection === conn }), l.confirm != nil else { return }
            l.confirm?.remote = ok
            settlePairing(l)
        case .message(let m):
            links.first { $0.connection === conn }?.peer?.handle(m)
        case .closed:
            guard let i = links.firstIndex(where: { $0.connection === conn }) else { return }
            let l = links.remove(at: i)
            l.peer?.end()
            l.env?.stopAll()
            updateAwake()
        }
        objectWillChange.send()
    }

    // MARK: Pairing

    private func promptPairing(_ l: SharingLink) {
        guard !l.prompted, links.contains(where: { $0 === l }), let sas = l.sas else { return }
        l.prompted = true
        let alert = NSAlert()
        alert.messageText = "Pair with “\(l.name)”?"
        alert.informativeText = "Check that “\(l.name)” shows the same six digits:\n\n\(sas)\n\nOnce paired it can see and open the windows of this Mac."
        alert.addButton(withTitle: "Pair")
        alert.addButton(withTitle: "Don't Pair")
        let control = NSButton(checkboxWithTitle: "It can click and type here", target: nil, action: nil)
        control.state = settings.newMacsCanControl ? .on : .off
        alert.accessoryView = control
        NSApp.activate()
        let ok = alert.runModal() == .alertFirstButtonReturn
        guard links.contains(where: { $0 === l }) else { return }
        l.confirm?.local = ok
        l.connection.send(.pairConfirm(accepted: ok))
        if ok, let id = l.identity {
            viewers.add(TrustedPeer(name: l.name, identity: id, canControl: control.state == .on))
        }
        settlePairing(l)
    }

    private func settlePairing(_ l: SharingLink) {
        guard let c = l.confirm, let id = l.identity else { return }
        switch c.state {
        case .waiting: return
        case .refused:
            viewers.remove(id)
            l.connection.close(reason: "Not paired.")
        case .paired:
            l.confirm = nil
            trusted.set(Set(viewers.peers.map(\.identity)))
            approved[id] = Date()
            Controller.shared.toast("Paired with “\(l.name)”")
            // The viewer reconnects as a paired Mac.
        }
        objectWillChange.send()
    }

    // MARK: Who gets in

    private func admit(_ l: SharingLink) {
        guard let id = l.identity, let entry = viewers.peer(for: id) else { return l.connection.close(reason: "Not paired.") }
        l.name = entry.name
        let fresh = approved[id].map { Date().timeIntervalSince($0) < Self.approvalLasts } ?? false
        switch RemoteAccess.decide(enabled: settings.sharing, peer: entry, askEachTime: settings.askEachTime && !fresh) {
        case .refuse: l.connection.close(reason: "Not allowed.")
        case .accept: activate(l)
        case .ask: ask(l, id)
        }
    }

    private func ask(_ l: SharingLink, _ id: RemotePublicIdentity) {
        // Its other connections (one per window) wait for the same answer.
        guard !asking.contains(id) else { return }
        asking.insert(id)
        DispatchQueue.main.async {
            MainActor.assumeIsolated {
                let s = Sharing.shared
                let alert = NSAlert()
                alert.messageText = "“\(l.name)” wants to use this Mac"
                alert.informativeText = "It will see this Mac's windows\((s.viewers.peer(for: id)?.canControl ?? false) ? ", and click and type in them" : "")."
                alert.addButton(withTitle: "Allow")
                alert.addButton(withTitle: "Don't Allow")
                NSApp.activate()
                let ok = alert.runModal() == .alertFirstButtonReturn
                s.asking.remove(id)
                if ok { s.approved[id] = Date() }
                for other in s.links where other.identity == id && other.peer == nil && other.confirm == nil {
                    if ok { s.activate(other) } else { other.connection.close(reason: "Not allowed.") }
                }
            }
        }
    }

    private func activate(_ l: SharingLink) {
        guard l.peer == nil, let id = l.identity else { return }
        if !CGPreflightScreenCaptureAccess() {
            CGRequestScreenCaptureAccess()
            problem = "Turn on Screen & System Audio Recording for Shwoosh (System Settings ▸ Privacy & Security) so its windows can be seen."
        }
        if !AXIsProcessTrusted() {
            problem = "Turn on Accessibility for Shwoosh (System Settings ▸ Privacy & Security) so clicks and typing reach the windows."
        }
        let conn = l.connection
        let env = MacHostEnvironment(sink: { [weak conn] f in conn?.sendFrame(f) }, incoming: Shwoosh.incoming)
        conn.setNeedKeyframe { [weak env] w in DispatchQueue.main.async { MainActor.assumeIsolated { env?.requestKeyframe(w) } } }
        let store = viewers
        l.env = env
        l.peer = RemoteHostPeer(env: env, policy: { Controller.shared.settings.policy },
                                canControl: { store.peer(for: id)?.canControl ?? false },
                                send: { [weak conn] in conn?.send($0) })
        l.peer?.accept(hostName: Shwoosh.computerName)
        conn.send(.hostDetails(wakeMACs: LocalNetwork.macAddresses()))
        objectWillChange.send()
    }

    func disconnect(_ identity: RemotePublicIdentity) {
        for l in links where l.identity == identity { l.connection.close(reason: "\(Shwoosh.computerName) disconnected you.") }
    }
    func forget(_ identity: RemotePublicIdentity) {
        viewers.remove(identity)
        trusted.set(Set(viewers.peers.map(\.identity)))
        approved[identity] = nil
        disconnect(identity)
        objectWillChange.send()
    }
    func setControl(_ identity: RemotePublicIdentity, _ on: Bool) {
        viewers.update(identity) { $0.canControl = on }
        objectWillChange.send()
    }

    // MARK: Every second

    private func tick() {
        for l in links {
            l.peer?.refresh()
            l.env?.updateCaptures()
        }
        updateAwake()
    }

    private func updateAwake() {
        // Kept awake while another Mac has one of its windows open.
        awake.hold(links.contains { !($0.peer?.subscribed.isEmpty ?? true) }, reason: "Another Mac is using this one through Shwoosh")
    }

    /// What's copied here goes to the Macs using a window of this one (and that may control it).
    private func pollClipboard() {
        let now = MacClipboard.changeCount
        guard now != lastChange else { return }
        lastChange = now
        guard now != MacClipboard.lastWritten else { return }
        let targets = links.filter { ($0.peer?.mayReceiveClipboard ?? false) && !($0.peer?.subscribed.isEmpty ?? true) }
        guard !targets.isEmpty, let (clip, files) = MacClipboard.read(transfer: UInt32.random(in: 1...UInt32.max)) else { return }
        for l in targets {
            l.connection.send(.clipboard(clip))
            if !files.isEmpty, case .files(let t, _, _)? = clip.items.first, let sender = try? FileSender(transfer: t, files: files) {
                l.connection.sendPaced({ (try? sender.next()).flatMap { $0 }.map { .fileChunk($0) } })
            }
        }
    }
}
