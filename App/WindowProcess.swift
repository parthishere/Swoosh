import AppKit
import Network

/// One remote window, in a process of its own: its own Dock icon (the real app's, badged in its
/// Mac's colour) and ⌘Tab entry. ⌘Q here closes it; logging out or restarting keeps it, to reopen.
@MainActor
final class WindowProcess: NSObject, NSApplicationDelegate {
    private var record: OpenWindowRecord
    private var host: TrustedPeer?
    private var identity: RemoteSigner?
    private let queue = DispatchQueue(label: "shwoosh.window", qos: .userInteractive)
    private var connection: RemoteConnection?
    private var viewer: RemoteWindowViewer?
    private let model = RemoteViewerModel()
    private var subscribed: UInt32?
    private var sized = false
    private var backoff = ReconnectBackoff()
    private var attempt = 0
    private var echo = ClipboardEcho()
    private var lastChange = MacClipboard.changeCount
    private var receiving: FileReceiver?
    private var receivingClip: RemoteClipboard?
    private var sending: [UInt32: Int] = [:]
    private var keepRecord = false
    private var hostName: String { model.hostName ?? record.hostName }

    init(record: OpenWindowRecord) { self.record = record }

    func applicationDidFinishLaunching(_ n: Notification) {
        NSApp.setActivationPolicy(.regular)
        RemoteNet.serviceType = Shwoosh.serviceType
        buildMenu()
        host = Shwoosh.hostsStore().peers.first { $0.identity.fingerprint == record.host }
        guard let host, let id = try? Shwoosh.loadIdentity() else {
            let a = NSAlert()
            a.messageText = "This window's Mac isn't paired any more."
            a.runModal()
            Shwoosh.openWindows().remove(record)
            NSApp.terminate(nil)
            return
        }
        identity = id
        let color = Shwoosh.color(for: host.identity.fingerprint)
        let placeholder = RemoteWindowInfo(id: record.window, app: record.app, bundleID: record.bundleID, title: record.title, width: 1100, height: 720)
        let v = RemoteWindowViewer(info: placeholder, hostName: host.name, color: color) { [weak self] m in self?.connection?.send(m) }
        v.onClose = { NSApp.terminate(nil) }
        v.onDropFiles = { [weak self] urls in self?.send(files: urls, dropped: true) }
        viewer = v
        v.setStatus("Connecting to \(host.name)…")
        v.show()
        NSApp.applicationIconImage = DockBadge.icon(NSApp.applicationIconImage, color: color)
        model.onFrame = { [weak self] f in
            guard let self, f.window == self.subscribed else { return }
            self.viewer?.show(f)
        }
        model.onWindowClosed = { [weak self] id in
            guard let self, id == self.subscribed else { return }
            // Closed on the other Mac: closed here too.
            Shwoosh.openWindows().remove(self.record)
            NSApp.terminate(nil)
        }
        DistributedNotificationCenter.default().addObserver(forName: .init("shwoosh.quit-windows"), object: nil, queue: .main) { _ in
            MainActor.assumeIsolated {
                guard let me = NSApp.delegate as? WindowProcess else { return }
                me.keepRecord = true
                NSApp.terminate(nil)
            }
        }
        connect()
    }

    private func buildMenu() {
        let main = NSMenu()
        let appItem = NSMenuItem()
        let appMenu = NSMenu()
        appMenu.addItem(withTitle: "Close This Window", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appItem.submenu = appMenu
        main.addItem(appItem)
        NSApp.mainMenu = main
    }

    // MARK: The connection

    private func connect() {
        guard let host, let identity else { return }
        let choices = Shwoosh.endpoints(for: host)
        let choice = choices[attempt % choices.count]
        attempt += 1
        let conn = RemoteConnection.connect(to: choice.endpoint, queue: queue, role: .viewer(identity: identity, mode: .paired(expecting: host.identity)))
        connection = conn
        conn.onEvent = { [weak conn] e in
            guard let conn else { return }
            DispatchQueue.main.async { MainActor.assumeIsolated { (NSApp.delegate as? WindowProcess)?.event(conn, e) } }
        }
        conn.start()
    }

    private func event(_ conn: RemoteConnection, _ e: RemoteSession.Event) {
        guard conn === connection else { return }
        switch e {
        case .established:
            backoff.reset()
            subscribed = nil
            viewer?.setStatus("Opening \(record.app) on \(hostName)…")
            conn.send(.hello(name: Shwoosh.computerName, version: 1))
            conn.send(.requestIcon(bundleID: record.bundleID))
        case .message(let m):
            message(m)
        case .closed:
            connection = nil
            subscribed = nil
            let wait = backoff.next()
            viewer?.setStatus("Reconnecting to \(hostName)…")
            DispatchQueue.main.asyncAfter(deadline: .now() + wait) { [weak self] in
                MainActor.assumeIsolated { if self?.connection == nil { self?.connect() } }
            }
        }
    }

    private func message(_ m: RemoteMessage) {
        switch m {
        case .windows(let list):
            model.handle(m)
            guard let w = WindowMatcher.match(record, in: list) else {
                viewer?.setStatus("Waiting for \(record.app) on \(hostName)…")
                return
            }
            if w.id != record.window || w.title != record.title {
                let updated = OpenWindowRecord(host: record.host, hostName: hostName, window: w.id, bundleID: w.bundleID, app: w.app, title: w.title)
                Shwoosh.openWindows().replace(record, with: updated)
                record = updated
            }
            viewer?.update(w) { [weak self] in self?.connection?.send($0) }
            if !sized {
                sized = true
                let visible = viewer?.window.screen?.visibleFrame.size ?? CGSize(width: 1440, height: 900)
                let scale = min(1, visible.width * 0.95 / max(1, w.width), visible.height * 0.95 / max(1, w.height))
                viewer?.window.setContentSize(NSSize(width: w.width * scale, height: w.height * scale))
                viewer?.window.center()
            }
            if subscribed != w.id {
                if let old = subscribed { connection?.send(.unsubscribe(window: old)) }
                subscribed = w.id
                connection?.send(.subscribe(window: w.id))
                viewer?.setStatus(nil)
            }
        case .icon(let id, let png):
            guard id == record.bundleID, let image = NSImage(data: png), let host else { return }
            NSApp.applicationIconImage = DockBadge.icon(image, color: Shwoosh.color(for: host.identity.fingerprint))
        case .clipboard(let c):
            clipboard(c)
        case .fileChunk(let chunk):
            guard let r = receiving, chunk.transfer == r.transfer else { return }
            do {
                if let urls = try r.receive(chunk), let clip = receivingClip {
                    receiving = nil
                    echo.received(digest: ClipboardFilter.digest(clip))
                    MacClipboard.writeRemembering(clip, files: urls)
                    lastChange = MacClipboard.changeCount
                }
            } catch {
                receiving = nil
            }
        case .transferDone(let t, let ok):
            guard sending.removeValue(forKey: t) != nil else { return }
            viewer?.flash(ok ? "Copied to \(hostName): ready to paste with ⌘V" : "Couldn't copy the files to \(hostName)")
        case .denied(let reason):
            viewer?.flash(reason)
        case .bye(let reason) where reason != "closed":
            viewer?.setStatus(reason)
        default:
            model.handle(m)
        }
    }

    // MARK: The clipboard follows you in and out

    /// Copied on the other Mac while working in its window: it's on this Mac's clipboard too.
    private func clipboard(_ c: RemoteClipboard) {
        guard NSApp.isActive else { return }
        if let files = c.items.first(where: { if case .files = $0 { return true }; return false }) {
            receiving?.discard()
            receiving = try? FileReceiver(item: files, into: Shwoosh.incoming.appendingPathComponent(UUID().uuidString), maxTotal: RemoteHostPeer.maxTransfer)
            receivingClip = c
            return
        }
        echo.received(digest: ClipboardFilter.digest(c))
        MacClipboard.writeRemembering(c, files: [])
        lastChange = MacClipboard.changeCount
    }

    /// Coming into the window: what was copied here goes to the other Mac.
    func applicationDidBecomeActive(_ n: Notification) {
        let now = MacClipboard.changeCount
        guard now != lastChange, now != MacClipboard.lastWritten, connection != nil else { return }
        lastChange = now
        let transfer = UInt32.random(in: 1...UInt32.max)
        guard let (clip, files) = MacClipboard.read(transfer: transfer), echo.shouldSend(digest: ClipboardFilter.digest(clip)) else { return }
        if files.isEmpty {
            connection?.send(.clipboard(clip))
        } else {
            send(files: files, dropped: false)
        }
    }

    private func send(files: [URL], dropped: Bool) {
        let transfer = UInt32.random(in: 1...UInt32.max)
        guard let conn = connection, let sender = try? FileSender(transfer: transfer, files: files) else {
            viewer?.flash("Only files can be copied across, not folders")
            return
        }
        sending[transfer] = files.count
        conn.send(.clipboard(RemoteClipboard(items: [sender.item], dropped: dropped)))
        conn.sendPaced({ (try? sender.next()).flatMap { $0 }.map { .fileChunk($0) } })
        if dropped { viewer?.flash("Copying \(files.count == 1 ? files[0].lastPathComponent : "\(files.count) files") to \(hostName)…") }
    }

    // MARK: Quitting

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        let reason = NSAppleEventManager.shared().currentAppleEvent?.attributeDescriptor(forKeyword: AEKeyword(kAEQuitReason))?.typeCodeValue
        let code = reason.map { v -> String in
            String(bytes: [UInt8(v >> 24 & 0xFF), UInt8(v >> 16 & 0xFF), UInt8(v >> 8 & 0xFF), UInt8(v & 0xFF)], encoding: .ascii) ?? ""
        }
        // Closed on purpose: forgotten. Logging out or restarting: reopened next time.
        if !keepRecord && QuitReason.classify(aeReason: code) == .user { Shwoosh.openWindows().remove(record) }
        viewer?.close(fromHost: true)
        connection?.close(reason: "closed")
        return .terminateNow
    }
}
