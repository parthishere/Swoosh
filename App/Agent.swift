import AppKit
import SwiftUI

/// The menu bar agent: sharing this Mac, the Macs it uses, the picker and its shortcut.
@MainActor
final class Controller: ObservableObject {
    static let shared = Controller()
    @Published var settings = ShwooshSettings.load() {
        didSet {
            guard settings != oldValue else { return }
            settings.save()
            if settings.hotkey != oldValue.hotkey { registerHotkey() }
            if settings.launchAtLogin != oldValue.launchAtLogin { LaunchAtLogin.set(settings.launchAtLogin) }
            Sharing.shared.apply()
        }
    }
    @Published private(set) var identity: RemoteSigner?
    @Published var problem: String?
    private var hotkey: GlobalHotkey?

    func start() {
        RemoteNet.serviceType = Shwoosh.serviceType
        do {
            let id = try Shwoosh.loadIdentity()
            identity = id
            Sharing.shared.start(identity: id)
            Directory.shared.start(identity: id)
        } catch {
            problem = "This Mac's key couldn't be made or read: \(error.localizedDescription)"
        }
        registerHotkey()
        Directory.shared.restoreWindows()
    }

    func registerHotkey() {
        hotkey = nil
        hotkey = GlobalHotkey(settings.hotkey) { MainActor.assumeIsolated { PickerPanel.shared.toggle() } }
        if hotkey == nil { problem = "\(settings.hotkey.description) is taken by another app: choose another shortcut." }
    }

    var fingerprint: String { identity?.publicIdentity.shortFingerprint ?? "—" }

    func toast(_ text: String) { Toast.shared.show(text) }

    func quit() {
        // The windows close too, but are remembered: they reopen with Shwoosh.
        DistributedNotificationCenter.default().postNotificationName(.init("shwoosh.quit-windows"), object: nil, deliverImmediately: true)
        Sharing.shared.stop()
        Directory.shared.stop()
        NSApp.terminate(nil)
    }
}

/// A note at the top of the screen for a couple of seconds.
@MainActor
final class Toast {
    static let shared = Toast()
    private var panel: NSPanel?
    private var serial = 0
    func show(_ text: String) {
        let label = NSTextField(labelWithString: text)
        label.font = .systemFont(ofSize: 13, weight: .medium)
        label.sizeToFit()
        let size = NSSize(width: label.frame.width + 32, height: 34)
        let p = panel ?? NSPanel(contentRect: .zero, styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: false)
        p.level = .statusBar
        p.isOpaque = false
        p.backgroundColor = .clear
        p.ignoresMouseEvents = true
        let box = NSVisualEffectView(frame: NSRect(origin: .zero, size: size))
        box.material = .hudWindow
        box.state = .active
        box.wantsLayer = true
        box.layer?.cornerRadius = 10
        label.frame.origin = NSPoint(x: 16, y: (size.height - label.frame.height) / 2)
        box.addSubview(label)
        p.contentView = box
        let f = NSScreen.main?.visibleFrame ?? .zero
        p.setFrame(NSRect(x: f.midX - size.width / 2, y: f.maxY - size.height - 12, width: size.width, height: size.height), display: true)
        p.orderFrontRegardless()
        panel = p
        serial += 1
        let s = serial
        DispatchQueue.main.asyncAfter(deadline: .now() + 2.5) { [weak self] in
            MainActor.assumeIsolated { if self?.serial == s { self?.panel?.orderOut(nil) } }
        }
    }
}

@MainActor
final class AgentDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private var item: NSStatusItem?
    private var settingsWindow: NSWindow?

    func applicationDidFinishLaunching(_ n: Notification) {
        NSApp.setActivationPolicy(.accessory)
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        item.button?.image = NSImage(systemSymbolName: "macwindow.on.rectangle", accessibilityDescription: "Shwoosh")
        let menu = NSMenu()
        menu.delegate = self
        item.menu = menu
        self.item = item
        Controller.shared.start()
        if !FileManager.default.fileExists(atPath: ShwooshSettings.url.path) {
            Controller.shared.settings.save()
            showSettings()
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showSettings()
        return false
    }

    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()
        let c = Controller.shared
        menu.addItem(ClosureMenuItem(title: "Open a Window…    \(c.settings.hotkey.description)") { PickerPanel.shared.present() })
        menu.addItem(.separator())
        let d = Directory.shared
        if d.links.isEmpty {
            menu.addItem(ClosureMenuItem(title: "Pair a Mac…") { [weak self] in self?.showSettings() })
        }
        for l in d.links {
            let state: String = switch l.state {
            case .connected: "connected"
            case .connecting: "connecting…"
            case .unreachable: "asleep or away"
            }
            let header = NSMenuItem(title: "\(l.name) — \(state)", action: nil, keyEquivalent: "")
            header.image = NSImage(systemSymbolName: "circle.fill", accessibilityDescription: nil)?
                .withSymbolConfiguration(.init(paletteColors: [l.color]))
            header.isEnabled = false
            menu.addItem(header)
            if l.state != .connected, !(l.host.wakeMACs ?? []).isEmpty {
                menu.addItem(ClosureMenuItem(title: "    Wake \(l.name)") { Directory.shared.wake(l) })
            }
        }
        menu.addItem(.separator())
        let share = ClosureMenuItem(title: "Share This Mac") { Controller.shared.settings.sharing.toggle() }
        share.state = c.settings.sharing ? .on : .off
        menu.addItem(share)
        for v in Sharing.shared.activeViewers {
            menu.addItem(ClosureMenuItem(title: "    Disconnect \(v.name)") { if let id = v.identity { Sharing.shared.disconnect(id) } })
        }
        menu.addItem(.separator())
        menu.addItem(ClosureMenuItem(title: "Settings…") { [weak self] in self?.showSettings() })
        menu.addItem(ClosureMenuItem(title: "Quit Shwoosh") { Controller.shared.quit() })
    }

    func showSettings() {
        if settingsWindow == nil {
            let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 560, height: 680), styleMask: [.titled, .closable, .resizable],
                             backing: .buffered, defer: false)
            w.title = "Shwoosh"
            w.isReleasedWhenClosed = false
            w.contentView = NSHostingView(rootView: SettingsView())
            w.center()
            settingsWindow = w
        }
        NSApp.activate()
        settingsWindow?.makeKeyAndOrderFront(nil)
    }
}

/// A menu item that runs a closure.
final class ClosureMenuItem: NSMenuItem {
    private let run: () -> Void
    init(title: String, run: @escaping () -> Void) {
        self.run = run
        super.init(title: title, action: #selector(fire), keyEquivalent: "")
        target = self
    }
    required init(coder: NSCoder) { fatalError() }
    @objc private func fire() { run() }
}

struct SettingsView: View {
    @ObservedObject private var c = Controller.shared
    @ObservedObject private var sharing = Sharing.shared
    @ObservedObject private var directory = Directory.shared
    @State private var address = ""
    @State private var recording = false

    var body: some View {
        Form {
            if let p = c.problem ?? sharing.problem ?? directory.problem {
                Section {
                    HStack(alignment: .top) {
                        Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                        Text(p).font(.callout)
                        Spacer()
                        Button("OK") { c.problem = nil; directory.problem = nil }
                    }
                }
            }
            Section("Your Macs") {
                if directory.links.isEmpty {
                    Text("Pair a Mac below to open its windows here.").foregroundStyle(.secondary)
                }
                ForEach(directory.links) { l in
                    HStack {
                        Circle().fill(Color(nsColor: l.color)).frame(width: 10, height: 10)
                        VStack(alignment: .leading) {
                            Text(l.name)
                            Text(l.state == .connected ? "connected" : l.state == .connecting ? "connecting…" : "asleep or away")
                                .font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        if l.state != .connected && !(l.host.wakeMACs ?? []).isEmpty { Button("Wake") { directory.wake(l) } }
                        Button("Forget") { directory.forget(l) }
                    }
                }
                ForEach(directory.unpairedNearby) { h in
                    HStack {
                        Image(systemName: "desktopcomputer")
                        Text(h.name)
                        Text("nearby").font(.caption).foregroundStyle(.secondary)
                        Spacer()
                        Button("Pair…") { directory.pair(nearby: h) }
                    }
                }
                HStack {
                    TextField("Add by address: 100.64.0.12 or mac-mini.local", text: $address)
                        .onSubmit { addByAddress() }
                    Button("Pair…") { addByAddress() }.disabled(address.trimmingCharacters(in: .whitespaces).isEmpty)
                }
                Text("Not on the same network? Add the other Mac by its IP address or host name, over Tailscale or any route you have. Both Macs then show six digits: pair when they match.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section("This Mac") {
                Toggle("Share this Mac", isOn: $c.settings.sharing)
                Text("Paired Macs can open this Mac's windows, click and type in them, and use its clipboard. Password managers and untitled windows are never offered.")
                    .font(.caption).foregroundStyle(.secondary)
                Toggle("Ask before a Mac connects", isOn: $c.settings.askEachTime)
                Toggle("Let paired Macs open apps that aren't running", isOn: $c.settings.anyApp)
                Toggle("Offer the whole screen", isOn: $c.settings.shareScreen)
                Toggle("New Macs can click and type (not only see)", isOn: $c.settings.newMacsCanControl)
                LabeledContent("This Mac's key") {
                    Text(c.fingerprint).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                }
            }
            Section("Macs that can use this one") {
                if sharing.viewers.peers.isEmpty { Text("None yet.").foregroundStyle(.secondary) }
                ForEach(sharing.viewers.peers) { p in
                    HStack {
                        Text(p.name)
                        Spacer()
                        Toggle("Can click and type", isOn: Binding(get: { p.canControl }, set: { sharing.setControl(p.identity, $0) }))
                        Button("Forget") { sharing.forget(p.identity) }
                    }
                }
            }
            Section("General") {
                LabeledContent("Window picker") {
                    Button(recording ? "Type the shortcut…" : c.settings.hotkey.description) { recording = true }
                        .background(ShortcutRecorder(active: $recording) { c.settings.hotkey = $0 })
                }
                Toggle("Open at login", isOn: $c.settings.launchAtLogin)
                Text("Encrypted end to end, Mac to Mac, with post-quantum cryptography (X-Wing + ML-KEM-1024, ML-DSA-87 + P-256 in the Secure Enclave, AES-256-GCM). No account, no server in between.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .frame(minWidth: 520, minHeight: 560)
    }

    private func addByAddress() {
        directory.pair(address: address)
        address = ""
    }
}

/// Catches the next key combination typed while recording.
private struct ShortcutRecorder: NSViewRepresentable {
    @Binding var active: Bool
    let done: (Hotkey) -> Void
    final class Coordinator { var monitor: Any? }
    func makeCoordinator() -> Coordinator { Coordinator() }
    func makeNSView(context: Context) -> NSView { NSView() }
    func updateNSView(_ v: NSView, context: Context) {
        if active, context.coordinator.monitor == nil {
            context.coordinator.monitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { e in
                defer { active = false; if let m = context.coordinator.monitor { NSEvent.removeMonitor(m); context.coordinator.monitor = nil } }
                if e.keyCode == 53 { return nil }
                var parts: [String] = []
                if e.modifierFlags.contains(.control) { parts.append("ctrl") }
                if e.modifierFlags.contains(.option) { parts.append("opt") }
                if e.modifierFlags.contains(.shift) { parts.append("shift") }
                if e.modifierFlags.contains(.command) { parts.append("cmd") }
                if let name = Hotkey.keys.first(where: { $0.value == UInt32(e.keyCode) })?.key,
                   let hk = Hotkey(parsing: (parts + [name]).joined(separator: "+")) {
                    done(hk)
                }
                return nil
            }
        }
    }
}
