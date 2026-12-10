import AppKit
import CryptoKit
import Network
import ServiceManagement
import SystemConfiguration

/// Where Shwoosh keeps its things, and what both of its kinds of process share: the menu bar
/// agent (sharing, the picker, pairing) and one process per remote window.
enum Shwoosh {
    static let serviceType = "_shwoosh._tcp"
    static let appName = "Shwoosh"

    static var folder: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent(appName, isDirectory: true)
    }
    static var incoming: URL {
        FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("\(appName)/Incoming", isDirectory: true)
    }
    static let computerName = (SCDynamicStoreCopyComputerName(nil, nil) as String?) ?? Host.current().localizedName ?? "Mac"

    /// This Mac's identity: in the Secure Enclave when there is one.
    static func loadIdentity() throws -> RemoteSigner {
        if SecureEnclave.isAvailable {
            return try EnclaveIdentity.loadOrCreate(at: folder.appendingPathComponent("identity.enclave"))
        }
        let file = folder.appendingPathComponent("identity.key")
        if FileManager.default.fileExists(atPath: file.path) { return try SoftwareIdentity(contentsOf: file) }
        let made = try SoftwareIdentity()
        try made.save(to: file)
        return made
    }

    /// Macs that may use this one, and Macs this one uses: pairing goes one way.
    static func viewersStore() -> TrustStore { TrustStore(url: folder.appendingPathComponent("viewers.json")) }
    static func hostsStore() -> TrustStore { TrustStore(url: folder.appendingPathComponent("hosts.json")) }
    static func openWindows() -> OpenWindowsStore { OpenWindowsStore(url: folder.appendingPathComponent("open-windows.json")) }
    static func usage() -> UsageRanking { UsageRanking(url: folder.appendingPathComponent("usage.json")) }

    static let palette: [NSColor] = [.systemBlue, .systemOrange, .systemGreen, .systemPink, .systemPurple, .systemTeal, .systemYellow, .systemRed]
    static func color(for fingerprint: String) -> NSColor { palette[MacColor.index(for: fingerprint) % palette.count] }

    /// Opens a remote window in a process of its own: its own Dock icon and ⌘Tab entry.
    static func spawnWindow(_ r: OpenWindowRecord) {
        guard let data = try? JSONEncoder().encode(r) else { return }
        let cfg = NSWorkspace.OpenConfiguration()
        cfg.createsNewApplicationInstance = true
        cfg.arguments = ["--window", data.base64EncodedString()]
        cfg.activates = true
        NSWorkspace.shared.openApplication(at: Bundle.main.bundleURL, configuration: cfg)
    }

    /// Where a paired Mac is: by its Bonjour name nearby, else by its address.
    static func endpoints(for host: TrustedPeer) -> [NWEndpointChoice] {
        var out: [NWEndpointChoice] = [.service(host.name)]
        if let a = host.address { out.append(.address(a)) }
        return out
    }
}

enum NWEndpointChoice {
    case service(String)
    case address(RemoteAddress)
}

extension NWEndpointChoice {
    var endpoint: NWEndpoint {
        switch self {
        case .service(let name): return .service(name: name, type: Shwoosh.serviceType, domain: "local.", interface: nil)
        case .address(let a): return .hostPort(host: NWEndpoint.Host(a.host), port: NWEndpoint.Port(rawValue: a.port) ?? 58458)
        }
    }
}

/// Shwoosh's settings, in its own file (0600).
struct ShwooshSettings: Codable, Equatable {
    /// Paired Macs may use this one.
    var sharing = false
    /// Ask on this Mac before a paired Mac starts using it (then not again for 12 hours).
    var askEachTime = false
    /// A Mac paired from now on may click and type (otherwise it only sees).
    var newMacsCanControl = true
    /// Apps that aren't running may be opened from the other Mac.
    var anyApp = true
    /// Each display is offered as "Whole screen".
    var shareScreen = false
    var hotkey = Hotkey.default
    var launchAtLogin = false

    init() {}
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let d = ShwooshSettings()
        sharing = try c.decodeIfPresent(Bool.self, forKey: .sharing) ?? d.sharing
        askEachTime = try c.decodeIfPresent(Bool.self, forKey: .askEachTime) ?? d.askEachTime
        newMacsCanControl = try c.decodeIfPresent(Bool.self, forKey: .newMacsCanControl) ?? d.newMacsCanControl
        anyApp = try c.decodeIfPresent(Bool.self, forKey: .anyApp) ?? d.anyApp
        shareScreen = try c.decodeIfPresent(Bool.self, forKey: .shareScreen) ?? d.shareScreen
        hotkey = try c.decodeIfPresent(Hotkey.self, forKey: .hotkey) ?? d.hotkey
        launchAtLogin = try c.decodeIfPresent(Bool.self, forKey: .launchAtLogin) ?? d.launchAtLogin
    }

    static var url: URL { Shwoosh.folder.appendingPathComponent("settings.json") }
    static func load() -> ShwooshSettings {
        (try? JSONDecoder().decode(ShwooshSettings.self, from: Data(contentsOf: url))) ?? ShwooshSettings()
    }
    func save() {
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        if let data = try? enc.encode(self) { try? writePrivateFile(data, to: Self.url) }
    }

    var policy: RemoteSharePolicy {
        var p = RemoteSharePolicy()
        p.allWindows = true
        p.anyApp = anyApp
        p.shareScreen = shareScreen
        return p
    }
}

extension MacClipboard {
    /// The change count of the last write made here, so it isn't sent straight back.
    nonisolated(unsafe) static var lastWritten = -1
    static func writeRemembering(_ c: RemoteClipboard, files: [URL]) {
        write(c, files: files)
        lastWritten = changeCount
    }
}

/// The app's icon with a dot of its Mac's colour: each remote window's Dock icon.
@MainActor
enum DockBadge {
    static func icon(_ base: NSImage, color: NSColor) -> NSImage {
        let size = NSSize(width: 512, height: 512)
        return NSImage(size: size, flipped: false) { rect in
            base.draw(in: rect)
            let d: CGFloat = 170
            let dot = NSRect(x: rect.maxX - d - 8, y: 8, width: d, height: d)
            NSColor.white.setFill()
            NSBezierPath(ovalIn: dot.insetBy(dx: -10, dy: -10)).fill()
            color.setFill()
            NSBezierPath(ovalIn: dot).fill()
            return true
        }
    }
}

enum LaunchAtLogin {
    static func set(_ on: Bool) {
        if on { try? SMAppService.mainApp.register() } else { try? SMAppService.mainApp.unregister() }
    }
}
