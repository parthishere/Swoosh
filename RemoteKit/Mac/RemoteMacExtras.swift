import AppKit
import Carbon.HIToolbox
import IOKit.pwr_mgt
import ImageIO
import UniformTypeIdentifiers

// The macOS side of Shwoosh's extras: images for thumbnails and icons, the clipboard, waking
// Macs, keeping a shared Mac awake, and the global shortcut.

enum RemoteImages {
    static func jpeg(_ image: CGImage, quality: Double) -> Data? {
        let out = NSMutableData()
        guard let dest = CGImageDestinationCreateWithData(out, UTType.jpeg.identifier as CFString, 1, nil) else { return nil }
        CGImageDestinationAddImage(dest, image, [kCGImageDestinationLossyCompressionQuality: quality] as CFDictionary)
        return CGImageDestinationFinalize(dest) ? out as Data : nil
    }
    static func png(_ image: NSImage, size: CGFloat) -> Data? {
        guard let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(size), pixelsHigh: Int(size), bitsPerSample: 8,
                                         samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
                                         bytesPerRow: 0, bitsPerPixel: 0) else { return nil }
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
        image.draw(in: NSRect(x: 0, y: 0, width: size, height: size))
        NSGraphicsContext.restoreGraphicsState()
        return rep.representation(using: .png, properties: [:])
    }
}

/// The general pasteboard, as RemoteClipboard.
@MainActor
enum MacClipboard {
    static var changeCount: Int { NSPasteboard.general.changeCount }

    /// What's on the clipboard, if it may leave this Mac: text, an image, or files (their URLs,
    /// to send separately). Nil for a password manager's copy, folders, or nothing.
    static func read(transfer: UInt32) -> (RemoteClipboard, files: [URL])? {
        let pb = NSPasteboard.general
        let types = (pb.types ?? []).map(\.rawValue)
        guard ClipboardFilter.shareable(types: types) else { return nil }
        if let urls = pb.readObjects(forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true]) as? [URL], !urls.isEmpty {
            let files = urls.filter { (try? $0.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true }
            guard !files.isEmpty, let sender = try? FileSender(transfer: transfer, files: files) else { return nil }
            return (RemoteClipboard(items: [sender.item], dropped: false), files)
        }
        if let s = pb.string(forType: .string), s.utf8.count <= RemoteLimits.maxClipboard {
            return (RemoteClipboard(items: [.text(s)], dropped: false), [])
        }
        for type in [NSPasteboard.PasteboardType.png, .tiff] {
            if let d = pb.data(forType: type), d.count <= RemoteLimits.maxClipboard {
                return (RemoteClipboard(items: [.image(type: type.rawValue, data: d)], dropped: false), [])
            }
        }
        return nil
    }

    static func write(_ c: RemoteClipboard, files: [URL]) {
        let pb = NSPasteboard.general
        pb.clearContents()
        if !files.isEmpty {
            pb.writeObjects(files as [NSURL])
            return
        }
        for item in c.items {
            switch item {
            case .text(let s): pb.setString(s, forType: .string)
            case .image(let type, let data): pb.setData(data, forType: NSPasteboard.PasteboardType(type))
            case .files: break
            }
        }
    }
}

/// Wake-on-LAN: the magic packet, broadcast on the local network.
enum WakeSender {
    static func wake(_ macs: [String]) {
        for mac in macs {
            guard let packet = WakeOnLAN.packet(mac: mac) else { continue }
            let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
            guard fd >= 0 else { continue }
            var on: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &on, socklen_t(MemoryLayout<Int32>.size))
            for port: UInt16 in [9, 7] {
                var addr = sockaddr_in()
                addr.sin_family = sa_family_t(AF_INET)
                addr.sin_port = port.bigEndian
                addr.sin_addr.s_addr = INADDR_BROADCAST
                _ = packet.withUnsafeBytes { buf in
                    withUnsafePointer(to: &addr) {
                        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                            sendto(fd, buf.baseAddress, buf.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                        }
                    }
                }
            }
            close(fd)
        }
    }
}

enum LocalNetwork {
    /// This Mac's Ethernet and Wi-Fi hardware addresses (for others to wake it by).
    static func macAddresses() -> [String] {
        var out: [String] = []
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0, let first = list else { return [] }
        defer { freeifaddrs(list) }
        var p: UnsafeMutablePointer<ifaddrs>? = first
        while let a = p {
            defer { p = a.pointee.ifa_next }
            let name = String(cString: a.pointee.ifa_name)
            guard name.hasPrefix("en"), let sa = a.pointee.ifa_addr, sa.pointee.sa_family == UInt8(AF_LINK) else { continue }
            let mac: String? = sa.withMemoryRebound(to: sockaddr_dl.self, capacity: 1) { dl in
                let len = Int(dl.pointee.sdl_alen), nlen = Int(dl.pointee.sdl_nlen)
                guard len == 6 else { return nil }
                return withUnsafeBytes(of: dl.pointee.sdl_data) { raw -> String? in
                    let bytes = Array(raw)
                    guard nlen + 6 <= bytes.count else { return nil }
                    return bytes[nlen..<nlen + 6].map { String(format: "%02x", $0) }.joined(separator: ":")
                }
            }
            if let mac, WakeOnLAN.packet(mac: mac) != nil, !out.contains(mac) { out.append(mac) }
        }
        return out
    }
}

/// Keeps this Mac from idle sleep while another Mac uses it.
final class AwakeAssertion {
    private var id: IOPMAssertionID = 0
    private(set) var held = false
    func hold(_ on: Bool, reason: String) {
        if on && !held {
            held = IOPMAssertionCreateWithName(kIOPMAssertionTypePreventUserIdleSystemSleep as CFString,
                                               IOPMAssertionLevel(kIOPMAssertionLevelOn), reason as CFString, &id) == kIOReturnSuccess
        } else if !on && held {
            IOPMAssertionRelease(id)
            held = false
        }
    }
}

/// A system-wide shortcut (Carbon hot keys: no Accessibility needed).
final class GlobalHotkey {
    nonisolated(unsafe) private static var handlers: [UInt32: () -> Void] = [:]
    nonisolated(unsafe) private static var installed = false
    private static var nextID: UInt32 = 1
    private var ref: EventHotKeyRef?
    private let id: UInt32

    init?(_ hotkey: Hotkey, action: @escaping () -> Void) {
        Self.installHandler()
        id = Self.nextID
        Self.nextID += 1
        var mods: UInt32 = 0
        if hotkey.modifiers.contains(.command) { mods |= UInt32(cmdKey) }
        if hotkey.modifiers.contains(.option) { mods |= UInt32(optionKey) }
        if hotkey.modifiers.contains(.control) { mods |= UInt32(controlKey) }
        if hotkey.modifiers.contains(.shift) { mods |= UInt32(shiftKey) }
        let hkID = EventHotKeyID(signature: OSType(0x5357_4F4F), id: id)  // 'SWOO'
        guard RegisterEventHotKey(hotkey.keyCode, mods, hkID, GetApplicationEventTarget(), 0, &ref) == noErr else { return nil }
        Self.handlers[id] = action
    }
    deinit {
        if let ref { UnregisterEventHotKey(ref) }
        Self.handlers[id] = nil
    }
    private static func installHandler() {
        guard !installed else { return }
        installed = true
        var spec = EventTypeSpec(eventClass: OSType(kEventClassKeyboard), eventKind: UInt32(kEventHotKeyPressed))
        InstallEventHandler(GetApplicationEventTarget(), { _, event, _ in
            var hk = EventHotKeyID()
            GetEventParameter(event, EventParamName(kEventParamDirectObject), EventParamType(typeEventHotKeyID), nil,
                              MemoryLayout<EventHotKeyID>.size, nil, &hk)
            let h = GlobalHotkey.handlers[hk.id]
            DispatchQueue.main.async { h?() }
            return noErr
        }, 1, &spec, nil, nil)
    }
}
