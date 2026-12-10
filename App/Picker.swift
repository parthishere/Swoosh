import AppKit
import Combine
import SwiftUI

/// The window picker: every window of every paired Mac, live, searchable.
@MainActor
final class PickerPanel: NSPanel {
    static let shared = PickerPanel()
    private let state = PickerState()

    private init() {
        super.init(contentRect: NSRect(x: 0, y: 0, width: 640, height: 460), styleMask: [.titled, .fullSizeContentView, .nonactivatingPanel],
                   backing: .buffered, defer: false)
        titleVisibility = .hidden
        titlebarAppearsTransparent = true
        isMovableByWindowBackground = true
        level = .floating
        hidesOnDeactivate = true
        isReleasedWhenClosed = false
        standardWindowButton(.closeButton)?.isHidden = true
        standardWindowButton(.miniaturizeButton)?.isHidden = true
        standardWindowButton(.zoomButton)?.isHidden = true
        contentView = NSHostingView(rootView: PickerView(state: state) { [weak self] in self?.close() })
    }
    override var canBecomeKey: Bool { true }

    func toggle() {
        if isVisible { close() } else { present() }
    }

    func present() {
        state.query = ""
        state.selection = 0
        state.refresh()
        let screen = NSScreen.screens.first { $0.frame.contains(NSEvent.mouseLocation) } ?? NSScreen.main
        if let f = screen?.visibleFrame {
            setFrameOrigin(NSPoint(x: f.midX - frame.width / 2, y: f.midY - frame.height / 2 + f.height * 0.1))
        }
        NSApp.activate()
        makeKeyAndOrderFront(nil)
        Directory.shared.pickerVisible(true)
    }

    override func close() {
        Directory.shared.pickerVisible(false)
        super.close()
    }
    override func cancelOperation(_ sender: Any?) { close() }
}

@MainActor
final class PickerState: ObservableObject {
    @Published var query = "" { didSet { selection = 0; refresh() } }
    @Published var selection = 0
    @Published private(set) var items: [PickerItem] = []
    private var observer: Any?

    init() {
        observer = Directory.shared.objectWillChange.sink { [weak self] _ in
            DispatchQueue.main.async { MainActor.assumeIsolated { self?.refresh() } }
        }
    }
    func refresh() {
        items = PickerModel.items(Directory.shared.pickerHosts, query: query, usage: Directory.shared.usage.all)
        selection = min(selection, max(0, items.count - 1))
    }
    func open(_ i: Int) {
        guard items.indices.contains(i) else { return }
        Directory.shared.open(items[i])
    }
}

private struct PickerView: View {
    @ObservedObject var state: PickerState
    @ObservedObject private var directory = Directory.shared
    let dismiss: () -> Void
    @FocusState private var focused: Bool

    private func color(_ host: String) -> Color { Color(nsColor: Shwoosh.color(for: host)) }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
                TextField("Search windows on your Macs", text: $state.query)
                    .textFieldStyle(.plain)
                    .font(.system(size: 18))
                    .focused($focused)
                    .onSubmit { open(state.selection) }
                Text("esc").font(.caption).foregroundStyle(.secondary)
            }
            .padding(14)
            Divider()
            HStack(spacing: 6) {
                ForEach(directory.links) { l in
                    HStack(spacing: 4) {
                        Circle().fill(Color(nsColor: l.color)).frame(width: 8, height: 8)
                        Text(l.name).font(.caption)
                        if l.state != .connected {
                            Text(l.state == .connecting ? "connecting" : "asleep or away").font(.caption2).foregroundStyle(.secondary)
                        }
                    }
                    .padding(.horizontal, 8).padding(.vertical, 3)
                    .background(Capsule().fill(Color.primary.opacity(0.06)))
                }
                Spacer()
            }
            .padding(.horizontal, 14).padding(.vertical, 8)
            if state.items.isEmpty {
                Spacer()
                Text(directory.links.isEmpty ? "Pair a Mac in Shwoosh's settings to see its windows here." : "No windows match.")
                    .foregroundStyle(.secondary)
                Spacer()
            } else {
                ScrollViewReader { proxy in
                    ScrollView {
                        LazyVStack(spacing: 2) {
                            ForEach(Array(state.items.enumerated()), id: \.element.id) { i, item in
                                row(item, selected: i == state.selection)
                                    .id(i)
                                    .onTapGesture { open(i) }
                            }
                        }
                        .padding(8)
                    }
                    .onChange(of: state.selection) { _, s in proxy.scrollTo(s) }
                }
            }
            Divider()
            HStack {
                Text("Password managers and untitled windows are never listed.").font(.caption2).foregroundStyle(.secondary)
                Spacer()
                Text("Open ↩").font(.caption).foregroundStyle(.secondary)
            }
            .padding(.horizontal, 14).padding(.vertical, 8)
        }
        .frame(width: 640, height: 460)
        .background(.regularMaterial)
        .onAppear { focused = true }
        .onKeyPress(.downArrow) { state.selection = min(state.selection + 1, state.items.count - 1); return .handled }
        .onKeyPress(.upArrow) { state.selection = max(state.selection - 1, 0); return .handled }
        .onKeyPress(.escape) { dismiss(); return .handled }
    }

    @ViewBuilder private func row(_ item: PickerItem, selected: Bool) -> some View {
        HStack(spacing: 12) {
            ZStack {
                RoundedRectangle(cornerRadius: 6).fill(Color.primary.opacity(0.06))
                if let image = directory.thumbnail(item) {
                    Image(nsImage: image).resizable().aspectRatio(contentMode: .fit).clipShape(RoundedRectangle(cornerRadius: 5))
                } else {
                    Image(systemName: { if case .app = item.kind { return "app.dashed" }; return "macwindow" }())
                        .font(.system(size: 20)).foregroundStyle(.secondary)
                }
            }
            .frame(width: 96, height: 60)
            .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(color(item.host), lineWidth: 2))
            VStack(alignment: .leading, spacing: 2) {
                Text(item.title).font(.system(size: 14, weight: .medium)).lineLimit(1)
                HStack(spacing: 4) {
                    Circle().fill(color(item.host)).frame(width: 7, height: 7)
                    Text(item.subtitle).font(.caption).foregroundStyle(.secondary)
                }
            }
            Spacer()
        }
        .padding(6)
        .background(RoundedRectangle(cornerRadius: 8).fill(selected ? Color.accentColor.opacity(0.25) : .clear))
        .contentShape(Rectangle())
    }

    private func open(_ i: Int) {
        state.open(i)
        dismiss()
    }
}
