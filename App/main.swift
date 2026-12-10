import AppKit

// One app, two kinds of process: the menu bar agent, and (with --window) one remote window.
let args = CommandLine.arguments
MainActor.assumeIsolated {
    let app = NSApplication.shared
    if let i = args.firstIndex(of: "--window"), i + 1 < args.count,
       let data = Data(base64Encoded: args[i + 1]), let record = try? JSONDecoder().decode(OpenWindowRecord.self, from: data) {
        let delegate = WindowProcess(record: record)
        app.delegate = delegate
        withExtendedLifetime(delegate) { app.run() }
    } else {
        let delegate = AgentDelegate()
        app.delegate = delegate
        withExtendedLifetime(delegate) { app.run() }
    }
}
