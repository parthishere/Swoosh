import Foundation

/// Remote windows' settings, in their own file (0600) rather than config.toml: a synced or
/// hand-edited settings file can't turn sharing on or share an app.
struct RemoteSettings: Codable, Equatable {
    /// Other Macs may connect (paired ones only) and see the shared windows.
    var sharing = false
    /// Ask on this Mac before a paired Mac starts viewing.
    var askEachTime = true
    /// Every window of these apps is shared, and a viewer may open them.
    var sharedApps: [String] = []
    /// A viewing Mac may open any app here (not only shared ones); what it opens is shared with it.
    var anyApp = false

    var policy: RemoteSharePolicy {
        var p = RemoteSharePolicy()
        p.sharedApps = Set(sharedApps)
        p.anyApp = anyApp
        return p
    }

    init() {}
    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let d = RemoteSettings()
        sharing = try c.decodeIfPresent(Bool.self, forKey: .sharing) ?? d.sharing
        askEachTime = try c.decodeIfPresent(Bool.self, forKey: .askEachTime) ?? d.askEachTime
        sharedApps = try c.decodeIfPresent([String].self, forKey: .sharedApps) ?? d.sharedApps
        anyApp = try c.decodeIfPresent(Bool.self, forKey: .anyApp) ?? d.anyApp
    }

    static func load(from url: URL) -> RemoteSettings {
        guard let data = try? Data(contentsOf: url), let s = try? JSONDecoder().decode(RemoteSettings.self, from: data) else {
            return RemoteSettings()
        }
        return s
    }
    func save(to url: URL) {
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? enc.encode(self) else { return }
        try? writePrivateFile(data, to: url)
    }
}
