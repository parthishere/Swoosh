import Foundation

/// A Mac paired with this one: its pinned identity, and what it may do here when it views.
struct TrustedPeer: Codable, Equatable, Identifiable {
    var name: String
    var identity: RemotePublicIdentity
    /// May click and type in shared windows (otherwise view only).
    var canControl: Bool
    var added = Date()
    /// Reached by address (over Tailscale or any route), when it isn't found nearby.
    var address: RemoteAddress? = nil
    /// Its hardware addresses, to wake it (it tells them when connected).
    var wakeMACs: [String]? = nil
    var id: String { identity.fingerprint }

    static func == (a: Self, b: Self) -> Bool {
        a.name == b.name && a.identity == b.identity && a.canControl == b.canControl
            && abs(a.added.timeIntervalSince(b.added)) < 1 && a.address == b.address && a.wakeMACs == b.wakeMACs
    }
}

/// The paired Macs, in a file only this user can read. A file that doesn't parse trusts no one.
/// Apart from config.toml on purpose: a synced or hand-edited settings file can't add a Mac.
final class TrustStore {
    let url: URL
    private(set) var peers: [TrustedPeer]

    init(url: URL) {
        self.url = url
        if let data = try? Data(contentsOf: url), let list = try? JSONDecoder().decode([TrustedPeer].self, from: data) {
            peers = list
        } else {
            peers = []
        }
    }

    func peer(for identity: RemotePublicIdentity) -> TrustedPeer? { peers.first { $0.identity == identity } }

    /// Pairing again with the same Mac replaces its entry.
    func add(_ peer: TrustedPeer) {
        peers.removeAll { $0.identity == peer.identity }
        peers.append(peer)
        save()
    }
    func remove(_ identity: RemotePublicIdentity) {
        peers.removeAll { $0.identity == identity }
        save()
    }
    func update(_ identity: RemotePublicIdentity, _ change: (inout TrustedPeer) -> Void) {
        guard let i = peers.firstIndex(where: { $0.identity == identity }) else { return }
        change(&peers[i])
        save()
    }

    private func save() {
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? enc.encode(peers) else { return }
        try? writePrivateFile(data, to: url)
    }
}
