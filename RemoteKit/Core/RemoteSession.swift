import Foundation

/// One remote-windows connection, as a state machine over bytes: whatever carries the bytes
/// (a TCP connection, or a test's in-memory wire) calls `receive` and sends what `output` gives.
/// Not thread-safe: one queue drives it.
final class RemoteSession {
    struct Role {
        fileprivate enum Kind {
            case host(HandshakeResponder)
            case viewer(HandshakeInitiator)
        }
        fileprivate let kind: Kind
        /// `pairing`: asked for the host's code when (and only when) a viewer asks to pair.
        static func host(identity: RemoteSigner, pairing: @escaping () -> PairingCode?, allowsComparing: Bool = false,
                         isTrusted: @escaping (RemotePublicIdentity) -> Bool) -> Role {
            Role(kind: .host(HandshakeResponder(identity: identity, pairing: pairing, allowsComparing: allowsComparing, isTrusted: isTrusted)))
        }
        static func host(identity: RemoteSigner, pairingCode: PairingCode?, isTrusted: @escaping (RemotePublicIdentity) -> Bool) -> Role {
            host(identity: identity, pairing: { pairingCode }, isTrusted: isTrusted)
        }
        static func viewer(identity: RemoteSigner, mode: HandshakeInitiator.Mode) -> Role {
            Role(kind: .viewer(HandshakeInitiator(identity: identity, mode: mode)))
        }
    }
    enum State: Equatable { case idle, handshaking, open, closed }
    enum Event {
        /// The handshake finished: `pairing` means pin `peer` now.
        case established(peer: RemotePublicIdentity, pairing: Bool)
        case message(RemoteMessage)
        /// nil: closed on purpose (by either side).
        case closed(RemoteError?)
    }

    var output: (Data) -> Void = { _ in }
    var onEvent: (Event) -> Void = { _ in }
    private(set) var state: State
    private(set) var peer: RemotePublicIdentity?
    private(set) var sessionID: Data?
    /// Pairing by comparing: the six digits to show (the same on the other Mac).
    private(set) var sas: String?

    private var decoder = FrameDecoder(maxFrameSize: RemoteLimits.maxHandshakeFrame)
    private var initiator: HandshakeInitiator?
    private var responder: HandshakeResponder?
    private var channel: SecureChannel?
    private var pending: [RemoteMessage] = []

    init(role: Role) {
        switch role.kind {
        case .host(let r):
            responder = r
            state = .handshaking
        case .viewer(let i):
            initiator = i
            state = .idle
        }
    }

    /// The viewer sends its first message; the host just waits for it.
    func start() {
        guard state == .idle, let initiator else { return }
        state = .handshaking
        do { output(RemoteFrame.encode(try initiator.start())) } catch { fail(error) }
    }

    func receive(_ bytes: Data) {
        guard state != .closed else { return }
        do {
            decoder.append(bytes)
            // One frame at a time: the frame limit grows once the session opens.
            while state != .closed, let frame = try decoder.next() {
                try handle(frame)
            }
        } catch {
            fail(error)
        }
    }

    /// Queued until the session is open; dropped once it's closed.
    func send(_ message: RemoteMessage) {
        switch state {
        case .idle, .handshaking: pending.append(message)
        case .open: write(message)
        case .closed: break
        }
    }

    func close(reason: String) {
        guard state != .closed else { return }
        if state == .open { write(.bye(reason: reason)) }
        finish(nil)
    }

    /// The connection under the session went away.
    func disconnected() {
        guard state != .closed else { return }
        finish(state == .open ? nil : .closed)
    }

    private func handle(_ frame: Data) throws {
        switch state {
        case .handshaking:
            // An empty frame during the handshake: the peer refused it (a wrong code, an unknown Mac).
            if frame.isEmpty { throw RemoteError.authenticationFailed }
            if let responder {
                if !responded {
                    responded = true
                    output(RemoteFrame.encode(try responder.respond(to: frame)))
                } else {
                    open(try responder.finish(frame))
                }
            } else if let initiator {
                let (finishMessage, outcome) = try initiator.finish(frame)
                output(RemoteFrame.encode(finishMessage))
                open(outcome)
            }
        case .open:
            guard var ch = channel else { throw RemoteError.closed }
            let plain = try ch.open(frame)
            channel = ch
            let message = try RemoteMessage.decode(plain)
            onEvent(.message(message))
            if case .bye = message { finish(nil) }
        case .idle, .closed:
            throw RemoteError.unexpectedMessage
        }
    }
    private var responded = false

    private func open(_ outcome: HandshakeOutcome) {
        initiator = nil
        responder = nil
        channel = SecureChannel(keys: outcome.keys)
        peer = outcome.peer
        sessionID = outcome.sessionID
        sas = outcome.sas
        decoder.maxFrameSize = RemoteLimits.maxFrame
        state = .open
        onEvent(.established(peer: outcome.peer, pairing: outcome.pairing))
        let queued = pending
        pending = []
        for m in queued where state == .open { write(m) }
    }

    private func write(_ message: RemoteMessage) {
        guard var ch = channel else { return }
        do {
            let record = try ch.seal(message.encoded)
            channel = ch
            output(RemoteFrame.encode(record))
        } catch {
            fail(error)
        }
    }

    private func fail(_ error: Error) {
        guard state != .closed else { return }
        // A refused handshake says so (an empty frame), so the other side stops waiting.
        if state == .handshaking { output(RemoteFrame.encode(Data())) }
        finish(error as? RemoteError ?? .malformed)
    }

    private func finish(_ error: RemoteError?) {
        state = .closed
        channel = nil
        initiator = nil
        responder = nil
        pending = []
        onEvent(.closed(error))
    }
}
