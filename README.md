# Shwoosh

Remote access from one Mac to another, window by window: peer to peer, end-to-end encrypted with
post-quantum cryptography.

- `RemoteKit/`: the engine, kept free of any app so it can be merged into ClickKit later.
  `Core/` has no AppKit (wire format, handshake, channel, policy, video); `Mac/` has the AppKit
  and ScreenCaptureKit side.
- `docs/protocol.md`: the protocol and security design.
- `./test.sh`: the tests.
