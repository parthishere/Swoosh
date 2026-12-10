# Remote Windows

Share chosen windows and apps of one Mac with another Mac, and view and control them there.
The connection is direct between the two Macs: Bonjour on the local network, or peer-to-peer
Wi-Fi (AWDL). No server, relay or account is involved.

Code: `App/Remote/`, Settings ▸ Remote Windows (`App/Settings/RemotePane.swift`), and the menu bar's
Remote Windows submenu. Tests: `Tests/Remote/main.swift`, run by `./test.sh`.

## Using it

1. On the Mac to be viewed (the host): Settings ▸ Remote Windows ▸ turn on **Share windows with paired
   Macs**, then share apps (every window of a shared app), or a single window from the menu bar
   (**Share This Window**).
2. **Pair a Mac…** shows a one-time code (5 minutes, one try).
3. On the viewing Mac: the host shows under **Other Macs** ▸ **Pair…** ▸ type the code.
4. After that the viewer connects with **Connect** (no code). Its menu lists the host's shared
   windows (each opens in a window of its own) and shared apps (**Open …** launches them there).

The host asks before each connection unless **Ask before a Mac starts viewing** is off. Each paired
viewer is view-only or **Can click and type**. The change applies at once, even mid-session.

## Cryptography

All of it is CryptoKit (macOS 26); nothing is hand-rolled.

| | |
|---|---|
| Key exchange | X-Wing (ML-KEM-768 + X25519) **and** ML-KEM-1024, both one-time keys made fresh for each session |
| Identity | ML-DSA-87 **and** ECDSA P-256, a signature counts only when both verify; kept in the Secure Enclave |
| Key schedule | HKDF-SHA-384 over both KEM secrets (+ the pairing code's key), salted with the transcript hash |
| Records | AES-256-GCM, one key per direction, nonce = sequence number, keys ratchet every 2^20 records |

A session stays confidential as long as any one of X25519, ML-KEM-768 or ML-KEM-1024 holds. To
impersonate a Mac, an attacker must break both ML-DSA-87 and P-256. Session keys exist only for
the session (forward secrecy).

### Handshake (viewer → host → viewer → host)

1. `CKR1 | version | mode | nonce | X-Wing pk | ML-KEM-1024 pk`
2. `nonce | X-Wing ct | ML-KEM ct | AEAD(host identity ‖ hybrid sig over transcript)`
3. `AEAD(viewer identity ‖ hybrid sig over transcript)`

Every byte of every message goes into the SHA-384 transcript, so any change makes the handshake
fail; the tests flip bits throughout all three messages. Identities travel encrypted, so a
passive observer can't tell which Macs are talking. An unknown version is refused, never
negotiated down.

### Pairing

The code is 19 random base-32 characters (95 bits) plus a check character. The check character
catches any single typo before the attempt is spent. The code's key is mixed into the handshake's
keys, so a man in the middle without the code fails. 95 bits also makes offline guessing from a
recorded attempt hopeless. The code works once, right or wrong, and for 5 minutes. After pairing,
each Mac pins the other's identity (`viewers.json` and `hosts.json`, mode 0600). Pairing goes one
way: viewing a Mac doesn't let it view you.

## What a viewer can do on the host

- See only shared windows. ClickKit itself, System Settings, Passwords, Keychain Access,
  SecurityAgent, the login window and Touch ID prompts are never shared, whatever the settings say.
- Click only inside a shared window it is watching, and only where that window is on top. When
  another window covers the spot, the shared window is raised first; if it's still covered, the
  click is dropped. Drags stay on the shared window, so nothing can be dragged into another app.
- Type only into the shared window's app: keys are posted to that process (`CGEventPostToPid`),
  never system-wide, and only while the shared window has focus.
- Open only shared apps.
- Held keys and buttons are always let go: when the session ends, when the window stops being
  shared, or when ClickKit quits.
- Pointer moves (1000/s) and key presses (200/s) are rate-limited. An address that fails the
  handshake 5 times is refused for 15 minutes. A handshake must finish within 10 seconds.

Settings live in `~/Library/Application Support/ClickKit/Remote/` (mode 0600), not in
`config.toml`, so a synced or hand-edited config can't turn sharing on.

## Limits

- Same network, or peer-to-peer Wi-Fi in range: there's no NAT traversal across the internet.
- The host's pointer moves when the viewer clicks: input is real events on the host's screen.
- Needs Screen & System Audio Recording (host), Accessibility (host), Local Network (both).
- Bonjour advertises the host's computer name while sharing is on.
- Traffic analysis: small messages are padded to one size, but their timing still shows.
