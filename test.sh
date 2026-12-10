#!/bin/zsh
# Shwoosh tests: the remote engine (wire format, post-quantum handshake, channel, policy, input
# gate, video, transport) and the app's own logic. No permissions needed.
set -euo pipefail
ROOT="${0:A:h}"
BUILD="$ROOT/build"
TARGET="$(uname -m)-apple-macos26.0"
SDK="$(xcrun --show-sdk-path --sdk macosx)"
SWIFTC=(xcrun swiftc -sdk "$SDK" -target "$TARGET" -swift-version 5 -O)
mkdir -p "$BUILD"
compile() {
    local log="$BUILD/compile.log"
    "${SWIFTC[@]}" "$@" >"$log" 2>&1 || { grep -E "error" -A3 "$log"; echo "✗ compile failed"; exit 1; }
}
echo "→ RemoteKit tests"
compile -module-name RemoteKitTests -o "$BUILD/remotekit-test" "$ROOT"/RemoteKit/**/*.swift "$ROOT/Tests/RemoteKit/main.swift"
"$BUILD/remotekit-test"

echo "→ Feature tests (what's offered, clipboard, files, waking, reopening, the picker)"
compile -module-name FeatureTests -o "$BUILD/feature-test" "$ROOT"/RemoteKit/**/*.swift "$ROOT/Tests/Features/main.swift"
"$BUILD/feature-test"
