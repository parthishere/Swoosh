#!/bin/zsh
# Builds Shwoosh.app (ad-hoc signed).
#   ./build.sh            build, install to /Applications and open
#   ./build.sh --no-install
set -euo pipefail
ROOT="${0:A:h}"
BUILD="$ROOT/build"
APP="$BUILD/Shwoosh.app"
TARGET="$(uname -m)-apple-macos26.0"
SDK="$(xcrun --show-sdk-path --sdk macosx)"
SWIFTC=(xcrun swiftc -sdk "$SDK" -target "$TARGET" -swift-version 5 -O)

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

echo "→ Icon"
"${SWIFTC[@]}" -o "$BUILD/make-icon" "$ROOT/tools/make-icon.swift"
rm -rf "$BUILD/AppIcon.iconset"
"$BUILD/make-icon" "$BUILD/AppIcon.iconset"
iconutil -c icns -o "$APP/Contents/Resources/AppIcon.icns" "$BUILD/AppIcon.iconset"

echo "→ Compiling"
"${SWIFTC[@]}" -module-name Shwoosh -o "$APP/Contents/MacOS/Shwoosh" "$ROOT"/RemoteKit/**/*.swift "$ROOT"/App/*.swift
cp "$ROOT/App/Info.plist" "$APP/Contents/Info.plist"

echo "→ Signing (ad-hoc)"
codesign --force --sign - "$APP"

[[ "${1:-}" == "--no-install" ]] && { echo "Built $APP"; exit 0; }

echo "→ Installing to /Applications"
pkill -x Shwoosh 2>/dev/null || true
rm -rf /Applications/Shwoosh.app
cp -R "$APP" /Applications/Shwoosh.app
open /Applications/Shwoosh.app
echo "Done: Shwoosh is in the menu bar."
