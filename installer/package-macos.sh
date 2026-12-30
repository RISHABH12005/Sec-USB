#!/bin/bash
# Run on the matching GitHub macOS runner after PyInstaller smoke.
set -euo pipefail
arch="${1:?expected architecture required}"
case "$arch" in arm64|x86_64) ;; *) exit 1 ;; esac
test "$(uname -m)" = "$arch"
work=$(mktemp -d "$RUNNER_TEMP/secusb-dmg.XXXXXXXX")
mount="$work/mounted"
stage="$work/source"
out="$PWD/dist/Sec-USB-macOS-$arch.dmg"
cleanup() {
  if [ -e "$mount/Sec-USB.app" ] || mount | grep -F " on $mount (" >/dev/null; then
    hdiutil detach "$mount" || { echo "Unable to detach $mount" >&2; exit 1; }
  fi
  rm -rf -- "$work"
}
trap cleanup EXIT
mkdir "$stage" "$mount"
ditto dist/Sec-USB.app "$stage/Sec-USB.app"
ln -s /Applications "$stage/Applications"
# Ad hoc integrity seal only. No Developer ID or notarization.
codesign --force --deep --sign - --timestamp=none "$stage/Sec-USB.app"
codesign --verify --deep --strict "$stage/Sec-USB.app"
hdiutil create -volname Sec-USB -fs HFS+ -format UDZO -srcfolder "$stage" "$out"
hdiutil verify "$out"
hdiutil attach -readonly -nobrowse -mountpoint "$mount" "$out"
test "$(readlink "$mount/Applications")" = /Applications
binary=Sec-USB.app/Contents/MacOS/Sec-USB
test "$(lipo -archs "$mount/$binary")" = "$arch"
cmp "$stage/$binary" "$mount/$binary"
codesign --verify --deep --strict "$mount/Sec-USB.app"
"$mount/$binary" --smoke-test
hdiutil detach "$mount"
