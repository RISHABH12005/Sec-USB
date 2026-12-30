#!/bin/bash
# Ubuntu 24.04 x86_64. Use the same one-file build already smoke-tested by CI.
set -euo pipefail
test "$(uname -m)" = x86_64
work=$(mktemp -d "$RUNNER_TEMP/secusb-appimage.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
tool="$work/appimagetool-x86_64.AppImage"
runtime="$work/runtime-x86_64"
# GitHub release asset digests for AppImage/appimagetool and AppImage/type2-runtime.
fetch() {
  curl --fail --location --silent --show-error --retry 3 --proto '=https' --proto-redir '=https' \
    "https://github.com/AppImage/$1/releases/download/$2/$(basename "$3")" -o "$3"
  printf '%s  %s\n' "$4" "$3" | sha256sum --check --strict
}
fetch appimagetool 1.9.1 "$tool" ed4ce84f0d9caff66f50bcca6ff6f35aae54ce8135408b3fa33abfc3cb384eb0
fetch type2-runtime 20251108 "$runtime" 2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d
chmod +x "$tool"
app="$work/Sec-USB.AppDir"
out="$PWD/dist/Sec-USB-Linux-x86_64.AppImage"
install -Dm755 dist/Sec-USB "$app/usr/bin/sec-usb"
app_id=io.github.rishabh12005.secusb
install -Dm644 installer/debian/securevault.desktop "$app/usr/share/applications/$app_id.desktop"
install -Dm644 installer/sec-usb.appdata.xml "$app/usr/share/metainfo/$app_id.appdata.xml"
install -Dm644 secusb/sec-usb.png "$app/sec-usb.png"
ln -s usr/bin/sec-usb "$app/AppRun"
ln -s "usr/share/applications/$app_id.desktop" "$app/$app_id.desktop"
ln -s sec-usb.png "$app/.DirIcon"
desktop-file-validate "$app/$app_id.desktop"
appstreamcli validate --no-net "$app/usr/share/metainfo/$app_id.appdata.xml"
ARCH=x86_64 "$tool" --appimage-extract-and-run --runtime-file "$runtime" "$app" "$out"
test "$(od -An -tx1 -j8 -N3 "$out" | tr -d ' ')" = 414902
chmod +x "$out"
xvfb-run -a "$out" --appimage-extract-and-run --smoke-test
