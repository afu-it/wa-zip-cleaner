#!/bin/bash
# Downloads the pinned developer tools into .tools/ (git-ignored) and checks each SHA-256 before use.
# Usage: tools/dev-deps.sh <name>...    prints nothing when everything is already there.
set -euo pipefail
cd "$(dirname "$0")/.."
PS=https://github.com/PowerShell/PowerShell/releases/download/v7.6.11
die() { echo "dev-deps: $*" >&2; exit 1; }

for name in "$@"; do
  case "$name-$(uname -s)-$(uname -m)" in
    pwsh-Darwin-arm64) url=$PS/powershell-7.6.11-osx-arm64.tar.gz sha=6af1cfb0751ba648e58a200c25dd90aed7407b4ea07c6b22cb7791fe6ddb5b69 ;;
    pwsh-Linux-x86_64) url=$PS/powershell-7.6.11-linux-x64.tar.gz sha=8c0150127a24e1d2058b725d205fde9c64217934f9ff7bb1b5e14ccc68a2d798 ;;
    pssa-*) url=https://www.powershellgallery.com/api/v2/package/PSScriptAnalyzer/1.25.0 sha=14e634c828eb98efb9f40b2918ba90f139ed5eccdf663a2a747736d996995d60 ;;
    pwsh-win-*) url=$PS/PowerShell-7.6.11-win-x64.zip sha=6be9b24d7675e053209e4c7a388f01524d95c8eb083523b45ee40523d91a463a ;;
    wine-Darwin-*) url=https://github.com/Gcenx/macOS_Wine_builds/releases/download/11.23/wine-devel-11.23-macos-x64.tar.xz sha=65b8b5c9a3efce2c9048e3f1210d2e16800266fd641b4ed608a74332fad23a40 ;;
    chrome-Darwin-arm64) url=https://storage.googleapis.com/chrome-for-testing-public/159.0.8154.112/mac-arm64/chrome-headless-shell-mac-arm64.zip sha=8f64b835cbc04ab0a6f6cf014fcf5b1acd97bc386045e96d5e3d8fddc9714a54 ;;
    *) die "no pinned '$name' for $(uname -s) $(uname -m)" ;;
  esac
  dir=.tools/$name
  [ "$(cat "$dir/.sha256" 2>/dev/null)" = "$sha" ] && continue
  echo "dev-deps: downloading $name (once)" >&2
  mkdir -p .tools; tmp=$(mktemp -d .tools/tmp-XXXXXX); trap 'rm -rf "$tmp"' EXIT
  curl -fsSL --retry 3 -o "$tmp/file" "$url"
  [ "$(shasum -a 256 "$tmp/file" | cut -d' ' -f1)" = "$sha" ] || die "$name: SHA-256 does not match the pinned one"
  mkdir "$tmp/out"
  case "$url" in
    *.tar.*) tar -xf "$tmp/file" -C "$tmp/out" ;;
    *) unzip -q "$tmp/file" -d "$tmp/out" ;;
  esac
  [ "$name" = pwsh ] && chmod +x "$tmp/out/pwsh"
  echo "$sha" > "$tmp/out/.sha256"
  rm -rf "$dir"; mv "$tmp/out" "$dir"
  rm -rf "$tmp"; trap - EXIT
done
