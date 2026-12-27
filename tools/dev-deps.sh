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
