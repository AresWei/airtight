#!/usr/bin/env bash
# Install the Airtight desktop app on macOS or Linux from a GitHub release, after checking the
# download against the release's SHA256SUMS.
#
#   curl -fsSL https://raw.githubusercontent.com/AresWei/airtight/main/app/install.sh | bash
#   curl -fsSL …/install.sh | bash -s -- v0.5.0        # a specific version
#
# A file fetched this way carries no "downloaded from the internet" mark, so macOS does not stop
# the unsigned app on first start.
set -euo pipefail

REPO="AresWei/airtight"
TAG="${1:-}"
API="https://api.github.com/repos/$REPO/releases"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

if [[ -n $TAG ]]; then json=$(curl -fsSL "$API/tags/$TAG"); else json=$(curl -fsSL "$API?per_page=1"); fi
urls=$(printf '%s' "$json" | grep -o '"browser_download_url": *"[^"]*"' | cut -d'"' -f4)
pick() { printf '%s\n' "$urls" | grep -E "$1" | head -n 1; }

case "$(uname -s)" in
  Darwin) url=$(pick '/Airtight[^/]*\.dmg$') ;;
  Linux)  [[ $(uname -m) == x86_64 ]] || { echo "Only x86_64 Linux builds are published." >&2; exit 1; }
          url=$(pick '/Airtight[^/]*\.AppImage$') ;;
  *) echo "Unsupported system. On Windows use install.ps1." >&2; exit 1 ;;
esac
sums=$(pick '/SHA256SUMS$')
[[ -n $url && -n $sums ]] || { echo "No installer found in the release." >&2; exit 1; }

file="$TMP/$(basename "$url")"
echo "Downloading $(basename "$url")"
curl -fL --progress-bar -o "$file" "$url"
curl -fsSL -o "$TMP/SHA256SUMS" "$sums"
want=$(grep " $(basename "$url")\$" "$TMP/SHA256SUMS" | cut -d' ' -f1)
if command -v sha256sum >/dev/null; then got=$(sha256sum "$file" | cut -d' ' -f1); else got=$(shasum -a 256 "$file" | cut -d' ' -f1); fi
[[ -n $want && $want == "$got" ]] || { echo "Checksum mismatch: the download does not match SHA256SUMS. Nothing was installed." >&2; exit 1; }
echo "Checksum OK"

if [[ $(uname -s) == Darwin ]]; then
  dest=/Applications
  [[ -w $dest ]] || { dest="$HOME/Applications"; mkdir -p "$dest"; }
  mnt="$TMP/mnt"
  hdiutil attach -quiet -nobrowse -readonly -mountpoint "$mnt" "$file"
  rm -rf "$dest/Airtight.app"
  cp -R "$mnt/Airtight.app" "$dest/"
  hdiutil detach -quiet "$mnt"
  xattr -dr com.apple.quarantine "$dest/Airtight.app" 2>/dev/null || true
  echo "Installed $dest/Airtight.app"
  open "$dest/Airtight.app"
else
  dest="$HOME/.local/bin"
  mkdir -p "$dest"
  install -m 755 "$file" "$dest/airtight-app"
  echo "Installed $dest/airtight-app (run it with: airtight-app; AppImages need FUSE, or --appimage-extract-and-run)"
fi
