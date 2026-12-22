#!/bin/sh
# PatchPouch one-line installer for Linux and macOS.
#
# Stable (default): download with curl and run with sh:
#   curl -fsSL https://raw.githubusercontent.com/thisisforlearn/patchpouch/main/scripts/install.sh
# Nightly: set PATCHPOUCH_CHANNEL=nightly in the environment first, e.g.
#   PATCHPOUCH_CHANNEL=nightly curl -fsSL https://raw.githubusercontent.com/thisisforlearn/patchpouch/main/scripts/install.sh
#
# Optional environment variables:
#   PATCHPOUCH_CHANNEL      stable (default) or nightly
#   PATCHPOUCH_TAG          exact release tag, e.g. v0.1.0 (overrides channel)
#   PATCHPOUCH_INSTALL_DIR  where to install (default: ~/.local/bin)
set -eu

REPO="thisisforlearn/patchpouch"
API="https://api.github.com/repos/$REPO"
CHANNEL="${PATCHPOUCH_CHANNEL:-stable}"
UA="PatchPouch-Installer"

fail() {
    echo "patchpouch install: $1" >&2
    exit 1
}

command -v curl >/dev/null 2>&1 || fail "curl is required (already installed by default on macOS; on Linux run: sudo apt install curl)."

os_raw=$(uname -s)
arch_raw=$(uname -m)
case "$os_raw" in
    Darwin) os="macos" ;;
    Linux) os="linux" ;;
    *) fail "Unsupported operating system: $os_raw (Windows: use the PowerShell installer, or winget install Vaibhav.PatchPouch)." ;;
esac
case "$arch_raw" in
    x86_64|amd64) arch="x86_64" ;;
    arm64|aarch64) arch="arm64" ;;
    *) fail "Unsupported architecture: $arch_raw" ;;
esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

fetch() {
    # $1 = url, $2 = outfile
    curl -fsSL -A "$UA" -o "$2" "$1" || fail "download failed: $1"
}

# Print the first "tag_name" in a releases JSON file.
first_tag() {
    grep -o '"tag_name"[[:space:]]*:[[:space:]]*"[^"]*"' "$1" | head -n 1 | sed 's/.*"\([^"]*\)"$/\1/'
}

# Print the browser_download_url of the asset whose name ends with $2.
asset_url() {
    # $1 = release JSON file, $2 = filename suffix such as -linux-x86_64.tar.gz
    grep -o '"browser_download_url"[[:space:]]*:[[:space:]]*"[^"]*"' "$1" \
        | sed 's/.*"\([^"]*\)"$/\1/' \
        | grep "$2\$" | head -n 1 || true
}

release_json="$tmp/release.json"
if [ -n "${PATCHPOUCH_TAG:-}" ]; then
    fetch "$API/releases/tags/$PATCHPOUCH_TAG" "$release_json"
elif [ "$CHANNEL" = "nightly" ]; then
    fetch "$API/releases?per_page=30" "$tmp/list.json"
    tag=$(grep -o '"tag_name"[[:space:]]*:[[:space:]]*"nightly-[^"]*"' "$tmp/list.json" | head -n 1 | sed 's/.*"\([^"]*\)"$/\1/' || true)
    [ -n "$tag" ] || fail "no nightly release found yet; try the stable channel."
    fetch "$API/releases/tags/$tag" "$release_json"
else
    fetch "$API/releases/latest" "$release_json"
fi

tag=$(first_tag "$release_json")
asset_file=$(asset_url "$release_json" "-$os-$arch.tar.gz" | sed 's|.*/||')
asset_download=$(asset_url "$release_json" "-$os-$arch.tar.gz")
[ -n "$asset_download" ] || fail "no $os-$arch asset found in release $tag."
sums_download=$(asset_url "$release_json" "SHA256SUMS")

echo "Downloading PatchPouch $tag for $os $arch ..."
fetch "$asset_download" "$tmp/$asset_file"

if [ -n "$sums_download" ]; then
    fetch "$sums_download" "$tmp/SHA256SUMS"
    expected=$(awk -v f="$asset_file" '$2 == f { print $1 }' "$tmp/SHA256SUMS" | head -n 1)
    if [ -n "$expected" ]; then
        if command -v sha256sum >/dev/null 2>&1; then
            actual=$(sha256sum "$tmp/$asset_file" | awk '{print $1}')
        elif command -v shasum >/dev/null 2>&1; then
            actual=$(shasum -a 256 "$tmp/$asset_file" | awk '{print $1}')
        else
            actual=""
        fi
        if [ -n "$actual" ] && [ "$actual" != "$expected" ]; then
            fail "checksum mismatch for $asset_file (expected $expected, got $actual). Aborting."
        fi
        [ -n "$actual" ] && echo "Checksum verified."
    fi
fi

install_dir="${PATCHPOUCH_INSTALL_DIR:-$HOME/.local/bin}"
mkdir -p "$install_dir"
mkdir -p "$tmp/extract"
tar -xzf "$tmp/$asset_file" -C "$tmp/extract"
bin=$(find "$tmp/extract" -maxdepth 2 -type f -name patchpouch | head -n 1)
[ -n "$bin" ] || fail "patchpouch binary not found inside the downloaded archive."
cp "$bin" "$install_dir/patchpouch"
chmod +x "$install_dir/patchpouch"

case ":$PATH:" in
    *":$install_dir:"*) ;;
    *) echo "Note: $install_dir is not on your PATH yet. Add it with:"; echo "  export PATH=\"$install_dir:\$PATH\"" ;;
esac

echo "PatchPouch installed to $install_dir/patchpouch"
"$install_dir/patchpouch" --version
echo "Run 'patchpouch' in any folder to start. Docs: https://github.com/$REPO"
