#!/bin/sh
# Installs a prebuilt envbro binary from GitHub releases:
#
#   curl -fsSL https://raw.githubusercontent.com/nicolasLuduena/envbro/main/install.sh | sh
#
# Optional environment variables (pass to `sh`, not `curl`):
#   ENVBRO_VERSION       version to install, e.g. 0.3.0 (default: latest)
#   ENVBRO_INSTALL_DIR   install directory (default: ~/.local/bin)
#   ENVBRO_RELEASES_URL  releases base URL (default: this repo's GitHub releases)

set -eu

say() {
    printf '%s\n' "$*"
}

fail() {
    printf 'envbro installer: %s\n' "$*" >&2
    exit 1
}

unsupported() {
    fail "there is no prebuilt envbro for $1. With Blood installed, build from source: blood build envbro.main -o envbro"
}

detect_target() {
    os=$(uname -s)
    arch=$(uname -m)
    case "$os" in
        Linux)
            case "$arch" in
                x86_64 | amd64) say "linux-x86_64" ;;
                aarch64 | arm64) say "linux-arm64" ;;
                *) unsupported "$os on $arch" ;;
            esac
            ;;
        Darwin)
            case "$arch" in
                arm64 | aarch64) say "macos-arm64" ;;
                *) unsupported "$os on $arch" ;;
            esac
            ;;
        *) unsupported "$os" ;;
    esac
}

download() {
    url=$1
    file=$2
    set -- --max-filesize "$3"
    case "$url" in
        [Hh][Tt][Tt][Pp]:*) ;;
        *) set -- "$@" --proto-redir '=https' ;;
    esac
    curl -fsSL --connect-timeout 30 --speed-limit 1000 --speed-time 30 "$@" -o "$file" "$url" ||
        fail "could not download $url"
}

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum <"$1"
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 <"$1"
    else
        fail "sha256sum or shasum is needed to verify the download"
    fi | cut -d ' ' -f 1
}

verify() {
    [ "$(wc -c <"$3")" -le "$max_sums_bytes" ] ||
        fail "the release checksum file is too big, nothing was installed"
    expected=$(awk -v asset="$2" '$2 == asset { print $1 }' "$3")
    [ -n "$expected" ] || fail "the release has no checksum for $2, nothing was installed"
    case "$expected" in
        *[!0123456789abcdef]*) expected= ;;
    esac
    [ "${#expected}" -eq 64 ] ||
        fail "the release has no valid checksum for $2, nothing was installed"
    actual=$(sha256 "$1")
    [ -n "$actual" ] || fail "could not verify $2, nothing was installed"
    [ "$actual" = "$expected" ] ||
        fail "$2 does not match its checksum, nothing was installed (expected $expected, got $actual)"
}

cleanup() {
    [ -z "$tmp" ] || rm -rf "$tmp"
    [ -z "$staged" ] || rm -f "$staged"
}

main() {
    target=$(detect_target)
    asset="envbro-$target"

    releases=${ENVBRO_RELEASES_URL:-https://github.com/nicolasLuduena/envbro/releases}
    case "${releases%%://*}" in
        "$releases" | *[!A-Za-z0-9+.-]*) releases=https://$releases ;;
    esac
    if [ -n "${ENVBRO_VERSION:-}" ]; then
        base="${releases%/}/download/v${ENVBRO_VERSION#v}"
    else
        base="${releases%/}/latest/download"
    fi

    dir=${ENVBRO_INSTALL_DIR:-}
    if [ -z "$dir" ]; then
        [ -n "${HOME:-}" ] || fail "HOME is not set, choose a directory with ENVBRO_INSTALL_DIR"
        dir=$HOME/.local/bin
    fi

    tmp=
    staged=
    trap cleanup EXIT
    trap 'exit 1' HUP INT TERM
    tmp=$(mktemp -d)

    say "Downloading $asset"
    max_sums_bytes=1000000
    download "$base/SHA256SUMS" "$tmp/SHA256SUMS" "$max_sums_bytes"
    download "$base/$asset" "$tmp/$asset" 1000000000
    verify "$tmp/$asset" "$asset" "$tmp/SHA256SUMS"

    mkdir -p -- "$dir" || fail "could not create $dir, choose another one with ENVBRO_INSTALL_DIR"
    dir=$(CDPATH='' cd -- "$dir" && pwd)
    [ ! -d "$dir/envbro" ] || fail "$dir/envbro is a directory"

    staged=$(mktemp "$dir/.envbro.XXXXXX") ||
        fail "could not write to $dir, choose another one with ENVBRO_INSTALL_DIR"
    cat "$tmp/$asset" >"$staged"
    chmod 755 "$staged"
    "$staged" --version </dev/null >"$tmp/version" ||
        fail "$asset does not run on this machine, nothing was installed"
    version=$(cat "$tmp/version")
    mv -f "$staged" "$dir/envbro"
    staged=

    say "Installed $version to $dir/envbro"
    say "Tip: run \`envbro skill install\` to install the agent SKILL.md."
    case ":${PATH:-}:" in
        *":$dir:"* | *":$dir/:"*)
            found=$(command -v envbro) || found=$dir/envbro
            if ! [ "$found" -ef "$dir/envbro" ]; then
                say "Note: \`envbro\` currently resolves to $found first in your PATH."
            fi
            ;;
        *) say "$dir is not in your PATH. Add it to your shell profile: export PATH=\"$dir:\$PATH\"" ;;
    esac
}

main
