#!/bin/sh
# Installs a prebuilt envbro from its GitHub releases:
#
#   curl -fsSL https://raw.githubusercontent.com/nicolasLuduena/envbro/main/install.sh | sh
#
# Environment variables, set for `sh` and not for `curl`:
#   ENVBRO_VERSION       release to install, such as 0.2.0 (default: the latest)
#   ENVBRO_INSTALL_DIR   where to put envbro (default: ~/.local/bin)
#   ENVBRO_RELEASES_URL  where to download from (default: this repo's GitHub releases)
#
# The release files it downloads are described in docs/releasing.md.

set -eu

say() {
    printf '%s\n' "$*"
}

fail() {
    printf 'envbro installer: %s\n' "$*" >&2
    exit 1
}

unsupported() {
    fail "there is no prebuilt envbro for $1. With Rust installed, build it with: cargo install envbro"
}

# Prints the target triple of this machine.
detect_target() {
    os=$(uname -s)
    arch=$(uname -m)
    case "$os" in
        Linux) platform=unknown-linux-musl ;;
        Darwin) platform=apple-darwin ;;
        *) unsupported "$os" ;;
    esac
    case "$arch" in
        x86_64 | amd64) cpu=x86_64 ;;
        aarch64 | arm64) cpu=aarch64 ;;
        *) unsupported "$os on $arch" ;;
    esac
    say "$cpu-$platform"
}

# download <url> <file> <maximum bytes>
download() {
    url=$1
    file=$2
    # Before 8.4, curl only applies this to a size that the server announces.
    set -- --max-filesize "$3"
    case "$url" in
        [Hh][Tt][Tt][Pp]:*) ;;
        # Never follow a redirect to plain HTTP.
        *) set -- "$@" --proto-redir '=https' ;;
    esac
    # Gives up on a server that stays below 1000 bytes per second for 30 seconds. No --retry, which
    # would wait for as long as a busy server asks to.
    curl -fsSL --connect-timeout 30 --speed-limit 1000 --speed-time 30 "$@" -o "$file" "$url" ||
        fail "could not download $url. With Rust installed, you can build envbro instead: cargo install envbro"
}

# Prints the SHA-256 of a file.
sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum <"$1"
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 <"$1"
    else
        fail "sha256sum or shasum is needed to verify the download"
    fi | cut -d ' ' -f 1
}

# verify <file> <asset> <checksum file>
verify() {
    [ "$(wc -c <"$3")" -le "$max_sums_bytes" ] ||
        fail "the release's checksum file is too big, nothing was installed"
    expected=$(awk -v asset="$2" '$2 == asset { print $1 }' "$3")
    [ -n "$expected" ] || fail "the release has no checksum for $2, nothing was installed"
    # Not printed, it could be anything. The digits are spelled out because a range such as a-f
    # can match other letters in some locales.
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
    # Only what comes before the first :// can be a scheme, a later one is part of the path.
    case "${releases%%://*}" in
        # curl would use plain HTTP.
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

    # Staged next to its destination, so that the final rename is atomic.
    staged=$(mktemp "$dir/.envbro.XXXXXX") ||
        fail "could not write to $dir, choose another one with ENVBRO_INSTALL_DIR"
    cat "$tmp/$asset" >"$staged"
    chmod 755 "$staged"
    # Through a file, because $(...) also waits for anything that envbro leaves running.
    "$staged" --version </dev/null >"$tmp/version" ||
        fail "$asset does not run on this machine, nothing was installed"
    version=$(cat "$tmp/version")
    mv -f "$staged" "$dir/envbro"
    staged=

    say "Installed $version to $dir/envbro"
    case ":${PATH:-}:" in
        *":$dir:"* | *":$dir/:"*)
            found=$(command -v envbro) || found=$dir/envbro
            # shellcheck disable=SC3013 # dash, busybox and bash all have -ef
            if ! [ "$found" -ef "$dir/envbro" ]; then
                say "But \`envbro\` still runs $found, which comes first in your PATH. Remove it to use the new one."
            fi
            ;;
        *) say "$dir is not in your PATH. Add it in your shell's startup file: export PATH=\"$dir:\$PATH\"" ;;
    esac
}

main
