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

# download <url> <file>
download() {
    case "$1" in
        [Hh][Tt][Tt][Pp]:*) ;;
        # Never follow a redirect to plain HTTP.
        *) set -- "$@" --proto-redir '=https' ;;
    esac
    url=$1
    file=$2
    shift 2
    curl -fsSL --retry 3 "$@" -o "$file" "$url" ||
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
    expected=$(awk -v asset="$2" '$2 == asset { print $1 }' "$3")
    [ -n "$expected" ] || fail "the release has no checksum for $2, nothing was installed"
    actual=$(sha256 "$1")
    [ -n "$actual" ] || fail "could not verify $2, nothing was installed"
    [ "$actual" = "$expected" ] ||
        fail "$2 does not match its checksum, nothing was installed (expected $expected, got $actual)"
}

# Prints a directory's path without symlinks.
real_dir() {
    (CDPATH='' cd -- "$1" && pwd -P)
}

cleanup() {
    [ -z "$tmp" ] || rm -rf "$tmp"
    [ -z "$staged" ] || rm -f "$staged"
}

main() {
    target=$(detect_target)
    asset="envbro-$target"

    releases=${ENVBRO_RELEASES_URL:-https://github.com/nicolasLuduena/envbro/releases}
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
    download "$base/SHA256SUMS" "$tmp/SHA256SUMS"
    download "$base/$asset" "$tmp/$asset"
    verify "$tmp/$asset" "$asset" "$tmp/SHA256SUMS"

    mkdir -p -- "$dir" || fail "could not create $dir, choose another one with ENVBRO_INSTALL_DIR"
    dir=$(CDPATH='' cd -- "$dir" && pwd)
    [ ! -d "$dir/envbro" ] || fail "$dir/envbro is a directory"

    # Staged next to its destination, so that the final rename is atomic.
    staged=$(mktemp "$dir/.envbro.XXXXXX") ||
        fail "could not write to $dir, choose another one with ENVBRO_INSTALL_DIR"
    cat "$tmp/$asset" >"$staged"
    chmod 755 "$staged"
    version=$("$staged" --version </dev/null) ||
        fail "$asset does not run on this machine, nothing was installed"
    mv -f "$staged" "$dir/envbro"
    staged=

    say "Installed $version to $dir/envbro"
    case ":${PATH:-}:" in
        *":$dir:"* | *":$dir/:"*)
            found=$(command -v envbro) || found=$dir/envbro
            if [ "$(real_dir "${found%/*}/")" != "$(real_dir "$dir")" ]; then
                say "But \`envbro\` still runs $found, which comes first in your PATH. Remove it to use the new one."
            fi
            ;;
        *) say "$dir is not in your PATH. Add it in your shell's startup file: export PATH=\"$dir:\$PATH\"" ;;
    esac
}

main
