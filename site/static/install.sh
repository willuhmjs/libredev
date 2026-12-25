#!/bin/sh
# LibreDev deployment-local CLI installer.
#
# The control plane replaces the three marked assignments with its canonical
# origin and the exact release identity. This file is source, not a download
# pipeline: the binary and its checksum are fetched separately, and the binary
# is not executed until both checks have passed.
#
# Supported artifact platforms:
#   linux-x86_64, linux-aarch64, macos-x86_64, macos-aarch64
#   windows-x86_64, windows-aarch64
# Native Windows users can use the PowerShell instructions on /install. The
# same checked installer also supports MSYS/Cygwin-style Windows shells.

set -eu

ORIGIN=__LIBREDEV_ORIGIN__
VERSION=__LIBREDEV_VERSION__
COMMIT=__LIBREDEV_COMMIT__

fail() {
	printf 'libredev install: %s\n' "$*" >&2
	exit 1
}

case "$(uname -s)" in
Linux)
	os=linux
	;;
Darwin)
	os=macos
	;;
MINGW* | MSYS* | CYGWIN*)
	os=windows
	;;
*)
	fail "unsupported operating system: $(uname -s)"
	;;
esac

case "$(uname -m)" in
x86_64 | amd64)
	arch=x86_64
	;;
aarch64 | arm64)
	arch=aarch64
	;;
*)
	fail "unsupported architecture: $(uname -m)"
	;;
esac

platform="${os}-${arch}"
case "$platform" in
linux-x86_64 | linux-aarch64 | macos-x86_64 | macos-aarch64 | windows-x86_64 | windows-aarch64)
	;;
*)
	fail "no CLI artifact is published for $platform"
	;;
esac

# Release components become URL path segments. Reject path separators and
# traversal even if a hand-edited template is served by a nonstandard proxy.
case "$VERSION$COMMIT" in
'' | *[!A-Za-z0-9._+-]* | *..*)
	fail 'unsafe release version or commit'
	;;
esac
case "$ORIGIN" in
http://* | https://*) ;;
*) fail 'canonical origin must use HTTP or HTTPS' ;;
esac
command -v curl >/dev/null 2>&1 || fail 'curl is required'
if [ "$os" != windows ]; then
	[ -n "${HOME:-}" ] || fail 'HOME must be set'
fi

base="${ORIGIN}/cli/${VERSION}/${COMMIT}/${platform}"
if [ "$os" = windows ]; then
	binary_name=libredev.exe
else
	binary_name=libredev
fi
tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/libredev-install.XXXXXX")" || fail 'could not create a temporary directory'
binary="${tmpdir}/${binary_name}"
checksum_file="${binary}.sha256"
cleanup() {
	rm -f "$binary" "$checksum_file"
	rmdir "$tmpdir" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

# These are two explicit, same-origin downloads. There is no download-and-execute
# pipeline, credential forwarding, environment dump, or additional download source.
curl -fsS --output "$binary" "${base}/${binary_name}" || fail 'artifact download failed; nothing was executed'
curl -fsS --output "$checksum_file" "${base}/${binary_name}.sha256" || fail 'checksum download failed; nothing was executed'

[ "$(wc -l < "$checksum_file")" -eq 1 ] || fail 'invalid SHA-256 metadata'
expected="$(awk 'NR == 1 { print $1 }' "$checksum_file")"
[ "$(printf '%s' "$expected" | wc -c)" -eq 64 ] || fail 'invalid SHA-256 metadata'
case "$expected" in
*[!0-9A-Fa-f]*) fail 'invalid SHA-256 metadata' ;;
esac
expected="$(printf '%s' "$expected" | tr 'A-F' 'a-f')"

if command -v sha256sum >/dev/null 2>&1; then
	actual="$(sha256sum "$binary" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
	actual="$(shasum -a 256 "$binary" | awk '{print $1}')"
else
	fail 'sha256sum or shasum is required'
fi
[ "$actual" = "$expected" ] || fail 'checksum mismatch; refusing to execute or install the artifact'

# Only now may the downloaded executable run. Verify its complete release
# identity before touching the user's existing installation.
if ! output="$("$binary" version 2>&1)"; then
	fail 'the artifact could not report its version'
fi
case "$output" in
*"$VERSION"*"$COMMIT"*) ;;
*) fail 'version or commit mismatch; refusing to install the artifact' ;;
esac

if [ "$os" = windows ]; then
	[ -n "${LOCALAPPDATA:-}" ] || fail 'LOCALAPPDATA must be set for the Windows install location'
	destination_dir="${LOCALAPPDATA}/libredev"
else
	destination_dir="${HOME}/.local/bin"
fi
destination="${destination_dir}/${binary_name}"
mkdir -p "$destination_dir"
cp "$binary" "$destination"
if [ "$os" != windows ]; then
	chmod 0755 "$destination"
fi
printf 'Installed LibreDev CLI %s at %s\n' "$VERSION" "$destination"
printf 'Verify with: %s version\n' "$destination"
