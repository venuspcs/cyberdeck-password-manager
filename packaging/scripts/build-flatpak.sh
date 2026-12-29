#!/bin/sh
# Build the Flatpak bundle for org.cyberdeck.PasswordManager.
set -eu
ROOT="$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)"
WHEELS="$ROOT/packaging/flatpak/python-wheels"
OUT="$ROOT/release-artifacts"
BUILD="${FLATPAK_BUILD_DIR:-/tmp/cyberdeck-flatpak-build}"
REPO="${FLATPAK_REPO_DIR:-/tmp/cyberdeck-flatpak-repo}"
mkdir -p "$WHEELS" "$OUT"

python3 -m pip download \
  --python-version 313 \
  --platform manylinux2014_x86_64 \
  --platform manylinux_2_17_x86_64 \
  --platform manylinux_2_28_x86_64 \
  --implementation cp \
  --abi cp313 \
  --abi abi3 \
  --only-binary=:all: \
  -d "$WHEELS" \
  cryptography argon2-cffi argon2-cffi-bindings cffi pycparser pynacl

flatpak-builder --user --force-clean --disable-rofiles-fuse \
  --repo="$REPO" \
  "$BUILD" \
  "$ROOT/packaging/flatpak/org.cyberdeck.PasswordManager.yml"

flatpak build-bundle "$REPO" "$OUT/org.cyberdeck.PasswordManager.flatpak" org.cyberdeck.PasswordManager
(
  cd "$OUT"
  sha256sum cyberdeck-password-manager_*.deb org.cyberdeck.PasswordManager.flatpak > SHA256SUMS
)
echo "Wrote Flatpak bundle to $OUT/org.cyberdeck.PasswordManager.flatpak"
