#!/bin/sh
# Build .deb packages for amd64 and arm64.
set -eu
ROOT="$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)"
VERSION="$(cat "$ROOT/VERSION")"
OUT="$ROOT/release-artifacts"
mkdir -p "$OUT"

build_one() {
  ARCH="$1"
  STAGE="$(mktemp -d)"
  DEST="$STAGE/cyberdeck-password-manager_${VERSION}_${ARCH}"
  mkdir -p "$DEST/DEBIAN" \
    "$DEST/usr/bin" \
    "$DEST/usr/lib/cyberdeck-passwords" \
    "$DEST/usr/lib/systemd/user" \
    "$DEST/usr/share/dbus-1/services" \
    "$DEST/usr/share/applications" \
    "$DEST/usr/share/icons/hicolor/256x256/apps" \
    "$DEST/usr/share/metainfo" \
    "$DEST/usr/share/cyberdeck-passwords/policies" \
    "$DEST/usr/share/cyberdeck-passwords/extension" \
    "$DEST/usr/share/cyberdeck-passwords/extension-firefox" \
    "$DEST/usr/share/cyberdeck-passwords/native" \
    "$DEST/usr/share/cyberdeck-passwords/pam" \
    "$DEST/etc/brave/policies/managed" \
    "$DEST/etc/chromium/policies/managed" \
    "$DEST/etc/opt/chrome/policies/managed" \
    "$DEST/etc/cybersurf/policies/managed" \
    "$DEST/etc/brave/native-messaging-hosts" \
    "$DEST/etc/chromium/native-messaging-hosts" \
    "$DEST/etc/opt/chrome/native-messaging-hosts" \
    "$DEST/etc/cybersurf/native-messaging-hosts" \
    "$DEST/etc/firefox/policies" \
    "$DEST/usr/lib/mozilla/native-messaging-hosts" \
    "$DEST/etc/xdg/autostart"

  cp -a "$ROOT/cyberdeck_passwords" "$DEST/usr/lib/cyberdeck-passwords/"
  find "$DEST/usr/lib/cyberdeck-passwords" -type d -name '__pycache__' -prune -exec rm -rf {} +
  find "$DEST/usr/lib/cyberdeck-passwords" -type f -name '*.pyc' -delete
  install -m 755 "$ROOT/packaging/scripts/cyberdeck-passwords" "$DEST/usr/bin/cyberdeck-passwords"
  install -m 755 "$ROOT/packaging/scripts/cyberdeck-passwords-native-host" "$DEST/usr/bin/cyberdeck-passwords-native-host"
  install -m 755 "$ROOT/packaging/scripts/cyberdeck-passwords-flatpak-bridge" "$DEST/usr/bin/cyberdeck-passwords-flatpak-bridge"
  install -m 755 "$ROOT/packaging/scripts/setup-cyberdeck-os.sh" "$DEST/usr/bin/cyberdeck-passwords-setup"
  install -m 755 "$ROOT/packaging/scripts/install-flatpak-bridge.sh" "$DEST/usr/bin/cyberdeck-passwords-flatpak-setup"
  install -m 755 "$ROOT/packaging/scripts/apply-browser-policies.sh" "$DEST/usr/bin/cyberdeck-passwords-browser-policies"
  install -m 644 "$ROOT/packaging/systemd/cyberdeck-passwords.service" "$DEST/usr/lib/systemd/user/"
  install -m 644 "$ROOT/packaging/dbus/org.freedesktop.secrets.service" "$DEST/usr/share/dbus-1/services/"
  install -m 644 "$ROOT/packaging/dbus/org.cyberdeck.Passwords.service" "$DEST/usr/share/dbus-1/services/"
  install -m 644 "$ROOT/packaging/cyberdeck-password-manager.desktop" "$DEST/usr/share/applications/"
  install -m 644 "$ROOT/packaging/cyberdeck-password-manager.png" "$DEST/usr/share/icons/hicolor/256x256/apps/"
  install -m 644 "$ROOT/packaging/appstream/org.cyberdeck.PasswordManager.metainfo.xml" "$DEST/usr/share/metainfo/"
  install -m 644 "$ROOT/packaging/policies/disable-browser-passwords.json" "$DEST/usr/share/cyberdeck-passwords/policies/"
  install -m 644 "$ROOT/packaging/policies/firefox-policies.json" "$DEST/usr/share/cyberdeck-passwords/policies/"
  install -m 644 "$ROOT/packaging/native/org.cyberdeck.passwords.json" "$DEST/usr/share/cyberdeck-passwords/native/"
  install -m 644 "$ROOT/packaging/native/org.cyberdeck.passwords.firefox.json" "$DEST/usr/share/cyberdeck-passwords/native/"
  install -m 644 "$ROOT/packaging/pam/cyberdeck-passwords" "$DEST/usr/share/cyberdeck-passwords/pam/"
  install -m 755 "$ROOT/packaging/scripts/pam-unlock.sh" "$DEST/usr/share/cyberdeck-passwords/pam-unlock.sh"
  cp -a "$ROOT/extension/." "$DEST/usr/share/cyberdeck-passwords/extension/"
  cp -a "$ROOT/extension-firefox/." "$DEST/usr/share/cyberdeck-passwords/extension-firefox/"
  for dir in brave/policies/managed chromium/policies/managed opt/chrome/policies/managed cybersurf/policies/managed; do
    install -m 644 "$ROOT/packaging/policies/disable-browser-passwords.json" "$DEST/etc/$dir/cyberdeck-passwords.json"
  done
  for dir in brave/native-messaging-hosts chromium/native-messaging-hosts opt/chrome/native-messaging-hosts cybersurf/native-messaging-hosts; do
    install -m 644 "$ROOT/packaging/native/org.cyberdeck.passwords.json" "$DEST/etc/$dir/org.cyberdeck.passwords.json"
  done
  install -m 644 "$ROOT/packaging/policies/firefox-policies.json" "$DEST/etc/firefox/policies/policies.json"
  install -m 644 "$ROOT/packaging/native/org.cyberdeck.passwords.firefox.json" "$DEST/usr/lib/mozilla/native-messaging-hosts/org.cyberdeck.passwords.json"

  cat > "$DEST/DEBIAN/control" << EOF
Package: cyberdeck-password-manager
Version: $VERSION
Section: utils
Priority: optional
Architecture: $ARCH
Depends: python3 (>= 3.10), python3-gi, python3-dbus, python3-cryptography, gir1.2-gtk-4.0, gir1.2-secret-1, libnss3, libsecret-1-0
Maintainer: VeteranPrepper <https://www.veteranprepper.org>
Description: Offline-first password manager for Cyberdeck OS
EOF

  cat > "$DEST/DEBIAN/postinst" << 'EOF'
#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
  systemctl --global enable cyberdeck-passwords.service >/dev/null 2>&1 || true
fi
exit 0
EOF
  chmod 755 "$DEST/DEBIAN/postinst"

  dpkg-deb --build --root-owner-group "$DEST" "$OUT/cyberdeck-password-manager_${VERSION}_${ARCH}.deb"
  rm -rf "$STAGE"
}

build_one amd64
build_one arm64
(
  cd "$OUT"
  if [ -f org.cyberdeck.PasswordManager.flatpak ]; then
    sha256sum cyberdeck-password-manager_*.deb org.cyberdeck.PasswordManager.flatpak > SHA256SUMS
  else
    sha256sum cyberdeck-password-manager_*.deb > SHA256SUMS
  fi
)
echo "Wrote packages to $OUT"
