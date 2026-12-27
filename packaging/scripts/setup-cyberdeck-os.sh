#!/bin/sh
# Enable Cyberdeck Password Manager on Cyberdeck OS and replace KWallet.
set -eu

if [ "$(id -u)" -eq 0 ]; then
  echo "Run the user service setup as the desktop user. Use sudo only for system files."
fi

install_policies() {
  for dir in /etc/brave/policies/managed /etc/chromium/policies/managed /etc/opt/chrome/policies/managed /etc/opt/edge/policies/managed /etc/vivaldi/policies/managed /etc/opera/policies/managed /etc/cybersurf/policies/managed; do
    mkdir -p "$dir"
    cp /usr/share/cyberdeck-passwords/policies/disable-browser-passwords.json "$dir/cyberdeck-passwords.json"
  done
  for dir in /etc/firefox/policies /etc/librewolf/policies /etc/waterfox/policies; do
    mkdir -p "$dir"
    cp /usr/share/cyberdeck-passwords/policies/firefox-policies.json "$dir/policies.json"
  done
}

install_native_hosts() {
  manifest="/usr/share/cyberdeck-passwords/native/org.cyberdeck.passwords.json"
  firefox_manifest="/usr/share/cyberdeck-passwords/native/org.cyberdeck.passwords.firefox.json"
  if [ ! -f "$manifest" ]; then
    manifest="$(dirname "$0")/../native/org.cyberdeck.passwords.json"
    firefox_manifest="$(dirname "$0")/../native/org.cyberdeck.passwords.firefox.json"
  fi
  for dir in \
    "$HOME/.config/google-chrome/NativeMessagingHosts" \
    "$HOME/.config/chromium/NativeMessagingHosts" \
    "$HOME/.config/BraveSoftware/Brave-Browser/NativeMessagingHosts" \
    "$HOME/.config/microsoft-edge/NativeMessagingHosts" \
    "$HOME/.config/vivaldi/NativeMessagingHosts" \
    "$HOME/.config/opera/NativeMessagingHosts" \
    "$HOME/.config/ungoogled-chromium/NativeMessagingHosts" \
    "$HOME/.config/cybersurf/NativeMessagingHosts"
  do
    mkdir -p "$dir"
    cp "$manifest" "$dir/org.cyberdeck.passwords.json"
  done
  for dir in \
    "$HOME/.mozilla/native-messaging-hosts" \
    "$HOME/.librewolf/native-messaging-hosts" \
    "$HOME/.waterfox/native-messaging-hosts"
  do
    mkdir -p "$dir"
    cp "$firefox_manifest" "$dir/org.cyberdeck.passwords.json"
  done
}

disable_kwallet() {
  mkdir -p "$HOME/.config"
  if command -v kwriteconfig6 >/dev/null 2>&1; then
    kwriteconfig6 --file kwalletrc --group Wallet --key Enabled --type bool false || true
  elif command -v kwriteconfig5 >/dev/null 2>&1; then
    kwriteconfig5 --file kwalletrc --group Wallet --key Enabled --type bool false || true
  else
    printf '[Wallet]\nEnabled=false\n' > "$HOME/.config/kwalletrc"
  fi
  systemctl --user mask --now plasma-kwallet-pam.service >/dev/null 2>&1 || true
  systemctl --user mask --now kwallet.service >/dev/null 2>&1 || true
}

enable_daemon() {
  systemctl --user daemon-reload || true
  systemctl --user enable --now cyberdeck-passwords.service
}

if [ "$(id -u)" -eq 0 ]; then
  install_policies
  echo "Browser password saving is disabled by managed policy."
  exit 0
fi

disable_kwallet
install_native_hosts
enable_daemon
echo "Cyberdeck Password Manager is the session Secret Service. KWallet is disabled for this user."
echo "Native messaging hosts are installed for Chromium browsers, Firefox, LibreWolf, Waterfox, and CyberSurf."
echo "PAM unlock snippet: /usr/share/cyberdeck-passwords/pam/cyberdeck-passwords"
