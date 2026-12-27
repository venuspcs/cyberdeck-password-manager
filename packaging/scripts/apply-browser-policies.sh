#!/bin/sh
# Apply system browser policies that disable built-in password managers.
# User-level native messaging does not need this helper. System policy dirs do.
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "System policy directories need elevation. Run:"
  echo "sudo $0"
  exit 1
fi

install_chromium() {
  dir="$1"
  mkdir -p "$dir"
  install -m 644 /usr/share/cyberdeck-passwords/policies/disable-browser-passwords.json "$dir/cyberdeck-passwords.json"
}

install_firefox() {
  dir="$1"
  mkdir -p "$dir"
  install -m 644 /usr/share/cyberdeck-passwords/policies/firefox-policies.json "$dir/policies.json"
}

install_chromium /etc/opt/chrome/policies/managed
install_chromium /etc/chromium/policies/managed
install_chromium /etc/brave/policies/managed
install_chromium /etc/opt/edge/policies/managed
install_chromium /etc/vivaldi/policies/managed
install_chromium /etc/opera/policies/managed
install_chromium /etc/cybersurf/policies/managed
install_firefox /etc/firefox/policies
install_firefox /etc/librewolf/policies
install_firefox /etc/waterfox/policies
echo "Browser password managers are disabled by managed policy."
