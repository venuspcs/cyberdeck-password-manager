#!/bin/sh
# Grant Flatpak browsers access to the authenticated host bridge.
# The bridge uses the user-runtime Unix socket and a 0600 session token.
# It does not open an unauthenticated localhost port.
set -eu

APPS="com.brave.Browser com.google.Chrome org.chromium.Chromium org.cyberdeck.CyberSurf"

for app in $APPS; do
  if flatpak info "$app" >/dev/null 2>&1; then
    flatpak override --user \
      --filesystem=xdg-run/cyberdeck-passwords:ro \
      --talk-name=org.freedesktop.Flatpak \
      "$app"
    echo "Updated Flatpak override for $app"
  fi
done

mkdir -p "$HOME/.var/app"
echo "Install the native messaging manifest inside each Flatpak profile after the browser creates it."
echo "Host path inside the sandbox: /app/bin/cyberdeck-passwords-flatpak-bridge or the exported wrapper."
