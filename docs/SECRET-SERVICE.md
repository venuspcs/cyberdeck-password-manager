# Secret Service

The daemon owns `org.freedesktop.secrets` on the session bus and exposes a `Login` collection. Desktop apps, NetworkManager Wi-Fi secrets, and `secret-tool` talk to this service instead of KWallet.

`cyberdeck-passwords-setup` disables KWallet for the current user and starts the `systemd --user` unit `cyberdeck-passwords.service`.
