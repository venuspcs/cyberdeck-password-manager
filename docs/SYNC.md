# Local-network sync

Sync stays on the local network. The PC shows a 6-digit PIN and a QR payload:

```
cyberdeck-passwords://pair?host=...&port=...&pin=...&fp=...
```

The phone proves the PIN, pins the TLS certificate fingerprint, and exchanges an encrypted KDBX snapshot. Entries merge by UUID. When both sides change the same entry at the same time, the app keeps a conflict copy.
