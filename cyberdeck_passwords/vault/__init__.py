"""Encrypted vault core."""

from cyberdeck_passwords.vault.store import Vault, VaultError, LockedError

__all__ = ["Vault", "VaultError", "LockedError"]
