"""Authenticated Unix-socket IPC with X25519 + ChaCha20-Poly1305."""

from __future__ import annotations

import json
import os
import socket
import struct
import threading
from pathlib import Path
from typing import Any, Callable, Optional

from cyberdeck_passwords.paths import daemon_socket_path, session_token_path
from cyberdeck_passwords.vault.crypto import aead_decrypt, aead_encrypt, hkdf_sha256, x25519_keypair, x25519_shared
from cyberdeck_passwords.vault.memory import ct_equal, random_bytes

INFO = b"cyberdeck-passwords-ipc-v1"
MAX_FRAME = 8 * 1024 * 1024


class IpcError(Exception):
    pass


def ensure_session_token() -> bytes:
    path = session_token_path()
    if path.exists():
        token = path.read_bytes()
        if len(token) >= 32:
            return token
    token = random_bytes(32)
    path.write_bytes(token)
    os.chmod(path, 0o600)
    return token


def read_session_token() -> bytes:
    path = session_token_path()
    if not path.exists():
        raise IpcError("Daemon session token is missing")
    return path.read_bytes()


def _send_raw(sock: socket.socket, payload: bytes) -> None:
    sock.sendall(struct.pack("<I", len(payload)) + payload)


def _recv_raw(sock: socket.socket) -> bytes:
    header = _recv_exact(sock, 4)
    (length,) = struct.unpack("<I", header)
    if length <= 0 or length > MAX_FRAME:
        raise IpcError("Invalid IPC frame length")
    return _recv_exact(sock, length)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise IpcError("IPC connection closed")
        buf.extend(chunk)
    return bytes(buf)


class SessionCipher:
    def __init__(self, key: bytes) -> None:
        self.key = key
        self.send_counter = 0
        self.recv_counter = 0

    def _nonce(self, counter: int) -> bytes:
        return struct.pack("<Q", counter) + b"\x00\x00\x00\x00"

    def encrypt(self, payload: dict[str, Any]) -> bytes:
        nonce = self._nonce(self.send_counter)
        self.send_counter += 1
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        return nonce + aead_encrypt(self.key, nonce, raw, aad=nonce)

    def decrypt(self, blob: bytes) -> dict[str, Any]:
        if len(blob) < 12 + 16:
            raise IpcError("Truncated IPC ciphertext")
        nonce, ct = blob[:12], blob[12:]
        expected = self._nonce(self.recv_counter)
        if not ct_equal(nonce, expected):
            raise IpcError("IPC nonce mismatch")
        self.recv_counter += 1
        raw = aead_decrypt(self.key, nonce, ct, aad=nonce)
        return json.loads(raw.decode("utf-8"))


def handshake_client(sock: socket.socket, token: bytes, client_name: str) -> SessionCipher:
    sk, pk = x25519_keypair()
    hello = {
        "v": 1,
        "pk": pk.hex(),
        "client": client_name,
        "token": token.hex(),
    }
    _send_raw(sock, json.dumps(hello).encode("utf-8"))
    reply = json.loads(_recv_raw(sock).decode("utf-8"))
    if not reply.get("ok"):
        raise IpcError(reply.get("error") or "Handshake rejected")
    shared = x25519_shared(sk, bytes.fromhex(reply["pk"]))
    key = hkdf_sha256(shared, salt=token, info=INFO, length=32)
    return SessionCipher(key)


def handshake_server(sock: socket.socket, token: bytes) -> tuple[SessionCipher, str]:
    hello = json.loads(_recv_raw(sock).decode("utf-8"))
    offered = bytes.fromhex(hello.get("token") or "")
    if not ct_equal(offered, token):
        _send_raw(sock, json.dumps({"ok": False, "error": "Authentication failed"}).encode("utf-8"))
        raise IpcError("Authentication failed")
    sk, pk = x25519_keypair()
    _send_raw(sock, json.dumps({"ok": True, "pk": pk.hex()}).encode("utf-8"))
    shared = x25519_shared(sk, bytes.fromhex(hello["pk"]))
    key = hkdf_sha256(shared, salt=token, info=INFO, length=32)
    return SessionCipher(key), str(hello.get("client") or "unknown")


class IpcClient:
    def __init__(self, path: Optional[Path] = None, client_name: str = "cli") -> None:
        self.path = Path(path) if path else daemon_socket_path()
        self.client_name = client_name
        self.sock: Optional[socket.socket] = None
        self.cipher: Optional[SessionCipher] = None

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.connect(str(self.path))
        token = read_session_token()
        self.cipher = handshake_client(sock, token, self.client_name)
        self.sock = sock

    def request(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self.sock is None or self.cipher is None:
            self.connect()
        assert self.sock is not None and self.cipher is not None
        _send_raw(self.sock, self.cipher.encrypt(payload))
        return self.cipher.decrypt(_recv_raw(self.sock))

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
        self.sock = None
        self.cipher = None


class IpcServer:
    def __init__(self, handler: Callable[[dict[str, Any], str], dict[str, Any]], path: Optional[Path] = None) -> None:
        self.handler = handler
        self.path = Path(path) if path else daemon_socket_path()
        self.token = ensure_session_token()
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()

    def start(self) -> None:
        if self.path.exists():
            self.path.unlink()
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.bind(str(self.path))
        os.chmod(self.path, 0o600)
        sock.listen(16)
        sock.settimeout(0.5)
        self._sock = sock
        self._thread = threading.Thread(target=self._serve, name="ipc-server", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        if self.path.exists():
            try:
                self.path.unlink()
            except OSError:
                pass

    def _serve(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                client, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()

    def _handle(self, client: socket.socket) -> None:
        try:
            cipher, name = handshake_server(client, self.token)
            while True:
                try:
                    blob = _recv_raw(client)
                except IpcError:
                    break
                request = cipher.decrypt(blob)
                try:
                    response = self.handler(request, name)
                except Exception as exc:
                    response = {"ok": False, "error": str(exc)}
                _send_raw(client, cipher.encrypt(response))
        except Exception:
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass
