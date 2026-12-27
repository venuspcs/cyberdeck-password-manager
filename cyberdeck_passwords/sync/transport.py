"""TLS 1.3 LAN sync transport with PIN pairing."""

from __future__ import annotations

import json
import os
import socket
import ssl
import struct
import tempfile
from pathlib import Path
from typing import Any, Callable

from cyberdeck_passwords.sync.merge import merge_databases
from cyberdeck_passwords.sync.pairing import (
    PairingOffer,
    fingerprint,
    new_nonce,
    new_pin,
    pin_proof,
    session_key_from_pair,
    verify_pin_proof,
)
from cyberdeck_passwords.vault.crypto import aead_decrypt, aead_encrypt, x25519_keypair, x25519_shared
from cyberdeck_passwords.vault.kdbx import Database, dumps_kdbx, loads_kdbx
from cyberdeck_passwords.vault.memory import random_bytes


def _self_signed_context(server: bool) -> tuple[ssl.SSLContext, str]:
    # Generate an ephemeral certificate for this process. Peers pin the
    # fingerprint exchanged during QR/PIN pairing.
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from cryptography.x509.oid import NameOID
    import datetime

    key = ed25519.Ed25519PrivateKey.generate()
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "cyberdeck-passwords-sync")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=1))
        .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1))
        .sign(key, algorithm=None)
    )
    tmp = Path(tempfile.mkdtemp(prefix="cdpw-tls-"))
    cert_path = tmp / "cert.pem"
    key_path = tmp / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    os.chmod(key_path, 0o600)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    if server:
        ctx.load_cert_chain(str(cert_path), str(key_path))
    else:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # fingerprint pin happens after handshake
    der = cert.public_bytes(serialization.Encoding.DER)
    return ctx, fingerprint(der)


def _send(sock: ssl.SSLSocket, payload: dict[str, Any]) -> None:
    raw = json.dumps(payload).encode("utf-8")
    sock.sendall(struct.pack("<I", len(raw)) + raw)


def _recv(sock: ssl.SSLSocket) -> dict[str, Any]:
    header = _recv_exact(sock, 4)
    (length,) = struct.unpack("<I", header)
    if length > 32 * 1024 * 1024:
        raise ValueError("Sync frame too large")
    return json.loads(_recv_exact(sock, length).decode("utf-8"))


def _recv_exact(sock: ssl.SSLSocket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Sync connection closed")
        buf.extend(chunk)
    return bytes(buf)


class SyncServer:
    def __init__(
        self,
        get_database: Callable[[], Database],
        apply_database: Callable[[Database], None],
        vault_password: Callable[[], str],
        host: str = "0.0.0.0",
        port: int = 0,
        device_name: str = "Cyberdeck",
    ) -> None:
        self.get_database = get_database
        self.apply_database = apply_database
        self.vault_password = vault_password
        self.host = host
        self.port = port
        self.device_name = device_name
        self.pin = new_pin()
        self.ctx, self.fp = _self_signed_context(server=True)
        self._sock: socket.socket | None = None

    def start(self) -> PairingOffer:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        sock.listen(4)
        self.port = sock.getsockname()[1]
        self._sock = sock
        from threading import Thread

        Thread(target=self._accept_loop, daemon=True).start()
        host = self.host if self.host not in {"0.0.0.0", ""} else "127.0.0.1"
        from cyberdeck_passwords.sync.discovery import local_ip

        if host == "127.0.0.1":
            host = local_ip()
        return PairingOffer(host=host, port=self.port, pin=self.pin, fingerprint=self.fp, device_name=self.device_name)

    def stop(self) -> None:
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass

    def _accept_loop(self) -> None:
        assert self._sock is not None
        while True:
            try:
                client, _addr = self._sock.accept()
            except OSError:
                break
            try:
                tls = self.ctx.wrap_socket(client, server_side=True)
                self._handle(tls)
            except Exception:
                try:
                    client.close()
                except OSError:
                    pass

    def _handle(self, tls: ssl.SSLSocket) -> None:
        hello = _recv(tls)
        nonce = bytes.fromhex(hello["nonce"])
        client_pk = bytes.fromhex(hello["pk"])
        if hello.get("fp") and hello["fp"] != self.fp:
            _send(tls, {"ok": False, "error": "Certificate fingerprint mismatch"})
            return
        if not verify_pin_proof(self.pin, nonce, client_pk, hello.get("proof", "")):
            _send(tls, {"ok": False, "error": "PIN proof failed"})
            return
        sk, pk = x25519_keypair()
        shared = x25519_shared(sk, client_pk)
        key = session_key_from_pair(shared, self.pin, nonce)
        _send(tls, {"ok": True, "pk": pk.hex(), "fp": self.fp})
        enc = _recv(tls)
        nonce_aead = bytes.fromhex(enc["nonce"])
        remote_blob = aead_decrypt(key, nonce_aead, bytes.fromhex(enc["vault"]))
        remote_db = loads_kdbx(remote_blob, self.vault_password())
        merged, conflicts = merge_databases(self.get_database(), remote_db)
        self.apply_database(merged)
        out_nonce = random_bytes(12)
        vault_bytes = dumps_kdbx(merged, self.vault_password())
        ct = aead_encrypt(key, out_nonce, vault_bytes)
        _send(tls, {"ok": True, "nonce": out_nonce.hex(), "vault": ct.hex(), "conflicts": conflicts})
        tls.close()


def sync_with_peer(offer: PairingOffer, database: Database, password: str) -> tuple[Database, list[str]]:
    ctx, _fp = _self_signed_context(server=False)
    raw = socket.create_connection((offer.host, offer.port), timeout=10)
    tls = ctx.wrap_socket(raw, server_hostname=offer.host)
    sk, pk = x25519_keypair()
    nonce = new_nonce()
    _send(
        tls,
        {
            "nonce": nonce.hex(),
            "pk": pk.hex(),
            "proof": pin_proof(offer.pin, nonce, pk),
            "fp": offer.fingerprint,
        },
    )
    reply = _recv(tls)
    if not reply.get("ok"):
        raise RuntimeError(reply.get("error") or "Pairing failed")
    if reply.get("fp") != offer.fingerprint:
        raise RuntimeError("Peer fingerprint does not match the pairing offer")
    shared = x25519_shared(sk, bytes.fromhex(reply["pk"]))
    key = session_key_from_pair(shared, offer.pin, nonce)
    aead_nonce = random_bytes(12)
    blob = dumps_kdbx(database, password)
    _send(tls, {"nonce": aead_nonce.hex(), "vault": aead_encrypt(key, aead_nonce, blob).hex()})
    result = _recv(tls)
    if not result.get("ok"):
        raise RuntimeError(result.get("error") or "Sync failed")
    merged = loads_kdbx(aead_decrypt(key, bytes.fromhex(result["nonce"]), bytes.fromhex(result["vault"])), password)
    tls.close()
    return merged, list(result.get("conflicts") or [])
