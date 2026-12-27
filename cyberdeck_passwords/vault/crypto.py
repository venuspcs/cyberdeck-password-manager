"""Cryptographic primitives for KDBX, IPC, and LAN sync."""

from __future__ import annotations

import hashlib
import hmac
import struct
from typing import Iterable

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.padding import PKCS7
from nacl.bindings import (
    crypto_aead_chacha20poly1305_ietf_decrypt,
    crypto_aead_chacha20poly1305_ietf_encrypt,
    crypto_box_beforenm,
    crypto_scalarmult,
    crypto_scalarmult_base,
)
from nacl.public import PrivateKey, PublicKey
from nacl.utils import random as nacl_random

from cyberdeck_passwords.vault.memory import ct_equal, random_bytes

AES_KDF_UUID = bytes.fromhex("c9d9f39a628a4460bf740d08c18a4fea")
ARGON2D_UUID = bytes.fromhex("ef636ddf8c29444b91f7a9a403e30a0c")
ARGON2ID_UUID = bytes.fromhex("9e298b1956db4773b23dfc3ec6f0a1e6")
AES256_UUID = bytes.fromhex("31c1f2e6bf714350be5805216afc5aff")
CHACHA20_UUID = bytes.fromhex("d6038a2b8b6f4cb5a524339a31dbb59a")

# Production defaults. Tests may pass smaller values through KdfParams.
DEFAULT_ARGON2_MEMORY = 64 * 1024 * 1024  # 64 MiB
DEFAULT_ARGON2_ITERATIONS = 3
DEFAULT_ARGON2_PARALLELISM = 4
DEFAULT_ARGON2_VERSION = 0x13

SALSA20_IV = bytes([0xE8, 0x30, 0x09, 0x4B, 0x97, 0x20, 0x5D, 0x2A])


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def composite_key(password: str | None, keyfile_key: bytes | None = None) -> bytes:
    parts = b""
    if password is not None:
        parts += sha256(password.encode("utf-8"))
    if keyfile_key is not None:
        parts += keyfile_key
    if not parts:
        raise ValueError("A password or key file is required")
    return sha256(parts)


def aes_kdf(composite: bytes, seed: bytes, rounds: int) -> bytes:
    if len(composite) != 32 or len(seed) != 32:
        raise ValueError("AES-KDF expects 32-byte composite key and seed")
    state = composite
    encryptor = Cipher(algorithms.AES(seed), modes.ECB()).encryptor()
    # One encryptor cannot be reused after finalize; loop with fresh objects.
    for _ in range(rounds):
        enc = Cipher(algorithms.AES(seed), modes.ECB()).encryptor()
        state = enc.update(state) + enc.finalize()
    return sha256(state)


def argon2_transform(
    composite: bytes,
    salt: bytes,
    iterations: int,
    memory_bytes: int,
    parallelism: int,
    version: int,
    argon_type: Type,
) -> bytes:
    memory_kib = max(8, memory_bytes // 1024)
    ver = 0x13 if version >= 0x13 else 0x10
    return hash_secret_raw(
        secret=composite,
        salt=salt,
        time_cost=max(1, iterations),
        memory_cost=memory_kib,
        parallelism=max(1, parallelism),
        hash_len=32,
        type=argon_type,
        version=ver,
    )


def derive_master_keys(transformed: bytes, master_seed: bytes) -> tuple[bytes, bytes]:
    cipher_key = sha256(master_seed + transformed)
    hmac_base = sha512(master_seed + transformed + b"\x01")
    return cipher_key, hmac_base


def header_hmac_key(hmac_base: bytes) -> bytes:
    return sha512(b"\xff" * 8 + hmac_base)


def block_hmac_key(hmac_base: bytes, index: int) -> bytes:
    return sha512(struct.pack("<Q", index) + hmac_base)


def aes256_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    padder = PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return enc.update(padded) + enc.finalize()


def aes256_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = dec.update(ciphertext) + dec.finalize()
    unpadder = PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def _rotl32(v: int, n: int) -> int:
    return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF


def _quarter_round_chacha(s: list[int], a: int, b: int, c: int, d: int) -> None:
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = _rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = _rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotl32(s[b] ^ s[c], 7)


def _chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    constants = b"expand 32-byte k"
    state = list(struct.unpack("<4I", constants))
    state += list(struct.unpack("<8I", key))
    state.append(counter & 0xFFFFFFFF)
    state += list(struct.unpack("<3I", nonce))
    working = state[:]
    for _ in range(10):
        _quarter_round_chacha(working, 0, 4, 8, 12)
        _quarter_round_chacha(working, 1, 5, 9, 13)
        _quarter_round_chacha(working, 2, 6, 10, 14)
        _quarter_round_chacha(working, 3, 7, 11, 15)
        _quarter_round_chacha(working, 0, 5, 10, 15)
        _quarter_round_chacha(working, 1, 6, 11, 12)
        _quarter_round_chacha(working, 2, 7, 8, 13)
        _quarter_round_chacha(working, 3, 4, 9, 14)
    out = [(working[i] + state[i]) & 0xFFFFFFFF for i in range(16)]
    return struct.pack("<16I", *out)


def chacha20_xor(key: bytes, nonce: bytes, data: bytes, counter: int = 0) -> bytes:
    """RFC 8439 ChaCha20 XOR. nonce is 12 bytes."""
    if len(key) != 32 or len(nonce) != 12:
        raise ValueError("ChaCha20 needs a 32-byte key and 12-byte nonce")
    out = bytearray(len(data))
    offset = 0
    block_counter = counter
    while offset < len(data):
        block = _chacha20_block(key, block_counter, nonce)
        chunk = data[offset : offset + 64]
        for i, b in enumerate(chunk):
            out[offset + i] = b ^ block[i]
        offset += 64
        block_counter = (block_counter + 1) & 0xFFFFFFFF
    return bytes(out)


def _salsa20_block(key: bytes, counter: int, nonce8: bytes) -> bytes:
    constants = b"expand 32-byte k"
    k = struct.unpack("<8I", key)
    n = struct.unpack("<2I", nonce8)
    c0 = counter & 0xFFFFFFFF
    c1 = (counter >> 32) & 0xFFFFFFFF
    state = [
        struct.unpack("<I", constants[0:4])[0],
        k[0],
        k[1],
        k[2],
        k[3],
        struct.unpack("<I", constants[4:8])[0],
        n[0],
        n[1],
        c0,
        c1,
        struct.unpack("<I", constants[8:12])[0],
        k[4],
        k[5],
        k[6],
        k[7],
        struct.unpack("<I", constants[12:16])[0],
    ]
    working = state[:]

    def qr(a: int, b: int, c: int, d: int) -> None:
        working[b] ^= _rotl32((working[a] + working[d]) & 0xFFFFFFFF, 7)
        working[c] ^= _rotl32((working[b] + working[a]) & 0xFFFFFFFF, 9)
        working[d] ^= _rotl32((working[c] + working[b]) & 0xFFFFFFFF, 13)
        working[a] ^= _rotl32((working[d] + working[c]) & 0xFFFFFFFF, 18)

    for _ in range(10):
        qr(0, 4, 8, 12)
        qr(5, 9, 13, 1)
        qr(10, 14, 2, 6)
        qr(15, 3, 7, 11)
        qr(0, 1, 2, 3)
        qr(5, 6, 7, 4)
        qr(10, 11, 8, 9)
        qr(15, 12, 13, 14)
    out = [(working[i] + state[i]) & 0xFFFFFFFF for i in range(16)]
    return struct.pack("<16I", *out)


def salsa20_xor(key: bytes, nonce8: bytes, data: bytes) -> bytes:
    if len(key) != 32 or len(nonce8) != 8:
        raise ValueError("Salsa20 needs a 32-byte key and 8-byte nonce")
    out = bytearray(len(data))
    offset = 0
    counter = 0
    while offset < len(data):
        block = _salsa20_block(key, counter, nonce8)
        chunk = data[offset : offset + 64]
        for i, b in enumerate(chunk):
            out[offset + i] = b ^ block[i]
        offset += 64
        counter += 1
    return bytes(out)


class InnerStream:
    """Sequential inner stream used for KDBX protected XML values."""

    def __init__(self, algorithm: int, key: bytes) -> None:
        self.algorithm = algorithm
        self._offset_block = b""
        self._block_index = 0
        self._used = 0
        if algorithm == 2:  # Salsa20
            self._key = sha256(key)
            self._nonce = SALSA20_IV
            self._kind = "salsa"
        elif algorithm == 3:  # ChaCha20
            digest = sha512(key)
            self._key = digest[:32]
            self._nonce = digest[32:44]
            self._kind = "chacha"
        else:
            raise ValueError(f"Unsupported inner stream algorithm {algorithm}")
        self._refill()

    def _refill(self) -> None:
        zeros = b"\x00" * 64
        if self._kind == "salsa":
            # Generate one 64-byte block by XOR of zeros at this counter.
            full = salsa20_xor(self._key, self._nonce, b"\x00" * ((self._block_index + 1) * 64))
            self._offset_block = full[self._block_index * 64 :]
        else:
            full = chacha20_xor(
                self._key, self._nonce, b"\x00" * 64, counter=self._block_index
            )
            self._offset_block = full
        self._used = 0

    def process(self, data: bytes) -> bytes:
        out = bytearray(len(data))
        for i, b in enumerate(data):
            if self._used >= 64:
                self._block_index += 1
                self._refill()
            out[i] = b ^ self._offset_block[self._used]
            self._used += 1
        return bytes(out)


def gzip_compress(data: bytes) -> bytes:
    import gzip
    import io

    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as gz:
        gz.write(data)
    return buf.getvalue()


def gzip_decompress(data: bytes) -> bytes:
    import gzip
    import io

    with gzip.GzipFile(fileobj=io.BytesIO(data), mode="rb") as gz:
        return gz.read()


def aead_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    return crypto_aead_chacha20poly1305_ietf_encrypt(plaintext, aad, nonce, key)


def aead_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
    return crypto_aead_chacha20poly1305_ietf_decrypt(ciphertext, aad, nonce, key)


def x25519_keypair() -> tuple[bytes, bytes]:
    sk = nacl_random(32)
    pk = crypto_scalarmult_base(sk)
    return sk, pk


def x25519_shared(secret: bytes, public: bytes) -> bytes:
    return crypto_scalarmult(secret, public)


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    if not salt:
        salt = b"\x00" * 32
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out = b""
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def verify_hmac(expected: bytes, actual: bytes) -> bool:
    return ct_equal(expected, actual)


# Silence unused import warnings for re-exported helpers used by IPC.
_ = (ChaCha20Poly1305, PrivateKey, PublicKey, crypto_box_beforenm, random_bytes)
