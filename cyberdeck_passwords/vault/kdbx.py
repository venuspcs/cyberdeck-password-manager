"""KeePass KDBX 3.1 reader and KDBX 4.x reader/writer."""

from __future__ import annotations

import base64
import io
import struct
import uuid
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Optional
from xml.sax.saxutils import escape

from argon2.low_level import Type

from cyberdeck_passwords.vault.crypto import (
    AES256_UUID,
    AES_KDF_UUID,
    ARGON2D_UUID,
    ARGON2ID_UUID,
    CHACHA20_UUID,
    DEFAULT_ARGON2_ITERATIONS,
    DEFAULT_ARGON2_MEMORY,
    DEFAULT_ARGON2_PARALLELISM,
    DEFAULT_ARGON2_VERSION,
    InnerStream,
    aes256_cbc_decrypt,
    aes256_cbc_encrypt,
    aes_kdf,
    argon2_transform,
    block_hmac_key,
    chacha20_xor,
    composite_key,
    derive_master_keys,
    gzip_compress,
    gzip_decompress,
    header_hmac_key,
    hmac_sha256,
    sha256,
    verify_hmac,
)
from cyberdeck_passwords.vault.memory import random_bytes

SIG1 = 0x9AA2D903
SIG2 = 0xB54BFB67
KDBX_EPOCH = datetime(1, 1, 1, tzinfo=timezone.utc)

# Outer header IDs
H_END = 0
H_COMMENT = 1
H_CIPHER = 2
H_COMPRESSION = 3
H_MASTER_SEED = 4
H_TRANSFORM_SEED = 5
H_TRANSFORM_ROUNDS = 6
H_ENCRYPTION_IV = 7
H_PROTECTED_KEY = 8
H_STREAM_START = 9
H_INNER_STREAM_ID = 10
H_KDF = 11
H_PUBLIC_CUSTOM = 12

# Inner header IDs
IH_END = 0
IH_STREAM_ID = 1
IH_STREAM_KEY = 2
IH_BINARY = 3

STANDARD_KEYS = ("Title", "UserName", "Password", "URL", "Notes")


class KdbxError(Exception):
    """Raised when a KDBX file cannot be read or written."""


@dataclass
class KdfParams:
    uuid: bytes = ARGON2ID_UUID
    salt: bytes = field(default_factory=lambda: random_bytes(32))
    iterations: int = DEFAULT_ARGON2_ITERATIONS
    memory: int = DEFAULT_ARGON2_MEMORY
    parallelism: int = DEFAULT_ARGON2_PARALLELISM
    version: int = DEFAULT_ARGON2_VERSION
    rounds: int = 600_000  # AES-KDF


@dataclass
class BinaryAttachment:
    name: str
    data: bytes
    protected: bool = False


@dataclass
class Entry:
    uuid: str
    title: str = ""
    username: str = ""
    password: str = ""
    url: str = ""
    notes: str = ""
    tags: list[str] = field(default_factory=list)
    custom: dict[str, str] = field(default_factory=dict)
    custom_protected: dict[str, bool] = field(default_factory=dict)
    attachments: list[BinaryAttachment] = field(default_factory=list)
    icon_id: int = 0
    group_path: str = ""
    created: Optional[datetime] = None
    modified: Optional[datetime] = None
    expires: bool = False
    expiry: Optional[datetime] = None
    history: list["Entry"] = field(default_factory=list)
    otp: str = ""
    entry_type: str = "login"  # login, totp, passkey, wifi, ssh, note, secret

    def clone_public(self) -> "Entry":
        return Entry(
            uuid=self.uuid,
            title=self.title,
            username=self.username,
            password=self.password,
            url=self.url,
            notes=self.notes,
            tags=list(self.tags),
            custom=dict(self.custom),
            custom_protected=dict(self.custom_protected),
            attachments=list(self.attachments),
            icon_id=self.icon_id,
            group_path=self.group_path,
            created=self.created,
            modified=self.modified,
            expires=self.expires,
            expiry=self.expiry,
            otp=self.otp,
            entry_type=self.entry_type,
        )


@dataclass
class Group:
    uuid: str
    name: str
    notes: str = ""
    icon_id: int = 48
    groups: list["Group"] = field(default_factory=list)
    entries: list[Entry] = field(default_factory=list)
    path: str = ""


@dataclass
class Database:
    name: str = "Cyberdeck Passwords"
    description: str = "Offline-first vault for Cyberdeck OS"
    root: Group = field(default_factory=lambda: Group(uuid=_new_uuid(), name="Root", path=""))
    recycle_bin_uuid: str = ""
    kdf: KdfParams = field(default_factory=KdfParams)
    cipher_uuid: bytes = field(default_factory=lambda: CHACHA20_UUID)
    compression: int = 1
    generator: str = "Cyberdeck Password Manager"


def _new_uuid() -> str:
    return str(uuid.uuid4())


def _uuid_bytes(value: str) -> bytes:
    return uuid.UUID(value).bytes


def _uuid_b64(value: str) -> str:
    return base64.b64encode(_uuid_bytes(value)).decode("ascii")


def _b64_uuid(value: str) -> str:
    raw = base64.b64decode(value)
    return str(uuid.UUID(bytes=raw))


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _time_to_kdbx4(dt: Optional[datetime]) -> str:
    if dt is None:
        dt = _now()
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    seconds = int((dt - KDBX_EPOCH).total_seconds())
    return base64.b64encode(struct.pack("<q", seconds)).decode("ascii")


def _time_from_xml(text: Optional[str]) -> Optional[datetime]:
    if not text:
        return None
    text = text.strip()
    if not text:
        return None
    if "T" in text or text.endswith("Z"):
        try:
            cleaned = text.replace("Z", "+00:00")
            return datetime.fromisoformat(cleaned)
        except ValueError:
            pass
    try:
        raw = base64.b64decode(text)
        if len(raw) == 8:
            seconds = struct.unpack("<q", raw)[0]
            return KDBX_EPOCH + timedelta(seconds=seconds)
    except Exception:
        return None
    return None


def _read_keyfile(path: str) -> bytes:
    data = open(path, "rb").read()
    if len(data) == 32:
        return data
    if len(data) == 64:
        try:
            return bytes.fromhex(data.decode("ascii"))
        except ValueError:
            pass
    try:
        text = data.decode("utf-8")
        if "<KeyFile" in text:
            root = ET.fromstring(text)
            node = root.find(".//Data")
            if node is not None and node.text:
                payload = "".join(node.text.split())
                version = (root.findtext(".//Version") or "1").strip()
                if version.startswith("2"):
                    return bytes.fromhex(payload)
                return base64.b64decode(payload)
    except Exception:
        pass
    return sha256(data)


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.off = 0

    def remaining(self) -> int:
        return len(self.data) - self.off

    def read(self, n: int) -> bytes:
        if self.off + n > len(self.data):
            raise KdbxError("Unexpected end of KDBX file")
        chunk = self.data[self.off : self.off + n]
        self.off += n
        return chunk

    def u8(self) -> int:
        return self.read(1)[0]

    def u16(self) -> int:
        return struct.unpack("<H", self.read(2))[0]

    def u32(self) -> int:
        return struct.unpack("<I", self.read(4))[0]

    def i32(self) -> int:
        return struct.unpack("<i", self.read(4))[0]


def _parse_variant_dict(blob: bytes) -> dict[str, Any]:
    r = _Reader(blob)
    version = r.u16()
    if (version >> 8) != 1:
        raise KdbxError(f"Unsupported variant dictionary version {version:#x}")
    items: dict[str, Any] = {}
    while True:
        t = r.u8()
        if t == 0:
            break
        name = r.read(r.i32()).decode("utf-8")
        value = r.read(r.i32())
        if t == 0x04:
            items[name] = struct.unpack("<I", value)[0]
        elif t == 0x05:
            items[name] = struct.unpack("<Q", value)[0]
        elif t == 0x08:
            items[name] = value != b"\x00"
        elif t == 0x0C:
            items[name] = struct.unpack("<i", value)[0]
        elif t == 0x0D:
            items[name] = struct.unpack("<q", value)[0]
        elif t == 0x18:
            items[name] = value.decode("utf-8")
        elif t == 0x42:
            items[name] = value
        else:
            items[name] = value
    return items


def _write_variant_dict(items: dict[str, Any]) -> bytes:
    out = io.BytesIO()
    out.write(struct.pack("<H", 0x0100))
    for name, value in items.items():
        name_b = name.encode("utf-8")
        if isinstance(value, bool):
            t, raw = 0x08, b"\x01" if value else b"\x00"
        elif isinstance(value, int) and name in {"I", "M", "R"}:
            t, raw = 0x05, struct.pack("<Q", value)
        elif isinstance(value, int) and name in {"P", "V"}:
            t, raw = 0x04, struct.pack("<I", value)
        elif isinstance(value, int):
            t, raw = 0x05, struct.pack("<Q", value)
        elif isinstance(value, str):
            t, raw = 0x18, value.encode("utf-8")
        elif isinstance(value, (bytes, bytearray)):
            t, raw = 0x42, bytes(value)
        else:
            raise KdbxError(f"Unsupported variant type for {name}")
        out.write(bytes([t]))
        out.write(struct.pack("<i", len(name_b)))
        out.write(name_b)
        out.write(struct.pack("<i", len(raw)))
        out.write(raw)
    out.write(b"\x00")
    return out.getvalue()


def _parse_header(data: bytes) -> tuple[int, dict[int, bytes], int]:
    r = _Reader(data)
    sig1, sig2, version = r.u32(), r.u32(), r.u32()
    if sig1 != SIG1 or sig2 != SIG2:
        raise KdbxError("Not a KeePass KDBX file")
    major = version >> 16
    if major not in (3, 4):
        raise KdbxError(f"Unsupported KDBX major version {major}")
    fields: dict[int, bytes] = {}
    while True:
        fid = r.u8()
        size = r.u16() if major == 3 else r.u32()
        value = r.read(size)
        fields[fid] = value
        if fid == H_END:
            break
    return version, fields, r.off


def _kdf_from_header(major: int, fields: dict[int, bytes]) -> KdfParams:
    params = KdfParams()
    if major == 3:
        params.uuid = AES_KDF_UUID
        params.salt = fields.get(H_TRANSFORM_SEED, b"")
        params.rounds = struct.unpack("<Q", fields[H_TRANSFORM_ROUNDS])[0]
        return params
    raw = fields.get(H_KDF)
    if not raw:
        raise KdbxError("KDBX 4 file is missing KDF parameters")
    items = _parse_variant_dict(raw)
    params.uuid = items.get("$UUID", ARGON2ID_UUID)
    if params.uuid == AES_KDF_UUID:
        params.salt = items.get("S", b"")
        params.rounds = int(items.get("R", 600_000))
    else:
        params.salt = items.get("S", b"")
        params.iterations = int(items.get("I", 2))
        params.memory = int(items.get("M", 64 * 1024 * 1024))
        params.parallelism = int(items.get("P", 2))
        params.version = int(items.get("V", 0x13))
    return params


def _transform(composite: bytes, kdf: KdfParams) -> bytes:
    if kdf.uuid == AES_KDF_UUID:
        return aes_kdf(composite, kdf.salt, kdf.rounds)
    if kdf.uuid == ARGON2D_UUID:
        return argon2_transform(
            composite, kdf.salt, kdf.iterations, kdf.memory, kdf.parallelism, kdf.version, Type.D
        )
    if kdf.uuid == ARGON2ID_UUID:
        return argon2_transform(
            composite, kdf.salt, kdf.iterations, kdf.memory, kdf.parallelism, kdf.version, Type.ID
        )
    raise KdbxError("Unsupported key derivation function")


def _decrypt_payload(cipher_uuid: bytes, key: bytes, iv: bytes, payload: bytes) -> bytes:
    if cipher_uuid == AES256_UUID:
        return aes256_cbc_decrypt(key, iv, payload)
    if cipher_uuid == CHACHA20_UUID:
        return chacha20_xor(key, iv, payload)
    raise KdbxError("Unsupported database cipher")


def _encrypt_payload(cipher_uuid: bytes, key: bytes, iv: bytes, payload: bytes) -> bytes:
    if cipher_uuid == AES256_UUID:
        return aes256_cbc_encrypt(key, iv, payload)
    if cipher_uuid == CHACHA20_UUID:
        return chacha20_xor(key, iv, payload)
    raise KdbxError("Unsupported database cipher")


def _read_hmac_blocks(reader: _Reader, hmac_base: bytes) -> bytes:
    out = io.BytesIO()
    index = 0
    while True:
        mac = reader.read(32)
        size = reader.i32()
        block = reader.read(size) if size else b""
        expected = hmac_sha256(block_hmac_key(hmac_base, index), struct.pack("<Q", index) + struct.pack("<i", size) + block)
        if not verify_hmac(mac, expected):
            raise KdbxError("KDBX block authentication failed")
        if size == 0:
            break
        out.write(block)
        index += 1
    return out.getvalue()


def _write_hmac_blocks(data: bytes, hmac_base: bytes, block_size: int = 1024 * 1024) -> bytes:
    out = io.BytesIO()
    index = 0
    offset = 0
    while offset < len(data):
        block = data[offset : offset + block_size]
        size = len(block)
        mac = hmac_sha256(
            block_hmac_key(hmac_base, index),
            struct.pack("<Q", index) + struct.pack("<i", size) + block,
        )
        out.write(mac)
        out.write(struct.pack("<i", size))
        out.write(block)
        offset += size
        index += 1
    mac = hmac_sha256(
        block_hmac_key(hmac_base, index),
        struct.pack("<Q", index) + struct.pack("<i", 0),
    )
    out.write(mac)
    out.write(struct.pack("<i", 0))
    return out.getvalue()


def _read_hashed_blocks(data: bytes) -> bytes:
    r = _Reader(data)
    out = io.BytesIO()
    expected_index = 0
    while True:
        index = r.u32()
        digest = r.read(32)
        size = r.i32()
        block = r.read(size) if size else b""
        if index != expected_index:
            raise KdbxError("KDBX hashed block index mismatch")
        if size == 0:
            break
        if sha256(block) != digest:
            raise KdbxError("KDBX hashed block checksum failed")
        out.write(block)
        expected_index += 1
    return out.getvalue()


def _parse_inner_header(payload: bytes) -> tuple[int, bytes, list[tuple[bool, bytes]], int]:
    r = _Reader(payload)
    stream_id = 3
    stream_key = b""
    binaries: list[tuple[bool, bytes]] = []
    while True:
        fid = r.u8()
        size = r.i32()
        value = r.read(size) if size else b""
        if fid == IH_END:
            break
        if fid == IH_STREAM_ID:
            stream_id = struct.unpack("<i", value)[0]
        elif fid == IH_STREAM_KEY:
            stream_key = value
        elif fid == IH_BINARY:
            protected = bool(value[0] & 0x01) if value else False
            binaries.append((protected, value[1:] if value else b""))
    return stream_id, stream_key, binaries, r.off


def _xml_text(node: Optional[ET.Element], default: str = "") -> str:
    if node is None or node.text is None:
        return default
    return node.text


def _decode_protected(stream: InnerStream, value_node: ET.Element) -> str:
    protected = value_node.attrib.get("Protected", "False").lower() == "true"
    text = value_node.text or ""
    if not protected:
        return text
    raw = base64.b64decode(text) if text else b""
    plain = stream.process(raw)
    return plain.decode("utf-8")


def _walk_protected(element: ET.Element, stream: InnerStream) -> None:
    """Decrypt every Protected Value in document order, in place."""
    if element.tag == "Value" and element.attrib.get("Protected", "").lower() == "true":
        text = element.text or ""
        raw = base64.b64decode(text) if text else b""
        element.text = stream.process(raw).decode("utf-8")
        element.attrib["Protected"] = "False"
        element.attrib["CyberdeckWasProtected"] = "True"
    for child in list(element):
        _walk_protected(child, stream)


def _parse_entry(node: ET.Element, binaries: list[tuple[bool, bytes]], group_path: str) -> Entry:
    entry = Entry(uuid=_b64_uuid(_xml_text(node.find("UUID"))), group_path=group_path)
    entry.icon_id = int(_xml_text(node.find("IconID"), "0") or 0)
    tags = _xml_text(node.find("Tags"))
    entry.tags = [t.strip() for t in tags.replace(";", ",").split(",") if t.strip()]
    times = node.find("Times")
    if times is not None:
        entry.created = _time_from_xml(_xml_text(times.find("CreationTime")))
        entry.modified = _time_from_xml(_xml_text(times.find("LastModificationTime")))
        entry.expires = _xml_text(times.find("Expires"), "False").lower() == "true"
        entry.expiry = _time_from_xml(_xml_text(times.find("ExpiryTime")))
    for string in node.findall("String"):
        key = _xml_text(string.find("Key"))
        vnode = string.find("Value")
        value = _xml_text(vnode)
        was_protected = vnode is not None and vnode.attrib.get("CyberdeckWasProtected") == "True"
        if key == "Title":
            entry.title = value
        elif key == "UserName":
            entry.username = value
        elif key == "Password":
            entry.password = value
        elif key == "URL":
            entry.url = value
        elif key == "Notes":
            entry.notes = value
        elif key in {"otp", "TOTP Seed", "TOTP"}:
            entry.otp = value
        elif key == "CyberdeckType":
            entry.entry_type = value or "login"
        else:
            entry.custom[key] = value
            entry.custom_protected[key] = was_protected
    for binary in node.findall("Binary"):
        name = _xml_text(binary.find("Key"))
        vnode = binary.find("Value")
        if vnode is None:
            continue
        ref = vnode.attrib.get("Ref")
        if ref is not None:
            idx = int(ref)
            if 0 <= idx < len(binaries):
                protected, data = binaries[idx]
                entry.attachments.append(BinaryAttachment(name=name, data=data, protected=protected))
        elif vnode.text:
            entry.attachments.append(
                BinaryAttachment(name=name, data=base64.b64decode(vnode.text), protected=False)
            )
    history = node.find("History")
    if history is not None:
        for hist in history.findall("Entry"):
            entry.history.append(_parse_entry(hist, binaries, group_path))
    if entry.otp and entry.entry_type == "login":
        entry.entry_type = "totp" if not entry.password else entry.entry_type
    if "CyberdeckType" not in entry.custom and entry.custom.get("PasskeyCredentialId"):
        entry.entry_type = "passkey"
    return entry


def _parse_group(node: ET.Element, binaries: list[tuple[bool, bytes]], parent_path: str) -> Group:
    name = _xml_text(node.find("Name"), "Group")
    path = f"{parent_path}/{name}" if parent_path else name
    group = Group(
        uuid=_b64_uuid(_xml_text(node.find("UUID"))),
        name=name,
        notes=_xml_text(node.find("Notes")),
        icon_id=int(_xml_text(node.find("IconID"), "48") or 48),
        path=path,
    )
    for child in node.findall("Group"):
        group.groups.append(_parse_group(child, binaries, path if name != "Root" else ""))
    entry_parent = "" if name == "Root" else path
    for child in node.findall("Entry"):
        group.entries.append(_parse_entry(child, binaries, entry_parent))
    return group


def _database_from_xml(xml_bytes: bytes, binaries: list[tuple[bool, bytes]], kdf: KdfParams, cipher: bytes, compression: int) -> Database:
    root = ET.fromstring(xml_bytes)
    meta = root.find("Meta")
    db = Database(kdf=kdf, cipher_uuid=cipher, compression=compression)
    if meta is not None:
        db.name = _xml_text(meta.find("DatabaseName"), db.name)
        db.description = _xml_text(meta.find("DatabaseDescription"), db.description)
        db.generator = _xml_text(meta.find("Generator"), db.generator)
        recycle = _xml_text(meta.find("RecycleBinUUID"))
        if recycle:
            try:
                db.recycle_bin_uuid = _b64_uuid(recycle)
            except Exception:
                db.recycle_bin_uuid = ""
    root_group = root.find("Root/Group")
    if root_group is None:
        raise KdbxError("KDBX XML is missing the root group")
    db.root = _parse_group(root_group, binaries, "")
    db.root.path = ""
    return db


def load_kdbx(path: str, password: str | None, keyfile: str | None = None) -> Database:
    data = open(path, "rb").read()
    return loads_kdbx(data, password, keyfile)


def loads_kdbx(data: bytes, password: str | None, keyfile: str | None = None) -> Database:
    version, fields, header_end = _parse_header(data)
    major = version >> 16
    header = data[:header_end]
    if sha256(header) != data[header_end : header_end + 32] and major >= 4:
        raise KdbxError("KDBX header hash mismatch")
    keyfile_key = _read_keyfile(keyfile) if keyfile else None
    composite = composite_key(password, keyfile_key)
    kdf = _kdf_from_header(major, fields)
    transformed = _transform(composite, kdf)
    master_seed = fields[H_MASTER_SEED]
    cipher_key, hmac_base = derive_master_keys(transformed, master_seed)
    cipher_uuid = fields[H_CIPHER]
    iv = fields[H_ENCRYPTION_IV]
    compression = struct.unpack("<I", fields[H_COMPRESSION])[0]

    if major >= 4:
        expected_header_hmac = data[header_end + 32 : header_end + 64]
        actual = hmac_sha256(header_hmac_key(hmac_base), header)
        if not verify_hmac(expected_header_hmac, actual):
            raise KdbxError("Wrong password or damaged vault")
        reader = _Reader(data)
        reader.off = header_end + 64
        encrypted = _read_hmac_blocks(reader, hmac_base)
        decrypted = _decrypt_payload(cipher_uuid, cipher_key, iv, encrypted)
        if compression == 1:
            decrypted = gzip_decompress(decrypted)
        stream_id, stream_key, binaries, inner_off = _parse_inner_header(decrypted)
        xml_bytes = decrypted[inner_off:]
        stream = InnerStream(stream_id, stream_key)
        xml_root = ET.fromstring(xml_bytes)
        _walk_protected(xml_root, stream)
        xml_bytes = ET.tostring(xml_root, encoding="utf-8")
        return _database_from_xml(xml_bytes, binaries, kdf, cipher_uuid, compression)

    # KDBX 3.1
    encrypted = data[header_end:]
    try:
        decrypted = _decrypt_payload(cipher_uuid, cipher_key, iv, encrypted)
    except Exception as exc:
        raise KdbxError("Wrong password or damaged vault") from exc
    start = fields.get(H_STREAM_START, b"")
    if not decrypted.startswith(start):
        raise KdbxError("Wrong password or damaged vault")
    body = decrypted[len(start) :]
    payload = _read_hashed_blocks(body)
    if compression == 1:
        payload = gzip_decompress(payload)
    xml_bytes = payload
    stream_id = struct.unpack("<I", fields.get(H_INNER_STREAM_ID, struct.pack("<I", 2)))[0]
    stream_key = fields.get(H_PROTECTED_KEY, b"")
    stream = InnerStream(stream_id if stream_id in (2, 3) else 2, stream_key)
    xml_root = ET.fromstring(xml_bytes)
    _walk_protected(xml_root, stream)
    binaries: list[tuple[bool, bytes]] = []
    meta = xml_root.find("Meta/Binaries")
    if meta is not None:
        for binary in meta.findall("Binary"):
            payload = base64.b64decode(binary.text or "")
            if binary.attrib.get("Compressed", "").lower() == "true":
                payload = gzip_decompress(payload)
            binaries.append((binary.attrib.get("Protected", "").lower() == "true", payload))
            idx = int(binary.attrib.get("ID", str(len(binaries) - 1)))
            while len(binaries) <= idx:
                binaries.append((False, b""))
            binaries[idx] = (binary.attrib.get("Protected", "").lower() == "true", payload)
    xml_bytes = ET.tostring(xml_root, encoding="utf-8")
    return _database_from_xml(xml_bytes, binaries, kdf, cipher_uuid, compression)


def _xml_escape(value: str) -> str:
    return escape(value, {'"': "&quot;", "'": "&apos;"})


def _times_xml(created: Optional[datetime], modified: Optional[datetime], expires: bool, expiry: Optional[datetime]) -> str:
    created = created or _now()
    modified = modified or created
    expiry = expiry or created
    return (
        "<Times>"
        f"<LastModificationTime>{_time_to_kdbx4(modified)}</LastModificationTime>"
        f"<CreationTime>{_time_to_kdbx4(created)}</CreationTime>"
        f"<LastAccessTime>{_time_to_kdbx4(modified)}</LastAccessTime>"
        f"<ExpiryTime>{_time_to_kdbx4(expiry)}</ExpiryTime>"
        f"<Expires>{'True' if expires else 'False'}</Expires>"
        "<UsageCount>0</UsageCount>"
        f"<LocationChanged>{_time_to_kdbx4(modified)}</LocationChanged>"
        "</Times>"
    )


class _ProtectWriter:
    def __init__(self, stream: InnerStream) -> None:
        self.stream = stream

    def value(self, text: str, protect: bool) -> str:
        if not protect:
            return f"<Value>{_xml_escape(text)}</Value>"
        raw = self.stream.process(text.encode("utf-8"))
        return f'<Value Protected="True">{base64.b64encode(raw).decode("ascii")}</Value>'


def _entry_xml(entry: Entry, writer: _ProtectWriter, binaries: list[tuple[bool, bytes]], include_history: bool = True) -> str:
    parts = [
        "<Entry>",
        f"<UUID>{_uuid_b64(entry.uuid)}</UUID>",
        f"<IconID>{entry.icon_id}</IconID>",
        "<ForegroundColor/><BackgroundColor/><OverrideURL/>",
        f"<Tags>{_xml_escape(', '.join(entry.tags))}</Tags>",
        _times_xml(entry.created, entry.modified, entry.expires, entry.expiry),
    ]
    fields = [
        ("Title", entry.title, False),
        ("UserName", entry.username, False),
        ("Password", entry.password, True),
        ("URL", entry.url, False),
        ("Notes", entry.notes, False),
    ]
    if entry.otp:
        fields.append(("otp", entry.otp, True))
    if entry.entry_type and entry.entry_type != "login":
        fields.append(("CyberdeckType", entry.entry_type, False))
    for key, value, protect in fields:
        parts.append(f"<String><Key>{_xml_escape(key)}</Key>{writer.value(value, protect)}</String>")
    for key, value in entry.custom.items():
        protect = entry.custom_protected.get(key, False)
        parts.append(f"<String><Key>{_xml_escape(key)}</Key>{writer.value(value, protect)}</String>")
    for attachment in entry.attachments:
        idx = len(binaries)
        binaries.append((attachment.protected, attachment.data))
        parts.append(
            f"<Binary><Key>{_xml_escape(attachment.name)}</Key><Value Ref=\"{idx}\"/></Binary>"
        )
    parts.append(
        "<AutoType><Enabled>True</Enabled><DataTransferObfuscation>0</DataTransferObfuscation>"
        "<DefaultSequence/></AutoType>"
    )
    if include_history and entry.history:
        parts.append("<History>")
        for hist in entry.history[-10:]:
            parts.append(_entry_xml(hist, writer, binaries, include_history=False))
        parts.append("</History>")
    parts.append("</Entry>")
    return "".join(parts)


def _group_xml(group: Group, writer: _ProtectWriter, binaries: list[tuple[bool, bytes]]) -> str:
    parts = [
        "<Group>",
        f"<UUID>{_uuid_b64(group.uuid)}</UUID>",
        f"<Name>{_xml_escape(group.name)}</Name>",
        f"<Notes>{_xml_escape(group.notes)}</Notes>",
        f"<IconID>{group.icon_id}</IconID>",
        _times_xml(None, None, False, None),
        "<IsExpanded>True</IsExpanded>",
        "<DefaultAutoTypeSequence/>",
        "<EnableAutoType>null</EnableAutoType>",
        "<EnableSearching>null</EnableSearching>",
        "<LastTopVisibleEntry>AAAAAAAAAAAAAAAAAAAAAA==</LastTopVisibleEntry>",
    ]
    for entry in group.entries:
        parts.append(_entry_xml(entry, writer, binaries))
    for child in group.groups:
        parts.append(_group_xml(child, writer, binaries))
    parts.append("</Group>")
    return "".join(parts)


def _build_xml(db: Database, writer: _ProtectWriter, binaries: list[tuple[bool, bytes]]) -> bytes:
    recycle = db.recycle_bin_uuid or _new_uuid()
    db.recycle_bin_uuid = recycle
    if not any(g.uuid == recycle or g.name == "Recycle Bin" for g in db.root.groups):
        db.root.groups.append(Group(uuid=recycle, name="Recycle Bin", icon_id=43))
    else:
        for group in db.root.groups:
            if group.name == "Recycle Bin":
                group.uuid = recycle
                break
    xml = (
        '<?xml version="1.0" encoding="utf-8" standalone="yes"?>'
        "<KeePassFile><Meta>"
        f"<Generator>{_xml_escape(db.generator)}</Generator>"
        f"<DatabaseName>{_xml_escape(db.name)}</DatabaseName>"
        f"<DatabaseNameChanged>{_time_to_kdbx4(_now())}</DatabaseNameChanged>"
        f"<DatabaseDescription>{_xml_escape(db.description)}</DatabaseDescription>"
        f"<DatabaseDescriptionChanged>{_time_to_kdbx4(_now())}</DatabaseDescriptionChanged>"
        "<DefaultUserName/>"
        f"<DefaultUserNameChanged>{_time_to_kdbx4(_now())}</DefaultUserNameChanged>"
        "<MaintenanceHistoryDays>365</MaintenanceHistoryDays>"
        "<Color/>"
        f"<MasterKeyChanged>{_time_to_kdbx4(_now())}</MasterKeyChanged>"
        "<MasterKeyChangeRec>-1</MasterKeyChangeRec>"
        "<MasterKeyChangeForce>-1</MasterKeyChangeForce>"
        "<MemoryProtection>"
        "<ProtectTitle>False</ProtectTitle>"
        "<ProtectUserName>False</ProtectUserName>"
        "<ProtectPassword>True</ProtectPassword>"
        "<ProtectURL>False</ProtectURL>"
        "<ProtectNotes>False</ProtectNotes>"
        "</MemoryProtection>"
        "<CustomIcons/>"
        "<RecycleBinEnabled>True</RecycleBinEnabled>"
        f"<RecycleBinUUID>{_uuid_b64(recycle)}</RecycleBinUUID>"
        f"<RecycleBinChanged>{_time_to_kdbx4(_now())}</RecycleBinChanged>"
        "<EntryTemplatesGroup>AAAAAAAAAAAAAAAAAAAAAA==</EntryTemplatesGroup>"
        f"<EntryTemplatesGroupChanged>{_time_to_kdbx4(_now())}</EntryTemplatesGroupChanged>"
        f"<LastSelectedGroup>{_uuid_b64(db.root.uuid)}</LastSelectedGroup>"
        f"<LastTopVisibleGroup>{_uuid_b64(db.root.uuid)}</LastTopVisibleGroup>"
        "<HistoryMaxItems>10</HistoryMaxItems>"
        "<HistoryMaxSize>6291456</HistoryMaxSize>"
        f"<SettingsChanged>{_time_to_kdbx4(_now())}</SettingsChanged>"
        "</Meta><Root>"
        + _group_xml(db.root, writer, binaries)
        + "</Root></KeePassFile>"
    )
    return xml.encode("utf-8")


def _header_field(fid: int, value: bytes) -> bytes:
    return bytes([fid]) + struct.pack("<I", len(value)) + value


def dumps_kdbx(db: Database, password: str | None, keyfile: str | None = None) -> bytes:
    kdf = db.kdf
    if kdf.uuid != ARGON2ID_UUID:
        # Always write Argon2id for new saves from this app, keeping caller salt sizes.
        kdf = KdfParams(
            uuid=ARGON2ID_UUID,
            salt=random_bytes(32),
            iterations=max(2, kdf.iterations if kdf.uuid != AES_KDF_UUID else DEFAULT_ARGON2_ITERATIONS),
            memory=kdf.memory if kdf.uuid != AES_KDF_UUID else DEFAULT_ARGON2_MEMORY,
            parallelism=kdf.parallelism if kdf.uuid != AES_KDF_UUID else DEFAULT_ARGON2_PARALLELISM,
        )
        db.kdf = kdf
    else:
        kdf.salt = random_bytes(32)
    master_seed = random_bytes(32)
    cipher_uuid = db.cipher_uuid if db.cipher_uuid in (AES256_UUID, CHACHA20_UUID) else CHACHA20_UUID
    iv = random_bytes(12 if cipher_uuid == CHACHA20_UUID else 16)
    inner_key = random_bytes(64)
    stream = InnerStream(3, inner_key)
    writer = _ProtectWriter(stream)
    binaries: list[tuple[bool, bytes]] = []
    xml_bytes = _build_xml(db, writer, binaries)

    inner = io.BytesIO()
    inner.write(bytes([IH_STREAM_ID]) + struct.pack("<i", 4) + struct.pack("<i", 3))
    inner.write(bytes([IH_STREAM_KEY]) + struct.pack("<i", len(inner_key)) + inner_key)
    for protected, blob in binaries:
        value = bytes([0x01 if protected else 0x00]) + blob
        inner.write(bytes([IH_BINARY]) + struct.pack("<i", len(value)) + value)
    inner.write(bytes([IH_END]) + struct.pack("<i", 0))
    payload = inner.getvalue() + xml_bytes
    if db.compression == 1:
        payload = gzip_compress(payload)

    kdf_items = {
        "$UUID": ARGON2ID_UUID,
        "S": kdf.salt,
        "I": int(kdf.iterations),
        "M": int(kdf.memory),
        "P": int(kdf.parallelism),
        "V": int(kdf.version or DEFAULT_ARGON2_VERSION),
    }
    header = io.BytesIO()
    header.write(struct.pack("<III", SIG1, SIG2, 0x00040001))
    header.write(_header_field(H_CIPHER, cipher_uuid))
    header.write(_header_field(H_COMPRESSION, struct.pack("<I", db.compression)))
    header.write(_header_field(H_MASTER_SEED, master_seed))
    header.write(_header_field(H_ENCRYPTION_IV, iv))
    header.write(_header_field(H_KDF, _write_variant_dict(kdf_items)))
    header.write(_header_field(H_END, b"\r\n\r\n"))
    header_bytes = header.getvalue()

    keyfile_key = _read_keyfile(keyfile) if keyfile else None
    composite = composite_key(password, keyfile_key)
    transformed = _transform(composite, kdf)
    cipher_key, hmac_base = derive_master_keys(transformed, master_seed)
    encrypted = _encrypt_payload(cipher_uuid, cipher_key, iv, payload)
    blocks = _write_hmac_blocks(encrypted, hmac_base)

    out = io.BytesIO()
    out.write(header_bytes)
    out.write(sha256(header_bytes))
    out.write(hmac_sha256(header_hmac_key(hmac_base), header_bytes))
    out.write(blocks)
    return out.getvalue()


def save_kdbx(path: str, db: Database, password: str | None, keyfile: str | None = None) -> None:
    data = dumps_kdbx(db, password, keyfile)
    tmp = path + ".tmp"
    with open(tmp, "wb") as fh:
        fh.write(data)
        fh.flush()
    import os

    os.replace(tmp, path)
    os.chmod(path, 0o600)


def iter_entries(group: Group) -> Iterable[Entry]:
    for entry in group.entries:
        yield entry
    for child in group.groups:
        yield from iter_entries(child)


def find_group(group: Group, path: str) -> Optional[Group]:
    if not path or path in {"/", "Root"}:
        return group if group.name == "Root" or not path else None
    parts = [p for p in path.strip("/").split("/") if p and p != "Root"]
    current = group
    for part in parts:
        nxt = next((g for g in current.groups if g.name == part), None)
        if nxt is None:
            return None
        current = nxt
    return current


def ensure_group(root: Group, path: str) -> Group:
    parts = [p for p in path.strip("/").split("/") if p and p != "Root"]
    current = root
    built = ""
    for part in parts:
        built = f"{built}/{part}" if built else part
        nxt = next((g for g in current.groups if g.name == part), None)
        if nxt is None:
            nxt = Group(uuid=_new_uuid(), name=part, path=built)
            current.groups.append(nxt)
        current = nxt
    return current
