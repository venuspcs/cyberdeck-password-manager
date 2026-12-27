"""mDNS / local discovery for LAN sync."""

from __future__ import annotations

import json
import socket
import struct
import threading
import time
from dataclasses import dataclass

SERVICE = "_cyberdeck-pw._tcp.local."
MDNS_ADDR = "224.0.0.251"
MDNS_PORT = 5353
FALLBACK_PORT = 53771


@dataclass
class Peer:
    name: str
    host: str
    port: int


def local_ip() -> str:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("1.1.1.1", 80))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


def _encode_name(name: str) -> bytes:
    out = b""
    for part in name.strip(".").split("."):
        raw = part.encode("utf-8")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def build_announcement(instance: str, port: int) -> bytes:
    # Minimal DNS-SD PTR/SRV/TXT response.
    answers = []
    # header: id 0, flags response+AA, 0 questions, 3 answers
    header = struct.pack(">HHHHHH", 0, 0x8400, 0, 3, 0, 0)
    ptr = _encode_name(SERVICE) + struct.pack(">HHIH", 12, 1, 120, len(_encode_name(instance + SERVICE))) + _encode_name(instance + SERVICE)
    srv_rdata = struct.pack(">HHH", 0, 0, port) + _encode_name(socket.gethostname() + ".local")
    srv = _encode_name(instance + SERVICE) + struct.pack(">HHIH", 33, 1, 120, len(srv_rdata)) + srv_rdata
    txt = b"\x06txtvers=1"
    txt_rr = _encode_name(instance + SERVICE) + struct.pack(">HHIH", 16, 1, 120, len(txt)) + txt
    return header + ptr + srv + txt_rr


class Advertiser:
    def __init__(self, instance: str, port: int) -> None:
        self.instance = instance
        self.port = port
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _run(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        payload = build_announcement(self.instance, self.port)
        while not self._stop.is_set():
            try:
                sock.sendto(payload, (MDNS_ADDR, MDNS_PORT))
            except OSError:
                pass
            # UDP broadcast fallback for networks that filter mDNS.
            try:
                bcast = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                bcast.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                msg = json.dumps({"svc": "cyberdeck-passwords", "port": self.port, "name": self.instance}).encode()
                bcast.sendto(msg, ("255.255.255.255", FALLBACK_PORT))
                bcast.close()
            except OSError:
                pass
            self._stop.wait(2.0)
        sock.close()


def discover(timeout: float = 1.5) -> list[Peer]:
    peers: dict[tuple[str, int], Peer] = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("", FALLBACK_PORT))
    sock.settimeout(timeout)
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            data, addr = sock.recvfrom(2048)
        except socket.timeout:
            break
        except OSError:
            break
        try:
            payload = json.loads(data.decode("utf-8"))
        except Exception:
            continue
        if payload.get("svc") != "cyberdeck-passwords":
            continue
        port = int(payload.get("port") or 0)
        peers[(addr[0], port)] = Peer(name=str(payload.get("name") or addr[0]), host=addr[0], port=port)
    sock.close()
    return list(peers.values())
