from __future__ import annotations

import socket
import struct
import threading
from collections.abc import Callable, Iterator

import pytest

from nxdomain_check.dns import TYPE_NAMES, TYPES, read_name


def wire(name: str) -> bytes:
    return b"".join(bytes([len(x)]) + x.encode() for x in name.split(".") if x) + b"\0"


def rr(owner: bytes, rtype: str, data: bytes, ttl: int = 300) -> bytes:
    return owner + struct.pack("!2HIH", TYPES[rtype], 1, ttl, len(data)) + data


def soa(zone: str, ttl: int = 900, minimum: int = 600) -> bytes:
    return rr(wire(zone), "SOA", wire("ns1.test") + wire("host.test") + struct.pack("!5I", 1, 2, 3, 4, minimum), ttl)


class FakeDns:
    """UDP and TCP DNS server on 127.0.0.1. `zone` maps (name, type) to a reply; `default` answers the rest."""

    def __init__(self, default: str = "NXDOMAIN", soa_zone: str = "example.com") -> None:
        self.default, self.soa_zone = default, soa_zone
        self.records: dict[tuple[str, str], list[bytes]] = {}
        self.truncate = False
        self.dnssec_broken = False
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", 0))
        self.port: int = self.udp.getsockname()[1]
        self.tcp = socket.create_server(("127.0.0.1", self.port))
        threading.Thread(target=self._udp, daemon=True).start()
        threading.Thread(target=self._tcp, daemon=True).start()

    @property
    def addr(self) -> tuple[str, int]:
        return ("127.0.0.1", self.port)

    def a(self, name: str, ip: str) -> None:
        # owner 0xC00C: compression pointer to the question
        self.records.setdefault((name, "A"), []).append(rr(b"\xc0\x0c", "A", socket.inet_aton(ip)))

    def reply(self, q: bytes, tcp: bool = False) -> bytes | None:
        if self.default == "SILENT":
            return None
        qid, qflags = struct.unpack("!2H", q[:4])
        name, pos = read_name(q, 12)
        question = q[12 : pos + 4]
        qtype = TYPE_NAMES[struct.unpack("!H", q[pos : pos + 2])[0]]
        answers, authority, rcode = self.records.get((name, qtype), []), b"", 0
        if self.dnssec_broken and not qflags & 0x0010:
            answers, rcode = [], 2
        elif not answers:
            if any(n == name for n, _ in self.records):
                authority = soa(self.soa_zone)
            else:
                rcode = {"NXDOMAIN": 3, "SERVFAIL": 2, "REFUSED": 5}[self.default]
                authority = soa(self.soa_zone) if rcode == 3 else b""
        flags = 0x8180 | rcode
        if self.truncate and not tcp:
            return struct.pack("!6H", qid, flags | 0x0200, 1, 0, 0, 0) + question
        head = struct.pack("!6H", qid, flags, 1, len(answers), 1 if authority else 0, 0)
        return head + question + b"".join(answers) + authority

    def _udp(self) -> None:
        while True:
            try:
                q, peer = self.udp.recvfrom(4096)
            except OSError:
                return
            if (r := self.reply(q)) is not None:
                self.udp.sendto(r, peer)

    def _tcp(self) -> None:
        while True:
            try:
                conn, _ = self.tcp.accept()
            except OSError:
                return
            with conn:
                size = struct.unpack("!H", conn.recv(2))[0]
                r = self.reply(conn.recv(size), tcp=True) or b""
                conn.sendall(struct.pack("!H", len(r)) + r)

    def close(self) -> None:
        self.udp.close()
        self.tcp.close()


@pytest.fixture
def dns() -> Iterator[Callable[..., FakeDns]]:
    servers: list[FakeDns] = []

    def make(*args: str) -> FakeDns:
        servers.append(FakeDns(*args))
        return servers[-1]

    yield make
    for s in servers:
        s.close()
