"""A small DNS client on top of socket and struct (RFC 1035, RFC 2308). It only sends queries."""

from __future__ import annotations

import ipaddress
import secrets
import socket
import struct
import time
from dataclasses import dataclass, field

TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "AAAA": 28}
TYPE_NAMES = {v: k for k, v in TYPES.items()}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


class DnsFormatError(ValueError):
    """The packet is not a valid DNS message."""


@dataclass
class Record:
    name: str
    type: str
    ttl: int
    data: str


@dataclass
class Answer:
    """Outcome of one query to one resolver."""

    resolver: str
    qname: str
    qtype: str
    status: str  # OK, NODATA, NXDOMAIN, SERVFAIL, REFUSED, TIMEOUT, ERROR, ...
    records: list[Record] = field(default_factory=list)
    zone: str = ""  # owner of the SOA record in the authority section: the zone that said no
    negative_ttl: int | None = None
    ms: float = 0.0
    detail: str = ""

    @property
    def values(self) -> list[str]:
        return sorted(r.data for r in self.records if r.type == self.qtype)


def normalize(name: str) -> str:
    """Lower-case ASCII name without the trailing dot; ValueError if it cannot be a host name."""
    name = name.strip().rstrip(".").lower()
    if not name.isascii():
        try:
            name = name.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError(f"cannot convert '{name}' to IDNA: {exc}") from exc
    labels = name.split(".")
    if not name or len(name) > 253 or any(not 0 < len(x) < 64 for x in labels):
        raise ValueError(f"'{name}' is not a valid domain name")
    if any(c.isspace() or c in "/:@" for c in name):
        raise ValueError(f"'{name}' is not a domain name (give the host only, without https:// or a path)")
    return name


def build_query(qid: int, qname: str, qtype: str, checking_disabled: bool = False) -> bytes:
    flags = 0x0100 | (0x0010 if checking_disabled else 0)  # RD, CD
    labels = b"".join(bytes([len(x)]) + x.encode("ascii") for x in qname.split(".") if x)
    return struct.pack("!6H", qid, flags, 1, 0, 0, 0) + labels + b"\0" + struct.pack("!2H", TYPES[qtype], 1)


def read_name(msg: bytes, pos: int) -> tuple[str, int]:
    labels: list[str] = []
    end = -1
    for _ in range(128):  # also stops compression loops
        if pos >= len(msg):
            raise DnsFormatError("name runs past the end of the message")
        n = msg[pos]
        if n == 0:
            return ".".join(labels).lower() or ".", (end if end >= 0 else pos + 1)
        if n & 0xC0 == 0xC0:
            if pos + 1 >= len(msg):
                raise DnsFormatError("cut compression pointer")
            if end < 0:
                end = pos + 2
            pos = (n & 0x3F) << 8 | msg[pos + 1]
        elif n & 0xC0:
            raise DnsFormatError("unknown label type")
        else:
            labels.append(msg[pos + 1 : pos + 1 + n].decode("ascii", "backslashreplace"))
            pos += 1 + n
    raise DnsFormatError("too many labels")


def _rdata(msg: bytes, pos: int, length: int, rtype: int) -> str:
    raw = msg[pos : pos + length]
    if (rtype, length) in ((1, 4), (28, 16)):
        return str(ipaddress.ip_address(raw))
    if rtype in (2, 5):
        return read_name(msg, pos)[0]
    if rtype == 6:
        mname, p = read_name(msg, pos)
        rname, p = read_name(msg, p)
        return " ".join([mname, rname, *map(str, struct.unpack("!5I", msg[p : p + 20]))])
    return raw.hex()


def parse(msg: bytes, qid: int, resolver: str, qname: str, qtype: str) -> tuple[Answer, bool]:
    """Return the answer and whether it was truncated."""
    try:
        rid, flags, qd, an, ns, _ = struct.unpack("!6H", msg[:12])
        if rid != qid or not flags & 0x8000:
            raise DnsFormatError("not a reply to this query")
        pos = 12
        for _ in range(qd):
            asked, pos = read_name(msg, pos)
            if asked != qname:
                raise DnsFormatError("reply is for another name")
            pos += 4
        sections: list[list[Record]] = [[], []]
        for section, count in zip(sections, (an, ns), strict=True):
            for _ in range(count):
                owner, pos = read_name(msg, pos)
                rtype, _cls, ttl, length = struct.unpack("!2HIH", msg[pos : pos + 10])
                pos += 10
                section.append(Record(owner, TYPE_NAMES.get(rtype, str(rtype)), ttl, _rdata(msg, pos, length, rtype)))
                pos += length
    except struct.error as exc:
        if len(msg) >= 12 and flags & 0x0200:
            return Answer(resolver, qname, qtype, "ERROR", detail="truncated"), True
        raise DnsFormatError(f"short message: {exc}") from exc
    rcode = flags & 0xF
    ans = Answer(resolver, qname, qtype, RCODES.get(rcode, f"RCODE{rcode}"), sections[0])
    if rcode == 0:
        ans.status = "OK" if ans.values else "NODATA"
    if soa := next((r for r in sections[1] if r.type == "SOA"), None):
        ans.zone = soa.name
        ans.negative_ttl = min(soa.ttl, int(soa.data.split()[-1]))  # RFC 2308, section 5
    return ans, bool(flags & 0x0200)


def _tcp(query_bytes: bytes, addr: tuple[str, int], timeout: float) -> bytes:
    with socket.create_connection(addr, timeout) as s, s.makefile("rb") as f:
        s.sendall(struct.pack("!H", len(query_bytes)) + query_bytes)
        size = struct.unpack("!H", f.read(2))[0]
        return f.read(int(size))


def query(
    resolver: tuple[str, int], qname: str, qtype: str, timeout: float = 3.0, tries: int = 2, cd: bool = False
) -> Answer:
    label = resolver[0] if resolver[1] == 53 else f"{resolver[0]}:{resolver[1]}"
    family = socket.AF_INET6 if ":" in resolver[0] else socket.AF_INET
    failed = Answer(label, qname, qtype, "TIMEOUT", detail=f"no answer within {timeout:g}s, {tries} tries")
    started = time.monotonic()
    for _ in range(tries):
        qid = secrets.randbelow(65536)
        packet = build_query(qid, qname, qtype, cd)
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as s:
                s.settimeout(timeout)
                s.connect(resolver)
                sent = time.monotonic()
                s.send(packet)
                while True:  # skip stray packets until the timeout
                    left = timeout - (time.monotonic() - sent)
                    if left <= 0:
                        raise TimeoutError
                    s.settimeout(left)
                    try:
                        ans, truncated = parse(s.recv(4096), qid, label, qname, qtype)
                        break
                    except DnsFormatError:
                        continue
            if truncated:
                ans, _ = parse(_tcp(packet, resolver, timeout), qid, label, qname, qtype)
            ans.ms = round((time.monotonic() - sent) * 1000, 1)
            return ans
        except TimeoutError:
            continue
        except (OSError, DnsFormatError, struct.error) as exc:
            failed = Answer(label, qname, qtype, "ERROR", detail=str(exc))
    failed.ms = round((time.monotonic() - started) * 1000, 1)
    return failed
