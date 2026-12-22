from __future__ import annotations

from collections.abc import Callable

import pytest

from conftest import FakeDns, rr, wire
from nxdomain_check.dns import DnsFormatError, build_query, normalize, parse, query, read_name

Make = Callable[..., FakeDns]


def test_normalize() -> None:
    assert normalize("WWW.Example.COM.") == "www.example.com"
    assert normalize("münchen.example") == "xn--mnchen-3ya.example"
    for bad in ("", "a..b", "x" * 64 + ".com", "https://example.com/", "a b.com"):
        with pytest.raises(ValueError):
            normalize(bad)


def test_ok_with_compression(dns: Make) -> None:
    s = dns()
    s.a("example.com", "192.0.2.1")
    s.a("example.com", "192.0.2.2")
    a = query(s.addr, "example.com", "A", 1)
    assert (a.status, a.values) == ("OK", ["192.0.2.1", "192.0.2.2"])


def test_nodata_and_nxdomain(dns: Make) -> None:
    s = dns()
    s.a("example.com", "192.0.2.1")
    nodata = query(s.addr, "example.com", "AAAA", 1)
    assert (nodata.status, nodata.zone) == ("NODATA", "example.com")
    nx = query(s.addr, "no.example.com", "A", 1)
    assert (nx.status, nx.zone, nx.negative_ttl) == ("NXDOMAIN", "example.com", 600)


def test_ns_and_soa_data(dns: Make) -> None:
    s = dns()
    s.records[("example.com", "NS")] = [rr(b"\xc0\x0c", "NS", wire("ns1.example.net"))]
    assert query(s.addr, "example.com", "NS", 1).values == ["ns1.example.net"]


@pytest.mark.parametrize("status", ["SERVFAIL", "REFUSED"])
def test_error_codes(dns: Make, status: str) -> None:
    assert query(dns(status).addr, "example.com", "A", 1).status == status


def test_timeout_and_closed_port(dns: Make) -> None:
    assert query(dns("SILENT").addr, "example.com", "A", 0.1).status == "TIMEOUT"
    gone = dns()
    gone.close()
    assert query(gone.addr, "example.com", "A", 0.2).status in ("ERROR", "TIMEOUT")


def test_truncated_reply_uses_tcp(dns: Make) -> None:
    s = dns()
    s.a("example.com", "192.0.2.1")
    s.truncate = True
    assert query(s.addr, "example.com", "A", 1).values == ["192.0.2.1"]


def test_bad_packets() -> None:
    with pytest.raises(DnsFormatError):
        read_name(b"\xc0\x00", 0)  # points to itself
    with pytest.raises(DnsFormatError):
        parse(build_query(1, "a.com", "A"), 1, "x", "a.com", "A")  # a query, not a reply
    with pytest.raises(DnsFormatError):
        parse(b"\0\1", 1, "x", "a.com", "A")
