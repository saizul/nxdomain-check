from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest

from conftest import FakeDns, rr, wire
from nxdomain_check import check, cli
from nxdomain_check.check import Report, System, hosts_entries, run

Make = Callable[..., FakeDns]


def go(name: str, *servers: FakeDns, system: System | None = None) -> Report:
    addrs = [s.addr for s in servers]
    return check.diagnose(name, check.ask_all(name, addrs, 0.3), system or System("SKIPPED"), addrs, 0.3)


def test_ok(dns: Make) -> None:
    s = dns()
    s.a("example.com", "192.0.2.1")
    r = go("example.com", s, system=System("OK", ["192.0.2.1"]))
    assert (r.ok, r.kind, r.notes) == (True, "ok", [])


@pytest.mark.parametrize(
    ("name", "zone", "kind", "text"),
    [
        ("shop.example.com", "example.com", "no-record", "has no name shop.example.com"),
        ("www.gone.com", "com", "not-delegated", "no delegation for gone.com"),
        ("www.gone.com.bd", "com.bd", "not-delegated", "no delegation for gone.com.bd"),
        ("host.invalid", ".", "no-tld", "'.invalid' does not exist"),
    ],
)
def test_nxdomain_kinds(dns: Make, name: str, zone: str, kind: str, text: str) -> None:
    r = go(name, dns("NXDOMAIN", zone), dns("NXDOMAIN", zone))
    assert r.kind == kind
    assert text in r.verdict
    assert not r.ok


def test_internal_name_note(dns: Make) -> None:
    r = go("nas.lan", dns("NXDOMAIN", "."), system=System("OK", ["10.0.0.5"]))
    assert "10.0.0.5" in r.notes[0]


def test_nodata_with_dangling_cname(dns: Make) -> None:
    s = dns()
    s.records[("www.example.com", "A")] = [rr(b"\xc0\x0c", "CNAME", wire("old.example.net"))]
    r = go("www.example.com", s)
    assert r.kind == "nodata"
    assert "old.example.net" in r.causes[0].why


def test_servfail_dnssec_and_lame(dns: Make) -> None:
    broken = dns()
    broken.a("example.com", "192.0.2.1")
    broken.dnssec_broken = True
    assert "DNSSEC chain is broken" in go("example.com", broken).verdict
    assert "lame" in go("example.com", dns("SERVFAIL")).causes[0].title


def test_disagreement(dns: Make) -> None:
    new = dns()
    new.a("example.com", "192.0.2.1")
    r = go("example.com", new, dns())
    assert r.kind == "disagreement"
    assert "NXDOMAIN" in r.verdict


def test_silent_resolvers(dns: Make) -> None:
    assert go("example.com", dns("SILENT")).kind == "no-answer"
    good = dns()
    good.a("example.com", "192.0.2.1")
    r = go("example.com", good, dns("SILENT"))
    assert r.ok
    assert "No usable answer" in r.notes[0]


def test_local_problem(dns: Make) -> None:
    s = dns()
    s.a("example.com", "192.0.2.1")
    r = go("example.com", s, system=System("NOT FOUND", detail="not known", hosts_file=[]))
    assert r.kind == "local"
    assert "flushdns" in r.causes[0].check[0]
    r = go("example.com", s, system=System("OK", ["127.0.0.1"], hosts_file=["127.0.0.1"]))
    assert "hosts file" in r.notes[0]


def test_hosts_entries(tmp_path: Path) -> None:
    f = tmp_path / "hosts"
    f.write_text("127.0.0.1 localhost\n10.0.0.1 a.test www.a.test # x\n# 10.0.0.2 a.test\n")
    assert hosts_entries("a.test", str(f)) == ["10.0.0.1"]
    assert hosts_entries("a.test", str(tmp_path / "none")) == []


def test_run_uses_system(dns: Make, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(check, "ask_system", lambda name: System("OK", ["192.0.2.9"]))
    s = dns()
    s.a("example.com", "192.0.2.1")
    assert "other addresses" in run("example.com", [s.addr], 0.5).notes[0]


def test_cli(dns: Make, capsys: pytest.CaptureFixture[str]) -> None:
    s = dns()
    s.a("example.com", "192.0.2.1")
    opts = ["--resolver", f"127.0.0.1:{s.port}", "--no-system"]
    assert cli.main(["example.com", *opts]) == 0
    assert "192.0.2.1" in capsys.readouterr().out
    assert cli.main(["shop.example.com", "--json", *opts]) == 1
    assert json.loads(capsys.readouterr().out)["kind"] == "no-record"
    assert cli.main(["https://example.com/"]) == 2


def test_parse_resolver() -> None:
    assert cli.parse_resolver("1.1.1.1") == ("1.1.1.1", 53)
    assert cli.parse_resolver("[2606:4700:4700::1111]:5353") == ("2606:4700:4700::1111", 5353)
    assert cli.parse_resolver("::1") == ("::1", 53)
    with pytest.raises(Exception, match="not IP"):
        cli.parse_resolver("dns.example")
