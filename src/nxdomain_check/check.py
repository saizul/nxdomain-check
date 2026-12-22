"""Ask every resolver, compare with the system, and rank the causes."""

from __future__ import annotations

import socket
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from nxdomain_check.dns import Answer, query

RESOLVERS = {"1.1.1.1": "Cloudflare", "8.8.8.8": "Google", "9.9.9.9": "Quad9", "208.67.222.222": "OpenDNS"}
QTYPES = ("A", "AAAA", "NS", "SOA")
Resolver = tuple[str, int]
SECOND_LEVEL = {"ac", "co", "com", "edu", "gov", "info", "mil", "net", "or", "org", "ne", "me", "plc", "ltd"}


@dataclass
class System:
    """What this computer's own resolver says (hosts file, VPN, router, ISP included)."""

    status: str  # OK, NOT FOUND, TEMPORARY FAILURE, SKIPPED
    addresses: list[str] = field(default_factory=list)
    detail: str = ""
    hosts_file: list[str] = field(default_factory=list)


@dataclass
class Cause:
    title: str
    why: str
    check: list[str] = field(default_factory=list)


@dataclass
class Report:
    name: str
    ok: bool
    kind: str
    verdict: str
    answers: list[Answer]
    system: System
    causes: list[Cause]
    notes: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def hosts_entries(name: str, path: str = "/etc/hosts") -> list[str]:
    try:
        lines = Path(path).read_text(errors="replace").splitlines()
    except OSError:
        return []
    fields = [line.split("#", 1)[0].split() for line in lines]
    return [f[0] for f in fields if name in (x.lower() for x in f[1:])]


def ask_system(name: str) -> System:
    hosts = hosts_entries(name)
    try:
        found = socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        missing = {socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME)}
        status = "NOT FOUND" if exc.errno in missing else "TEMPORARY FAILURE"
        return System(status, detail=exc.strerror or str(exc), hosts_file=hosts)
    return System("OK", sorted({str(x[4][0]) for x in found}), hosts_file=hosts)


def ask_all(name: str, resolvers: list[Resolver], timeout: float) -> list[Answer]:
    jobs = [(r, t) for r in resolvers for t in QTYPES]
    with ThreadPoolExecutor(max_workers=16) as pool:
        return list(pool.map(lambda j: query(j[0], name, j[1], timeout), jobs))


def resolver_state(answers: list[Answer]) -> str:
    """One word for what a resolver says about the name as a website address."""
    by = {a.qtype: a for a in answers}
    pair = [by["A"].status, by["AAAA"].status]
    for status in ("OK", "NXDOMAIN", "SERVFAIL", "REFUSED"):
        if status in pair:
            return status
    return "NODATA" if "NODATA" in pair else ("TIMEOUT" if "TIMEOUT" in pair else "ERROR")


def is_registry_zone(zone: str) -> bool:
    """A TLD, or a common second level such as co.uk or com.bd (a heuristic, not the Public Suffix List)."""
    labels = zone.split(".")
    return len(labels) == 1 or (len(labels) == 2 and len(labels[1]) == 2 and labels[0] in SECOND_LEVEL)


def _nxdomain(name: str, zone: str, negative_ttl: int | None) -> tuple[str, str, list[Cause]]:
    tld = name.rsplit(".", 1)[-1]
    if zone == ".":
        return (
            "no-tld",
            f"The top-level domain '.{tld}' does not exist in public DNS.",
            [
                Cause(
                    "A typo in the ending, or an internal-only name",
                    f"The root zone itself says there is no '.{tld}'. Names such as .local, .lan, .internal, .test and "
                    ".invalid never resolve on public resolvers; they need your own DNS or a hosts entry.",
                    [f"dig {tld}. NS +short   # empty: no such TLD", f"grep -n {name} /etc/hosts"],
                )
            ],
        )
    if zone and name.endswith("." + zone) and is_registry_zone(zone):
        registered = ".".join(name.split(".")[-zone.count(".") - 2 :])
        return (
            "not-delegated",
            f"The .{zone} registry has no delegation for {registered}: the domain is not registered, or not active.",
            [
                Cause(
                    "The domain name is misspelled or was never registered",
                    f"The answer came from the .{zone} zone, not from the domain's own nameservers.",
                    [f"whois {registered}"],
                ),
                Cause(
                    "The domain expired or is on hold at the registrar",
                    "Status codes such as clientHold, serverHold, redemptionPeriod or pendingDelete remove it from the "
                    "registry's zone, so it stops resolving everywhere.",
                    [
                        f"whois {registered} | grep -i -E 'status|expir'",
                        "log in at the registrar: renewal, e-mail check",
                    ],
                ),
                Cause(
                    "No nameservers are set for the domain",
                    "A registered domain without nameservers is not in the registry's zone either.",
                    [f"dig {registered} NS +short", "set the nameservers at the registrar"],
                ),
            ],
        )
    sub = f"'{name.removesuffix('.' + zone)}' in " if zone and name != zone else ""
    causes = [
        Cause(
            "The DNS record was never created, or was deleted",
            f"The zone {zone or 'above it'} works and answered that this name does not exist.",
            [
                f"add an A, AAAA or CNAME record for {sub}the DNS panel of {zone or 'the domain'}",
                f"dig {zone or name} NS +short   # edit the records at this provider, not at an old one",
            ],
        )
    ]
    if zone:
        causes.append(
            Cause(
                "The record was added at the wrong DNS provider",
                "After a nameserver change, only the zone at the current nameservers counts.",
                [f"dig @$(dig {zone} NS +short | head -1) {name} A   # ask the real nameserver directly"],
            )
        )
    if negative_ttl:
        causes.append(
            Cause(
                "You just added it, and the old 'does not exist' answer is still cached",
                f"Resolvers may keep a negative answer for up to {negative_ttl} s here (RFC 2308).",
                [f"dig @1.1.1.1 {name} A   # look at the SOA line: its TTL counts down"],
            )
        )
    return "no-record", f"The zone {zone or '(unknown)'} exists, but it has no name {name}.", causes


def _servfail(name: str, resolvers: list[Resolver], timeout: float) -> tuple[str, list[Cause]]:
    unchecked = [query(r, name, "A", timeout, cd=True) for r in resolvers]
    if any(a.status in ("OK", "NODATA", "NXDOMAIN") for a in unchecked):
        return (
            f"SERVFAIL for {name}, but it answers when DNSSEC checking is turned off: the DNSSEC chain is broken.",
            [
                Cause(
                    "A stale or wrong DS record at the registrar",
                    "Typical after moving nameservers while DNSSEC was still on at the old provider.",
                    [
                        f"dig {name} A +cd   # works, while the same query without +cd fails",
                        "remove the old DS record at the registrar, or publish the new provider's DS record",
                        f"check the chain: https://dnsviz.net/d/{name}/dnssec/",
                    ],
                )
            ],
        )
    return (
        f"Resolvers return SERVFAIL for {name}: they could not get an answer from its nameservers.",
        [
            Cause(
                "The nameservers in the registry do not answer for this domain (lame delegation)",
                "The delegation points to servers that are down, moved, or no longer host the zone.",
                [f"dig {name} +trace", f"whois {name} | grep -i 'name server'", "fix the nameservers at the registrar"],
            )
        ],
    )


def _local_causes(name: str, system: System) -> list[Cause]:
    causes = []
    if system.hosts_file:
        causes.append(
            Cause(
                "The hosts file overrides this name",
                f"It maps {name} to {', '.join(system.hosts_file)}.",
                [f"grep -n {name} /etc/hosts"],
            )
        )
    return [
        *causes,
        Cause(
            "Your computer or browser still has the old answer cached",
            "Public DNS is fine, so this is local. Negative answers are cached too.",
            [
                "ipconfig /flushdns   # Windows",
                "sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder   # macOS",
                "sudo resolvectl flush-caches   # Linux with systemd-resolved",
                "chrome://net-internals/#dns   # Chrome's own cache",
            ],
        ),
        Cause(
            "Your DNS server is wrong, blocked or filtering",
            "The router, ISP, company DNS, VPN or an ad blocker gives a different answer from the public resolvers.",
            ["resolvectl status   # Linux", "scutil --dns   # macOS", "try 1.1.1.1 or 8.8.8.8, and pause the VPN"],
        ),
    ]


def diagnose(name: str, answers: list[Answer], system: System, resolvers: list[Resolver], timeout: float) -> Report:
    groups: dict[str, list[Answer]] = {}
    for a in answers:
        groups.setdefault(a.resolver, []).append(a)
    states = {r: resolver_state(g) for r, g in groups.items()}
    answered = {r: s for r, s in states.items() if s not in ("TIMEOUT", "ERROR", "REFUSED")}
    notes: list[str] = []
    silent = [r for r in states if r not in answered]
    if silent and answered:
        notes.append(f"No usable answer from {', '.join(silent)}; the others were enough for a verdict.")

    def report(kind: str, verdict: str, causes: list[Cause], ok: bool = False) -> Report:
        return Report(name, ok, kind, verdict, answers, system, causes, notes)

    if not answered:
        return report(
            "no-answer",
            "No resolver gave a usable answer, so nothing can be said about the domain itself.",
            [
                Cause(
                    "This network blocks or loses DNS traffic (UDP port 53)",
                    "Company, hotel and some mobile networks allow only their own DNS server, or you are offline.",
                    ["ping -c 3 1.1.1.1", "nxdomain-check NAME --resolver YOUR.ROUTER.IP", "try a phone hotspot"],
                )
            ],
        )
    kinds = set(answered.values())
    if len(kinds) > 1:
        shown = ", ".join(f"{r} says {s}" for r, s in answered.items())
        return report(
            "disagreement",
            f"Resolvers disagree about {name}: {shown}.",
            [
                Cause(
                    "A DNS change is still spreading through caches",
                    "Each resolver keeps the old answer until its TTL runs out. Normal for a while after a change.",
                    [f"dig @{r} {name} A   # compare the TTLs" for r in list(answered)[:2]],
                ),
                Cause(
                    "The domain's nameservers do not serve the same data",
                    "One of them has an old copy of the zone, or two providers are listed at the same time.",
                    [f"dig {name} +nssearch   # the SOA serial should be the same everywhere", f"dig {name} NS +short"],
                ),
                Cause(
                    "One resolver blocks the name",
                    "Filtering resolvers such as Quad9 answer NXDOMAIN for domains on their block list.",
                    ["compare with an unfiltered resolver such as 1.1.1.1"],
                ),
            ],
        )
    kind = kinds.pop()
    relevant = [a for a in answers if a.resolver in answered and a.qtype == "A"]
    if kind == "NXDOMAIN":
        zones = Counter(a.zone for a in answers if a.status == "NXDOMAIN" and a.zone)
        zone = zones.most_common(1)[0][0] if zones else ""
        ttls = [a.negative_ttl for a in relevant if a.negative_ttl]
        code, verdict, causes = _nxdomain(name, zone, max(ttls, default=None))
        if system.status == "OK":
            notes.append(
                f"This computer does resolve it ({', '.join(system.addresses)}), so a hosts entry, VPN or internal "
                "DNS server knows the name. Visitors outside will not reach it."
            )
        return report(code, verdict, causes)
    if kind == "SERVFAIL":
        verdict, causes = _servfail(name, resolvers, timeout)
        return report("servfail", verdict, causes)
    if kind == "NODATA":
        targets = [r.data for a in relevant for r in a.records if r.type == "CNAME"]
        causes = [
            Cause(
                "There is no A or AAAA record for this name",
                "The name exists (it has other records or names below it), but no address a browser could use.",
                [
                    f"add an A or AAAA record for {name} (or a CNAME, if it is not the root of the zone)",
                    f"dig {name} A; dig {name} AAAA",
                ],
            )
        ]
        if targets:
            causes[0].why = f"It is a CNAME to {targets[-1]}, and that target has no address."
        return report("nodata", f"{name} exists in DNS but has no address (NODATA).", causes)
    if system.status in ("NOT FOUND", "TEMPORARY FAILURE"):
        return report(
            "local",
            f"Public DNS resolves {name}, but this computer does not ({system.detail}).",
            _local_causes(name, system),
        )
    public = {v for a in answers if a.qtype in ("A", "AAAA") for v in a.values}
    if system.hosts_file:
        notes.append(f"The hosts file maps {name} to {', '.join(system.hosts_file)} on this computer only.")
    elif system.addresses and public.isdisjoint(system.addresses):
        notes.append(
            "This computer gets other addresses than the public resolvers. Normal for CDNs and split DNS; otherwise "
            "an old answer may be cached."
        )
    return report("ok", f"{name} resolves on every resolver that answered.", [], ok=True)


def run(name: str, resolvers: list[Resolver], timeout: float = 3.0, use_system: bool = True) -> Report:
    answers = ask_all(name, resolvers, timeout)
    system = ask_system(name) if use_system else System("SKIPPED")
    return diagnose(name, answers, system, resolvers, timeout)
