"""Command line interface: nxdomain-check NAME [options]."""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys

from nxdomain_check import __version__
from nxdomain_check.check import QTYPES, RESOLVERS, Report, Resolver, run
from nxdomain_check.dns import Answer, normalize


def parse_resolver(text: str) -> Resolver:
    host, port = text, "53"
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        port = rest.removeprefix(":") or "53"
    elif text.count(":") == 1:
        host, port = text.split(":")
    try:
        ip = str(ipaddress.ip_address(host))
        number = int(port)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"'{text}' is not IP, IP:PORT or [IPv6]:PORT") from exc
    if not 0 < number < 65536:
        raise argparse.ArgumentTypeError(f"port {number} is out of range")
    return ip, number


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="nxdomain-check",
        description="Find out why a domain gives DNS_PROBE_FINISHED_NXDOMAIN. Asks public resolvers directly, compares "
        "them with this computer's resolver and prints the likely causes, most likely first.",
    )
    p.add_argument("name", help="host name, for example www.example.com")
    p.add_argument(
        "--resolver",
        action="append",
        type=parse_resolver,
        metavar="IP[:PORT]",
        help=f"resolver to ask instead of the defaults, repeatable (default: {', '.join(RESOLVERS)})",
    )
    p.add_argument("--no-system", action="store_true", help="skip this computer's own resolver")
    p.add_argument("--timeout", type=float, default=3.0, metavar="SEC", help="per try, two tries (default: 3)")
    p.add_argument("--json", action="store_true", help="JSON output")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def _cell(a: Answer) -> str:
    if a.status != "OK":
        return a.status
    first = a.values[0].split()[0]
    return first + (f" +{len(a.values) - 1}" if len(a.values) > 1 else "")


def render(r: Report) -> str:
    rows = [["resolver", *QTYPES]]
    grouped: dict[str, list[Answer]] = {}
    for a in r.answers:
        grouped.setdefault(a.resolver, []).append(a)
    for resolver, answers in grouped.items():
        label = f"{resolver} {RESOLVERS[resolver]}" if resolver in RESOLVERS else resolver
        rows.append([label, *(_cell(a) for a in answers)])
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    out = [f"nxdomain-check {__version__}: {r.name}", ""]
    out.extend("  " + "  ".join(c.ljust(w) for c, w in zip(row, widths, strict=True)).rstrip() for row in rows)
    if r.system.status != "SKIPPED":
        out += ["", f"  this computer: {r.system.status}  {', '.join(r.system.addresses) or r.system.detail}".rstrip()]
    out += ["", ("OK   " if r.ok else "FAIL ") + r.verdict]
    if r.causes:
        out += ["", "Likely causes, most likely first:"]
        for i, c in enumerate(r.causes, 1):
            out += [f"  {i}. {c.title}", f"     {c.why}"]
            out.extend(f"       {cmd}" for cmd in c.check)
    for n in r.notes:
        out += ["", f"Note: {n}"]
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        name = normalize(args.name)
        if args.timeout <= 0:
            raise ValueError("--timeout must be above 0")
    except ValueError as exc:
        print(f"nxdomain-check: {exc}", file=sys.stderr)
        return 2
    resolvers = args.resolver or [(ip, 53) for ip in RESOLVERS]
    report = run(name, resolvers, args.timeout, not args.no_system)
    print(json.dumps(report.to_dict(), indent=2) if args.json else render(report))
    return 0 if report.ok else 1
