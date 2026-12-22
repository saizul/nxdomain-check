# nxdomain-check

[![CI](https://github.com/saizul/nxdomain-check/actions/workflows/ci.yml/badge.svg)](https://github.com/saizul/nxdomain-check/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![No dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

Find out **why a domain does not resolve**, the problem behind Chrome's `DNS_PROBE_FINISHED_NXDOMAIN`, Firefox's
"We can't connect to the server at ..." and `Could not resolve host`.

It asks several public resolvers directly, compares them with your computer's own resolver, and tells you which case
you are in:

| Result | Meaning | Where to look |
| --- | --- | --- |
| `NXDOMAIN` from the TLD zone | no delegation: not registered, expired, on hold, or no nameservers | registrar |
| `NXDOMAIN` from the domain's zone | the domain works, this record does not exist | DNS panel |
| `NXDOMAIN` from the root | the ending does not exist (`.local`, `.lan`, typo) | the name itself |
| `NODATA` | the name exists but has no A or AAAA record | DNS panel |
| `SERVFAIL` | broken DNSSEC, or nameservers that do not answer; the tool tests which | registrar, DNS provider |
| resolvers disagree | a change is still spreading, or the nameservers differ, or one resolver filters | wait, compare |
| public DNS is fine, you are not | cache, hosts file, VPN, router or ISP DNS | your computer |
| timeout everywhere | outgoing UDP port 53 is blocked | your network |

## Install

```bash
pipx install git+https://github.com/saizul/nxdomain-check
# or
pip install git+https://github.com/saizul/nxdomain-check
```

Python 3.10+, standard library only (its own small DNS client, no `dig` needed).

## Usage

```bash
nxdomain-check www.example.com
nxdomain-check www.example.com --json
nxdomain-check www.example.com --resolver 1.1.1.1 --resolver 192.168.0.1
```

| Option | Meaning |
| --- | --- |
| `--resolver IP[:PORT]` | ask this resolver instead of the defaults; repeat for several. IPv6 with a port: `[::1]:5353` |
| `--no-system` | skip your computer's own resolver |
| `--timeout SEC` | per try, two tries (default 3) |
| `--json` | machine-readable output |

Default resolvers: 1.1.1.1 (Cloudflare), 8.8.8.8 (Google), 9.9.9.9 (Quad9), 208.67.222.222 (OpenDNS). They see the name
you check, so use `--resolver` with your own server for internal names.

Exit codes: `0` it resolves everywhere, `1` a problem was found, `2` bad arguments.

## Examples

A subdomain without a record:

```text
$ nxdomain-check nosuchhost.saizul.com
nxdomain-check 0.1.0: nosuchhost.saizul.com

  resolver                A         AAAA      NS        SOA
  1.1.1.1 Cloudflare      NXDOMAIN  NXDOMAIN  NXDOMAIN  NXDOMAIN
  8.8.8.8 Google          NXDOMAIN  NXDOMAIN  NXDOMAIN  NXDOMAIN
  9.9.9.9 Quad9           NXDOMAIN  NXDOMAIN  NXDOMAIN  NXDOMAIN
  208.67.222.222 OpenDNS  NXDOMAIN  NXDOMAIN  NXDOMAIN  NXDOMAIN

  this computer: NOT FOUND  nodename nor servname provided, or not known

FAIL The zone saizul.com exists, but it has no name nosuchhost.saizul.com.

Likely causes, most likely first:
  1. The DNS record was never created, or was deleted
     The zone saizul.com works and answered that this name does not exist.
       add an A, AAAA or CNAME record for 'nosuchhost' in the DNS panel of saizul.com
       dig saizul.com NS +short   # edit the records at this provider, not at an old one
  2. The record was added at the wrong DNS provider
     After a nameserver change, only the zone at the current nameservers counts.
       dig @$(dig saizul.com NS +short | head -1) nosuchhost.saizul.com A   # ask the real nameserver directly
  3. You just added it, and the old 'does not exist' answer is still cached
     Resolvers may keep a negative answer for up to 1800 s here (RFC 2308).
       dig @1.1.1.1 nosuchhost.saizul.com A   # look at the SOA line: its TTL counts down
```

A reserved ending that can never resolve in public DNS:

```text
$ nxdomain-check printer.invalid
nxdomain-check 0.1.0: printer.invalid

  resolver                A         AAAA      NS        SOA
  1.1.1.1 Cloudflare      NXDOMAIN  NXDOMAIN  NXDOMAIN  NXDOMAIN
  8.8.8.8 Google          NXDOMAIN  NXDOMAIN  NXDOMAIN  NXDOMAIN
  9.9.9.9 Quad9           NXDOMAIN  NXDOMAIN  NXDOMAIN  NXDOMAIN
  208.67.222.222 OpenDNS  NXDOMAIN  NXDOMAIN  NXDOMAIN  NXDOMAIN

  this computer: NOT FOUND  nodename nor servname provided, or not known

FAIL The top-level domain '.invalid' does not exist in public DNS.

Likely causes, most likely first:
  1. A typo in the ending, or an internal-only name
     The root zone itself says there is no '.invalid'. Names such as .local, .lan, .internal, .test and .invalid never resolve on public resolvers; they need your own DNS or a hosts entry.
       dig invalid. NS +short   # empty: no such TLD
       grep -n printer.invalid /etc/hosts
```

[dnssec-failed.org](https://dnssec-failed.org/) is a public test domain with deliberately broken DNSSEC:

```text
$ nxdomain-check dnssec-failed.org
nxdomain-check 0.1.0: dnssec-failed.org

  resolver                A         AAAA      NS        SOA
  1.1.1.1 Cloudflare      SERVFAIL  SERVFAIL  SERVFAIL  SERVFAIL
  8.8.8.8 Google          SERVFAIL  SERVFAIL  SERVFAIL  SERVFAIL
  9.9.9.9 Quad9           SERVFAIL  SERVFAIL  SERVFAIL  SERVFAIL
  208.67.222.222 OpenDNS  SERVFAIL  SERVFAIL  SERVFAIL  SERVFAIL

  this computer: NOT FOUND  nodename nor servname provided, or not known

FAIL SERVFAIL for dnssec-failed.org, but it answers when DNSSEC checking is turned off: the DNSSEC chain is broken.

Likely causes, most likely first:
  1. A stale or wrong DS record at the registrar
     Typical after moving nameservers while DNSSEC was still on at the old provider.
       dig dnssec-failed.org A +cd   # works, while the same query without +cd fails
       remove the old DS record at the registrar, or publish the new provider's DS record
       check the chain: https://dnsviz.net/d/dnssec-failed.org/dnssec/
```

## Limits

- `com.bd`, `co.uk` and similar registry zones are recognised with a short built-in list, not the full Public Suffix List.
- Some networks intercept port 53 and answer in the place of the public resolvers. Compare from another network when all
  answers look wrong.
- It asks resolvers, not the authoritative nameservers.

## Related

- [cf-origin-check](https://github.com/saizul/cf-origin-check): find the cause of Cloudflare 52x errors at the origin
- [ssh-reach](https://github.com/saizul/ssh-reach): find out why ssh cannot connect
- [docker-sock-check](https://github.com/saizul/docker-sock-check): find out why docker cannot reach its daemon

## License

MIT, by [Saizul Amin](https://saizul.com/).
