# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-22

### Added

- Standard-library DNS client: UDP queries with TCP retry on truncation, for A, AAAA, NS and SOA
- Asks 1.1.1.1, 8.8.8.8, 9.9.9.9 and 208.67.222.222, or your own `--resolver` list
- Tells NXDOMAIN, NODATA, SERVFAIL, REFUSED and timeout apart, and reads the zone that said no from the SOA record
- DNSSEC hint: repeats a SERVFAIL query with checking disabled
- Compares with the system resolver and the hosts file
- Ranked causes with check commands, JSON output
