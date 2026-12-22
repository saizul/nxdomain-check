# Contributing to nxdomain-check

Thanks for helping out.

## Development setup

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
ruff check . && ruff format --check . && mypy && pytest
```

All four must pass; CI runs them on Python 3.10 to 3.13. 
Tests use a fake DNS server on 127.0.0.1; they never reach the internet.

## Good first issues

- Ask the authoritative nameservers directly
- DNS over HTTPS for networks that intercept port 53
- Read Extended DNS Errors (RFC 8914)
- Show CNAME targets that do not resolve in more detail

## Pull requests

- One change per PR, with a test.
- Update `CHANGELOG.md` under *Unreleased*.
- Keep the tool dependency-free (standard library only).
