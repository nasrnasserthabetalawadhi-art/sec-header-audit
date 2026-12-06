# sec-header-audit

A lightweight, defensive CLI tool for auditing **HTTP security headers** and **TLS configuration** on targets you are authorized to assess.

> **Version & Scope Note (`0.1.0`):** This is an initial `0.1.0` release intended for authorized, educational, and developer diagnostics—not a replacement for full penetration testing or production WAF/scanner suites. Header analysis is **partial heuristic checking**, not a full browser policy simulator.

## Features

- Evaluates 7 core HTTP security headers (`Strict-Transport-Security` with consistent `max-age >= 31536000` threshold, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`).
- Detects **duplicate headers** (case-insensitive), **HTTPS→HTTP downgrades**, **HSTS over plaintext HTTP** (`0` points), and invalid/permissive policies (`frame-ancestors *`, `Permissions-Policy: not a policy`, `unsafe-none`).
- Redacts sensitive query parameters (`token`, `api_key`, `secret`, etc.) from reports and rejects embedded URL credentials.
- Includes `--block-private-ips` (best-effort defense-in-depth guard checking IPv4/IPv6/mapped addresses, bypassing proxy env vars, and verifying peer IP on HTTP & TLS), `--no-redirects`, `--insecure`, and `--fail-under <score>`.

## Installation

```bash
git clone https://github.com/nasrnasserthabetalawadhi-art/sec-header-audit.git
cd sec-header-audit
pip install -e .
```

## Usage

```bash
sec-header-audit https://example.com
sec-header-audit https://example.com --timeout 5 --format json --output report.json
sec-header-audit http://localhost:8080 --no-tls --format markdown --fail-under 70
```

## Exit Codes

- `0`: Audit completed (and met `--fail-under` if specified).
- `1`: Invalid URL, network/TLS error, or output file write error.
- `2`: Header score fell below `--fail-under` threshold (or invalid CLI syntax).

## Running Tests

```bash
python -m unittest discover -s tests -v
```

## License

Licensed under the [MIT License](LICENSE).
