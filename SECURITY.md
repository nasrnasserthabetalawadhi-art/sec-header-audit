# Security Policy

## Scope & Responsible Use

`sec-header-audit` is strictly a **defensive auditing utility** intended for websites and services you own or have explicit authorization to inspect.

## Network Boundary & SSRF Limitations

- Redirects are restricted to `http://` and `https://` schemes, and embedded URL credentials are rejected.
- `--block-private-ips` provides a **best-effort defense-in-depth guard** (blocking IPv4/IPv6 non-public ranges, IPv4-mapped IPv6, and CGNAT `100.64.0.0/10`, bypassing proxy environment variables, and pinning the resolved IP before TCP/TLS connect).
- **Important Limitation:** Do **not** rely on `sec-header-audit` as a sole SSRF firewall in multi-tenant web services accepting untrusted URLs; use dedicated network-layer egress controls (e.g., firewall/egress proxy policies).

## Reporting a Vulnerability

If you discover a security bug in `sec-header-audit` itself, please open a private security advisory on GitHub or report it responsibly without disclosing exploit details publicly prior to a fix.
