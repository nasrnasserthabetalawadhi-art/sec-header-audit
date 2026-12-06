# Architecture — sec-header-audit

## Overview

`sec-header-audit` is structured as a modular Python package under `src/sec_header_audit/`:

- `models.py`: Immutable dataclasses (`HeaderFinding`, `TlsInfo`, `AuditReport`) for type-safe report data.
- `headers.py`: Declarative security header rules (`SECURITY_RULES`) and deterministic validators returning `PASS`, `WARN`, or `MISSING` with defensive remediation guidance.
- `tls_inspector.py`: Uses Python's standard `ssl` and `socket` modules to read negotiated TLS version, cipher suite, and peer certificate expiry without custom exploitation logic.
- `auditor.py`: Validates target URLs, executes the HTTP request with configurable timeouts, and aggregates header + TLS findings into `AuditReport`.
- `reporters.py`: Renders `AuditReport` into Terminal, JSON, or Markdown formats.
- `cli.py`: `argparse` entry point (`sec-header-audit`).
