"""Output formatters (Terminal, JSON, Markdown) for AuditReport."""

from __future__ import annotations

import json

from .models import AuditReport

SCOPE_DISCLAIMER = (
    "Scope Note: Header presence and syntax scores do not guarantee overall application security "
    "(cookies, CORS, auth, and business logic are out of scope)."
)


def _escape_md(text: str) -> str:
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("`", "'").replace("\r", " ").replace("\n", " ")


def format_terminal(report: AuditReport) -> str:
    """Render a clean human-readable terminal summary."""
    lines = [
        f"Target URL   : {report.target_url}",
        f"Final URL    : {report.final_url}",
        f"HTTP Status  : {report.status_code}",
        f"Audit Score  : {report.score}/{report.max_score}",
        f"Timestamp    : {report.timestamp_utc}",
        SCOPE_DISCLAIMER,
    ]
    if report.warnings:
        lines.append("")
        lines.append("Warnings:")
        for w in report.warnings:
            lines.append(f"  [!] {w}")

    lines.extend([
        "",
        "HTTP Security Headers:",
        "-" * 72,
    ])
    for f in report.findings:
        val = f.observed_value if f.observed_value is not None else "<not set>"
        lines.append(f"[{f.status:7}] {f.header} (Severity: {f.severity})")
        lines.append(f"          Observed: {val}")
        lines.append(f"          Advice  : {f.recommendation}")

    if report.tls is not None:
        lines.append("")
        lines.append("TLS Configuration:")
        lines.append("-" * 72)
        if report.tls.enabled:
            lines.append(f"Protocol       : {report.tls.protocol_version}")
            lines.append(f"Cipher         : {report.tls.cipher_name} ({report.tls.cipher_bits} bits)")
            lines.append(f"Subject        : {report.tls.subject}")
            lines.append(f"Issuer         : {report.tls.issuer}")
            lines.append(f"Expires        : {report.tls.not_after} ({report.tls.days_remaining} days left)")
        else:
            lines.append(f"TLS Disabled/Error: {report.tls.error}")

    return "\n".join(lines)


def format_json(report: AuditReport) -> str:
    """Serialize AuditReport as formatted JSON."""
    payload = report.to_dict()
    payload["scope_note"] = SCOPE_DISCLAIMER
    return json.dumps(payload, indent=2)


def format_markdown(report: AuditReport) -> str:
    """Render AuditReport as a Markdown report."""
    lines = [
        "# HTTP Security Headers & TLS Audit Report",
        "",
        f"- **Target URL:** `{_escape_md(report.target_url)}`",
        f"- **Final URL:** `{_escape_md(report.final_url)}`",
        f"- **HTTP Status:** `{report.status_code}`",
        f"- **Score:** `{report.score}/{report.max_score}`",
        f"- **Timestamp (UTC):** `{report.timestamp_utc}`",
        "",
        f"> {SCOPE_DISCLAIMER}",
    ]

    if report.warnings:
        lines.extend(["", "## Warnings", ""])
        for w in report.warnings:
            lines.append(f"- **Warning:** {_escape_md(w)}")

    lines.extend([
        "",
        "## Security Headers",
        "",
        "| Header | Status | Severity | Observed Value | Recommendation |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ])
    for f in report.findings:
        val = f"`{_escape_md(f.observed_value)}`" if f.observed_value else "*Not set*"
        lines.append(f"| `{f.header}` | **{f.status}** | {f.severity} | {val} | {_escape_md(f.recommendation)} |")

    if report.tls is not None:
        lines.extend(["", "## TLS Configuration", ""])
        if report.tls.enabled:
            lines.extend([
                f"- **Protocol:** `{report.tls.protocol_version}`",
                f"- **Cipher Suite:** `{report.tls.cipher_name}` ({report.tls.cipher_bits} bits)",
                f"- **Subject:** `{_escape_md(report.tls.subject or '')}`",
                f"- **Issuer:** `{_escape_md(report.tls.issuer or '')}`",
                f"- **Certificate Expiry:** `{report.tls.not_after}` ({report.tls.days_remaining} days remaining)",
            ])
        else:
            lines.append(f"- **Status:** Not enabled / Error: `{_escape_md(report.tls.error or '')}`")

    return "\n".join(lines)
