"""Data models for HTTP security header and TLS audit results."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class HeaderFinding:
    """Represents the evaluation of a single HTTP security header."""

    header: str
    status: str  # "PASS", "WARN", "MISSING"
    severity: str  # "HIGH", "MEDIUM", "LOW", "INFO"
    observed_value: str | None
    recommendation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class TlsInfo:
    """Represents non-intrusive TLS handshake and certificate metadata."""

    enabled: bool
    protocol_version: str | None = None
    cipher_name: str | None = None
    cipher_bits: int | None = None
    subject: str | None = None
    issuer: str | None = None
    not_after: str | None = None
    days_remaining: int | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AuditReport:
    """Complete defensive audit report for a target URL."""

    target_url: str
    final_url: str
    status_code: int
    timestamp_utc: str
    score: int
    max_score: int
    findings: list[HeaderFinding] = field(default_factory=list)
    tls: TlsInfo | None = None
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_url": self.target_url,
            "final_url": self.final_url,
            "status_code": self.status_code,
            "timestamp_utc": self.timestamp_utc,
            "score": self.score,
            "max_score": self.max_score,
            "findings": [f.to_dict() for f in self.findings],
            "tls": self.tls.to_dict() if self.tls is not None else None,
            "warnings": self.warnings,
        }
