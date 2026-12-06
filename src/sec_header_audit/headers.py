"""HTTP security header analysis and partial heuristic recommendation engine."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from urllib.parse import urlparse

from .models import HeaderFinding

# Consistent 1-year HSTS threshold (31536000 seconds) aligned with OWASP & HSTS preload guidance.
MIN_HSTS_MAX_AGE = 31536000

KNOWN_CSP_DIRECTIVES = {
    "default-src",
    "script-src",
    "style-src",
    "img-src",
    "connect-src",
    "font-src",
    "object-src",
    "media-src",
    "frame-src",
    "frame-ancestors",
    "base-uri",
    "form-action",
    "upgrade-insecure-requests",
    "block-all-mixed-content",
    "report-uri",
    "report-to",
    "worker-src",
    "manifest-src",
    "child-src",
    "sandbox",
}

_CSP_FETCH_KEYWORDS = {"'self'", "'none'", "'unsafe-inline'", "'unsafe-eval'", "'strict-dynamic'", "https:", "http:", "data:", "blob:", "ws:", "wss:", "*"}
_CSP_HOST_RE = re.compile(
    r"^(https?://(\*\.)?[a-z0-9.-]+|(\*\.)?[a-z0-9-]+\.[a-z0-9.-]+|localhost)(:\d+)?(/.*)?$|'nonce-[a-z0-9+/=]+'|\'sha(256|384|512)-[a-z0-9+/=]+\'$",
    re.IGNORECASE,
)
_PERMISSIONS_FEATURE_RE = re.compile(r"^[a-z0-9-]+$")
KNOWN_PERMISSIONS_FEATURES = {
    "accelerometer",
    "ambient-light-sensor",
    "autoplay",
    "battery",
    "camera",
    "display-capture",
    "document-domain",
    "encrypted-media",
    "execution-while-not-rendered",
    "execution-while-out-of-viewport",
    "fullscreen",
    "gamepad",
    "geolocation",
    "gyroscope",
    "hid",
    "identity-credentials-get",
    "idle-detection",
    "local-fonts",
    "magnetometer",
    "microphone",
    "midi",
    "payment",
    "picture-in-picture",
    "publickey-credentials-get",
    "screen-wake-lock",
    "serial",
    "speaker-selection",
    "storage-access",
    "usb",
    "web-share",
    "xr-spatial-tracking",
}


@dataclass(frozen=True)
class HeaderRule:
    name: str
    severity: str
    weight: int
    missing_recommendation: str
    validator: Callable[[str], tuple[str, str]]


def _validate_hsts(value: str) -> tuple[str, str]:
    directives = [part.strip() for part in value.split(";") if part.strip()]
    max_age_val: int | None = None
    for d in directives:
        if "=" in d:
            key, raw_num = d.split("=", 1)
            if key.strip().lower() == "max-age":
                cleaned = raw_num.strip().strip('"').strip("'")
                try:
                    max_age_val = int(cleaned)
                except ValueError:
                    return "FAIL", f"Invalid 'max-age' value; set max-age={MIN_HSTS_MAX_AGE} or higher."
                break
    if max_age_val is None:
        return "FAIL", f"Missing 'max-age' directive (e.g., max-age={MIN_HSTS_MAX_AGE}; includeSubDomains)."
    if max_age_val < MIN_HSTS_MAX_AGE:
        return (
            "WARN",
            f"Increase HSTS max-age to at least {MIN_HSTS_MAX_AGE} (1 year) and consider includeSubDomains.",
        )
    return "PASS", f"HSTS is configured with max-age >= {MIN_HSTS_MAX_AGE}."


def _validate_csp(value: str) -> tuple[str, str]:
    lower = value.lower().strip()
    if not lower:
        return "FAIL", "Content-Security-Policy is empty; define restrictive directives (e.g., default-src 'self')."

    directives = [d.strip() for d in lower.split(";") if d.strip()]
    if not directives:
        return "FAIL", "Content-Security-Policy contains no directives."

    recognized_count = 0
    has_unsafe = False
    for d in directives:
        tokens = d.split()
        if not tokens:
            continue
        name = tokens[0]
        if name not in KNOWN_CSP_DIRECTIVES:
            return "FAIL", f"Unrecognized CSP directive '{name}'; verify Content-Security-Policy syntax."
        recognized_count += 1
        sources = tokens[1:]
        if name not in {"upgrade-insecure-requests", "block-all-mixed-content", "sandbox"} and not sources:
            return "FAIL", f"CSP directive '{name}' has no source expressions."
        for src in sources:
            if src not in _CSP_FETCH_KEYWORDS and not _CSP_HOST_RE.match(src):
                return "FAIL", f"Invalid CSP source token '{src}' in '{name}'."
        if "'none'" in sources and len(sources) > 1:
            return "WARN", f"Contradictory CSP '{name}': 'none' should not be combined with other source expressions."
        if name == "frame-ancestors" and "*" in sources:
            return "FAIL", "Wildcard '*' in CSP 'frame-ancestors' allows framing from any origin; use 'none' or 'self'."
        if name in {"default-src", "script-src", "object-src", "style-src"} and ("*" in sources or "data:" in sources):
            return "FAIL", f"Overly permissive wildcard '*' or 'data:' in CSP '{name}'."
        if "'unsafe-inline'" in sources or "'unsafe-eval'" in sources:
            has_unsafe = True

    if recognized_count == 0:
        return "FAIL", "Content-Security-Policy contains no valid CSP directives."
    if has_unsafe:
        return "WARN", "Avoid 'unsafe-inline' and 'unsafe-eval' in Content-Security-Policy; prefer nonces or hashes."
    if not any(d.split()[0] in {"default-src", "script-src", "object-src", "frame-ancestors"} for d in directives):
        return "WARN", "CSP lacks core directives (default-src, script-src, or frame-ancestors)."
    return "PASS", "Content-Security-Policy uses recognized directives (partial heuristic check only)."


def _validate_x_content_type(value: str) -> tuple[str, str]:
    if value.strip().lower() == "nosniff":
        return "PASS", "X-Content-Type-Options is properly set to 'nosniff'."
    return "FAIL", "Invalid X-Content-Type-Options; set strictly to 'nosniff'."


def _validate_x_frame_options(value: str) -> tuple[str, str]:
    upper = value.strip().upper()
    if upper in {"DENY", "SAMEORIGIN"}:
        return "PASS", f"X-Frame-Options is configured ({upper})."
    return "FAIL", "Invalid X-Frame-Options; set to 'DENY' or 'SAMEORIGIN'."


def _validate_referrer_policy(value: str) -> tuple[str, str]:
    safe = {
        "no-referrer",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
    }
    known = safe | {
        "no-referrer-when-downgrade",
        "origin",
        "origin-when-cross-origin",
        "unsafe-url",
    }
    tokens = [t.strip().lower() for t in value.split(",") if t.strip()]
    recognized = [t for t in tokens if t in known]
    if not recognized:
        return "FAIL", "Unrecognized Referrer-Policy value; use 'strict-origin-when-cross-origin' or 'no-referrer'."
    if recognized[-1] in safe:
        return "PASS", f"Referrer-Policy uses a privacy-preserving directive ({recognized[-1]})."
    return "WARN", "Consider 'strict-origin-when-cross-origin' or 'no-referrer' for Referrer-Policy."


def _validate_permissions_policy(value: str) -> tuple[str, str]:
    stripped = value.strip()
    if not stripped:
        return "FAIL", "Permissions-Policy is empty; specify explicit feature restrictions."

    directives = [d.strip() for d in stripped.split(",") if d.strip()]
    if not directives:
        return "FAIL", "Permissions-Policy contains no valid directives."

    has_wildcard = False
    has_unverified_feature = False
    for d in directives:
        if "=" not in d:
            return "FAIL", f"Invalid Permissions-Policy syntax '{d}'; expected 'feature=(...)'."
        feat, allowlist = d.split("=", 1)
        feat_clean = feat.strip().lower()
        allow_clean = allowlist.strip()
        if not _PERMISSIONS_FEATURE_RE.match(feat_clean):
            return "FAIL", f"Invalid Permissions-Policy feature name '{feat_clean}'."
        if feat_clean not in KNOWN_PERMISSIONS_FEATURES:
            has_unverified_feature = True
        if allow_clean == "*" or " * " in allow_clean or "(*)" in allow_clean.replace(" ", ""):
            has_wildcard = True
            continue
        if not (allow_clean.startswith("(") and allow_clean.endswith(")")):
            return "FAIL", f"Invalid Permissions-Policy allowlist '{allow_clean}' for '{feat_clean}'; expected '(...)'."
        inner = allow_clean[1:-1].strip()
        if inner:
            for item in inner.split():
                if item == "*":
                    has_wildcard = True
                elif item == "self":
                    continue
                elif item.startswith('"') and item.endswith('"') and len(item) > 2:
                    parsed_origin = urlparse(item[1:-1])
                    if parsed_origin.scheme not in {"http", "https"} or not parsed_origin.netloc:
                        return "FAIL", f"Invalid Permissions-Policy origin '{item}' for '{feat_clean}'."
                else:
                    return "FAIL", f"Unrecognized Permissions-Policy origin token '{item}' for '{feat_clean}'."

    if has_wildcard:
        return "WARN", "Permissions-Policy grants wildcard '*' access; restrict to '()' or specific origins."
    if has_unverified_feature:
        return "UNVERIFIED", "Permissions-Policy contains unrecognized feature name(s); verify against browser support."
    return "PASS", "Permissions-Policy uses valid structured feature restrictions."


def _validate_coop(value: str) -> tuple[str, str]:
    lower = value.strip().lower()
    if lower in {"same-origin", "same-origin-allow-popups"}:
        return "PASS", f"Cross-Origin-Opener-Policy is configured ({lower})."
    if lower == "unsafe-none":
        return "WARN", "Cross-Origin-Opener-Policy is 'unsafe-none'; use 'same-origin' to isolate browsing contexts."
    return "FAIL", "Invalid Cross-Origin-Opener-Policy; set to 'same-origin' or 'same-origin-allow-popups'."


SECURITY_RULES: tuple[HeaderRule, ...] = (
    HeaderRule(
        name="Strict-Transport-Security",
        severity="HIGH",
        weight=20,
        missing_recommendation=f"Add 'Strict-Transport-Security: max-age={MIN_HSTS_MAX_AGE}; includeSubDomains' on HTTPS responses.",
        validator=_validate_hsts,
    ),
    HeaderRule(
        name="Content-Security-Policy",
        severity="HIGH",
        weight=25,
        missing_recommendation="Define a restrictive Content-Security-Policy (e.g., default-src 'self') to mitigate XSS and data injection.",
        validator=_validate_csp,
    ),
    HeaderRule(
        name="X-Content-Type-Options",
        severity="MEDIUM",
        weight=15,
        missing_recommendation="Add 'X-Content-Type-Options: nosniff' to prevent MIME-type sniffing.",
        validator=_validate_x_content_type,
    ),
    HeaderRule(
        name="X-Frame-Options",
        severity="MEDIUM",
        weight=15,
        missing_recommendation="Add 'X-Frame-Options: DENY' or 'SAMEORIGIN' to defend against clickjacking.",
        validator=_validate_x_frame_options,
    ),
    HeaderRule(
        name="Referrer-Policy",
        severity="LOW",
        weight=10,
        missing_recommendation="Add 'Referrer-Policy: strict-origin-when-cross-origin' to limit referrer leakage.",
        validator=_validate_referrer_policy,
    ),
    HeaderRule(
        name="Permissions-Policy",
        severity="LOW",
        weight=10,
        missing_recommendation="Add a Permissions-Policy header to restrict unused browser features (e.g., geolocation=(), camera=()).",
        validator=_validate_permissions_policy,
    ),
    HeaderRule(
        name="Cross-Origin-Opener-Policy",
        severity="LOW",
        weight=5,
        missing_recommendation="Consider 'Cross-Origin-Opener-Policy: same-origin' to isolate browsing contexts.",
        validator=_validate_coop,
    ),
)


def _normalize_headers(headers: Mapping[str, str | Sequence[str]]) -> dict[str, list[str]]:
    normalized: dict[str, list[str]] = {}
    for key, val in headers.items():
        lower_key = key.lower()
        bucket = normalized.setdefault(lower_key, [])
        if isinstance(val, str):
            bucket.append(val)
        else:
            bucket.extend(str(item) for item in val)
    return normalized


def analyze_headers(
    headers: Mapping[str, str | Sequence[str]],
    *,
    is_https: bool = True,
) -> tuple[list[HeaderFinding], int, int]:
    """Evaluate response headers against partial heuristic security rules."""
    normalized = _normalize_headers(headers)
    findings: list[HeaderFinding] = []
    score = 0
    max_score = sum(rule.weight for rule in SECURITY_RULES)

    for rule in SECURITY_RULES:
        values = normalized.get(rule.name.lower())
        if not values:
            findings.append(
                HeaderFinding(
                    header=rule.name,
                    status="MISSING",
                    severity=rule.severity,
                    observed_value=None,
                    recommendation=rule.missing_recommendation,
                )
            )
            continue

        if rule.name == "Strict-Transport-Security" and not is_https:
            findings.append(
                HeaderFinding(
                    header=rule.name,
                    status="UNVERIFIED",
                    severity=rule.severity,
                    observed_value=" | ".join(values),
                    recommendation="HSTS was sent over plaintext HTTP; browsers ignore HSTS unless served over HTTPS.",
                )
            )
            continue

        if len(values) > 1:
            joined = " | ".join(values)
            score += rule.weight // 2
            findings.append(
                HeaderFinding(
                    header=rule.name,
                    status="WARN",
                    severity=rule.severity,
                    observed_value=joined,
                    recommendation=f"Duplicate {rule.name} headers detected ({len(values)} values); consolidate to a single authoritative header.",
                )
            )
            continue

        raw_val = values[0]
        status, recommendation = rule.validator(raw_val)
        if status == "PASS":
            score += rule.weight
        elif status == "WARN":
            score += rule.weight // 2

        findings.append(
            HeaderFinding(
                header=rule.name,
                status=status,
                severity=rule.severity,
                observed_value=raw_val,
                recommendation=recommendation,
            )
        )

    return findings, score, max_score
