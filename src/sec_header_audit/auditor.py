"""Core orchestrator for defensive HTTP header and TLS audits."""

from __future__ import annotations

import email.message
import http.client
import math
import os
import socket
import ssl
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse
from urllib.request import (
    FileHandler,
    FTPHandler,
    HTTPHandler,
    HTTPRedirectHandler,
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener,
)

from .headers import analyze_headers
from .models import AuditReport, TlsInfo
from .tls_inspector import inspect_tls, is_non_public_ip

SENSITIVE_QUERY_KEYS = {
    "token",
    "access_token",
    "auth",
    "api_key",
    "apikey",
    "key",
    "secret",
    "password",
    "passwd",
    "session",
    "sid",
    "code",
}


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that validates peer IP before/at connect time."""

    def connect(self) -> None:
        if not self.host:
            raise ValueError("Target host is required.")
        validated_ip = _resolve_and_validate_public_ip(self.host, self.port)
        src_addr = getattr(self, "source_address", None)
        self.sock = socket.create_connection((validated_ip, self.port), self.timeout, src_addr)
        if getattr(self, "_tunnel_host", None):
            self._tunnel()  # type: ignore[attr-defined]


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that connects to a pre-validated public IP while preserving SNI."""

    def connect(self) -> None:
        if not self.host:
            raise ValueError("Target host is required.")
        validated_ip = _resolve_and_validate_public_ip(self.host, self.port)
        src_addr = getattr(self, "source_address", None)
        raw_sock = socket.create_connection((validated_ip, self.port), self.timeout, src_addr)
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)  # type: ignore[attr-defined]


class _PinnedHTTPHandler(HTTPHandler):
    def http_open(self, req: Request) -> http.client.HTTPResponse:
        return self.do_open(_PinnedHTTPConnection, req)


class _PinnedHTTPSHandler(HTTPSHandler):
    def https_open(self, req: Request) -> http.client.HTTPResponse:
        return self.do_open(_PinnedHTTPSConnection, req, context=self._context)  # type: ignore[attr-defined]


class _SafeRedirectHandler(HTTPRedirectHandler):
    """Restrict redirects to HTTP/HTTPS and optionally block private/loopback targets."""

    def __init__(self, *, allow_redirects: bool = True, block_private_ips: bool = False) -> None:
        self.allow_redirects = allow_redirects
        self.block_private_ips = block_private_ips

    def redirect_request(self, req: Request, fp, code: int, msg: str, headers, newurl: str):  # type: ignore[override]
        if not self.allow_redirects:
            return None
        parsed = urlparse(newurl)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError(f"Blocked redirect to unsupported URL scheme: {redact_url(newurl)}")
        if parsed.username or parsed.password:
            raise ValueError("Blocked redirect containing embedded URL credentials.")
        if self.block_private_ips:
            _resolve_and_validate_public_ip(parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80))
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _resolve_and_validate_public_ip(hostname: str, port: int) -> str:
    """Resolve DNS and reject any non-public IPv4/IPv6/CGNAT address, returning the validated IP."""
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ConnectionError(f"DNS resolution failed for {hostname}: {exc}") from exc

    validated: list[str] = []
    for info in infos:
        ip_str = str(info[4][0])
        if is_non_public_ip(ip_str):
            raise ValueError(
                f"Target resolves to a non-public IP address ({ip_str}); blocked by network boundary guard."
            )
        validated.append(ip_str)
    if not validated:
        raise ConnectionError(f"No IP addresses resolved for {hostname}")
    return validated[0]


def redact_url(url: str) -> str:
    """Redact userinfo and sensitive query parameters before storing/printing URLs."""
    parsed = urlparse(url)
    netloc = parsed.hostname or ""
    if ":" in netloc:
        netloc = f"[{netloc}]"
    try:
        port = parsed.port
    except ValueError:
        port = None
    if port is not None:
        netloc = f"{netloc}:{port}"

    if parsed.query:
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        redacted_pairs = [
            (k, "REDACTED" if k.lower() in SENSITIVE_QUERY_KEYS else v)
            for k, v in pairs
        ]
        query = urlencode(redacted_pairs)
    else:
        query = ""

    return urlunparse((parsed.scheme, netloc, parsed.path, parsed.params, query, ""))


def normalize_target_url(url: str) -> str:
    """Validate and normalize a target HTTP/HTTPS URL, rejecting control chars and credentials."""
    if any(ord(ch) < 32 for ch in url):
        raise ValueError("Target URL contains invalid control characters.")
    cleaned = url.strip()
    if not cleaned:
        raise ValueError("Target URL must not be empty.")
    if any(ch.isspace() for ch in cleaned):
        raise ValueError("Target URL contains invalid whitespace.")
    if "://" not in cleaned:
        cleaned = f"https://{cleaned}"
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc or not parsed.hostname:
        raise ValueError(f"Invalid HTTP/HTTPS URL: {url}")
    if parsed.username or parsed.password:
        raise ValueError("Target URL must not contain embedded username/password credentials.")
    port = parsed.port
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"Invalid port number in URL: {port}")
    return cleaned


def _extract_multivalue_headers(http_headers: email.message.Message | None) -> dict[str, list[str]]:
    """Extract all header values grouped case-insensitively without duplicate calls."""
    if http_headers is None:
        return {}
    result: dict[str, list[str]] = {}
    seen_lower: set[str] = set()
    for key in http_headers:
        lk = key.lower()
        if lk in seen_lower:
            continue
        seen_lower.add(lk)
        result[lk] = list(http_headers.get_all(key) or [])
    return result


def audit_url(
    url: str,
    timeout: float = 10.0,
    check_tls: bool = True,
    *,
    allow_redirects: bool = True,
    insecure: bool = False,
    block_private_ips: bool = False,
) -> AuditReport:
    """Fetch HTTP response headers and optionally inspect TLS metadata."""
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("Timeout must be a positive finite number.")

    normalized_url = normalize_target_url(url)
    initial_parsed = urlparse(normalized_url)
    warnings: list[str] = []

    if block_private_ips and any(
        os.environ.get(v) for v in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")
    ):
        warnings.append("Proxy environment variables were bypassed because --block-private-ips is enabled.")

    ssl_context = ssl._create_unverified_context() if insecure else ssl.create_default_context()  # nosec B323
    handlers: list[object] = [
        _SafeRedirectHandler(allow_redirects=allow_redirects, block_private_ips=block_private_ips),
    ]
    if block_private_ips:
        handlers.extend([
            ProxyHandler({}),
            _PinnedHTTPHandler(),
            _PinnedHTTPSHandler(context=ssl_context),
        ])
    else:
        handlers.append(HTTPSHandler(context=ssl_context))

    opener = build_opener(*handlers)  # type: ignore[arg-type]
    filtered_handlers = [h for h in getattr(opener, "handlers", []) if not isinstance(h, (FTPHandler, FileHandler))]
    opener.handlers = filtered_handlers  # type: ignore[attr-defined]

    req = Request(
        normalized_url,
        method="GET",
        headers={"User-Agent": "sec-header-audit/0.1.0 (defensive-audit)"},
    )

    status_code = 0
    final_url = normalized_url
    response_headers: dict[str, list[str]] = {}

    if insecure:
        warnings.append("TLS certificate verification was disabled via --insecure; results do not validate trust.")

    try:
        with opener.open(req, timeout=timeout) as resp:
            status_code = int(getattr(resp, "status", resp.getcode()))
            final_url = resp.geturl()
            response_headers = _extract_multivalue_headers(resp.headers)
    except HTTPError as err:
        try:
            status_code = int(err.code)
            final_url = err.geturl() or normalized_url
            if status_code in {301, 302, 303, 307, 308} and allow_redirects:
                raise ConnectionError(
                    f"Redirect loop or maximum redirections exceeded for {redact_url(normalized_url)}: {err.reason}"
                ) from err
            response_headers = _extract_multivalue_headers(err.headers)
        finally:
            err.close()
    except URLError as err:
        if isinstance(err.reason, ssl.SSLError):
            raise ConnectionError(
                f"TLS verification failed for {redact_url(normalized_url)}: {err.reason}. "
                "Use --insecure only for authorized diagnostics on self-signed/expired certificates."
            ) from err
        raise ConnectionError(f"Failed to connect to {redact_url(normalized_url)}: {err.reason}") from err
    except (TimeoutError, http.client.HTTPException, UnicodeError, OSError) as err:
        raise ConnectionError(f"Network/protocol error while auditing {redact_url(normalized_url)}: {err}") from err

    final_parsed = urlparse(final_url)
    is_https = final_parsed.scheme == "https"
    if initial_parsed.scheme == "https" and final_parsed.scheme == "http":
        warnings.append("HTTPS target downgraded to plaintext HTTP via redirect.")

    findings, score, max_score = analyze_headers(response_headers, is_https=is_https)
    for f in findings:
        if f.status == "WARN" and "Duplicate" in f.recommendation:
            warnings.append(f"Duplicate header detected: {f.header}")

    tls_info: TlsInfo | None = None
    if check_tls and is_https and final_parsed.hostname:
        port = final_parsed.port or 443
        tls_info = inspect_tls(
            final_parsed.hostname,
            port=port,
            timeout=timeout,
            block_private_ips=block_private_ips,
        )
    elif final_parsed.scheme == "http":
        tls_info = TlsInfo(enabled=False, error="Target served over plaintext HTTP.")

    return AuditReport(
        target_url=redact_url(normalized_url),
        final_url=redact_url(final_url),
        status_code=status_code,
        timestamp_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        score=score,
        max_score=max_score,
        findings=findings,
        tls=tls_info,
        warnings=warnings,
    )
