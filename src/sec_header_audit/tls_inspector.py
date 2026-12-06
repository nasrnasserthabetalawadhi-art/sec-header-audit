"""Non-intrusive TLS configuration and certificate metadata inspector."""

from __future__ import annotations

import ipaddress
import socket
import ssl
from datetime import datetime, timezone

from .models import TlsInfo

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")


def is_non_public_ip(ip_str: str) -> bool:
    """Return True if an IPv4/IPv6 (or IPv4-mapped IPv6) or CGNAT address is non-public."""
    clean_ip = ip_str.split("%", 1)[0]
    ip_obj = ipaddress.ip_address(clean_ip)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NET:
        return True
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
    )


def _format_x509_name(name_tuples: tuple[tuple[tuple[str, str], ...], ...] | None) -> str | None:
    if not name_tuples:
        return None
    parts: list[str] = []
    for rdn in name_tuples:
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts) if parts else None


def inspect_tls(
    hostname: str,
    port: int = 443,
    timeout: float = 10.0,
    *,
    block_private_ips: bool = False,
) -> TlsInfo:
    """Perform a standard TLS handshake to read protocol, cipher, and certificate info."""
    context = ssl.create_default_context()
    try:
        connect_host = hostname
        if block_private_ips:
            infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
            validated_ips: list[str] = []
            for info in infos:
                ip_str = str(info[4][0])
                if is_non_public_ip(ip_str):
                    return TlsInfo(
                        enabled=False,
                        error=f"Blocked TLS connection to non-public IP address ({ip_str}).",
                    )
                validated_ips.append(ip_str)
            if validated_ips:
                connect_host = validated_ips[0]

        with socket.create_connection((connect_host, port), timeout=timeout) as raw_sock:
            peer_ip = str(raw_sock.getpeername()[0])
            if block_private_ips and is_non_public_ip(peer_ip):
                return TlsInfo(
                    enabled=False,
                    error=f"Blocked TLS connection to non-public IP address ({peer_ip}).",
                )
            with context.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock:
                protocol = tls_sock.version()
                cipher_info = tls_sock.cipher()
                cipher_name = cipher_info[0] if cipher_info else None
                cipher_bits = cipher_info[2] if cipher_info and len(cipher_info) >= 3 else None
                cert = tls_sock.getpeercert() or {}

                not_after_str = cert.get("notAfter")
                days_remaining: int | None = None
                if isinstance(not_after_str, str):
                    try:
                        expiry_ts = ssl.cert_time_to_seconds(not_after_str)
                        expiry = datetime.fromtimestamp(expiry_ts, tz=timezone.utc)
                        days_remaining = (expiry - datetime.now(timezone.utc)).days
                    except ValueError:
                        days_remaining = None

                return TlsInfo(
                    enabled=True,
                    protocol_version=protocol,
                    cipher_name=cipher_name,
                    cipher_bits=cipher_bits,
                    subject=_format_x509_name(cert.get("subject")),  # type: ignore[arg-type]
                    issuer=_format_x509_name(cert.get("issuer")),  # type: ignore[arg-type]
                    not_after=not_after_str if isinstance(not_after_str, str) else None,
                    days_remaining=days_remaining,
                )
    except (ssl.SSLError, OSError, TimeoutError) as exc:
        return TlsInfo(enabled=False, error=str(exc))
