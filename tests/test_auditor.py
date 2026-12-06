"""Integration tests for URL auditing, SSRF boundary, 404s, timeouts, and redaction."""

from __future__ import annotations

import http.client
import json
import socket
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from sec_header_audit.auditor import _extract_multivalue_headers, audit_url, normalize_target_url, redact_url
from sec_header_audit.reporters import format_json, format_markdown, format_terminal
from sec_header_audit.tls_inspector import is_non_public_ip


class _MockSecurityHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/redirect-ok":
            self.send_response(302)
            self.send_header("Location", "/final")
            self.end_headers()
            return
        if self.path == "/loop":
            self.send_response(302)
            self.send_header("Location", "/loop")
            self.end_headers()
            return
        if self.path == "/slow":
            time.sleep(0.5)
            self.send_response(200)
            self.end_headers()
            return
        if self.path == "/error-404":
            self.send_response(404)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            return
        if self.path.startswith("/secret-query"):
            self.send_response(200)
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            return
        if self.path == "/unicode-dup":
            self.send_response(200)
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("x-frame-options", "SAMEORIGIN")
            self.end_headers()
            self.wfile.write("مرحبا".encode("utf-8"))
            return

        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class TestAuditorAndReporters(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = HTTPServer(("127.0.0.1", 0), _MockSecurityHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def test_sec05_url_validation_timeouts_credentials_and_redaction(self) -> None:
        for bad in (
            "   ",
            "ftp://example.com",
            "https://",
            "https://example.com/\npath",
            "https://user:pass@example.com",
            "https://example.com:99999",
        ):
            with self.assertRaises(ValueError):
                normalize_target_url(bad)

        for bad_timeout in (0, -1, float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                audit_url(f"http://127.0.0.1:{self.port}", timeout=bad_timeout, check_tls=False)

        redacted = redact_url("https://user:secret@example.com/cb?token=abc123&page=1")
        self.assertNotIn("secret", redacted)
        self.assertNotIn("abc123", redacted)
        self.assertIn("token=REDACTED", redacted)
        self.assertIn("page=1", redacted)

        report = audit_url(
            f"http://127.0.0.1:{self.port}/secret-query?api_key=MY_SECRET_KEY",
            timeout=2.0,
            check_tls=False,
        )
        self.assertNotIn("MY_SECRET_KEY", report.target_url)
        self.assertIn("REDACTED", report.target_url)

    def test_404_response_still_audited(self) -> None:
        report = audit_url(f"http://127.0.0.1:{self.port}/error-404", timeout=2.0, check_tls=False)
        self.assertEqual(report.status_code, 404)
        self.assertEqual(report.score, 15)

    def test_sec04_no_artificial_duplicate_header_extraction(self) -> None:
        msg = http.client.HTTPMessage()
        msg.add_header("X-Frame-Options", "DENY")
        msg.add_header("x-frame-options", "SAMEORIGIN")
        extracted = _extract_multivalue_headers(msg)
        self.assertEqual(extracted["x-frame-options"], ["DENY", "SAMEORIGIN"])

        msg2 = http.client.HTTPMessage()
        msg2.add_header("X-Frame-Options", "DENY")
        extracted2 = _extract_multivalue_headers(msg2)
        self.assertEqual(extracted2["x-frame-options"], ["DENY"])

    def test_sec07_ipv4_ipv6_mapped_and_cgnat_non_public_detection(self) -> None:
        for ip in ("127.0.0.1", "10.0.0.1", "100.64.0.1", "100.127.255.254", "169.254.169.254", "::1", "fe80::1", "::ffff:127.0.0.1"):
            self.assertTrue(is_non_public_ip(ip), f"Expected non-public: {ip}")
        self.assertFalse(is_non_public_ip("93.184.216.34"))

        with self.assertRaises(ValueError):
            audit_url(f"http://127.0.0.1:{self.port}", block_private_ips=True)

    def test_connection_timeout_dns_and_redirects(self) -> None:
        with self.assertRaises(ConnectionError):
            audit_url(f"http://127.0.0.1:{self.port}/slow", timeout=0.1, check_tls=False)

        with self.assertRaises(ConnectionError):
            audit_url("http://nonexistent.invalid.local.test", timeout=1.0, check_tls=False)

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            unused_port = s.getsockname()[1]
        with self.assertRaises(ConnectionError):
            audit_url(f"http://127.0.0.1:{unused_port}", timeout=1.0, check_tls=False)

        report = audit_url(f"http://127.0.0.1:{self.port}/redirect-ok", timeout=2.0, check_tls=False)
        self.assertTrue(report.final_url.endswith("/final"))

        with self.assertRaises(ConnectionError):
            audit_url(f"http://127.0.0.1:{self.port}/loop", timeout=2.0, check_tls=False)

    def test_duplicate_headers_and_markdown_escaping(self) -> None:
        report = audit_url(f"http://127.0.0.1:{self.port}/unicode-dup", timeout=2.0, check_tls=False)
        self.assertTrue(any("Duplicate header detected: X-Frame-Options" in w for w in report.warnings))
        md = format_markdown(report)
        self.assertIn("`X-Frame-Options`", md)
        parsed = json.loads(format_json(report))
        self.assertIn("scope_note", parsed)
        self.assertIn("Scope Note:", format_terminal(report))


if __name__ == "__main__":
    unittest.main()
