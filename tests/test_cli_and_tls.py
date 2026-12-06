"""Tests for CLI exit codes, safe report output (SEC-09), and TLS inspector (SEC-06)."""

from __future__ import annotations

import ssl
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import MagicMock, patch

from sec_header_audit.cli import main
from sec_header_audit.tls_inspector import inspect_tls


class _OkHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        self.send_response(200)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


class TestCliAndTls(unittest.TestCase):
    def test_sec09_cli_exit_codes_and_safe_output(self) -> None:
        server = HTTPServer(("127.0.0.1", 0), _OkHandler)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                out_path = Path(tmp) / "nested" / "report.json"
                rc = main([f"http://127.0.0.1:{port}", "--no-tls", "--format", "json", "--output", str(out_path)])
                self.assertEqual(rc, 0)
                self.assertTrue(out_path.is_file())

                # Refusing to overwrite existing output without --force
                existing = Path(tmp) / "keep.json"
                existing.write_text("KEEP_ME", encoding="utf-8")
                rc_refuse = main([f"http://127.0.0.1:{port}", "--no-tls", "--output", str(existing)])
                self.assertEqual(rc_refuse, 1)
                self.assertEqual(existing.read_text(encoding="utf-8"), "KEEP_ME")

                # Allowing overwrite with --force
                rc_force = main([f"http://127.0.0.1:{port}", "--no-tls", "--output", str(existing), "--force"])
                self.assertEqual(rc_force, 0)
                self.assertIn("Audit Score", existing.read_text(encoding="utf-8"))

                rc_fail = main([f"http://127.0.0.1:{port}", "--no-tls", "--fail-under", "50"])
                self.assertEqual(rc_fail, 2)

            rc_err = main(["ftp://invalid-scheme"])
            self.assertEqual(rc_err, 1)
        finally:
            server.shutdown()
            server.server_close()

    def test_tls_inspector_trusted_expired_self_signed_mismatch_and_private_block(self) -> None:
        mock_tls_sock = MagicMock()
        mock_tls_sock.version.return_value = "TLSv1.3"
        mock_tls_sock.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
        mock_tls_sock.getpeercert.return_value = {
            "subject": ((("commonName", "example.com"),),),
            "issuer": ((("organizationName", "Example CA"),),),
            "notAfter": "Dec 31 23:59:59 2030 GMT",
        }
        mock_ctx = MagicMock()
        mock_ctx.wrap_socket.return_value.__enter__.return_value = mock_tls_sock

        mock_raw = MagicMock()
        mock_raw.__enter__.return_value.getpeername.return_value = ("93.184.216.34", 443)

        with patch("sec_header_audit.tls_inspector.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))]), patch(
            "sec_header_audit.tls_inspector.socket.create_connection", return_value=mock_raw
        ), patch("sec_header_audit.tls_inspector.ssl.create_default_context", return_value=mock_ctx):
            info = inspect_tls("example.com", 443, timeout=5.0, block_private_ips=True)
            self.assertTrue(info.enabled)
            self.assertEqual(info.protocol_version, "TLSv1.3")
            self.assertGreater(info.days_remaining or 0, 0)

        # Private IP blocked pre-connect in TLS inspector
        with patch("sec_header_audit.tls_inspector.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("100.64.0.1", 443))]):
            priv_info = inspect_tls("cgnat.internal", 443, timeout=5.0, block_private_ips=True)
            self.assertFalse(priv_info.enabled)
            self.assertIn("non-public IP", priv_info.error or "")

        for msg in ("certificate has expired", "self-signed certificate", "Hostname mismatch", "handshake failure"):
            with patch(
                "sec_header_audit.tls_inspector.socket.create_connection",
                side_effect=ssl.SSLCertVerificationError(msg),
            ):
                err_info = inspect_tls("bad.example", 443, timeout=5.0)
                self.assertFalse(err_info.enabled)
                self.assertIn(msg, err_info.error or "")


if __name__ == "__main__":
    unittest.main()
