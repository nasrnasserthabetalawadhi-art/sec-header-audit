"""Unit tests for HTTP security header analysis rules (SEC-01, SEC-02, SEC-04, SEC-08)."""

from __future__ import annotations

import unittest

from sec_header_audit.headers import MIN_HSTS_MAX_AGE, analyze_headers


class TestHeaderAnalysis(unittest.TestCase):
    def test_all_strong_headers_pass(self) -> None:
        headers = {
            "Strict-Transport-Security": f'max-age="{MIN_HSTS_MAX_AGE}"; includeSubDomains',
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer, strict-origin-when-cross-origin",
            "Permissions-Policy": "geolocation=(), camera=()",
            "Cross-Origin-Opener-Policy": "same-origin",
        }
        findings, score, max_score = analyze_headers(headers, is_https=True)
        self.assertEqual(score, max_score)
        self.assertTrue(all(f.status == "PASS" for f in findings))

    def test_sec08_fail_warn_unverified_distinction(self) -> None:
        headers = {
            "Strict-Transport-Security": "max-age=31536000",  # UNVERIFIED on HTTP
            "Content-Security-Policy": "frame-ancestors *",  # FAIL
            "X-Content-Type-Options": "sniff",  # FAIL
            "X-Frame-Options": "ALLOWALL",  # FAIL
            "Referrer-Policy": "unsafe-url",  # WARN
            "Permissions-Policy": "not a policy",  # FAIL
            "Cross-Origin-Opener-Policy": "unsafe-none",  # WARN
        }
        findings, score, _ = analyze_headers(headers, is_https=False)
        by_name = {f.header: f for f in findings}
        self.assertEqual(by_name["Strict-Transport-Security"].status, "UNVERIFIED")
        self.assertEqual(by_name["Content-Security-Policy"].status, "FAIL")
        self.assertEqual(by_name["X-Content-Type-Options"].status, "FAIL")
        self.assertEqual(by_name["X-Frame-Options"].status, "FAIL")
        self.assertEqual(by_name["Permissions-Policy"].status, "FAIL")
        self.assertEqual(by_name["Referrer-Policy"].status, "WARN")
        self.assertEqual(by_name["Cross-Origin-Opener-Policy"].status, "WARN")
        # Only Referrer-Policy (5) + COOP (2) earn WARN half-points
        self.assertEqual(score, 7)

        # Invalid CSP prose after valid directive name must FAIL
        f2, _, _ = analyze_headers({"Content-Security-Policy": "default-src not a valid policy"})
        self.assertEqual({f.header: f for f in f2}["Content-Security-Policy"].status, "FAIL")

        # Phase 10C: contradictory CSP ('none' + 'self'), unknown Permissions-Policy feature, invalid origin
        f3, s3, _ = analyze_headers({"Content-Security-Policy": "default-src 'none' 'self'"})
        self.assertEqual({f.header: f for f in f3}["Content-Security-Policy"].status, "WARN")
        self.assertEqual(s3, 12)

        f4, s4, _ = analyze_headers({"Permissions-Policy": "made-up-feature=()"})
        self.assertEqual({f.header: f for f in f4}["Permissions-Policy"].status, "UNVERIFIED")
        self.assertEqual(s4, 0)

        f5, s5, _ = analyze_headers({"Permissions-Policy": 'camera=("https://")'})
        self.assertEqual({f.header: f for f in f5}["Permissions-Policy"].status, "FAIL")
        self.assertEqual(s5, 0)

    def test_sec02_hsts_threshold_consistency_and_duplicate_hsts_on_http(self) -> None:
        findings_low, _, _ = analyze_headers(
            {"Strict-Transport-Security": "max-age=15552000"},
            is_https=True,
        )
        hsts_low = {f.header: f for f in findings_low}["Strict-Transport-Security"]
        self.assertEqual(hsts_low.status, "WARN")
        self.assertIn("31536000", hsts_low.recommendation)

        findings_dup_http, score_http, _ = analyze_headers(
            {"Strict-Transport-Security": ["max-age=31536000", "max-age=63072000"]},
            is_https=False,
        )
        hsts_http = {f.header: f for f in findings_dup_http}["Strict-Transport-Security"]
        self.assertEqual(hsts_http.status, "UNVERIFIED")
        self.assertEqual(score_http, 0)

    def test_case_insensitive_and_duplicate_headers(self) -> None:
        headers = {
            "x-content-type-options": "NOSNIFF",
            "x-frame-options": ["DENY", "SAMEORIGIN"],
        }
        findings, score, _ = analyze_headers(headers, is_https=False)
        by_name = {f.header: f for f in findings}
        self.assertEqual(by_name["X-Content-Type-Options"].status, "PASS")
        self.assertEqual(by_name["X-Frame-Options"].status, "WARN")
        self.assertEqual(score, 15 + 7)


if __name__ == "__main__":
    unittest.main()
