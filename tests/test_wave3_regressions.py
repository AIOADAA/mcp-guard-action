"""Regression tests for Wave 3 Dual-Key Chonnam Adversarial Audit findings."""
from __future__ import annotations

import json
import unittest

from mcp_guard_action import monitor, reporters


class Wave3AuditRegressions(unittest.TestCase):
    def test_f2_backslash_url_does_not_get_loopback_exemption(self):
        hits = list(monitor._endpoint(r"http://evil.example\@127.0.0.1/api"))
        self.assertIn("PLAINTEXT_HTTP", hits)
        self.assertEqual(list(monitor._endpoint("http://127.0.0.1:8080/ok")), [])

    def test_f3_whatwg_numeric_and_hex_imds_detected(self):
        for url in ("http://2852039166/latest/meta-data/", "http://0xa9fea9fe/latest/meta-data/", "http://0251.0376.0251.0376/"):
            with self.subTest(url=url):
                self.assertIn("IMDS", list(monitor._endpoint(url)))
        self.assertNotIn("IMDS", list(monitor._endpoint("http://2130706433/ok")))

    def test_f4_uvx_requirements_file_rejected(self):
        self.assertFalse(monitor._pinned("uvx", ["--with-requirements=deps.txt", "tool==1.0.0"]))
        self.assertFalse(monitor._pinned("uvx", ["-r", "deps.txt", "tool==1.0.0"]))
        self.assertFalse(monitor._pinned("uvx", ["--editable", ".", "tool==1.0.0"]))
        self.assertTrue(monitor._pinned("uvx", ["tool==1.0.0"]))

    def test_f5_lock_validation_rejects_excess_depth(self):
        deep = "/".join(["a"] * 40) + "/SKILL.md"
        with self.assertRaises(monitor.GuardError):
            monitor._validate({"version": 1, "paths": ["a"], "files": {deep: {"sha256": "0" * 64}}})

    def test_reporters_escape_text_validate_line_allowlist_json_and_consume_iter(self):
        raw = [{"rule": "SR-09", "path": "a\nb\rc.md", "line": 2, "secret_leak": "DO_NOT_EMIT"}]
        text_out = reporters.render(raw, "text")
        self.assertEqual(len(text_out.splitlines()), 1)
        self.assertTrue(text_out.startswith("FINDING "))

        json_out = json.loads(reporters.render(raw, "json"))
        self.assertNotIn("DO_NOT_EMIT", json.dumps(json_out))
        self.assertEqual(set(json_out["findings"][0]), {"rule", "path", "line", "message"})

        # One-shot iterator MUST populate SARIF results
        sarif_doc = reporters.sarif(iter(raw))
        self.assertEqual(len(sarif_doc["runs"][0]["results"]), 1)

        # Invalid line values MUST raise ValueError
        for bad_line in (True, 0, -1, "2"):
            with self.subTest(bad_line=bad_line), self.assertRaises(ValueError):
                reporters.gha([{"rule": "SR-09", "path": "a.md", "line": bad_line}])
            with self.subTest(bad_line=bad_line), self.assertRaises(ValueError):
                reporters.sarif([{"rule": "SR-09", "path": "a.md", "line": bad_line}])

    def test_w5_percent_encoded_imds_detected(self):
        self.assertIn("IMDS", list(monitor._endpoint("https://%31%36%39.254.169.254/latest/meta-data/")))
        self.assertIn("IMDS", list(monitor._endpoint("https://%2531%2536%2539.254.169.254/")))
        self.assertEqual(list(monitor._endpoint("https://example.com/api")), [])

    def test_w5_sarif_windows_separator_normalized(self):
        import os
        from unittest.mock import patch
        with patch.object(os, "name", "nt"):
            doc = reporters.sarif([{"rule": "SR-09", "path": r"skills\demo.md", "line": 1}])
            uri = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            self.assertEqual(uri, "skills/demo.md")
