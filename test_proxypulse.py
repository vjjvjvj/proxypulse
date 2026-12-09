"""Offline unit tests for ProxyPulse."""

from __future__ import annotations

import http.server
import json
import threading
import unittest

from proxypulse import check_proxy, classify_ip, diagnose_with_grok, percentile
from proxypulse import parse_clash_proxies, redact_proxy_url
from proxypulse import resolve_targets
from proxypulse import format_json, format_markdown, format_text


class _MockHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path.startswith("/ip"):
            body = json.dumps({"ip": "75.27.133.252"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/ok"):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")
        elif self.path.startswith("/forbidden"):
            self.send_response(403)
            self.end_headers()
            self.wfile.write(b"blocked")
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(length)
        if self.path == "/v1/chat/completions" and self.headers.get("Authorization") == "Bearer test-xai-key":
            body = json.dumps({"choices": [{"message": {"content": "- Stability looks healthy (0% loss)."}}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(401)
            self.end_headers()

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        pass


class ProxyPulseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def test_redact_proxy_url(self) -> None:
        self.assertEqual(redact_proxy_url("http://alice:s3cr3t@1.2.3.4:8080"), "http://***:***@1.2.3.4:8080")
        self.assertEqual(redact_proxy_url("https://proxy.example.com:7131"), "https://proxy.example.com:7131")
        self.assertEqual(redact_proxy_url(""), "DIRECT")

    def test_parse_clash_block_and_flow_style(self) -> None:
        sample = """
proxies:
  - name: "US-Res-ATT"
    type: http
    server: edge.example.com
    port: 7131
    tls: true
    username: u1
    password: p1
  - { name: "JP-Flow", type: http, server: jp.example.com, port: 8080, tls: false }
proxy-groups:
  - name: PROXY
"""
        proxies = parse_clash_proxies(sample)
        self.assertEqual(len(proxies), 2)
        self.assertEqual(proxies[0].name, "US-Res-ATT")
        self.assertEqual(proxies[0].to_url(), "https://u1:p1@edge.example.com:7131")
        self.assertEqual(proxies[0].redacted_url(), "https://***:***@edge.example.com:7131")
        self.assertEqual(proxies[1].name, "JP-Flow")
        self.assertEqual(proxies[1].to_url(), "http://jp.example.com:8080")

    def test_classify_ip_and_percentile(self) -> None:
        self.assertEqual(classify_ip(False, False, "AT&T Enterprises, LLC"), "residential/isp")
        self.assertEqual(classify_ip(True, False, "Amazon.com"), "datacenter")
        self.assertEqual(classify_ip(False, True, "SomeISP"), "proxy/vpn")
        self.assertEqual(percentile([10.0, 20.0, 30.0, 40.0, 100.0], 95), 100.0)

    def test_resolve_targets(self) -> None:
        resolved = resolve_targets("grok,https://example.com/health")
        self.assertIn("grok", resolved)
        self.assertIn("https://example.com/health", resolved)
        with self.assertRaises(ValueError):
            resolve_targets("nonexistent_preset")

    def test_end_to_end_mock_check_and_formatters(self) -> None:
        base = f"http://127.0.0.1:{self.port}"
        report = check_proxy(
            None,
            label="LOCAL-MOCK",
            runs=3,
            timeout=5.0,
            ip_echo_url=f"{base}/ip",
            targets={"healthy": f"{base}/ok", "blocked": f"{base}/forbidden"},
            lookup_ip_meta=False,
        )
        self.assertEqual(report.runs_succeeded, 3)
        self.assertEqual(report.loss_pct, 0.0)
        self.assertTrue(report.ip_sticky)
        self.assertEqual(report.unique_exit_ips, ["75.27.133.252"])
        by_name = {t.name: t for t in report.targets}
        self.assertTrue(by_name["healthy"].ok)
        self.assertFalse(by_name["blocked"].ok)
        self.assertEqual(by_name["blocked"].http_status, 403)

        self.assertIn("75.27.133.252", format_text([report]))
        self.assertIn("| LOCAL-MOCK |", format_markdown([report]))
        parsed = json.loads(format_json([report]))
        self.assertEqual(parsed["runs_succeeded"], 3)

    def test_grok_diagnose_mock(self) -> None:
        base = f"http://127.0.0.1:{self.port}"
        report = check_proxy(None, label="MOCK", runs=2, ip_echo_url=f"{base}/ip", lookup_ip_meta=False)
        diag = diagnose_with_grok([report], api_key="test-xai-key", endpoint=f"{base}/v1/chat/completions")
        self.assertIn("Stability looks healthy", diag)
        with self.assertRaises(ValueError):
            diagnose_with_grok([report], api_key="")


if __name__ == "__main__":
    unittest.main()
