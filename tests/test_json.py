"""JSON config tests for CaddySeeker."""
import copy
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import caddyseeker

BASE = {
    "admin": {"disabled": True},
    "apps": {
        "http": {
            "servers": {
                "srv0": {
                    "listen": [":443"],
                    "routes": [
                        {"handle": [
                            {"handler": "headers", "response": {"set": {
                                "Strict-Transport-Security": ["max-age=31536000"],
                                "X-Content-Type-Options": ["nosniff"],
                                "X-Frame-Options": ["DENY"],
                                "Content-Security-Policy": ["default-src 'self'"],
                                "Referrer-Policy": ["no-referrer"],
                            }}},
                            {"handler": "file_server"},
                        ]},
                    ],
                },
            },
        },
    },
}


def scan_json(data):
    with tempfile.NamedTemporaryFile("w", suffix=".json",
                                     delete=False) as fh:
        json.dump(data, fh)
        path = fh.name
    try:
        findings, _warnings = caddyseeker.scan_file(path)
    finally:
        os.unlink(path)
    return findings


def rule_ids(findings):
    return [f.rule_id for f in findings]


def server(data):
    return data["apps"]["http"]["servers"]["srv0"]


def handlers(data):
    return server(data)["routes"][0]["handle"]


class TestJsonBasics(unittest.TestCase):
    def test_clean_json_is_silent(self):
        self.assertEqual(scan_json(copy.deepcopy(BASE)), [])

    def test_invalid_json_raises(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json",
                                         delete=False) as fh:
            fh.write("{not json")
            path = fh.name
        try:
            with self.assertRaises(ValueError):
                caddyseeker.scan_file(path)
        finally:
            os.unlink(path)

    def test_json_detected_by_content(self):
        data = copy.deepcopy(BASE)
        with tempfile.NamedTemporaryFile("w", suffix=".txt",
                                         delete=False) as fh:
            json.dump(data, fh)
            path = fh.name
        try:
            findings, _warnings = caddyseeker.scan_file(path)
            self.assertEqual(findings, [])
        finally:
            os.unlink(path)


class TestJsonAdminAndGlobal(unittest.TestCase):
    def test_admin_public_fires(self):
        data = copy.deepcopy(BASE)
        data["admin"] = {"listen": ":2019"}
        self.assertIn("CD-010", rule_ids(scan_json(data)))

    def test_admin_localhost_is_silent(self):
        data = copy.deepcopy(BASE)
        data["admin"] = {"listen": "localhost:2019"}
        self.assertNotIn("CD-010", rule_ids(scan_json(data)))

    def test_debug_log_level_fires(self):
        data = copy.deepcopy(BASE)
        data["logging"] = {"logs": {"default": {"level": "DEBUG"}}}
        self.assertIn("CD-014", rule_ids(scan_json(data)))

    def test_auto_https_disabled_fires(self):
        data = copy.deepcopy(BASE)
        server(data)["automatic_https"] = {"disable": True}
        server(data)["listen"] = [":80"]
        # tls policies absent: plain-HTTP site too
        self.assertIn("CD-006", rule_ids(scan_json(data)))
        self.assertIn("CD-007", rule_ids(scan_json(data)))


class TestJsonHeadersAndTls(unittest.TestCase):
    def test_missing_headers_fire(self):
        data = copy.deepcopy(BASE)
        handlers(data)[0] = {"handler": "headers", "response": {"set": {}}}
        ids = rule_ids(scan_json(data))
        for rule in ("CD-001", "CD-002", "CD-003", "CD-004", "CD-005"):
            self.assertIn(rule, ids)

    def test_weak_protocol_fires(self):
        data = copy.deepcopy(BASE)
        server(data)["tls_connection_policies"] = [
            {"protocol_min": "tls1.0"}]
        self.assertIn("CD-008", rule_ids(scan_json(data)))

    def test_weak_cipher_fires(self):
        data = copy.deepcopy(BASE)
        server(data)["tls_connection_policies"] = [
            {"cipher_suites": ["TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"]}]
        self.assertIn("CD-009", rule_ids(scan_json(data)))

    def test_strong_tls_is_silent(self):
        data = copy.deepcopy(BASE)
        server(data)["tls_connection_policies"] = [
            {"protocol_min": "tls1.2",
             "cipher_suites": ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]}]
        ids = rule_ids(scan_json(data))
        self.assertNotIn("CD-008", ids)
        self.assertNotIn("CD-009", ids)


class TestJsonHandlers(unittest.TestCase):
    def _proxy_data(self, transport=None, dial="api.internal:8443"):
        data = copy.deepcopy(BASE)
        proxy = {"handler": "reverse_proxy",
                 "upstreams": [{"dial": dial}]}
        if transport is not None:
            proxy["transport"] = transport
        handlers(data).append(proxy)
        return data

    def test_https_upstream_without_host_header_fires(self):
        data = self._proxy_data(transport={"protocol": "http", "tls": {}})
        self.assertIn("CD-011", rule_ids(scan_json(data)))

    def test_https_upstream_with_host_header_is_silent(self):
        data = self._proxy_data(transport={
            "protocol": "http", "tls": {},
            "headers": {"Host": ["{http.reverse_proxy.upstream.hostport}"]}})
        ids = rule_ids(scan_json(data))
        self.assertNotIn("CD-011", ids)

    def test_plaintext_remote_upstream_fires(self):
        data = self._proxy_data(dial="backend.internal:8080")
        self.assertIn("CD-012", rule_ids(scan_json(data)))

    def test_localhost_upstream_is_silent(self):
        data = self._proxy_data(dial="localhost:4000")
        self.assertNotIn("CD-012", rule_ids(scan_json(data)))

    def test_insecure_skip_verify_fires(self):
        data = self._proxy_data(
            transport={"protocol": "http",
                       "tls": {"insecure_skip_verify": True}})
        self.assertIn("CD-019", rule_ids(scan_json(data)))

    def test_file_server_browse_fires(self):
        data = copy.deepcopy(BASE)
        handlers(data)[1] = {"handler": "file_server", "browse": True}
        self.assertIn("CD-013", rule_ids(scan_json(data)))

    def test_php_fastcgi_without_try_files_fires(self):
        data = copy.deepcopy(BASE)
        handlers(data).append({"handler": "php_fastcgi"})
        self.assertIn("CD-017", rule_ids(scan_json(data)))

    def test_php_fastcgi_with_try_files_is_silent(self):
        data = copy.deepcopy(BASE)
        handlers(data).append({"handler": "try_files"})
        handlers(data).append({"handler": "php_fastcgi"})
        self.assertNotIn("CD-017", rule_ids(scan_json(data)))

    def test_no_rate_limit_on_proxy_fires(self):
        data = self._proxy_data(dial="localhost:4000")
        self.assertIn("CD-016", rule_ids(scan_json(data)))

    def test_rate_limit_handler_is_silent(self):
        data = self._proxy_data(dial="localhost:4000")
        handlers(data).append({"handler": "rate_limit"})
        self.assertNotIn("CD-016", rule_ids(scan_json(data)))

    def test_metrics_handler_fires(self):
        data = copy.deepcopy(BASE)
        handlers(data).append({"handler": "metrics"})
        self.assertIn("CD-015", rule_ids(scan_json(data)))

    def test_metrics_behind_auth_is_silent(self):
        data = copy.deepcopy(BASE)
        handlers(data).append({"handler": "metrics"})
        handlers(data).append({"handler": "authentication",
                               "providers": {"http_basic": {}}})
        self.assertNotIn("CD-015", rule_ids(scan_json(data)))

    def test_bind_0000_with_admin_exposed_fires(self):
        data = copy.deepcopy(BASE)
        data["admin"] = {"listen": ":2019"}
        server(data)["listen"] = ["0.0.0.0:443"]
        self.assertIn("CD-018", rule_ids(scan_json(data)))


if __name__ == "__main__":
    unittest.main()
