"""Rule tests for CaddySeeker — every rule fires and stays silent."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import caddyseeker

CLEAN_HEADERS = (
    'header {\n'
    '\tStrict-Transport-Security "max-age=31536000;"\n'
    '\tX-Content-Type-Options nosniff\n'
    '\tX-Frame-Options DENY\n'
    '\tContent-Security-Policy "default-src \'self\'"\n'
    '\tReferrer-Policy no-referrer\n'
    '}\n'
)


def scan_text(text):
    """Scan a Caddyfile string; returns the list of Findings."""
    with tempfile.NamedTemporaryFile("w", suffix=".Caddyfile",
                                     delete=False) as fh:
        fh.write(text)
        path = fh.name
    try:
        findings, _warnings = caddyseeker.scan_file(path)
    finally:
        os.unlink(path)
    return findings


def rule_ids(findings):
    return [f.rule_id for f in findings]


class TestHeaders(unittest.TestCase):
    def test_missing_all_headers(self):
        findings = scan_text("example.com {\n\tfile_server\n}\n")
        for rule in ("CD-001", "CD-002", "CD-003", "CD-004", "CD-005"):
            self.assertIn(rule, rule_ids(findings))

    def test_all_headers_set_is_silent(self):
        findings = scan_text("example.com {\n" + CLEAN_HEADERS +
                             "\tfile_server\n}\n")
        self.assertEqual(findings, [])

    def test_single_line_header_counts(self):
        findings = scan_text(
            "example.com {\n"
            "\theader X-Content-Type-Options nosniff\n"
            "\theader X-Frame-Options DENY\n"
            "\theader Content-Security-Policy \"default-src 'self'\"\n"
            "\theader Strict-Transport-Security max-age=31536000;\n"
            "\theader Referrer-Policy no-referrer\n"
            "\tfile_server\n}\n")
        self.assertEqual(findings, [])

    def test_deleted_header_counts_as_missing(self):
        findings = scan_text(
            "example.com {\n"
            "\theader {\n"
            "\t\tStrict-Transport-Security max-age=31536000;\n"
            "\t\tX-Content-Type-Options nosniff\n"
            "\t\t-X-Frame-Options\n"
            "\t\tContent-Security-Policy \"default-src 'self'\"\n"
            "\t\tReferrer-Policy no-referrer\n"
            "\t}\n"
            "\tfile_server\n}\n")
        self.assertEqual(rule_ids(findings), ["CD-002"])

    def test_header_inside_handle_counts(self):
        findings = scan_text(
            "example.com {\n"
            "\thandle {\n" + CLEAN_HEADERS + "\t}\n"
            "\tfile_server\n}\n")
        self.assertEqual(findings, [])

    def test_hsts_not_required_on_http_site(self):
        findings = scan_text(
            "http://example.com {\n"
            "\theader X-Content-Type-Options nosniff\n"
            "\theader X-Frame-Options DENY\n"
            "\theader Content-Security-Policy \"default-src 'self'\"\n"
            "\theader Referrer-Policy no-referrer\n"
            "\tfile_server\n}\n")
        self.assertNotIn("CD-004", rule_ids(findings))
        self.assertIn("CD-007", rule_ids(findings))

    def test_header_with_matcher_arg(self):
        findings = scan_text(
            "example.com {\n"
            "\theader @static Cache-Control max-age=3600\n"
            "\theader X-Content-Type-Options nosniff\n"
            "\theader X-Frame-Options DENY\n"
            "\theader Content-Security-Policy \"default-src 'self'\"\n"
            "\theader Strict-Transport-Security max-age=31536000;\n"
            "\theader Referrer-Policy no-referrer\n"
            "\tfile_server\n}\n")
        self.assertEqual(findings, [])


class TestGlobalOptions(unittest.TestCase):
    def test_auto_https_off_fires(self):
        findings = scan_text("{\n\tauto_https off\n}\n"
                             "example.com {\n\tfile_server\n}\n")
        self.assertIn("CD-006", rule_ids(findings))

    def test_auto_https_disable_redirects_is_not_off(self):
        findings = scan_text("{\n\tauto_https disable_redirects\n}\n"
                             "example.com {\n" + CLEAN_HEADERS +
                             "\tfile_server\n}\n")
        self.assertNotIn("CD-006", rule_ids(findings))

    def test_no_global_block_is_silent(self):
        findings = scan_text("example.com {\n" + CLEAN_HEADERS +
                             "\tfile_server\n}\n")
        self.assertNotIn("CD-006", rule_ids(findings))

    def test_http_site_fires(self):
        findings = scan_text("http://example.com {\n\tfile_server\n}\n")
        self.assertIn("CD-007", rule_ids(findings))

    def test_http_localhost_is_silent(self):
        findings = scan_text("http://localhost:8080 {\n\tfile_server\n}\n")
        self.assertNotIn("CD-007", rule_ids(findings))

    def test_debug_global_fires(self):
        findings = scan_text("{\n\tdebug\n}\n"
                             "example.com {\n" + CLEAN_HEADERS +
                             "\tfile_server\n}\n")
        self.assertIn("CD-014", rule_ids(findings))

    def test_admin_public_fires(self):
        findings = scan_text("{\n\tadmin :2019\n}\n"
                             "example.com {\n" + CLEAN_HEADERS +
                             "\tfile_server\n}\n")
        self.assertIn("CD-010", rule_ids(findings))

    def test_admin_0000_fires(self):
        findings = scan_text("{\n\tadmin 0.0.0.0:2019\n}\n"
                             "example.com {\n" + CLEAN_HEADERS +
                             "\tfile_server\n}\n")
        self.assertIn("CD-010", rule_ids(findings))

    def test_admin_localhost_is_silent(self):
        findings = scan_text("{\n\tadmin localhost:2019\n}\n"
                             "example.com {\n" + CLEAN_HEADERS +
                             "\tfile_server\n}\n")
        self.assertNotIn("CD-010", rule_ids(findings))

    def test_admin_off_is_silent(self):
        findings = scan_text("{\n\tadmin off\n}\n"
                             "example.com {\n" + CLEAN_HEADERS +
                             "\tfile_server\n}\n")
        self.assertNotIn("CD-010", rule_ids(findings))

    def test_metrics_plus_public_admin_fires(self):
        findings = scan_text("{\n\tadmin :2019\n\tmetrics\n}\n"
                             "example.com {\n" + CLEAN_HEADERS +
                             "\tfile_server\n}\n")
        self.assertIn("CD-015", rule_ids(findings))

    def test_metrics_plus_admin_off_is_silent(self):
        findings = scan_text("{\n\tadmin off\n\tmetrics\n}\n"
                             "example.com {\n" + CLEAN_HEADERS +
                             "\tfile_server\n}\n")
        self.assertNotIn("CD-015", rule_ids(findings))


class TestTls(unittest.TestCase):
    def test_weak_protocol_fires(self):
        findings = scan_text(
            "example.com {\n" + CLEAN_HEADERS +
            "\ttls {\n\t\tprotocols tls1.1 tls1.2\n\t}\n\tfile_server\n}\n")
        self.assertIn("CD-008", rule_ids(findings))

    def test_strong_protocols_silent(self):
        findings = scan_text(
            "example.com {\n" + CLEAN_HEADERS +
            "\ttls {\n\t\tprotocols tls1.2 tls1.3\n\t}\n\tfile_server\n}\n")
        self.assertNotIn("CD-008", rule_ids(findings))

    def test_no_tls_block_is_silent(self):
        findings = scan_text("example.com {\n" + CLEAN_HEADERS +
                             "\tfile_server\n}\n")
        self.assertNotIn("CD-008", rule_ids(findings))
        self.assertNotIn("CD-009", rule_ids(findings))

    def test_weak_cipher_fires(self):
        findings = scan_text(
            "example.com {\n" + CLEAN_HEADERS +
            "\ttls {\n\t\tciphers TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA\n\t}\n"
            "\tfile_server\n}\n")
        self.assertIn("CD-009", rule_ids(findings))

    def test_strong_cipher_silent(self):
        findings = scan_text(
            "example.com {\n" + CLEAN_HEADERS +
            "\ttls {\n\t\tciphers TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\n\t}\n"
            "\tfile_server\n}\n")
        self.assertNotIn("CD-009", rule_ids(findings))

    def test_insecure_secrets_log_fires(self):
        findings = scan_text(
            "example.com {\n" + CLEAN_HEADERS +
            "\ttls {\n\t\tinsecure_secrets_log /tmp/keys.log\n\t}\n"
            "\tfile_server\n}\n")
        self.assertIn("CD-020", rule_ids(findings))


class TestProxyAndServing(unittest.TestCase):
    def test_https_upstream_without_header_up_fires(self):
        findings = scan_text(
            "example.com {\n" + CLEAN_HEADERS +
            "\treverse_proxy https://api.internal:8443\n}\n")
        self.assertIn("CD-011", rule_ids(findings))

    def test_https_upstream_with_header_up_is_silent(self):
        findings = scan_text(
            "example.com {\n" + CLEAN_HEADERS +
            "\treverse_proxy https://api.internal:8443 {\n"
            "\t\theader_up Host {upstream_hostport}\n"
            "\t}\n"
            "\trate_limit {\n\t\tzone api {\n\t\t\tkey {remote_host}\n"
            "\t\t\tevents 100\n\t\t\twindow 1m\n\t\t}\n\t}\n}\n")
        self.assertNotIn("CD-011", rule_ids(findings))

    def test_http_upstream_fires(self):
        findings = scan_text(
            "example.com {\n" + CLEAN_HEADERS +
            "\treverse_proxy http://backend:8080\n}\n")
        self.assertIn("CD-012", rule_ids(findings))

    def test_https_upstream_is_not_plaintext(self):
        findings = scan_text(
            "example.com {\n" + CLEAN_HEADERS +
            "\treverse_proxy https://api.internal:8443 {\n"
            "\t\theader_up Host {upstream_hostport}\n\t}\n"
            "\trate_limit {\n\t\tzone api {\n\t\t\tkey {remote_host}\n"
            "\t\t\tevents 100\n\t\t\twindow 1m\n\t\t}\n\t}\n}\n")
        self.assertNotIn("CD-012", rule_ids(findings))

    def test_localhost_upstream_is_not_plaintext(self):
        findings = scan_text(
            "example.com {\n" + CLEAN_HEADERS +
            "\treverse_proxy localhost:4000\n"
            "\trate_limit {\n\t\tzone api {\n\t\t\tkey {remote_host}\n"
            "\t\t\tevents 100\n\t\t\twindow 1m\n\t\t}\n\t}\n}\n")
        self.assertNotIn("CD-012", rule_ids(findings))

    def test_bare_remote_upstream_fires(self):
        findings = scan_text(
            "example.com {\n" + CLEAN_HEADERS +
            "\treverse_proxy backend.internal:8080\n}\n")
        self.assertIn("CD-012", rule_ids(findings))

    def test_insecure_skip_verify_fires(self):
        findings = scan_text(
            "example.com {\n" + CLEAN_HEADERS +
            "\treverse_proxy https://api.internal:8443 {\n"
            "\t\theader_up Host {upstream_hostport}\n"
            "\t\ttransport http {\n"
            "\t\t\ttls_insecure_skip_verify\n"
            "\t\t}\n\t}\n"
            "\trate_limit {\n\t\tzone api {\n\t\t\tkey {remote_host}\n"
            "\t\t\tevents 100\n\t\t\twindow 1m\n\t\t}\n\t}\n}\n")
        self.assertIn("CD-019", rule_ids(findings))

    def test_file_server_browse_fires(self):
        findings = scan_text(
            "example.com {\n" + CLEAN_HEADERS +
            "\tfile_server browse\n}\n")
        self.assertIn("CD-013", rule_ids(findings))

    def test_file_server_browse_block_fires(self):
        findings = scan_text(
            "example.com {\n" + CLEAN_HEADERS +
            "\tfile_server {\n\t\tbrowse\n\t}\n}\n")
        self.assertIn("CD-013", rule_ids(findings))

    def test_file_server_plain_is_silent(self):
        findings = scan_text(
            "example.com {\n" + CLEAN_HEADERS + "\tfile_server\n}\n")
        self.assertNotIn("CD-013", rule_ids(findings))

    def test_php_fastcgi_without_try_files_fires(self):
        findings = scan_text(
            "example.com {\n" + CLEAN_HEADERS +
            "\tphp_fastcgi unix//run/php/php-fpm.sock\n}\n")
        self.assertIn("CD-017", rule_ids(findings))

    def test_php_fastcgi_with_try_files_is_silent(self):
        findings = scan_text(
            "example.com {\n" + CLEAN_HEADERS +
            "\ttry_files {path} {path}/index.php index.php\n"
            "\tphp_fastcgi unix//run/php/php-fpm.sock\n}\n")
        self.assertNotIn("CD-017", rule_ids(findings))

    def test_no_rate_limit_on_proxy_fires(self):
        findings = scan_text(
            "example.com {\n" + CLEAN_HEADERS +
            "\treverse_proxy localhost:4000\n}\n")
        self.assertIn("CD-016", rule_ids(findings))

    def test_rate_limit_present_is_silent(self):
        findings = scan_text(
            "example.com {\n" + CLEAN_HEADERS +
            "\treverse_proxy localhost:4000\n"
            "\trate_limit {\n\t\tzone api {\n\t\t\tkey {remote_host}\n"
            "\t\t\tevents 100\n\t\t\twindow 1m\n\t\t}\n\t}\n}\n")
        self.assertNotIn("CD-016", rule_ids(findings))

    def test_static_site_without_rate_limit_is_silent(self):
        findings = scan_text(
            "example.com {\n" + CLEAN_HEADERS + "\tfile_server\n}\n")
        self.assertNotIn("CD-016", rule_ids(findings))

    def test_debug_route_fires(self):
        findings = scan_text(
            "example.com {\n" + CLEAN_HEADERS +
            "\thandle /debug/* {\n\t\treverse_proxy localhost:6060\n\t}\n"
            "\tfile_server\n}\n")
        self.assertIn("CD-014", rule_ids(findings))

    def test_pprof_route_fires(self):
        findings = scan_text(
            "example.com {\n" + CLEAN_HEADERS +
            "\thandle /debug/pprof/* {\n\t\treverse_proxy localhost:6060\n\t}\n"
            "\tfile_server\n}\n")
        self.assertIn("CD-014", rule_ids(findings))

    def test_metrics_route_without_auth_fires(self):
        findings = scan_text(
            "example.com {\n" + CLEAN_HEADERS +
            "\thandle /metrics* {\n\t\treverse_proxy localhost:2019\n\t}\n"
            "\tfile_server\n}\n")
        self.assertIn("CD-015", rule_ids(findings))

    def test_metrics_route_with_basicauth_is_silent(self):
        findings = scan_text(
            "example.com {\n" + CLEAN_HEADERS +
            "\thandle /metrics* {\n"
            "\t\tbasicauth {\n\t\t\tadmin $2a$14$xxx\n\t\t}\n"
            "\t\treverse_proxy localhost:2019\n\t}\n"
            "\tfile_server\n}\n")
        self.assertNotIn("CD-015", rule_ids(findings))

    def test_bind_0000_with_admin_exposed_fires(self):
        findings = scan_text(
            "{\n\tadmin :2019\n}\n"
            "example.com {\n" + CLEAN_HEADERS +
            "\tbind 0.0.0.0\n\tfile_server\n}\n")
        self.assertIn("CD-018", rule_ids(findings))

    def test_bind_0000_with_admin_off_is_silent(self):
        findings = scan_text(
            "{\n\tadmin off\n}\n"
            "example.com {\n" + CLEAN_HEADERS +
            "\tbind 0.0.0.0\n\tfile_server\n}\n")
        self.assertNotIn("CD-018", rule_ids(findings))

    def test_bind_loopback_with_admin_exposed_is_silent(self):
        findings = scan_text(
            "{\n\tadmin :2019\n}\n"
            "example.com {\n" + CLEAN_HEADERS +
            "\tbind 127.0.0.1\n\tfile_server\n}\n")
        self.assertNotIn("CD-018", rule_ids(findings))

    def test_encode_is_not_a_finding(self):
        findings = scan_text(
            "example.com {\n" + CLEAN_HEADERS +
            "\tencode gzip zstd\n\tfile_server\n}\n")
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
