"""Fixture tests for CaddySeeker — exact demo counts."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import caddyseeker

HERE = os.path.dirname(__file__)
FIXTURES = os.path.join(HERE, "fixtures")
VULN = os.path.join(FIXTURES, "vulnerable.Caddyfile")
CLEAN = os.path.join(FIXTURES, "clean.Caddyfile")
VULN_JSON = os.path.join(FIXTURES, "vulnerable.json")
CLEAN_JSON = os.path.join(FIXTURES, "clean.json")


def severity_counts(findings):
    counts = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


class TestFixtures(unittest.TestCase):
    def test_vulnerable_caddyfile_counts(self):
        findings, _warnings = caddyseeker.scan_file(VULN)
        self.assertEqual(len(findings), 28)
        self.assertEqual(severity_counts(findings),
                         {"Critical": 3, "High": 10,
                          "Medium": 13, "Low": 2})

    def test_vulnerable_caddyfile_covers_all_rules(self):
        findings, _warnings = caddyseeker.scan_file(VULN)
        found = {f.rule_id for f in findings}
        self.assertEqual(found, {"CD-%03d" % i for i in range(1, 21)})

    def test_clean_caddyfile_is_clean(self):
        findings, _warnings = caddyseeker.scan_file(CLEAN)
        self.assertEqual(findings, [])

    def test_vulnerable_json_counts(self):
        findings, _warnings = caddyseeker.scan_file(VULN_JSON)
        self.assertEqual(len(findings), 17)
        self.assertEqual(severity_counts(findings),
                         {"Critical": 3, "High": 7,
                          "Medium": 6, "Low": 1})

    def test_clean_json_is_clean(self):
        findings, _warnings = caddyseeker.scan_file(CLEAN_JSON)
        self.assertEqual(findings, [])

    def test_directory_scan_totals(self):
        findings, _warnings = caddyseeker.scan_path(FIXTURES)
        self.assertEqual(len(findings), 45)  # 28 Caddyfile + 17 JSON

    def test_rule_count(self):
        self.assertEqual(len(caddyseeker.RULES), 20)
        self.assertEqual(len({r["id"] for r in caddyseeker.RULES}), 20)


if __name__ == "__main__":
    unittest.main()
