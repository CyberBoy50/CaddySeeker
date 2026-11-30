"""CLI tests for CaddySeeker."""
import json
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

HERE = os.path.dirname(__file__)
ROOT = os.path.join(HERE, "..")
TOOL = os.path.join(ROOT, "caddyseeker.py")
FIXTURES = os.path.join(HERE, "fixtures")
VULN = os.path.join(FIXTURES, "vulnerable.Caddyfile")
CLEAN = os.path.join(FIXTURES, "clean.Caddyfile")


def run(*args):
    proc = subprocess.run([sys.executable, TOOL] + list(args),
                          capture_output=True, text=True)
    return proc.returncode, proc.stdout, proc.stderr


class TestCli(unittest.TestCase):
    def test_rules_lists_twenty(self):
        code, out, _err = run("rules")
        self.assertEqual(code, 0)
        self.assertIn("CaddySeeker rules (20)", out)
        for i in range(1, 21):
            self.assertIn("CD-%03d" % i, out)

    def test_scan_clean_exit_zero(self):
        code, out, _err = run("scan", CLEAN)
        self.assertEqual(code, 0)
        self.assertIn("No findings", out)

    def test_scan_vulnerable_exit_two(self):
        code, out, _err = run("scan", VULN)
        self.assertEqual(code, 2)
        self.assertIn("28 finding(s)", out)

    def test_scan_missing_file_exit_one(self):
        code, _out, err = run("scan", "/nonexistent/Caddyfile")
        self.assertEqual(code, 1)
        self.assertIn("error", err)

    def test_check_alias(self):
        code, out, _err = run("check", VULN)
        self.assertEqual(code, 2)
        self.assertIn("28 finding(s)", out)

    def test_json_format(self):
        code, out, _err = run("scan", VULN, "--format", "json")
        self.assertEqual(code, 2)
        data = json.loads(out)
        self.assertEqual(data["summary"]["total"], 28)
        self.assertEqual(len(data["findings"]), 28)
        self.assertEqual(data["findings"][0]["rule"], "CD-010")

    def test_markdown_format(self):
        code, out, _err = run("scan", VULN, "--format", "md")
        self.assertEqual(code, 2)
        self.assertIn("| Severity | Rule |", out)
        self.assertIn("CD-010", out)

    def test_severity_filter_high(self):
        code, out, _err = run("scan", VULN, "--severity", "High")
        self.assertEqual(code, 2)
        self.assertIn("13 finding(s)", out)  # 3 critical + 10 high
        self.assertNotIn("CD-001", out)
        self.assertNotIn("CD-005", out)

    def test_severity_filter_critical(self):
        code, out, _err = run("scan", VULN, "--severity", "Critical")
        self.assertEqual(code, 2)
        self.assertIn("3 finding(s)", out)

    def test_severity_filter_all_clean(self):
        code, out, _err = run("scan", CLEAN, "--severity", "Critical")
        self.assertEqual(code, 0)

    def test_fix_mode(self):
        code, out, _err = run("scan", VULN, "--fix")
        self.assertEqual(code, 2)
        self.assertIn("Fix:", out)
        self.assertNotIn("does not set", out)
        self.assertNotIn("finding(s)", out)

    def test_scan_directory(self):
        code, out, _err = run("scan", FIXTURES)
        self.assertEqual(code, 2)
        self.assertIn("45 finding(s)", out)

    def test_json_format_clean(self):
        code, out, _err = run("scan", CLEAN, "--format", "json")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["summary"]["total"], 0)


if __name__ == "__main__":
    unittest.main()
