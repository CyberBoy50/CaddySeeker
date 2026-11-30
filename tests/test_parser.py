"""Parser tests for CaddySeeker."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import caddyseeker


def parse(text, source="test.Caddyfile"):
    return caddyseeker.parse_caddyfile(text, source)


class TestParserBasics(unittest.TestCase):
    def test_empty_file(self):
        root = parse("")
        self.assertEqual(root.children, [])

    def test_comments_only(self):
        root = parse("# just a comment\n# another\n")
        self.assertEqual(root.children, [])

    def test_comment_after_directive(self):
        root = parse("example.com {\n\troot /srv # the web root\n}\n")
        site = root.children[0]
        self.assertEqual(site.children[0].name, "root")
        self.assertEqual(site.children[0].args, ["/srv"])

    def test_hash_inside_quotes_is_not_a_comment(self):
        root = parse('example.com {\n\theader X-Test "a#b"\n}\n')
        self.assertEqual(root.children[0].children[0].args, ["X-Test", "a#b"])

    def test_global_block(self):
        root = parse("{\n\tdebug\n\tadmin off\n}\n")
        self.assertEqual(len(root.children), 1)
        self.assertEqual(root.children[0].kind, "global")
        self.assertEqual([c.name for c in root.children[0].children],
                         ["debug", "admin"])

    def test_site_block_multiple_addresses(self):
        root = parse("example.com www.example.com {\n\troot /srv\n}\n")
        site = root.children[0]
        self.assertEqual(site.kind, "site")
        self.assertEqual(site.args, ["example.com", "www.example.com"])

    def test_nested_blocks(self):
        root = parse(
            "example.com {\n"
            "\treverse_proxy localhost:4000 {\n"
            "\t\ttransport http {\n"
            "\t\t\ttls_insecure_skip_verify\n"
            "\t\t}\n"
            "\t}\n"
            "}\n")
        site = root.children[0]
        proxy = site.children[0]
        self.assertEqual(proxy.name, "reverse_proxy")
        self.assertEqual(proxy.children[0].name, "transport")
        self.assertEqual(proxy.children[0].children[0].name,
                         "tls_insecure_skip_verify")

    def test_matcher_definition(self):
        root = parse("example.com {\n\t@blocked path /admin/*\n\t@blocked {\n\t\tpath /x\n\t}\n}\n")
        site = root.children[0]
        self.assertEqual(site.children[0].name, "@blocked")
        self.assertEqual(site.children[1].name, "@blocked")

    def test_header_block(self):
        root = parse(
            "example.com {\n"
            "\theader {\n"
            "\t\tStrict-Transport-Security max-age=31536000;\n"
            "\t\t-X-Frame-Options\n"
            "\t\t+X-Powered-By test\n"
            "\t}\n"
            "}\n")
        header = root.children[0].children[0]
        self.assertEqual(header.name, "header")
        self.assertEqual([c.name for c in header.children],
                         ["Strict-Transport-Security", "-X-Frame-Options",
                          "+X-Powered-By"])

    def test_quoted_value_with_spaces(self):
        root = parse('example.com {\n\theader Content-Security-Policy "default-src \'self\'"\n}\n')
        header = root.children[0].children[0]
        self.assertEqual(header.args,
                         ["Content-Security-Policy", "default-src 'self'"])

    def test_unbalanced_brace_raises(self):
        with self.assertRaises(ValueError):
            parse("example.com {\n\troot /srv\n")

    def test_unexpected_closing_brace_raises(self):
        with self.assertRaises(ValueError):
            parse("}\n")

    def test_snippet_definition(self):
        root = parse("(common) {\n\theader X-Test yes\n}\n")
        self.assertEqual(root.children[0].kind, "snippet")
        self.assertEqual(root.children[0].name, "common")


class TestImports(unittest.TestCase):
    def _write(self, directory, name, text):
        path = os.path.join(directory, name)
        with open(path, "w") as fh:
            fh.write(text)
        return path

    def test_snippet_import(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(
                tmp, "Caddyfile",
                "(common) {\n\theader X-Test yes\n}\n"
                "example.com {\n\timport common\n}\n")
            root = parse(open(path).read(), path)
            warnings = []
            caddyseeker.resolve_imports(root, tmp, warnings)
            site = root.children[1]
            self.assertEqual([c.name for c in site.children], ["header"])
            self.assertEqual(warnings, [])

    def test_file_import(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._write(tmp, "shared.caddy", "header X-Shared yes\n")
            path = self._write(
                tmp, "Caddyfile",
                "example.com {\n\timport shared.caddy\n}\n")
            root = parse(open(path).read(), path)
            warnings = []
            caddyseeker.resolve_imports(root, tmp, warnings)
            site = root.children[0]
            self.assertEqual([c.name for c in site.children], ["header"])
            self.assertEqual(warnings, [])

    def test_missing_import_is_warning(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(
                tmp, "Caddyfile", "example.com {\n\timport nope.caddy\n}\n")
            root = parse(open(path).read(), path)
            warnings = []
            caddyseeker.resolve_imports(root, tmp, warnings)
            self.assertEqual(len(warnings), 1)
            self.assertIn("not found", warnings[0])

    def test_import_loop_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(
                tmp, "Caddyfile",
                "(loop) {\n\timport loop\n}\n"
                "example.com {\n\timport loop\n}\n")
            root = parse(open(path).read(), path)
            warnings = []
            caddyseeker.resolve_imports(root, tmp, warnings)
            self.assertTrue(any("loop" in w for w in warnings))

    def test_snippet_import_affects_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._write(
                tmp, "Caddyfile",
                "(headers) {\n"
                "\theader {\n"
                "\t\tStrict-Transport-Security max-age=31536000;\n"
                "\t\tX-Content-Type-Options nosniff\n"
                "\t\tX-Frame-Options DENY\n"
                "\t\tContent-Security-Policy \"default-src 'self'\"\n"
                "\t\tReferrer-Policy no-referrer\n"
                "\t}\n"
                "}\n"
                "example.com {\n\timport headers\n\tfile_server\n}\n")
            findings, _warnings = caddyseeker.scan_file(path)
            self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
