#!/usr/bin/env python3
"""CaddySeeker — a security-config auditor for Caddy web server configurations.

Reads a Caddyfile (following ``import`` directives) or a native JSON config
(``apps.http.servers``, ``tls`` and ``admin`` sections) and flags common
misconfigurations, each with a plain-English explanation and the exact
directive to fix it.

100% original code by CyberBoy50. No Caddy code is included.
Inspired by Caddy (Apache-2.0).

Usage:
    python3 caddyseeker.py scan <file-or-dir> [--format text|json|md]
                                               [--severity LEVEL] [--fix]
    python3 caddyseeker.py rules

Exit codes:
    0  clean — no findings at/above the severity threshold
    2  findings at/above the severity threshold
    1  usage, file or parse error

AUTHORISED USE ONLY — Only audit configurations you own or have written
permission to audit.
"""

import argparse
import glob
import json
import os
import re
import sys

__version__ = "1.0.0"

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}

# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------
# Each rule: id, severity, title, description, fix (exact corrected snippet).
# ``--fix`` prints the fix text only — CaddySeeker NEVER rewrites a config.

RULES = [
    {
        "id": "CD-001",
        "severity": "Medium",
        "title": "Missing X-Content-Type-Options header",
        "description": "Responses do not set X-Content-Type-Options, so browsers may "
                       "sniff the media type of a response and execute it as something "
                       "else (for example, a text file as JavaScript).",
        "fix": 'header X-Content-Type-Options nosniff',
    },
    {
        "id": "CD-002",
        "severity": "Medium",
        "title": "Missing X-Frame-Options header",
        "description": "Responses do not set X-Frame-Options, so the site can be framed "
                       "by another page (clickjacking).",
        "fix": 'header X-Frame-Options DENY',
    },
    {
        "id": "CD-003",
        "severity": "High",
        "title": "Missing Content-Security-Policy header",
        "description": "This site sends no Content-Security-Policy header, so the browser "
                       "has no allow-list for scripts, styles and other resources — "
                       "cross-site scripting has a much easier time.",
        "fix": 'header Content-Security-Policy "default-src \'self\';"',
    },
    {
        "id": "CD-004",
        "severity": "High",
        "title": "Missing Strict-Transport-Security on an HTTPS site",
        "description": "This site is served over HTTPS but sends no Strict-Transport-Security "
                       "header, so browsers are not told to always use HTTPS here — "
                       "a first visit can still be downgraded to plain HTTP.",
        "fix": 'header Strict-Transport-Security "max-age=31536000; includeSubDomains"',
    },
    {
        "id": "CD-005",
        "severity": "Low",
        "title": "Missing Referrer-Policy header",
        "description": "Responses do not set Referrer-Policy, so browsers send the full "
                       "referrer URL (including paths and query strings) to other sites.",
        "fix": 'header Referrer-Policy strict-origin-when-cross-origin',
    },
    {
        "id": "CD-006",
        "severity": "High",
        "title": "Automatic HTTPS disabled (auto_https off)",
        "description": "The global option 'auto_https off' disables Caddy's automatic "
                       "HTTPS entirely, so sites are served over plain HTTP unless "
                       "TLS is configured by hand.",
        "fix": "Remove 'auto_https off' from the global options block",
    },
    {
        "id": "CD-007",
        "severity": "High",
        "title": "Site served over plain HTTP (http:// address)",
        "description": "This site address starts with http://, so Caddy serves it without "
                       "TLS — all traffic to and from it is in clear text.",
        "fix": "Use the bare domain (example.com) so Caddy enables automatic HTTPS",
    },
    {
        "id": "CD-008",
        "severity": "High",
        "title": "Weak TLS protocol version allowed",
        "description": "The tls block allows TLS 1.0 or TLS 1.1 (minimum below tls1.2). "
                       "Those versions are broken and must not be offered.",
        "fix": "tls {\n\tprotocols tls1.2 tls1.3\n}",
    },
    {
        "id": "CD-009",
        "severity": "High",
        "title": "Weak TLS cipher suite allowed",
        "description": "The tls block enables a weak cipher suite (3DES, RC4, DES, NULL, "
                       "EXPORT or MD5). Those ciphers are broken or have no encryption "
                       "at all.",
        "fix": "Remove the weak cipher from the 'ciphers' list (or drop the ciphers "
               "line and use Caddy's secure defaults)",
    },
    {
        "id": "CD-010",
        "severity": "Critical",
        "title": "Admin API exposed on a non-loopback address",
        "description": "The admin API listens on a public/wildcard address, so anyone "
                       "who can reach it can read and REPLACE the running configuration "
                       "— full control of the server.",
        "fix": "admin off\n(or: admin localhost:2019)",
    },
    {
        "id": "CD-011",
        "severity": "Medium",
        "title": "reverse_proxy to an HTTPS upstream without header_up Host",
        "description": "The upstream uses https:// but no 'header_up Host' is set, so the "
                       "Host header sent upstream may not match the TLS SNI name — "
                       "routing and certificate selection on the upstream can break or "
                       "leak the wrong host.",
        "fix": "reverse_proxy https://upstream:443 {\n\theader_up Host {upstream_hostport}\n}",
    },
    {
        "id": "CD-012",
        "severity": "High",
        "title": "reverse_proxy to a plain-HTTP upstream",
        "description": "Requests are proxied to the upstream over unencrypted HTTP, so "
                       "traffic between Caddy and the backend (including credentials and "
                       "cookies) travels in clear text.",
        "fix": "reverse_proxy https://upstream:443",
    },
    {
        "id": "CD-013",
        "severity": "Medium",
        "title": "file_server directory browsing enabled",
        "description": "file_server has 'browse' on, so anyone can list the contents of "
                       "every directory that has no index file — internal files and "
                       "layout are exposed.",
        "fix": "file_server\n(remove 'browse')",
    },
    {
        "id": "CD-014",
        "severity": "Medium",
        "title": "Debug mode enabled or debug/pprof endpoint exposed",
        "description": "The 'debug' global option is on, or a /debug or /pprof route is "
                       "served — debug output and Go runtime profiling data (goroutines, "
                       "heap, internals) leak to whoever can reach it.",
        "fix": "Remove 'debug' from the global options block and do not serve "
               "/debug or /pprof routes",
    },
    {
        "id": "CD-015",
        "severity": "Medium",
        "title": "Metrics endpoint exposed without authentication",
        "description": "Prometheus metrics are reachable without authentication, leaking "
                       "request counts, latencies, hostnames and other operational "
                       "detail to anyone who asks.",
        "fix": "Put the metrics route behind basicauth, or keep the admin API on "
               "localhost only",
    },
    {
        "id": "CD-016",
        "severity": "Medium",
        "title": "No rate limiting on a proxied site",
        "description": "This site proxies to a backend but has no rate_limit directive, "
                       "so a single client can flood the backend with unlimited "
                       "requests.",
        "fix": "rate_limit {\n\tzone api {\n\t\tkey {remote_host}\n\t\tevents 100\n\t\twindow 1m\n\t}\n}",
    },
    {
        "id": "CD-017",
        "severity": "High",
        "title": "php_fastcgi without try_files",
        "description": "php_fastcgi is used but the site has no try_files directive, so "
                       "requests for files that do not exist are still handed to PHP — "
                       "an uploaded file in a writable directory can be executed as "
                       "code.",
        "fix": "try_files {path} {path}/index.php index.php",
    },
    {
        "id": "CD-018",
        "severity": "Critical",
        "title": "Server bound to 0.0.0.0 while admin API or debug is exposed",
        "description": "The server binds all interfaces (0.0.0.0) while the admin API or "
                       "debug mode is exposed, so the privileged endpoint is reachable "
                       "from the whole network, not just this machine.",
        "fix": "bind 127.0.0.1\n(and: admin off)",
    },
    {
        "id": "CD-019",
        "severity": "Critical",
        "title": "reverse_proxy transport skips TLS verification",
        "description": "The reverse_proxy transport sets tls_insecure_skip_verify, so "
                       "Caddy accepts ANY certificate from the upstream — a man in the "
                       "middle can impersonate the backend with a self-signed cert.",
        "fix": "Remove 'tls_insecure_skip_verify' from the transport block",
    },
    {
        "id": "CD-020",
        "severity": "High",
        "title": "TLS session secrets are logged (insecure_secrets_log)",
        "description": "The tls block sets insecure_secrets_log, writing TLS session keys "
                       "to a file — anyone with that file can decrypt recorded TLS "
                       "traffic.",
        "fix": "Remove 'insecure_secrets_log' from the tls block",
    },
]

RULES_BY_ID = {r["id"]: r for r in RULES}

# Headers CaddySeeker checks (lowercased).
CHECKED_HEADERS = {
    "x-content-type-options": "CD-001",
    "x-frame-options": "CD-002",
    "content-security-policy": "CD-003",
    "strict-transport-security": "CD-004",
    "referrer-policy": "CD-005",
}

WEAK_TLS_VERSIONS = {"tls1.0", "tls1", "tls1.1", "ssl3.0", "sslv3"}

WEAK_CIPHER_MARKERS = ("3des", "rc4", "des", "null", "export", "md5", "anon",
                       "aes_128_cbc_sha", "aes_256_cbc_sha")

LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]"}

# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


class Finding(object):
    """One audit finding."""

    def __init__(self, rule_id, message, source, line):
        rule = RULES_BY_ID[rule_id]
        self.rule_id = rule_id
        self.severity = rule["severity"]
        self.title = rule["title"]
        self.message = message
        self.fix = rule["fix"]
        self.source = source
        self.line = line

    def to_dict(self):
        return {
            "rule": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "message": self.message,
            "fix": self.fix,
            "file": self.source,
            "line": self.line,
        }


class Site(object):
    """One site (Caddyfile site block) or one JSON http server."""

    def __init__(self, name, source, line):
        self.name = name
        self.source = source
        self.line = line
        self.is_http = False      # explicit http:// address
        self.is_local = False     # localhost / loopback only
        self.is_tls = False       # served over TLS
        self.headers = set()      # response headers set (lowercased)
        self.tls_protocols = []   # e.g. ["tls1.0", "tls1.2"]
        self.tls_ciphers = []
        self.tls_insecure_secrets_log = False
        self.has_reverse_proxy = False
        self.proxy_https_no_host = []   # line numbers of https upstreams w/o header_up Host
        self.proxy_plaintext = []       # line numbers of plaintext upstreams
        self.proxy_insecure_skip_verify = []  # line numbers
        self.has_file_server = False
        self.file_server_browse = []    # line numbers
        self.has_php_fastcgi = False
        self.has_try_files = False
        self.has_rate_limit = False
        self.bind_addrs = []
        self.debug_routes = []          # line numbers of /debug or /pprof routes
        self.metrics_routes = []        # line numbers of unprotected /metrics routes


class Config(object):
    """A whole parsed configuration (one file, imports resolved)."""

    def __init__(self, source):
        self.source = source
        self.sites = []
        self.admin_off = False
        self.admin_listen = None        # e.g. "localhost:2019", ":2019"
        self.admin_listen_line = 0
        self.auto_https_off = False
        self.auto_https_off_line = 0
        self.debug_on = False
        self.debug_on_line = 0
        self.metrics_enabled = False
        self.metrics_enabled_line = 0
        self.default_bind = []
        self.warnings = []


# ---------------------------------------------------------------------------
# Caddyfile parsing
# ---------------------------------------------------------------------------


class Node(object):
    """A node in the Caddyfile block tree."""

    def __init__(self, kind, name, args, line, source):
        self.kind = kind        # 'root' | 'global' | 'site' | 'snippet' | 'directive'
        self.name = name
        self.args = args
        self.line = line
        self.source = source
        self.children = []

    def clone(self):
        node = Node(self.kind, self.name, list(self.args), self.line, self.source)
        node.children = [c.clone() for c in self.children]
        return node


def _strip_comment(line):
    """Remove a trailing # comment (not inside quotes)."""
    out = []
    quote = None
    i = 0
    while i < len(line):
        ch = line[i]
        if quote is not None:
            out.append(ch)
            if ch == quote:
                quote = None
        elif ch in ('"', "`"):
            quote = ch
            out.append(ch)
        elif ch == "#":
            break
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _split_tokens(line):
    """Split a line on whitespace, keeping quoted strings as one token.

    Quotes are stripped. Backslash escapes inside quotes are kept as-is.
    """
    tokens = []
    cur = []
    quote = None
    i = 0
    while i < len(line):
        ch = line[i]
        if quote is not None:
            if ch == quote:
                quote = None
            else:
                cur.append(ch)
        elif ch in ('"', "`"):
            quote = ch
        elif ch.isspace():
            if cur:
                tokens.append("".join(cur))
                cur = []
        else:
            cur.append(ch)
        i += 1
    if cur:
        tokens.append("".join(cur))
    return tokens


def parse_caddyfile(text, source):
    """Parse Caddyfile text into a Node tree.

    Raises ValueError on unbalanced braces.
    """
    root = Node("root", "", [], 0, source)
    stack = [root]
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = _strip_comment(raw).strip()
        if not line:
            continue
        if line == "}":
            if len(stack) == 1:
                raise ValueError("%s:%d: unexpected closing brace" % (source, lineno))
            stack.pop()
            continue
        opens = False
        if line.endswith("{"):
            opens = True
            line = line[:-1].strip()
            if not line:
                # A bare '{' at the top level is the global options block.
                if stack[-1].kind != "root":
                    raise ValueError("%s:%d: bare '{' inside a block" % (source, lineno))
                node = Node("global", "", [], lineno, source)
                stack[-1].children.append(node)
                stack.append(node)
                continue
        tokens = _split_tokens(line)
        if not tokens:
            continue
        parent = stack[-1]
        if parent.kind == "root":
            if opens:
                if tokens[0].startswith("(") and tokens[0].endswith(")"):
                    kind = "snippet"
                    name = tokens[0][1:-1]
                else:
                    kind = "site"
                    name = " ".join(tokens)
                node = Node(kind, name, tokens, lineno, source)
                parent.children.append(node)
                stack.append(node)
            else:
                # A bare line at the top level (a directive). Real
                # Caddyfiles use this for top-level `import` lines, and
                # imported snippet files are made of bare directives.
                node = Node("directive", tokens[0], tokens[1:], lineno, source)
                parent.children.append(node)
        else:
            node = Node("directive", tokens[0], tokens[1:], lineno, source)
            parent.children.append(node)
            if opens:
                stack.append(node)
    if len(stack) != 1:
        raise ValueError("%s: unclosed block (opened at line %d)"
                         % (source, stack[-1].line))
    return root


def _walk(node):
    """Yield a node and all its descendants, depth-first."""
    yield node
    for child in node.children:
        yield from _walk(child)


def _find_directives(node, name):
    """All descendant directives (any depth) with the given name."""
    return [n for n in _walk(node)
            if n.kind == "directive" and n.name == name]


def resolve_imports(root, base_dir, warnings):
    """Resolve `import` directives in-place.

    Supports snippet imports (``import <name>`` where ``(name)`` is defined
    in the same file) and file imports (relative path, glob allowed).
    Missing imports are warnings, never fatal. Import loops are guarded.
    """
    snippets = {}
    for child in root.children:
        if child.kind == "snippet":
            snippets[child.name] = child
    _resolve_imports_in(root, root, snippets, base_dir, warnings, set())


def _resolve_imports_in(parent, root, snippets, base_dir, warnings, seen):
    i = 0
    while i < len(parent.children):
        node = parent.children[i]
        if node.kind == "directive" and node.name == "import" and node.args:
            target = node.args[0]
            replacement = []
            if target in snippets:
                key = ("snippet", target)
                if key in seen:
                    warnings.append("%s:%d: import loop on snippet '%s' — skipped"
                                    % (node.source, node.line, target))
                else:
                    seen.add(key)
                    replacement = [c.clone() for c in snippets[target].children]
                    # Resolve nested imports inside the pasted snippet.
                    tmp = Node("directive", "", [], node.line, node.source)
                    tmp.children = replacement
                    _resolve_imports_in(tmp, root, snippets, base_dir, warnings, seen)
                    replacement = tmp.children
                    seen.discard(key)
            else:
                path = target if os.path.isabs(target) else os.path.join(base_dir, target)
                files = sorted(glob.glob(path)) if any(c in target for c in "*?[") else [path]
                if not files or not os.path.exists(files[0]):
                    warnings.append("%s:%d: import '%s' not found — skipped"
                                    % (node.source, node.line, target))
                for fpath in files:
                    if not os.path.isfile(fpath):
                        continue
                    key = ("file", os.path.abspath(fpath))
                    if key in seen:
                        warnings.append("%s:%d: import loop on file '%s' — skipped"
                                        % (node.source, node.line, target))
                        continue
                    seen.add(key)
                    try:
                        with open(fpath, "r", encoding="utf-8", errors="replace") as fh:
                            sub = parse_caddyfile(fh.read(), fpath)
                    except (OSError, ValueError) as exc:
                        warnings.append("%s:%d: import '%s' failed (%s) — skipped"
                                        % (node.source, node.line, target, exc))
                        seen.discard(key)
                        continue
                    sub_dir = os.path.dirname(os.path.abspath(fpath))
                    _resolve_imports_in(sub, sub, snippets, sub_dir, warnings, seen)
                    seen.discard(key)
                    if parent.kind == "root":
                        # A top-level import merges whole blocks.
                        for subchild in sub.children:
                            if subchild.kind == "global":
                                _merge_global(root, subchild)
                            else:
                                replacement.append(subchild)
                    else:
                        # Inside a site: import directives/snippets only.
                        for subchild in sub.children:
                            if subchild.kind in ("directive",):
                                replacement.append(subchild)
                            elif subchild.kind == "snippet":
                                pass
                            else:
                                # A site block inside a site import: hoist it.
                                root.children.append(subchild)
            parent.children[i:i + 1] = replacement
            i += len(replacement)
        else:
            _resolve_imports_in(node, root, snippets, base_dir, warnings, seen)
            i += 1


def _merge_global(root, other):
    """Merge an imported global options block into the root's own."""
    for child in root.children:
        if child.kind == "global":
            child.children.extend(other.children)
            return
    root.children.append(other)

# ---------------------------------------------------------------------------
# Model extraction — Caddyfile
# ---------------------------------------------------------------------------


def _header_field(token):
    """Strip a header directive prefix (+, -, ?, >) from a field name."""
    return token.lstrip("+-?>")


def _header_fields_from_directive(node):
    """Header names a `header` directive sets (deletions excluded)."""
    set_fields = set()
    deleted = set()
    args = list(node.args)
    # Skip matcher arguments (@name or /path...).
    while args and (args[0].startswith("@") or args[0].startswith("/")):
        args.pop(0)
    if args and not node.children:
        field = _header_field(args[0]).lower()
        if args[0].startswith("-"):
            deleted.add(field)
        else:
            set_fields.add(field)
    elif args and node.children:
        # Inline field plus a block (e.g. header @GET Cache-Control ... { match ... }).
        field = _header_field(args[0]).lower()
        if args[0].startswith("-"):
            deleted.add(field)
        else:
            set_fields.add(field)
    for child in node.children:
        if child.name in ("defer", "match"):
            continue
        field = _header_field(child.name).lower()
        if child.name.startswith("-"):
            deleted.add(field)
        else:
            set_fields.add(field)
    return set_fields - deleted


def _classify_upstream(upstream):
    """Classify a reverse_proxy upstream address.

    Returns 'https', 'http', 'h2c', 'local', 'socket' or 'bare-remote'.
    """
    u = upstream.strip()
    if u.startswith("unix/") or u.startswith("unix+"):
        return "socket"
    if u.startswith("https://"):
        return "https"
    if u.startswith("http://"):
        return "http"
    if u.startswith("h2c://"):
        return "h2c"
    host = u.split(":")[0].strip("[]")
    if host in LOOPBACK_HOSTS or host == "":
        return "local"
    return "bare-remote"


def _is_loopback_listen(addr):
    """True if an admin/bind/listen address is loopback-only or a socket."""
    addr = addr.strip()
    if addr.startswith("unix/"):
        return True
    host = addr.rsplit(":", 1)[0].strip("[]") if ":" in addr else addr
    return host in LOOPBACK_HOSTS


def _address_parts(address):
    """Split a site address into (scheme, host, port)."""
    scheme = ""
    rest = address
    if "://" in rest:
        scheme, rest = rest.split("://", 1)
    host = rest
    port = ""
    if rest.startswith("["):
        end = rest.find("]")
        host = rest[:end + 1]
        rest = rest[end + 1:]
        if rest.startswith(":"):
            port = rest[1:]
    elif ":" in rest:
        host, port = rest.rsplit(":", 1)
    return scheme, host.strip("[]"), port


def _extract_site_caddyfile(node):
    """Build a Site model from a Caddyfile site-block node."""
    addresses = node.args
    site = Site(" ".join(addresses), node.source, node.line)
    for addr in addresses:
        scheme, host, _port = _address_parts(addr)
        if scheme == "http":
            site.is_http = True
        if host in LOOPBACK_HOSTS:
            site.is_local = True
    # A site is local only if every address is loopback.
    site.is_local = bool(addresses) and all(
        _address_parts(a)[1] in LOOPBACK_HOSTS for a in addresses)
    # TLS: a domain address (not http://, not loopback, not bare :port)
    # or an explicit tls directive.
    for addr in addresses:
        scheme, host, _port = _address_parts(addr)
        if scheme != "http" and host and host not in LOOPBACK_HOSTS \
                and "." in host and not re.match(r"^\d+\.\d+\.\d+\.\d+$", host):
            site.is_tls = True
    for directive in _walk(node):
        if directive.kind != "directive":
            continue
        name = directive.name
        if name == "header":
            site.headers |= _header_fields_from_directive(directive)
        elif name == "tls":
            site.is_tls = True
            for child in directive.children:
                if child.name == "protocols":
                    site.tls_protocols = [p.lower() for p in child.args]
                elif child.name == "ciphers":
                    site.tls_ciphers = list(child.args)
                elif child.name == "insecure_secrets_log":
                    site.tls_insecure_secrets_log = True
        elif name == "reverse_proxy":
            site.has_reverse_proxy = True
            upstreams = []
            args = list(directive.args)
            while args and (args[0].startswith("@") or args[0].startswith("/")):
                args.pop(0)
            upstreams.extend(args)
            for child in directive.children:
                if child.name == "to":
                    upstreams.extend(child.args)
            has_host_up = any(
                c.name == "header_up" and c.args and c.args[0] == "Host"
                for c in _walk(directive))
            transport = None
            for child in directive.children:
                if child.name == "transport":
                    transport = child
            skip_verify = False
            transport_tls = False
            if transport is not None:
                skip_verify = any(
                    n.name == "tls_insecure_skip_verify"
                    for n in _walk(transport))
                transport_tls = any(n.name == "tls" for n in _walk(transport))
            for up in upstreams:
                kind = _classify_upstream(up)
                if kind == "https" and not has_host_up:
                    site.proxy_https_no_host.append(directive.line)
                if kind in ("http", "h2c", "bare-remote"):
                    site.proxy_plaintext.append(directive.line)
                _ = transport_tls  # https:// upstreams already imply TLS
            if skip_verify:
                site.proxy_insecure_skip_verify.append(directive.line)
        elif name == "file_server":
            site.has_file_server = True
            if "browse" in directive.args or any(
                    c.name == "browse" for c in directive.children):
                site.file_server_browse.append(directive.line)
        elif name == "php_fastcgi":
            site.has_php_fastcgi = True
        elif name == "try_files":
            site.has_try_files = True
        elif name == "rate_limit":
            site.has_rate_limit = True
        elif name == "bind":
            site.bind_addrs.extend(directive.args)
        elif name in ("handle", "handle_path", "route"):
            path = directive.args[0] if directive.args else ""
            has_auth = any(n.name == "basicauth" for n in _walk(directive))
            if path.startswith("/debug") or path.startswith("/pprof"):
                site.debug_routes.append(directive.line)
            if path.startswith("/metrics") and not has_auth:
                site.metrics_routes.append(directive.line)
    return site


def _extract_config_caddyfile(root, source):
    """Build a Config model from a parsed Caddyfile tree."""
    config = Config(source)
    for child in root.children:
        if child.kind == "global":
            for opt in child.children:
                if opt.name == "debug":
                    config.debug_on = True
                    config.debug_on_line = opt.line
                elif opt.name == "admin":
                    if opt.args and opt.args[0] == "off":
                        config.admin_off = True
                    elif opt.args:
                        config.admin_listen = opt.args[0]
                        config.admin_listen_line = opt.line
                elif opt.name == "auto_https":
                    if opt.args and opt.args[0] == "off":
                        config.auto_https_off = True
                        config.auto_https_off_line = opt.line
                elif opt.name == "metrics":
                    config.metrics_enabled = True
                    config.metrics_enabled_line = opt.line
                elif opt.name == "default_bind":
                    config.default_bind.extend(opt.args)
        elif child.kind == "site":
            config.sites.append(_extract_site_caddyfile(child))
    return config


# ---------------------------------------------------------------------------
# Model extraction — JSON config
# ---------------------------------------------------------------------------


def _walk_json(value):
    """Yield every dict inside a JSON structure."""
    if isinstance(value, dict):
        yield value
        for item in value.values():
            yield from _walk_json(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk_json(item)


def _extract_site_json(server_name, server, source):
    """Build a Site model from one apps.http.servers entry."""
    listen = server.get("listen", [])
    site = Site(server_name + " (" + ", ".join(listen) + ")", source, 0)
    auto_https = server.get("automatic_https", True)
    auto_https_disabled = auto_https is False or (
        isinstance(auto_https, dict) and auto_https.get("disable") is True)
    has_443 = any(str(a).endswith(":443") for a in listen)
    has_tls_policy = bool(server.get("tls_connection_policies"))
    site.is_tls = has_443 or has_tls_policy or not auto_https_disabled
    site.is_http = auto_https_disabled and not has_443 and not has_tls_policy
    site.is_local = bool(listen) and all(
        _is_loopback_listen(str(a)) for a in listen)
    # Bind addresses (explicit 0.0.0.0 listens count as all-interfaces).
    for addr in listen:
        addr = str(addr)
        host = addr.rsplit(":", 1)[0].strip("[]") if ":" in addr else addr
        if host == "0.0.0.0":
            site.bind_addrs.append("0.0.0.0")
    for policy in server.get("tls_connection_policies", []) or []:
        if isinstance(policy, dict):
            if policy.get("protocol_min"):
                site.tls_protocols.append(str(policy["protocol_min"]).lower())
            if policy.get("protocol_max"):
                site.tls_protocols.append(str(policy["protocol_max"]).lower())
            site.tls_ciphers.extend(
                str(c) for c in policy.get("cipher_suites", []) or [])
    for handler in _walk_json(server.get("routes", [])):
        htype = handler.get("handler")
        if htype == "headers":
            response = handler.get("response", {}) or {}
            for field in (response.get("set", {}) or {}):
                site.headers.add(field.lower())
            for field in (response.get("delete", []) or []):
                site.headers.discard(field.lower())
        elif htype == "reverse_proxy":
            site.has_reverse_proxy = True
            transport = handler.get("transport", {}) or {}
            tls = transport.get("tls")
            headers = transport.get("headers", {}) or {}
            has_host_up = "Host" in headers or "host" in headers
            skip = bool(transport.get("tls_insecure_skip_verify")) or bool(
                isinstance(tls, dict) and tls.get("insecure_skip_verify"))
            for upstream in handler.get("upstreams", []) or []:
                dial = str((upstream or {}).get("dial", ""))
                kind = _classify_upstream(dial)
                if tls is not None and not has_host_up:
                    site.proxy_https_no_host.append(0)
                if kind in ("http", "h2c", "bare-remote") and tls is None:
                    site.proxy_plaintext.append(0)
                if kind in ("http", "h2c") and tls is not None:
                    pass  # explicit scheme + TLS transport: trust the transport
            if skip:
                site.proxy_insecure_skip_verify.append(0)
        elif htype == "file_server":
            site.has_file_server = True
            if handler.get("browse"):
                site.file_server_browse.append(0)
        elif htype == "php_fastcgi":
            site.has_php_fastcgi = True
        elif htype == "try_files":
            site.has_try_files = True
        elif htype == "rate_limit":
            site.has_rate_limit = True
        elif htype == "metrics":
            site.metrics_routes.append(0)
        elif htype == "authentication":
            # A basicauth provider on the same route protects /metrics etc.
            pass
    # A metrics handler behind an authentication handler on the same route
    # is protected — drop it if any route has both.
    if site.metrics_routes:
        protected = False
        for route in server.get("routes", []) or []:
            handlers = [h.get("handler") for h in _walk_json(route)
                        if isinstance(h, dict)]
            if "metrics" in handlers and "authentication" in handlers:
                protected = True
        if protected:
            site.metrics_routes = []
    return site, auto_https_disabled


def _extract_config_json(data, source):
    """Build a Config model from a parsed JSON config document."""
    config = Config(source)
    admin = data.get("admin", {}) or {}
    if admin.get("disabled") is True:
        config.admin_off = True
    elif admin.get("listen"):
        config.admin_listen = str(admin["listen"])
    logging_cfg = data.get("logging", {}) or {}
    for log in (logging_cfg.get("logs", {}) or {}).values():
        if isinstance(log, dict) and str(log.get("level", "")).upper() == "DEBUG":
            config.debug_on = True
    apps = data.get("apps", {}) or {}
    http_app = apps.get("http", {}) or {}
    for server_name, server in (http_app.get("servers", {}) or {}).items():
        if not isinstance(server, dict):
            continue
        site, auto_https_disabled = _extract_site_json(server_name, server, source)
        config.sites.append(site)
        if auto_https_disabled:
            config.auto_https_off = True
    return config

# ---------------------------------------------------------------------------
# Rule checks
# ---------------------------------------------------------------------------


def check_all(config):
    """Run all 20 rules over a Config model. Returns a list of Findings."""
    findings = []
    add = findings.append

    # -- Per-site header rules (CD-001..CD-005) ---------------------------
    for site in config.sites:
        for header, rule_id in CHECKED_HEADERS.items():
            if header in site.headers:
                continue
            if rule_id == "CD-004" and not site.is_tls:
                continue  # HSTS is meaningless over plain HTTP
            rule = RULES_BY_ID[rule_id]
            add(Finding(rule_id,
                        "Site '%s' does not set the %s response header."
                        % (site.name, header),
                        site.source, site.line or 1))

    # -- CD-006: auto_https off -------------------------------------------
    if config.auto_https_off:
        add(Finding("CD-006",
                    "Automatic HTTPS is disabled (auto_https off).",
                    config.source, config.auto_https_off_line or 1))

    # -- CD-007: plain http:// site --------------------------------------
    for site in config.sites:
        if site.is_http and not site.is_local:
            add(Finding("CD-007",
                        "Site '%s' is served over plain HTTP with no TLS."
                        % site.name,
                        site.source, site.line or 1))

    # -- CD-008 / CD-009: weak TLS protocols / ciphers --------------------
    for site in config.sites:
        weak_versions = [p for p in site.tls_protocols if p in WEAK_TLS_VERSIONS]
        if weak_versions:
            add(Finding("CD-008",
                        "Site '%s' allows weak TLS version(s): %s."
                        % (site.name, ", ".join(sorted(set(weak_versions)))),
                        site.source, site.line or 1))
        weak_ciphers = [c for c in site.tls_ciphers
                        if any(m in c.lower() for m in WEAK_CIPHER_MARKERS)]
        if weak_ciphers:
            add(Finding("CD-009",
                        "Site '%s' allows weak cipher suite(s): %s."
                        % (site.name, ", ".join(sorted(set(weak_ciphers)))),
                        site.source, site.line or 1))

    # -- CD-010: admin API exposed ----------------------------------------
    if not config.admin_off and config.admin_listen is not None \
            and not _is_loopback_listen(config.admin_listen):
        add(Finding("CD-010",
                    "Admin API listens on '%s' — reachable from the network, "
                    "not just this machine." % config.admin_listen,
                    config.source, config.admin_listen_line or 1))

    # -- CD-011 / CD-012 / CD-019: reverse_proxy issues -------------------
    for site in config.sites:
        for line in sorted(set(site.proxy_https_no_host)):
            add(Finding("CD-011",
                        "Site '%s' proxies to an HTTPS upstream without "
                        "'header_up Host'." % site.name,
                        site.source, line or site.line or 1))
        for line in sorted(set(site.proxy_plaintext)):
            add(Finding("CD-012",
                        "Site '%s' proxies to an upstream over plain HTTP."
                        % site.name,
                        site.source, line or site.line or 1))
        for line in sorted(set(site.proxy_insecure_skip_verify)):
            add(Finding("CD-019",
                        "Site '%s' reverse_proxy transport sets "
                        "tls_insecure_skip_verify." % site.name,
                        site.source, line or site.line or 1))

    # -- CD-013: file_server browse ---------------------------------------
    for site in config.sites:
        for line in sorted(set(site.file_server_browse)):
            add(Finding("CD-013",
                        "Site '%s' enables directory browsing (file_server "
                        "browse)." % site.name,
                        site.source, line or site.line or 1))

    # -- CD-014: debug mode / debug routes --------------------------------
    if config.debug_on:
        add(Finding("CD-014",
                    "Debug mode is enabled (debug option / DEBUG log level).",
                    config.source, config.debug_on_line or 1))
    for site in config.sites:
        for line in sorted(set(site.debug_routes)):
            add(Finding("CD-014",
                        "Site '%s' serves a /debug or /pprof route."
                        % site.name,
                        site.source, line or site.line or 1))

    # -- CD-015: metrics exposed ------------------------------------------
    if config.metrics_enabled and not config.admin_off \
            and config.admin_listen is not None \
            and not _is_loopback_listen(config.admin_listen):
        add(Finding("CD-015",
                    "Metrics are enabled while the admin API listens on '%s', "
                    "so the metrics endpoint is reachable without auth."
                    % config.admin_listen,
                    config.source, config.metrics_enabled_line or 1))
    for site in config.sites:
        for line in sorted(set(site.metrics_routes)):
            add(Finding("CD-015",
                        "Site '%s' serves a /metrics route without "
                        "authentication." % site.name,
                        site.source, line or site.line or 1))

    # -- CD-016: no rate limiting -----------------------------------------
    for site in config.sites:
        if site.has_reverse_proxy and not site.has_rate_limit:
            add(Finding("CD-016",
                        "Site '%s' proxies to a backend but has no "
                        "rate_limit directive." % site.name,
                        site.source, site.line or 1))

    # -- CD-017: php_fastcgi without try_files ----------------------------
    for site in config.sites:
        if site.has_php_fastcgi and not site.has_try_files:
            add(Finding("CD-017",
                        "Site '%s' uses php_fastcgi without a try_files "
                        "directive." % site.name,
                        site.source, site.line or 1))

    # -- CD-018: 0.0.0.0 bind + admin/debug exposed -----------------------
    admin_or_debug = (not config.admin_off
                      and config.admin_listen is not None
                      and not _is_loopback_listen(config.admin_listen)) \
        or config.debug_on
    if admin_or_debug:
        exposed_addrs = [a for a in config.default_bind
                         if a.strip() == "0.0.0.0"]
        if exposed_addrs:
            add(Finding("CD-018",
                        "Global default_bind is 0.0.0.0 while the admin API "
                        "or debug mode is exposed.",
                        config.source, 1))
        for site in config.sites:
            if any(a.strip() == "0.0.0.0" for a in site.bind_addrs):
                add(Finding("CD-018",
                            "Site '%s' binds 0.0.0.0 while the admin API or "
                            "debug mode is exposed." % site.name,
                            site.source, site.line or 1))

    # -- CD-020: TLS secrets logged ---------------------------------------
    for site in config.sites:
        if site.tls_insecure_secrets_log:
            add(Finding("CD-020",
                        "Site '%s' logs TLS session secrets "
                        "(insecure_secrets_log)." % site.name,
                        site.source, site.line or 1))

    return findings


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------

CADDYFILE_NAMES = ("Caddyfile",)
CADDYFILE_SUFFIXES = (".caddyfile", ".caddy")


def is_caddyfile_path(path):
    base = os.path.basename(path)
    return base in CADDYFILE_NAMES or base.lower().endswith(CADDYFILE_SUFFIXES)


def _looks_like_json(text):
    try:
        data = json.loads(text)
    except ValueError:
        return None
    if isinstance(data, dict) and ("apps" in data or "admin" in data
                                   or "logging" in data):
        return data
    return None


def scan_file(path):
    """Scan one file. Returns (findings, warnings)."""
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    warnings = []
    if path.lower().endswith(".json"):
        try:
            data = json.loads(text)
        except ValueError as exc:
            raise ValueError("%s: invalid JSON (%s)" % (path, exc))
        if not isinstance(data, dict):
            raise ValueError("%s: JSON config must be an object" % path)
        config = _extract_config_json(data, path)
        return check_all(config), warnings
    data = _looks_like_json(text)
    if data is not None:
        config = _extract_config_json(data, path)
        return check_all(config), warnings
    root = parse_caddyfile(text, path)
    base_dir = os.path.dirname(os.path.abspath(path))
    resolve_imports(root, base_dir, warnings)
    config = _extract_config_caddyfile(root, path)
    config.warnings = warnings
    return check_all(config), warnings


def scan_path(path):
    """Scan a file or a directory. Returns (findings, warnings)."""
    if os.path.isfile(path):
        return scan_file(path)
    if not os.path.isdir(path):
        raise ValueError("no such file or directory: %s" % path)
    findings = []
    warnings = []
    for dirpath, dirnames, filenames in os.walk(path):
        dirnames[:] = [d for d in dirnames if not d.startswith(".")]
        for name in sorted(filenames):
            fpath = os.path.join(dirpath, name)
            if is_caddyfile_path(fpath) or name.lower().endswith(".json"):
                try:
                    f_findings, f_warnings = scan_file(fpath)
                except ValueError as exc:
                    warnings.append(str(exc))
                    continue
                findings.extend(f_findings)
                warnings.extend(f_warnings)
    return findings, warnings


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------


def severity_at_or_above(finding, threshold):
    return SEVERITY_ORDER[finding.severity] <= SEVERITY_ORDER[threshold]


def format_text(findings, source_label, show_fix=False):
    lines = []
    if not show_fix:
        lines.append("CaddySeeker scan: %s" % source_label)
    if not findings:
        lines.append("No findings. Configuration looks clean.")
        return "\n".join(lines)
    for f in findings:
        if show_fix:
            # --fix prints corrected directives only: no finding text,
            # no header line, no summary line.
            lines.append("[%s] %s %s:%d" % (f.severity, f.rule_id, f.source, f.line))
            lines.append("  Fix: %s" % f.fix.replace("\n", "\n  "))
        else:
            lines.append("[%s] %s %s:%d -- %s"
                         % (f.severity, f.rule_id, f.source, f.line, f.message))
            lines.append("  Fix: %s" % f.fix.replace("\n", "\n  "))
    if show_fix:
        return "\n".join(lines)
    counts = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    summary = ", ".join("%d %s" % (counts[s], s.lower())
                        for s in ("Critical", "High", "Medium", "Low")
                        if counts.get(s))
    lines.append("")
    lines.append("%d finding(s) (%s)" % (len(findings), summary))
    return "\n".join(lines)


def format_json(findings):
    counts = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return json.dumps({
        "tool": "CaddySeeker",
        "version": __version__,
        "findings": [f.to_dict() for f in findings],
        "summary": {"total": len(findings), "by_severity": counts},
    }, indent=2)


def format_markdown(findings, source_label):
    lines = ["# CaddySeeker scan: %s" % source_label, ""]
    if not findings:
        lines.append("No findings. Configuration looks clean.")
        return "\n".join(lines)
    lines.append("| Severity | Rule | Location | Finding |")
    lines.append("| --- | --- | --- | --- |")
    for f in findings:
        lines.append("| %s | %s | %s:%d | %s |"
                     % (f.severity, f.rule_id, f.source, f.line, f.message))
    lines.append("")
    lines.append("Total: %d finding(s)" % len(findings))
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def build_parser():
    parser = argparse.ArgumentParser(
        prog="caddyseeker",
        description="Security-config auditor for Caddy web server configurations.")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="audit a Caddyfile or JSON config")
    scan.add_argument("path", help="Caddyfile, JSON config, or directory")
    scan.add_argument("--format", choices=["text", "json", "md"],
                      default="text", help="output format (default: text)")
    scan.add_argument("--severity",
                      choices=["Critical", "High", "Medium", "Low"],
                      default="Low",
                      help="only show findings at/above this severity")
    scan.add_argument("--fix", action="store_true",
                      help="print corrected directives only (never rewrites files)")

    sub.add_parser("check", help="alias for scan").add_argument(
        "path", help="Caddyfile, JSON config, or directory")
    check_parser = sub.choices["check"]
    check_parser.add_argument("--format", choices=["text", "json", "md"],
                              default="text")
    check_parser.add_argument("--severity",
                              choices=["Critical", "High", "Medium", "Low"],
                              default="Low")
    check_parser.add_argument("--fix", action="store_true")

    sub.add_parser("rules", help="list all audit rules")
    return parser


def cmd_rules():
    print("CaddySeeker rules (%d):" % len(RULES))
    for rule in RULES:
        print("[%s] %s — %s" % (rule["severity"], rule["id"], rule["title"]))
        print("    %s" % rule["description"])
        print("    Fix: %s" % rule["fix"].replace("\n", "\n    "))
    return 0


def cmd_scan(args):
    try:
        findings, warnings = scan_path(args.path)
    except ValueError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1
    except OSError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 1
    findings = [f for f in findings
                if severity_at_or_above(f, args.severity)]
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.rule_id,
                                 f.source, f.line))
    for warning in warnings:
        print("warning: %s" % warning, file=sys.stderr)
    if args.format == "json":
        print(format_json(findings))
    elif args.format == "md":
        print(format_markdown(findings, args.path))
    else:
        print(format_text(findings, args.path, show_fix=args.fix))
    return 2 if findings else 0


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "rules":
        return cmd_rules()
    return cmd_scan(args)


if __name__ == "__main__":
    sys.exit(main())
