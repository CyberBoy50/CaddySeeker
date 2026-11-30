# CaddySeeker

A security-config auditor for Caddy web server configurations.

Caddy itself is the world's most popular automatic-HTTPS web server — nobody
needs to rebuild it. What operators get wrong is the **configuration**: an
admin API left open to the network, automatic HTTPS switched off, weak TLS
versions, directory browsing on, debug endpoints exposed, a reverse proxy
that skips TLS verification.

CaddySeeker reads your `Caddyfile` (following `import` directives, including
snippets and glob imports) or a native JSON config (`apps.http.servers`,
`tls`, `admin`) and flags those mistakes, each with a plain-English
explanation and the exact directive to fix it.

> **AUTHORISED USE ONLY** — Only audit configurations you own or have
> written permission to audit.

Inspired by Caddy (Apache-2.0) — no Caddy code is included; this auditor
is 100% original code by CyberBoy50.

## Install

None needed. Python 3.10+ and the standard library only — no pip packages,
no network calls, fully offline.

```
git clone https://github.com/CyberBoy50/CaddySeeker.git
cd CaddySeeker
python3 caddyseeker.py rules
```

## Usage

```
# Audit one Caddyfile
python3 caddyseeker.py scan /etc/caddy/Caddyfile

# Audit a native JSON config
python3 caddyseeker.py scan /etc/caddy/config.json

# Audit a whole directory of configs (recursive)
python3 caddyseeker.py scan /etc/caddy/

# check is an alias for scanning a single file
python3 caddyseeker.py check tests/fixtures/vulnerable.Caddyfile

# JSON report (for CI pipelines)
python3 caddyseeker.py scan Caddyfile --format json

# Markdown report
python3 caddyseeker.py scan Caddyfile --format md

# Only High and Critical findings
python3 caddyseeker.py scan Caddyfile --severity High

# Print corrected directives for every finding (prints only --
# CaddySeeker NEVER rewrites your config file)
python3 caddyseeker.py scan Caddyfile --fix

# List all rules
python3 caddyseeker.py rules
```

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Clean — no findings at/above the severity threshold |
| 2 | Findings at/above the severity threshold |
| 1 | Usage, file or parse error |

## Demo

The repo ships four fixtures: `tests/fixtures/vulnerable.Caddyfile` (an
intentionally insecure Caddyfile), `tests/fixtures/clean.Caddyfile` (a
hardened one, zero findings), and matching JSON configs
(`vulnerable.json` / `clean.json`).

```
$ python3 caddyseeker.py scan tests/fixtures/vulnerable.Caddyfile
CaddySeeker scan: tests/fixtures/vulnerable.Caddyfile
[Critical] CD-010 tests/fixtures/vulnerable.Caddyfile:7 -- Admin API listens on ':2019' — reachable from the network, not just this machine.
  Fix: admin off
  (or: admin localhost:2019)
[Critical] CD-018 tests/fixtures/vulnerable.Caddyfile:1 -- Global default_bind is 0.0.0.0 while the admin API or debug mode is exposed.
  Fix: bind 127.0.0.1
  (and: admin off)
[Critical] CD-019 tests/fixtures/vulnerable.Caddyfile:14 -- Site 'http://vuln.example.com' reverse_proxy transport sets tls_insecure_skip_verify.
  Fix: Remove 'tls_insecure_skip_verify' from the transport block
[High] CD-003 tests/fixtures/vulnerable.Caddyfile:13 -- Site 'http://vuln.example.com' does not set the content-security-policy response header.
  Fix: header Content-Security-Policy "default-src 'self';"
[High] CD-003 tests/fixtures/vulnerable.Caddyfile:25 -- Site 'example.com' does not set the content-security-policy response header.
  Fix: header Content-Security-Policy "default-src 'self';"
[High] CD-004 tests/fixtures/vulnerable.Caddyfile:25 -- Site 'example.com' does not set the strict-transport-security response header.
  Fix: header Strict-Transport-Security "max-age=31536000; includeSubDomains"
[High] CD-006 tests/fixtures/vulnerable.Caddyfile:8 -- Automatic HTTPS is disabled (auto_https off).
  Fix: Remove 'auto_https off' from the global options block
[High] CD-007 tests/fixtures/vulnerable.Caddyfile:13 -- Site 'http://vuln.example.com' is served over plain HTTP with no TLS.
  Fix: Use the bare domain (example.com) so Caddy enables automatic HTTPS
[High] CD-008 tests/fixtures/vulnerable.Caddyfile:25 -- Site 'example.com' allows weak TLS version(s): tls1.0.
  Fix: tls {
  	protocols tls1.2 tls1.3
  }
...
28 finding(s) (3 critical, 10 high, 13 medium, 2 low)

$ python3 caddyseeker.py scan tests/fixtures/clean.Caddyfile
CaddySeeker scan: tests/fixtures/clean.Caddyfile
No findings. Configuration looks clean.

$ python3 caddyseeker.py scan tests/fixtures/vulnerable.json
...
17 finding(s) (3 critical, 7 high, 6 medium, 1 low)

$ python3 caddyseeker.py scan tests/fixtures/clean.json
CaddySeeker scan: tests/fixtures/clean.json
No findings. Configuration looks clean.
```

## Rules (20)

| Rule | Severity | What it flags |
| --- | --- | --- |
| CD-001 | Medium | Missing `X-Content-Type-Options` header |
| CD-002 | Medium | Missing `X-Frame-Options` header |
| CD-003 | High | Missing `Content-Security-Policy` header |
| CD-004 | High | Missing `Strict-Transport-Security` on an HTTPS site |
| CD-005 | Low | Missing `Referrer-Policy` header |
| CD-006 | High | `auto_https off` — automatic HTTPS disabled |
| CD-007 | High | Site address starts with `http://` — plain HTTP, no TLS |
| CD-008 | High | Weak TLS protocol allowed (`tls1.0`/`tls1.1`) |
| CD-009 | High | Weak TLS cipher allowed (3DES, RC4, DES, NULL, EXPORT, MD5) |
| CD-010 | Critical | Admin API exposed on a non-loopback address |
| CD-011 | Medium | `reverse_proxy` to an `https://` upstream without `header_up Host` |
| CD-012 | High | `reverse_proxy` to a plain-HTTP upstream |
| CD-013 | Medium | `file_server browse` — directory listings on |
| CD-014 | Medium | `debug` global option on, or `/debug` / `/pprof` route served |
| CD-015 | Medium | Metrics endpoint exposed without authentication |
| CD-016 | Medium | No rate limiting on a proxied site |
| CD-017 | High | `php_fastcgi` without `try_files` |
| CD-018 | Critical | Bound to `0.0.0.0` while the admin API or debug mode is exposed |
| CD-019 | Critical | `reverse_proxy` transport sets `tls_insecure_skip_verify` |
| CD-020 | High | `tls` block logs TLS secrets (`insecure_secrets_log`) |

Notes on how the checks work:

- Header checks honour the `header` directive in all its forms: single-line,
  block form, `+`/`?`/`>` prefixes, and matchers (`@name`, `/path`). A
  header explicitly deleted with `-` counts as missing.
- HSTS (CD-004) is only checked on sites actually served over TLS — a
  plain-`http://` site is not flagged for it.
- `admin` defaults to `localhost:2019`, which is safe; only an explicit
  non-loopback listen address (for example `:2019` or `0.0.0.0:2019`) is
  flagged.
- `auto_https disable_redirects` and the other non-`off` values are not
  flagged — only `auto_https off` disables automatic HTTPS entirely.
- `reverse_proxy` upstreams are classified precisely: `https://` needs a
  `header_up Host`; an explicit `http://` (or `h2c://`, or a bare remote
  address with no scheme) is plaintext; `localhost` / loopback backends
  and Unix sockets are not flagged as plaintext.
- A missing `encode` directive is **not** a finding — compression is
  optional.
- JSON configs are checked the same way: `admin.listen`, `logging` DEBUG
  level, `automatic_https.disable`, `tls_connection_policies`
  (`protocol_min` / `cipher_suites`), `headers` handlers, `reverse_proxy`
  transports (`tls`, `tls_insecure_skip_verify`, `headers.Host`),
  `file_server` `browse`, `php_fastcgi` / `try_files` handlers,
  `rate_limit` and `metrics` handlers, and `0.0.0.0` listen addresses.

## Tests

```
python3 -m unittest discover -s tests -v
```

110 tests, all passing. They cover every rule (each rule fires on a planted
bad config and stays silent on the clean fixture), the Caddyfile parser
(global options, site blocks, matchers, snippets, file imports, glob
imports, import loops, missing imports), JSON configs (admin, logging,
TLS policies, handlers), CLI exit codes, output formats and the
`--severity` / `--fix` flags, and the exact demo counts on the fixtures.

## License

Apache License 2.0. See [LICENSE](LICENSE).
