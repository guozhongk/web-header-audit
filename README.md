# web-header-audit

> 中文简介：检查网站的安全响应头（HSTS、CSP、X-Content-Type-Options、
> Referrer-Policy、Permissions-Policy、frame 防护）与 Cookie 安全属性，
> 给出 0–100 评分、等级和逐项修复建议。纯 Python 标准库，评分逻辑与网络层
> 分离，可完全离线测试。**只审计你自有或已获授权的站点。**

A small, dependency-free tool that audits the security response headers of a
website **you own or are authorized to test**, and explains how to fix what
is missing.

Checks (100 points total):

| Check | Points | What is verified |
| --- | ---: | --- |
| HSTS | 15 | HTTPS + `Strict-Transport-Security` with a long `max-age` |
| Content-Security-Policy | 25 | Present, no `unsafe-inline`/`unsafe-eval` in script sources |
| X-Content-Type-Options | 10 | `nosniff` |
| Referrer-Policy | 10 | A value that does not leak full URLs cross-origin |
| Permissions-Policy | 10 | Present |
| Frame protection | 15 | `X-Frame-Options` or CSP `frame-ancestors` |
| Cookies | 15 | `Secure`, `HttpOnly`, `SameSite` on every `Set-Cookie` |

## Quick start

Requires Python 3.10+. No third-party packages.

```bash
git clone https://github.com/guozhongk/web-header-audit.git
cd web-header-audit

# Audit a site you own
PYTHONPATH=src python -m web_header_audit https://example.com

# Offline demo with saved headers (no network)
PYTHONPATH=src python -m web_header_audit --headers-file examples/headers.json
```

Or install it: `pip install .` then run `web-header-audit <url>`.

## Usage

```text
web-header-audit [URL] [--headers-file FILE] [--timeout SECONDS]
                 [--json] [--fail-under SCORE]
```

- `--json` prints a machine-readable report (score, grade, per-check
  findings and recommendations).
- `--fail-under 80` exits with status 1 below the threshold, so it can gate
  a deployment pipeline for your own site.
- `--headers-file` audits a saved JSON snapshot
  (`{"url": ..., "headers": {...}, "cookies": [...]}`) without any request.

## Design

Fetching (`cli.fetch`, based on `urllib`) is deliberately separated from
scoring (`audit.audit_headers`, a pure function over header dictionaries).
That keeps every rule unit-testable offline and makes the scoring easy to
review or reuse in other tools.

## Responsible use

This tool sends a single ordinary GET request and inspects the response
headers. Only run it against sites you own or have permission to test, and
respect the target's terms of service and rate limits. A good header score
is one layer of defense — it does not prove a site is secure.

## Development

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

## Roadmap

- [ ] Report-only CSP (`Content-Security-Policy-Report-Only`) awareness
- [ ] TLS certificate expiry check for the audited host
- [ ] Markdown report output for security review notes

## License

MIT — see [LICENSE](LICENSE).
