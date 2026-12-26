"""CLI: fetching lives here; scoring lives in audit.py and stays offline-testable."""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

from .audit import audit_headers, render_text


def fetch(url: str, timeout: float = 10.0):
    """Return (final_url, header_pairs, set_cookie_values)."""
    req = urllib.request.Request(url, headers={"User-Agent": "web-header-audit/0.1"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        pairs = list(resp.headers.items())
        cookies = resp.headers.get_all("Set-Cookie") or []
        return resp.geturl(), pairs, cookies


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="web-header-audit",
        description="Audit security response headers. Only audit sites you own "
                    "or are authorized to test.")
    p.add_argument("url", nargs="?", help="URL to audit, e.g. https://example.com")
    p.add_argument("--headers-file",
                   help="offline mode: JSON file {url, headers, cookies} to audit")
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("--json", action="store_true", help="print JSON instead of text")
    p.add_argument("--fail-under", type=float, default=None,
                   help="exit 1 if the score is below this value (for CI)")
    args = p.parse_args(argv)

    if args.headers_file:
        try:
            data = json.loads(Path(args.headers_file).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error: cannot read headers file: {exc}", file=sys.stderr)
            return 2
        result = audit_headers(data.get("headers", {}), url=data.get("url", ""),
                               cookies=data.get("cookies"))
    elif args.url:
        url = args.url if "://" in args.url else "https://" + args.url
        try:
            final_url, pairs, cookies = fetch(url, timeout=args.timeout)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            print(f"error: could not fetch {url}: {exc}", file=sys.stderr)
            return 2
        result = audit_headers(pairs, url=final_url, cookies=cookies)
    else:
        p.error("give a URL or --headers-file")

    print(json.dumps(result.to_dict(), indent=2) if args.json else render_text(result),
          end="" if not args.json else "\n")
    if args.fail_under is not None and result.score < args.fail_under:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
