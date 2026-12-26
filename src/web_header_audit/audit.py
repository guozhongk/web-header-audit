"""Pure scoring logic: headers in, findings out. No network access here,
so every rule can be unit-tested offline with plain dictionaries."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from urllib.parse import urlparse

GOOD_REFERRER = {"no-referrer", "same-origin", "strict-origin",
                 "strict-origin-when-cross-origin", "origin",
                 "origin-when-cross-origin"}


@dataclass
class Finding:
    check: str
    status: str          # "pass" | "warn" | "fail"
    points: float
    max_points: float
    detail: str
    recommendation: str = ""

    def to_dict(self):
        return asdict(self)


@dataclass
class AuditResult:
    url: str
    score: float
    grade: str
    findings: list = field(default_factory=list)

    def to_dict(self):
        return {"url": self.url, "score": round(self.score, 1), "grade": self.grade,
                "findings": [f.to_dict() for f in self.findings]}


def _normalize(headers) -> dict:
    """Accept {name: value} or [(name, value), ...]; keys lower-cased."""
    items = headers.items() if isinstance(headers, dict) else headers
    out = {}
    for name, value in items:
        out.setdefault(name.strip().lower(), []).append(str(value).strip())
    return out


def _first(h, name):
    values = h.get(name)
    return values[0] if values else None


def _parse_csp(value: str) -> dict:
    directives = {}
    for part in value.split(";"):
        tokens = part.strip().split()
        if tokens:
            directives[tokens[0].lower()] = tokens[1:]
    return directives


def _grade(score: float) -> str:
    for limit, grade in ((90, "A"), (75, "B"), (60, "C"), (40, "D")):
        if score >= limit:
            return grade
    return "F"


def audit_headers(headers, url: str = "", cookies=None) -> AuditResult:
    """Score a response's security headers out of 100.

    headers: dict or list of (name, value) pairs.
    cookies: list of raw Set-Cookie strings (defaults to any in headers).
    """
    h = _normalize(headers)
    is_https = urlparse(url).scheme.lower() == "https" if url else False
    if cookies is None:
        cookies = h.get("set-cookie", [])
    findings = []

    # --- HSTS (15) ---
    hsts = _first(h, "strict-transport-security")
    if not is_https:
        findings.append(Finding("hsts", "fail", 0, 15,
            "Site is not served over HTTPS, so HSTS cannot protect it.",
            "Serve the site over HTTPS, then add Strict-Transport-Security."))
    elif not hsts:
        findings.append(Finding("hsts", "fail", 0, 15,
            "Strict-Transport-Security header is missing.",
            "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains"))
    else:
        max_age = 0
        for part in hsts.split(";"):
            part = part.strip().lower()
            if part.startswith("max-age="):
                try:
                    max_age = int(part.split("=", 1)[1])
                except ValueError:
                    max_age = 0
        if max_age >= 15552000:  # 180 days
            findings.append(Finding("hsts", "pass", 15, 15, f"HSTS max-age={max_age}."))
        elif max_age > 0:
            findings.append(Finding("hsts", "warn", 8, 15,
                f"HSTS max-age={max_age} is shorter than 180 days.",
                "Raise max-age to at least 31536000 once HTTPS is stable."))
        else:
            findings.append(Finding("hsts", "warn", 4, 15,
                "HSTS header present but max-age is missing or zero.",
                "Set a positive max-age, e.g. max-age=31536000."))

    # --- CSP (25) ---
    csp_raw = _first(h, "content-security-policy")
    csp = _parse_csp(csp_raw) if csp_raw else {}
    if not csp_raw:
        findings.append(Finding("csp", "fail", 0, 25,
            "Content-Security-Policy header is missing.",
            "Start with a report-only policy, then enforce e.g. "
            "default-src 'self'; object-src 'none'; base-uri 'self'."))
    else:
        points, notes = 25.0, []
        script_src = csp.get("script-src", csp.get("default-src", []))
        if "'unsafe-inline'" in script_src:
            points -= 8; notes.append("script-src allows 'unsafe-inline'")
        if "'unsafe-eval'" in script_src:
            points -= 5; notes.append("script-src allows 'unsafe-eval'")
        if "default-src" not in csp and "script-src" not in csp:
            points -= 6; notes.append("no default-src or script-src directive")
        if "object-src" not in csp and "default-src" not in csp:
            points -= 3; notes.append("object-src is not restricted")
        points = max(points, 0)
        status = "pass" if points >= 22 else "warn"
        findings.append(Finding("csp", status, points, 25,
            "CSP present" + (": " + "; ".join(notes) if notes else " with no common weaknesses."),
            "" if status == "pass" else
            "Remove unsafe-inline/unsafe-eval (use nonces or hashes) and restrict object-src."))

    # --- X-Content-Type-Options (10) ---
    xcto = (_first(h, "x-content-type-options") or "").lower()
    if xcto == "nosniff":
        findings.append(Finding("x-content-type-options", "pass", 10, 10, "nosniff is set."))
    else:
        findings.append(Finding("x-content-type-options", "fail", 0, 10,
            "X-Content-Type-Options: nosniff is missing.",
            "Add: X-Content-Type-Options: nosniff"))

    # --- Referrer-Policy (10) ---
    ref = (_first(h, "referrer-policy") or "").lower()
    ref_value = ref.split(",")[-1].strip()
    if ref_value in GOOD_REFERRER:
        findings.append(Finding("referrer-policy", "pass", 10, 10,
            f"Referrer-Policy: {ref_value}."))
    elif ref:
        findings.append(Finding("referrer-policy", "warn", 4, 10,
            f"Referrer-Policy '{ref}' may leak full URLs cross-origin.",
            "Use strict-origin-when-cross-origin or stricter."))
    else:
        findings.append(Finding("referrer-policy", "fail", 0, 10,
            "Referrer-Policy header is missing.",
            "Add: Referrer-Policy: strict-origin-when-cross-origin"))

    # --- Permissions-Policy (10) ---
    if _first(h, "permissions-policy"):
        findings.append(Finding("permissions-policy", "pass", 10, 10,
            "Permissions-Policy is set."))
    else:
        findings.append(Finding("permissions-policy", "fail", 0, 10,
            "Permissions-Policy header is missing.",
            "Disable features you do not use, e.g. "
            "Permissions-Policy: camera=(), microphone=(), geolocation=()"))

    # --- Frame protection (15) ---
    xfo = (_first(h, "x-frame-options") or "").upper()
    frame_ancestors = csp.get("frame-ancestors")
    if xfo in {"DENY", "SAMEORIGIN"} or frame_ancestors is not None:
        via = "CSP frame-ancestors" if frame_ancestors is not None else f"X-Frame-Options: {xfo}"
        findings.append(Finding("frame-protection", "pass", 15, 15,
            f"Clickjacking protection via {via}."))
    else:
        findings.append(Finding("frame-protection", "fail", 0, 15,
            "No X-Frame-Options or CSP frame-ancestors directive.",
            "Add X-Frame-Options: SAMEORIGIN or CSP frame-ancestors 'self'."))

    # --- Cookies (15) ---
    if not cookies:
        findings.append(Finding("cookies", "pass", 15, 15, "No cookies were set."))
    else:
        ratios, problems = [], []
        for raw in cookies:
            parts = [p.strip() for p in raw.split(";")]
            name = parts[0].split("=", 1)[0] if parts else "?"
            attrs = {p.split("=", 1)[0].strip().lower() for p in parts[1:]}
            checks = {"secure": "secure" in attrs, "httponly": "httponly" in attrs,
                      "samesite": "samesite" in attrs}
            ratios.append(sum(checks.values()) / len(checks))
            missing = [k for k, ok in checks.items() if not ok]
            if missing:
                problems.append(f"{name} missing {', '.join(missing)}")
        points = round(15 * (sum(ratios) / len(ratios)), 1)
        status = "pass" if points >= 14 else ("warn" if points > 0 else "fail")
        findings.append(Finding("cookies", status, points, 15,
            "; ".join(problems) if problems else "All cookies set Secure, HttpOnly and SameSite.",
            "" if status == "pass" else
            "Set Secure; HttpOnly; SameSite=Lax (or Strict) on session cookies."))

    score = sum(f.points for f in findings)
    return AuditResult(url=url, score=score, grade=_grade(score), findings=findings)


def render_text(result: AuditResult) -> str:
    lines = [f"Security header audit for {result.url or '(offline headers)'}",
             f"Score: {result.score:.0f}/100  Grade: {result.grade}", ""]
    mark = {"pass": "[ok]  ", "warn": "[warn]", "fail": "[fail]"}
    for f in result.findings:
        lines.append(f"{mark[f.status]} {f.check} ({f.points:g}/{f.max_points:g}) - {f.detail}")
        if f.recommendation:
            lines.append(f"       fix: {f.recommendation}")
    return "\n".join(lines) + "\n"
