"""Reference scanner: HTTP security headers and version disclosure on the target's root page."""
from __future__ import annotations

from ..finding import Finding

NAME = "headers"
DESCRIPTION = "missing/weak security headers, server version disclosure, cookie flags"

_REQUIRED = {
    "strict-transport-security": "medium",
    "content-security-policy": "medium",
    "x-content-type-options": "low",
    "referrer-policy": "low",
    "permissions-policy": "info",
}
_DISCLOSE = ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator")


def scan(target, ctx):
    r = ctx.fetch(target.url)
    if r.error or not r.status:
        yield Finding(NAME, target.name, "unreachable", "target unreachable", "high", {"error": r.error.split(":")[0]})
        return
    h = r.headers
    for name, sev in _REQUIRED.items():
        if name == "strict-transport-security" and not r.url.startswith("https://"):
            continue
        if name == "content-security-policy" and "content-security-policy-report-only" in h and name not in h:
            yield Finding(NAME, target.name, "csp-report-only", "CSP is report-only", "low")
            continue
        if name not in h:
            yield Finding(NAME, target.name, f"missing:{name}", f"missing {name}", sev)
    if "frame-ancestors" not in h.get("content-security-policy", "") and "x-frame-options" not in h:
        yield Finding(NAME, target.name, "clickjacking", "no frame-ancestors or X-Frame-Options", "low")
    csp = h.get("content-security-policy", "")
    weak = [t for t in ("'unsafe-inline'", "'unsafe-eval'") if t in csp]
    if weak:
        yield Finding(NAME, target.name, "csp-weak", "CSP allows " + " and ".join(weak), "low", {"tokens": weak})
    for name in _DISCLOSE:
        v = h.get(name, "")
        if v and any(c.isdigit() for c in v):
            yield Finding(NAME, target.name, f"disclose:{name}", f"{name} discloses version", "low", {"value": v})
    if h.get("access-control-allow-origin") == "*" and h.get("access-control-allow-credentials", "").lower() == "true":
        yield Finding(NAME, target.name, "cors-wildcard-creds", "CORS wildcard with credentials", "high")
    for c in filter(None, h.get("set-cookie", "").split("\n")):
        cname = c.split("=", 1)[0].strip()
        attrs = {a.strip().split("=")[0].lower() for a in c.split(";")[1:]}
        miss = sorted({"secure", "httponly", "samesite"} - attrs)
        if miss:
            yield Finding(NAME, target.name, f"cookie:{cname}", f"cookie {cname} missing {', '.join(miss)}", "low",
                          {"missing": miss})
