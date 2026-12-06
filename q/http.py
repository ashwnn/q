"""Small stdlib HTTP helper shared by scanners."""
from __future__ import annotations

import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass


@dataclass
class Response:
    url: str
    status: int
    headers: dict[str, str]  # lower-cased names; repeated headers joined with "\n"
    body: bytes
    error: str = ""

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def fetch(url: str, *, ua: str, timeout: float = 15, max_bytes: int = 5_000_000, method: str = "GET",
          headers: dict | None = None, follow: bool = True, verify: bool = True) -> Response:
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    handlers = [urllib.request.HTTPSHandler(context=ctx)]
    if not follow:
        handlers.append(_NoRedirect())
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, method=method, headers={"User-Agent": ua, "Accept": "*/*", **(headers or {})})
    try:
        with opener.open(req, timeout=timeout) as r:
            return Response(r.geturl(), r.status, _hdrs(r.headers), r.read(max_bytes))
    except urllib.error.HTTPError as e:
        return Response(url, e.code, _hdrs(e.headers), e.read(max_bytes) if e.fp else b"")
    except Exception as e:  # network errors are data, not crashes
        return Response(url, 0, {}, b"", error=f"{type(e).__name__}: {e}")


def _hdrs(msg) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in msg.items():
        k = k.lower()
        out[k] = f"{out[k]}\n{v}" if k in out else v
    return out
