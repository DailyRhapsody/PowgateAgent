"""Django middleware (sync). Put it early in MIDDLEWARE, before CsrfViewMiddleware:

    MIDDLEWARE = [
        "django.middleware.security.SecurityMiddleware",
        "powgate.django_middleware.PowGateMiddleware",
        ...
    ]
    POWGATE_SECRET = os.environ["POWGATE_SECRET"]
    POWGATE_CONFIG = {"difficulty": 4, "rateLimit": {"limit": 120, "windowMs": 60000}}

Gate endpoints (/__powgate/verify etc.) are answered by the middleware directly, so no
urls.py entries are needed; for async Django (ASGI) wrap your ASGI app with PowGateASGI
or the middleware still works because Django runs sync middleware in its async layer.
"""

from __future__ import annotations

from http.cookies import SimpleCookie
from typing import Any, Dict, Optional

from .gate import Gate, Request, Response, json_response


class PowGateMiddleware:
    sync_capable = True
    async_capable = False

    def __init__(self, get_response: Any) -> None:
        self.get_response = get_response
        from django.conf import settings  # imported lazily so the package works without Django

        cfg: Dict[str, Any] = dict(getattr(settings, "POWGATE_CONFIG", {}) or {})
        secret = getattr(settings, "POWGATE_SECRET", None) or cfg.get("secret")
        if secret:
            cfg["secret"] = secret
        self.gate = Gate(**cfg)

    @staticmethod
    def _build_request(request: Any, body: bytes = b"") -> Request:
        try:
            headers = {str(k).lower(): str(v) for k, v in request.headers.items()}
        except Exception:
            meta = getattr(request, "META", {})
            headers = {}
            for k, v in meta.items():
                if k.startswith("HTTP_"):
                    headers[k[5:].lower().replace("_", "-")] = str(v)
            if meta.get("CONTENT_TYPE"):
                headers["content-type"] = str(meta["CONTENT_TYPE"])
        try:
            cookies = {str(k): str(v) for k, v in request.COOKIES.items()}
        except Exception:
            cookies = {}
        return Request(
            method=getattr(request, "method", "GET"),
            path=getattr(request, "path", "/") or "/",
            query=getattr(request, "META", {}).get("QUERY_STRING", ""),
            headers=headers,
            cookies=cookies,
            body=body,
            peer_ip=getattr(request, "META", {}).get("REMOTE_ADDR"),
            scheme=getattr(request, "scheme", "http"),
        )

    @staticmethod
    def _django_response(resp: Response) -> Any:
        from django.http import HttpResponse

        out = HttpResponse(resp.body, status=resp.status, content_type=resp.headers.get("content-type", "application/octet-stream"))
        for k, v in resp.headers.items():
            if k.lower() == "content-type":
                continue
            out[k] = v
        for cookie_str in resp.set_cookies:
            jar: SimpleCookie = SimpleCookie()
            jar.load(cookie_str)
            for name, morsel in jar.items():
                max_age_raw = morsel["max-age"]
                max_age: Optional[int] = None
                if max_age_raw not in ("", None):
                    try:
                        max_age = int(max_age_raw)
                    except Exception:
                        max_age = None
                out.set_cookie(
                    name,
                    morsel.value,
                    max_age=max_age,
                    path=morsel["path"] or "/",
                    secure=bool(morsel["secure"]),
                    httponly=bool(morsel["httponly"]),
                    samesite=(morsel["samesite"] or "Lax"),
                )
        return out

    def __call__(self, request: Any) -> Any:
        path = getattr(request, "path", "/") or "/"
        method = (getattr(request, "method", "GET") or "GET").upper()
        gate = self.gate
        is_endpoint = path in (gate.verify_path, gate.stats_path, gate.metrics_path)

        if is_endpoint:
            try:
                body = request.body or b""
            except Exception:
                body = b""
            if len(body) > 1024 * 1024:
                return self._django_response(json_response({"error": "payload too large"}, 413))
            try:
                resp = gate.handle_endpoint(self._build_request(request, body))
            except Exception:
                resp = json_response({"error": "gate temporarily unavailable", "retry": True}, 503)
            return self._django_response(resp or json_response({"error": "not found"}, 404))

        if method not in ("GET", "HEAD"):
            return self.get_response(request)

        req = self._build_request(request)
        try:
            decision = gate.decide(req)
        except Exception:
            gate.stats["allowed"] += 1
            return self.get_response(request)

        action = decision.get("action")
        if action == "allow":
            gate.stats["allowed"] += 1
            return self.get_response(request)
        if action == "deny":
            return self._django_response(json_response({"error": "forbidden"}, 403))
        if action == "rate-limit":
            retry = str(int((gate.rate_limit["windowMs"] + 999) // 1000)) if gate.rate_limit else "60"
            return self._django_response(json_response({"error": "too many requests"}, 429, {"retry-after": retry}))
        return self._django_response(gate.challenge(req, decision))
