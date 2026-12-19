"""WSGI middleware: works with Flask (wrap app.wsgi_app), Django (WSGI), Bottle, any WSGI app.

Usage (Flask):
    from powgate.wsgi import PowGateWSGI
    app.wsgi_app = PowGateWSGI(app.wsgi_app, secret=os.environ["POWGATE_SECRET"], difficulty=4)
"""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

from .gate import Gate, Request, Response, json_response, parse_cookie_header

STATUS_TEXT = {
    200: "OK", 400: "Bad Request", 403: "Forbidden", 405: "Method Not Allowed",
    413: "Payload Too Large", 429: "Too Many Requests", 500: "Internal Server Error",
    503: "Service Unavailable",
}


class BodyTooLarge(Exception):
    pass


def build_wsgi_request(environ: Dict[str, Any], *, read_body: bool = False, max_body: int = 10 * 1024 * 1024) -> Request:
    headers: Dict[str, str] = {}
    for k, v in environ.items():
        if k.startswith("HTTP_"):
            headers[k[5:].lower().replace("_", "-")] = str(v)
        elif k == "CONTENT_TYPE":
            headers["content-type"] = str(v)
        elif k == "CONTENT_LENGTH":
            headers["content-length"] = str(v)
    body = b""
    if read_body:
        try:
            length = int(environ.get("CONTENT_LENGTH") or 0)
        except Exception:
            length = 0
        if length > max_body:
            raise BodyTooLarge()
        if length > 0:
            stream = environ.get("wsgi.input")
            body = stream.read(length) if stream else b""
    cookies = parse_cookie_header(environ.get("HTTP_COOKIE"))
    return Request(
        method=environ.get("REQUEST_METHOD", "GET"),
        path=environ.get("PATH_INFO", "/") or "/",
        query=environ.get("QUERY_STRING", ""),
        headers=headers,
        cookies=cookies,
        body=body,
        peer_ip=environ.get("REMOTE_ADDR"),
        scheme=environ.get("wsgi.url_scheme", "http"),
    )


class PowGateWSGI:
    def __init__(self, app: Callable, **options: Any) -> None:
        self.app = app
        self.gate = Gate(**options)

    def _send(self, resp: Response, start_response: Callable) -> List[bytes]:
        headers = [(k, v) for k, v in resp.headers.items()]
        for c in resp.set_cookies:
            headers.append(("Set-Cookie", c))
        start_response(f"{resp.status} {STATUS_TEXT.get(resp.status, 'OK')}", headers)
        return [resp.body]

    def __call__(self, environ: Dict[str, Any], start_response: Callable) -> List[bytes]:
        path = environ.get("PATH_INFO", "/") or "/"
        method = (environ.get("REQUEST_METHOD") or "GET").upper()
        gate = self.gate
        is_endpoint = path in (gate.verify_path, gate.stats_path, gate.metrics_path)

        try:
            if is_endpoint:
                try:
                    request = build_wsgi_request(environ, read_body=True, max_body=1024 * 1024)
                except BodyTooLarge:
                    return self._send(json_response({"error": "payload too large"}, 413), start_response)
                try:
                    resp = gate.handle_endpoint(request)
                except Exception:
                    resp = json_response({"error": "gate temporarily unavailable", "retry": True}, 503)
                return self._send(resp or json_response({"error": "not found"}, 404), start_response)

            if method not in ("GET", "HEAD"):
                return self.app(environ, start_response)  # bodies are never touched for pass-through

            request = build_wsgi_request(environ)
            try:
                decision = gate.decide(request)
            except Exception:
                gate.stats["allowed"] += 1
                return self.app(environ, start_response)  # fail-open

            action = decision.get("action")
            if action == "allow":
                gate.stats["allowed"] += 1
                return self.app(environ, start_response)
            if action == "deny":
                return self._send(json_response({"error": "forbidden"}, 403), start_response)
            if action == "rate-limit":
                retry = str(int((gate.rate_limit["windowMs"] + 999) // 1000)) if gate.rate_limit else "60"
                return self._send(json_response({"error": "too many requests"}, 429, {"retry-after": retry}), start_response)
            return self._send(gate.challenge(request, decision), start_response)
        except Exception:
            # Unexpected error in the gate layer: fail open to the application.
            try:
                return self.app(environ, start_response)
            except Exception:
                return self._send(json_response({"error": "server error"}, 500), start_response)
