"""ASGI middleware for FastAPI / Starlette / any ASGI app.

Usage (FastAPI / Starlette):
    from powgate.asgi import PowGateASGI
    app.add_middleware(PowGateASGI, secret=os.environ["POWGATE_SECRET"], difficulty=4)
"""

from __future__ import annotations

from typing import Any, Awaitable, Callable, Dict, List, Tuple

from .gate import Gate, Request, Response, json_response, parse_cookie_header
from .wsgi import BodyTooLarge


async def _read_body(receive: Callable, max_body: int) -> bytes:
    chunks: List[bytes] = []
    size = 0
    while True:
        message = await receive()
        if message.get("type") != "http.request":
            break
        chunk = message.get("body") or b""
        size += len(chunk)
        if size > max_body:
            raise BodyTooLarge()
        chunks.append(chunk)
        if not message.get("more_body"):
            break
    return b"".join(chunks)


async def _send_response(send: Callable, resp: Response, method: str = "GET") -> None:
    headers: List[Tuple[bytes, bytes]] = []
    for k, v in resp.headers.items():
        headers.append((k.lower().encode("latin-1"), str(v).encode("latin-1")))
    for c in resp.set_cookies:
        headers.append((b"set-cookie", c.encode("latin-1")))
    await send({"type": "http.response.start", "status": resp.status, "headers": headers})
    body = b"" if method.upper() == "HEAD" else resp.body
    await send({"type": "http.response.body", "body": body})


class PowGateASGI:
    def __init__(self, app: Callable, **options: Any) -> None:
        self.app = app
        self.gate = Gate(**options)

    async def __call__(self, scope: Dict[str, Any], receive: Callable, send: Callable) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        headers: Dict[str, str] = {}
        raw_headers = scope.get("headers") or []
        for k, v in raw_headers:
            headers[k.decode("latin-1").lower()] = v.decode("latin-1")
        path = scope.get("path", "/") or "/"
        method = (scope.get("method") or "GET").upper()
        cookie_header = headers.get("cookie")
        cookies = parse_cookie_header(cookie_header)
        client = scope.get("client") or [None]
        peer_ip = client[0] if client else None
        scheme = scope.get("scheme", "http")
        gate = self.gate
        is_endpoint = path in (gate.verify_path, gate.stats_path, gate.metrics_path)

        def make_request(body: bytes = b"") -> Request:
            return Request(
                method=method, path=path, query=scope.get("query_string", b"").decode("latin-1"),
                headers=headers, cookies=cookies, body=body, peer_ip=peer_ip, scheme=scheme,
            )

        if is_endpoint:
            try:
                body = await _read_body(receive, 1024 * 1024)
            except BodyTooLarge:
                await _send_response(send, json_response({"error": "payload too large"}, 413), method)
                return
            try:
                resp = gate.handle_endpoint(make_request(body)) or json_response({"error": "not found"}, 404)
            except Exception:
                resp = json_response({"error": "gate temporarily unavailable", "retry": True}, 503)
            await _send_response(send, resp, method)
            return

        if method not in ("GET", "HEAD"):
            await self.app(scope, receive, send)
            return

        request = make_request()
        try:
            decision = gate.decide(request)
        except Exception:
            gate.stats["allowed"] += 1
            await self.app(scope, receive, send)
            return

        action = decision.get("action")
        if action == "allow":
            gate.stats["allowed"] += 1
            await self.app(scope, receive, send)
            return
        if action == "deny":
            await _send_response(send, json_response({"error": "forbidden"}, 403), method)
            return
        if action == "rate-limit":
            retry = str(int((gate.rate_limit["windowMs"] + 999) // 1000)) if gate.rate_limit else "60"
            await _send_response(send, json_response({"error": "too many requests"}, 429, {"retry-after": retry}), method)
            return
        await _send_response(send, gate.challenge(request, decision), method)


# Convenience alias
PowGateASGIMiddleware = PowGateASGI
