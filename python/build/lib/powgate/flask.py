"""Flask helper: wraps app.wsgi_app with the WSGI middleware.

    from powgate.flask import init_app
    init_app(app, secret=os.environ["POWGATE_SECRET"], difficulty=4)
"""

from __future__ import annotations

from typing import Any

from .wsgi import PowGateWSGI


def init_app(app: Any, **options: Any) -> PowGateWSGI:
    middleware = PowGateWSGI(app.wsgi_app, **options)
    app.wsgi_app = middleware
    return middleware
