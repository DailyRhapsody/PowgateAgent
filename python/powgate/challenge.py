"""Self-contained challenge page (same assets/copy as the original JS implementation).

The browser-side PoW solver lives in solver.js next to this module; it is the ONLY
JavaScript in this repository and is required because the proof of work is computed
inside the visitor's browser.
"""

from __future__ import annotations

import html as _html
import json
from pathlib import Path

TEXT = {
    "en": {
        "title": "One moment — checking your browser",
        "body": "This site uses a small proof-of-work check to keep bulk scrapers out. It runs in your browser and usually takes under a second.",
        "working": "Checking your browser…",
        "retrying": "Retrying…",
        "timeout": "This is taking longer than usual. Reload to try again.",
        "rejected": "Verification failed. Reload to try again.",
        "network": "Network error. Reload to try again.",
    },
    "zh": {
        "title": "稍等 — 正在校验浏览器",
        "body": "本站用一个轻量的工作量证明来拦住批量爬虫。计算在你的浏览器里完成，通常不到一秒。",
        "working": "正在校验浏览器…",
        "retrying": "正在重试…",
        "timeout": "用时超出预期，请刷新页面重试。",
        "rejected": "校验未通过，请刷新页面重试。",
        "network": "网络异常，请刷新页面重试。",
    },
}


def escape_html(s: str) -> str:
    return _html.escape(str(s), quote=True)


def pick_locale(accept_language: str) -> str:
    v = (accept_language or "").lstrip().lower()
    return "zh" if v.startswith("zh") and (len(v) == 2 or v[2] in "-_,; ") else "en"


def solver_source() -> str:
    return (Path(__file__).with_name("solver.js")).read_text(encoding="utf-8")


def render_challenge_page(nonce: str, difficulty: int, verify_path: str, locale: str = "en", site_name: str = "") -> str:
    loc = "zh" if locale == "zh" else "en"
    t = TEXT[loc]
    cfg = {
        "nonce": nonce,
        "difficulty": difficulty,
        "verify": verify_path,
        "text": {"working": t["working"], "retrying": t["retrying"], "timeout": t["timeout"], "rejected": t["rejected"], "network": t["network"]},
    }
    page_title = f"{t['title']} · {site_name}" if site_name else t["title"]
    cfg_json = json.dumps(cfg, ensure_ascii=False, separators=(",", ":")).replace("<", "\\u003c")
    return (
        '<!doctype html>\n'
        f'<html lang="{loc}">\n'
        '<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width,initial-scale=1">\n'
        '<meta name="robots" content="noindex">\n'
        f'<title>{escape_html(page_title)}</title>\n'
        '<style>\n'
        ':root{color-scheme:light dark}\n'
        '*{box-sizing:border-box}\n'
        'body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;font:15px/1.6 system-ui,-apple-system,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;background:#f6f7f9;color:#1c1e21}\n'
        '@media (prefers-color-scheme:dark){body{background:#0f1115;color:#e6e8eb}.card{background:#171a21;border-color:#2a2f3a!important}.track{background:#232833!important}}\n'
        '.card{max-width:420px;width:100%;background:#fff;border:1px solid #e3e6ea;border-radius:14px;padding:28px 26px;text-align:center}\n'
        'h1{font-size:17px;margin:0 0 10px;font-weight:600}\n'
        'p{margin:0 0 18px;color:#6b7280;font-size:14px}\n'
        '.track{height:6px;background:#eceff3;border-radius:99px;overflow:hidden;margin:16px 0 10px}\n'
        '#pg-bar{height:100%;width:4%;background:#4f7cff;transition:width .2s ease}\n'
        '#pg-status{font-size:13px;color:#6b7280;margin:0}\n'
        '#pg-retry{display:none;margin-top:14px;padding:8px 16px;border-radius:8px;border:1px solid #cfd5dd;background:transparent;color:inherit;font:inherit;cursor:pointer}\n'
        '</style>\n</head>\n<body>\n<main class="card">\n'
        f'<h1>{escape_html(t["title"])}</h1>\n'
        f'<p>{escape_html(t["body"])}</p>\n'
        '<div class="track"><div id="pg-bar"></div></div>\n'
        '<p id="pg-status" role="status" aria-live="polite"></p>\n'
        f'<button id="pg-retry" type="button">{"重试" if loc == "zh" else "Retry"}</button>\n'
        '</main>\n'
        f'<script>window.__POWGATE__={cfg_json};</script>\n'
        f'<script>{solver_source()}</script>\n'
        '</body>\n</html>'
    )
