"""Self-contained challenge page (same assets/copy as the JS implementation)."""

from __future__ import annotations

import html as _html
import json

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


SOLVER_SOURCE = r"""
(function () {
  var cfg = window.__POWGATE__ || {};
  var K = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }
  function sha256hex(s) {
    var i, j;
    var bytes = [];
    for (i = 0; i < s.length; i++) {
      var code = s.charCodeAt(i);
      if (code < 128) bytes.push(code);
      else if (code < 2048) { bytes.push(192 | (code >> 6), 128 | (code & 63)); }
      else { bytes.push(224 | (code >> 12), 128 | ((code >> 6) & 63), 128 | (code & 63)); }
    }
    var l = bytes.length;
    var total = ((l + 9 + 63) >> 6) << 6;
    var buf = new Uint8Array(total);
    for (i = 0; i < l; i++) buf[i] = bytes[i];
    buf[l] = 128;
    var dv = new DataView(buf.buffer);
    var bits = l * 8;
    dv.setUint32(total - 8, Math.floor(bits / 4294967296));
    dv.setUint32(total - 4, bits >>> 0);
    var h0=0x6a09e667,h1=0xbb67ae85,h2=0x3c6ef372,h3=0xa54ff53a,h4=0x510e527f,h5=0x9b05688c,h6=0x1f83d9ab,h7=0x5be0cd19;
    var w = new Uint32Array(64);
    for (var off = 0; off < total; off += 64) {
      for (i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4);
      for (i = 16; i < 64; i++) {
        var a15 = w[i - 15], a2 = w[i - 2];
        var s0 = rotr(a15, 7) ^ rotr(a15, 18) ^ (a15 >>> 3);
        var s1 = rotr(a2, 17) ^ rotr(a2, 19) ^ (a2 >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      var a=h0,b=h1,c=h2,d=h3,e=h4,f=h5,g=h6,h=h7;
      for (i = 0; i < 64; i++) {
        var S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        var ch = (e & f) ^ (~e & g);
        var t1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
        var S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
    }
    var out = new Uint8Array(32);
    var odv = new DataView(out.buffer);
    odv.setUint32(0,h0); odv.setUint32(4,h1); odv.setUint32(8,h2); odv.setUint32(12,h3);
    odv.setUint32(16,h4); odv.setUint32(20,h5); odv.setUint32(24,h6); odv.setUint32(28,h7);
    var hex = '';
    for (i = 0; i < 32; i++) hex += (out[i] < 16 ? '0' : '') + out[i].toString(16);
    return hex;
  }

  var status = document.getElementById('pg-status');
  var bar = document.getElementById('pg-bar');
  var t = cfg.text || {};
  var prefix = new Array((cfg.difficulty | 0) + 1).join('0');
  var expected = Math.pow(16, cfg.difficulty | 0);
  var max = Math.max(500000, Math.round(expected * 8));
  var i = 0;
  function setStatus(msg) { if (status) status.textContent = msg; }
  function setBar(frac) { if (bar) bar.style.width = Math.max(4, Math.min(100, Math.round(frac * 100))) + '%'; }

  function fail(msg) { setStatus(msg); setBar(0); var b = document.getElementById('pg-retry'); if (b) b.style.display = 'inline-block'; }

  function submit(counter) {
    setStatus(t.retrying || '');
    var done = function (ok) {
      if (ok) { window.location.reload(); }
      else { fail(t.rejected || 'Verification failed'); }
    };
    try {
      fetch(cfg.verify, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ counter: counter })
      }).then(function (r) { done(r.ok); }).catch(function () { fail(t.network || 'Network error'); });
    } catch (e) { fail(t.network || 'Network error'); }
  }

  function tick() {
    var end = Math.min(max, i + 12000);
    for (; i < end; i++) {
      var c = String(i);
      if (sha256hex(cfg.nonce + ':' + c).indexOf(prefix) === 0) { submit(c); return; }
    }
    setBar(i / max);
    if (i >= max) { fail(t.timeout || 'Timed out'); return; }
    setTimeout(tick, 0);
  }

  var retry = document.getElementById('pg-retry');
  if (retry) retry.addEventListener('click', function () { window.location.reload(); });
  setStatus(t.working || '');
  setTimeout(tick, 30);
})();
"""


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
        f'<script>{SOLVER_SOURCE}</script>\n'
        '</body>\n</html>'
    )
