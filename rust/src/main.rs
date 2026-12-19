//! powgate-proxy CLI — standalone reverse proxy in front of any HTTP origin.
//!
//! Usage:
//!   powgate-proxy --upstream http://127.0.0.1:3000 [--port 8787] [--host 127.0.0.1]
//!                 [--policy site.json] [--audit audit.jsonl]
//!   POWGATE_SECRET=... powgate-proxy --policy site.json
//!
//! Upstreams must be plain http:// (terminate TLS at nginx/Caddy in front, as with the JS CLI).

use powgate_proxy::{
    http_forward, parse_cookie_header, AuditLog, Gate, GateConfig, GateRequest, GateResponse,
    VERSION,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::ToSocketAddrs;
use std::sync::Arc;
use std::thread;
use tiny_http::{Header, Response, Server, StatusCode};

fn usage() -> String {
    format!(
        "powgate-proxy {} — standalone proof-of-work gate reverse proxy (Rust)\n\n\
Usage:\n  powgate-proxy --upstream http://127.0.0.1:3000 [--port 8787] [--host 127.0.0.1] [--audit audit.jsonl]\n  powgate-proxy --policy site.json [--port ..] [--host ..] [--audit ..]\n  powgate-proxy --version | --help\n\n\
Environment:\n  POWGATE_SECRET   HMAC secret (wins over policy file); required (>=16 chars)\n\n\
Policy: same JSON shape/options as the Python powgate package (gate.difficulty, allowPaths, trustedProxies,\n\
clientIpHeader, rateLimit, ...). Proxy keys: upstream, upstreams{{Host: url}}, port, host, maxBodyBytes.\n\
Scope: fixed difficulty + violation escalation + shadow counters; Thompson adaptive promotion remains in JS/Python.",
        VERSION
    )
}

fn parse_args() -> HashMap<String, String> {
    let mut out: HashMap<String, String> = HashMap::new();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if let Some(key) = a.strip_prefix("--") {
            let next = args.get(i + 1);
            match next {
                Some(v) if !v.starts_with("--") => {
                    out.insert(key.to_string(), v.clone());
                    i += 2;
                }
                _ => {
                    out.insert(key.to_string(), "true".to_string());
                    i += 1;
                }
            }
        } else {
            i += 1;
        }
    }
    out
}

fn respond(request: tiny_http::Request, resp: GateResponse) {
    let mut out = Response::from_data(resp.body).with_status_code(StatusCode(resp.status));
    for (k, v) in &resp.headers {
        if let Ok(h) = Header::from_bytes(k.as_bytes(), v.as_bytes()) {
            out.add_header(h);
        }
    }
    for c in &resp.set_cookies {
        if let Ok(h) = Header::from_bytes(&b"Set-Cookie"[..], c.as_bytes()) {
            out.add_header(h);
        }
    }
    let _ = request.respond(out);
}

fn json_error(status: u16, message: &str) -> GateResponse {
    GateResponse {
        status,
        headers: vec![("content-type".to_string(), "application/json; charset=utf-8".to_string())],
        set_cookies: vec![],
        body: json!({"error": message}).to_string().into_bytes(),
    }
}

fn pick_upstream(cfg: &GateConfig, host_header: &str) -> Option<String> {
    let host = host_header.split(':').next().unwrap_or("").to_lowercase();
    if let Some(u) = cfg.upstreams.get(&host) {
        return Some(u.clone());
    }
    cfg.upstream.clone()
}

fn handle(mut request: tiny_http::Request, gate: Arc<Gate>) {
    let raw_url = request.url().to_string();
    let (path, query) = match raw_url.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (raw_url.clone(), String::new()),
    };
    let method = request.method().as_str().to_uppercase();
    let mut headers: HashMap<String, String> = HashMap::new();
    for h in request.headers() {
        let k = h.field.as_str().as_str().to_lowercase();
        let v = h.value.as_str().to_string();
        headers.entry(k).and_modify(|e| {
            e.push_str(", ");
            e.push_str(&v);
        }).or_insert(v);
    }
    let cookies = parse_cookie_header(headers.get("cookie").map(|s| s.as_str()).unwrap_or(""));
    let peer_ip = request.remote_addr().map(|a| a.ip().to_string());
    let scheme = headers.get("x-forwarded-proto").map(|s| s.split(',').next().unwrap_or("http").trim().to_string()).filter(|s| !s.is_empty()).unwrap_or_else(|| "http".to_string());

    let cfg = &gate.cfg;
    let is_endpoint = path == cfg.verify_path || path == cfg.stats_path || path == cfg.metrics_path;
    let need_body = is_endpoint || (method != "GET" && method != "HEAD");
    let limit = if is_endpoint { 1024 * 1024 } else { cfg.max_body_bytes };

    let mut body = Vec::new();
    if need_body {
        let mut buf = Vec::new();
        if let Err(e) = request.as_reader().read_to_end(&mut buf) {
            return respond(request, json_error(400, &format!("read body: {}", e)));
        }
        if buf.len() > limit {
            return respond(request, json_error(413, "payload too large"));
        }
        body = buf;
    }

    let req = GateRequest {
        method: method.clone(),
        path: path.clone(),
        query,
        headers,
        cookies,
        body: body.clone(),
        peer_ip,
        scheme,
    };

    if is_endpoint {
        let resp = gate.handle_request(&req).unwrap_or_else(|| json_error(404, "not found"));
        return respond(request, resp);
    }

    let (decision, immediate) = gate.decide(&req);
    if let Some(resp) = immediate {
        return respond(request, resp);
    }
    if decision.get("action").and_then(|v| v.as_str()) != Some("allow") {
        return respond(request, json_error(403, "forbidden"));
    }
    gate.note_allowed();

    let upstream = match pick_upstream(cfg, req.header("host")) {
        Some(u) => u,
        None => return respond(request, json_error(502, "no upstream configured")),
    };

    let raw = match http_forward(&upstream, &req, &body) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("[powgate-proxy] upstream error: {}", e);
            return respond(request, json_error(502, &format!("bad gateway: {}", e)));
        }
    };

    let upstream_origin = format!("http://{}", upstream.trim_start_matches("http://").split('/').next().unwrap_or(""));
    let original_host = req.header("host").to_string();
    let proto = if req.scheme.is_empty() { "http" } else { req.scheme.as_str() };
    let mut resp_headers: Vec<(String, String)> = Vec::new();
    for (k, v) in &raw.headers {
        let lk = k.to_lowercase();
        if matches!(lk.as_str(), "connection" | "keep-alive" | "transfer-encoding" | "content-length" | "te" | "trailer" | "upgrade") {
            continue;
        }
        if lk == "location" && !original_host.is_empty() && v.starts_with(&upstream_origin) {
            let rest = &v[upstream_origin.len()..];
            resp_headers.push((k.clone(), format!("{}://{}{}", proto, original_host, rest)));
            continue;
        }
        resp_headers.push((k.clone(), v.clone()));
    }
    let resp = GateResponse { status: raw.status, headers: resp_headers, set_cookies: vec![], body: raw.body };
    respond(request, resp);
}

fn main() {
    let args = parse_args();
    if args.contains_key("help") || args.contains_key("h") {
        println!("{}", usage());
        return;
    }
    if args.contains_key("version") || args.contains_key("V") {
        println!("{}", VERSION);
        return;
    }
    if let Some(secret) = args.get("secret") {
        std::env::set_var("POWGATE_SECRET", secret);
    }

    let policy_path = args.get("policy");
    let mut policy: Value = match policy_path {
        Some(p) => {
            let text = std::fs::read_to_string(p).unwrap_or_else(|e| {
                eprintln!("powgate-proxy: cannot read policy {}: {}", p, e);
                std::process::exit(1);
            });
            serde_json::from_str(&text).unwrap_or_else(|e| {
                eprintln!("powgate-proxy: invalid policy JSON: {}", e);
                std::process::exit(1);
            })
        }
        None => json!({"gate": {}}),
    };

    // CLI overrides for proxy-level keys
    if let Some(obj) = policy.as_object_mut() {
        if let Some(u) = args.get("upstream") {
            obj.insert("upstream".to_string(), json!(u));
        }
        if let Some(p) = args.get("port") {
            if let Ok(n) = p.parse::<u16>() {
                obj.insert("port".to_string(), json!(n));
            }
        }
        if let Some(h) = args.get("host") {
            obj.insert("host".to_string(), json!(h));
        }
        if !obj.contains_key("gate") && !obj.contains_key("secret") {
            // flat policy (or empty) — fill secret from env
            let env_secret = std::env::var("POWGATE_SECRET").unwrap_or_default();
            obj.insert("secret".to_string(), json!(env_secret));
        } else if let Some(Value::Object(gate)) = obj.get_mut("gate") {
            if !gate.contains_key("secret") {
                if let Ok(s) = std::env::var("POWGATE_SECRET") {
                    gate.insert("secret".to_string(), json!(s));
                }
            }
        }
    }

    let cfg = GateConfig::from_policy_json(&policy).unwrap_or_else(|e| {
        eprintln!("powgate-proxy: {}", e);
        std::process::exit(1);
    });
    if cfg.upstream.is_none() && cfg.upstreams.is_empty() {
        eprintln!("powgate-proxy: set --upstream <http://...> or `upstream`/`upstreams` in the policy file");
        std::process::exit(1);
    }

    let audit = match args.get("audit") {
        Some(path) => match AuditLog::open(path) {
            Ok(a) => Some(a),
            Err(e) => {
                eprintln!("powgate-proxy: {}", e);
                std::process::exit(1);
            }
        },
        None => None,
    };

    let listen = format!("{}:{}", cfg.host, cfg.port);
    if listen.to_socket_addrs().is_err() {
        eprintln!("powgate-proxy: invalid listen address {}", listen);
        std::process::exit(1);
    }
    let server = Server::http(&listen).unwrap_or_else(|e| {
        eprintln!("powgate-proxy: cannot bind {}: {}", listen, e);
        std::process::exit(1);
    });

    println!("powgate-proxy {} listening on http://{}", VERSION, listen);
    println!(
        "gate: difficulty={} mode={} policyHash={} upstream={}{}",
        cfg.base,
        if cfg.adaptive_shadow { "shadow" } else if cfg.adaptive_enabled { "on" } else { "off" },
        &cfg.policy_hash[..12.min(cfg.policy_hash.len())],
        cfg.upstream.clone().unwrap_or_else(|| format!("{} hosts", cfg.upstreams.len())),
        if args.contains_key("audit") { format!(" audit={}", args["audit"]) } else { String::new() }
    );
    let gate = Arc::new(Gate::new(cfg, audit));
    for request in server.incoming_requests() {
        let g = gate.clone();
        thread::spawn(move || handle(request, g));
    }
}
