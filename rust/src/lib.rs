//! powgate-proxy — standalone PoW gate reverse proxy (Rust).
//!
//! Wire-compatible with the Python `powgate` implementation (and the original Node version at v1.4.0):
//! - `powgate_seed` / `powgate_pass` cookies: base64url(JSON) + "." + hex HMAC-SHA256(secret, kind+":"+body)
//! - `/__powgate/verify`, `/__powgate/stats`, `/__powgate/metrics`
//! - policy option names (camelCase) and audit JSONL hash-chain (verifiable by JS `powgate agent verify`)
//!
//! Scope: fixed difficulty, violation-based escalation, shadow observation counters, IPv4/IPv6 CIDR,
//! trusted proxies, rate limits, audit log, proxy forwarding. Thompson-sampling adaptive promotion
//! remains in the JS/Python implementations.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub const DEFAULT_ALLOW_PATHS: &[&str] = &[
    "/.well-known/", "/robots.txt", "/favicon.ico", "/favicon.svg", "/sitemap.xml",
    "/feed", "/rss", "/atom.xml", "/llms.txt", "/manifest.webmanifest", "/apple-touch-icon",
];
pub const DEFAULT_ALLOW_BOTS: &[&str] = &[
    "googlebot", "bingbot", "duckduckbot", "baiduspider", "yandexbot", "applebot",
    "feedfetcher", "feedly", "inoreader", "netnewswire", "newsblur", "miniflux",
    "telegrambot", "slackbot", "slack-imgproxy", "twitterbot", "facebookexternalhit",
    "linkedinbot", "whatsapp", "discordbot", "pinterestbot", "redditbot",
];
pub const DEFAULT_ALLOW_EXTENSIONS: &[&str] = &[
    ".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
    ".avif", ".woff", ".woff2", ".ttf", ".otf", ".mp4", ".webm", ".mp3", ".ogg", ".pdf",
    ".zip", ".gz", ".br", ".txt", ".xml", ".json", ".wasm",
];

const ALLOWED_OPTIONS: &[&str] = &[
    "secret", "difficulty", "adaptive", "store", "seedTtlMs", "passTtlMs",
    "bindSeedToSubnet", "bindPassToSubnet", "passCookie", "seedCookie",
    "verifyPath", "statsPath", "metricsPath", "adminToken", "protectHtmlOnly",
    "allowPaths", "denyPaths", "allowBots", "allowExtensions", "allowIps", "denyIps",
    "rateLimit", "verifyRateLimit", "violationWindowSeconds", "armsTtlSeconds",
    "locale", "siteName", "clock", "rng", "ipResolver", "trustedProxies",
    "clientIpHeader", "secureCookies", "auditSink",
];

// ---------- small utilities ----------

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn sha256_hex(data: &str) -> String {
    let mut h = Sha256::new();
    h.update(data.as_bytes());
    hex_encode(&h.finalize())
}

fn hmac_hex(secret: &str, data: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("hmac key");
    mac.update(data.as_bytes());
    hex_encode(&mac.finalize().into_bytes())
}

fn random_hex(byte_len: usize) -> String {
    let mut buf = vec![0u8; byte_len];
    if let Ok(mut f) = File::open("/dev/urandom") {
        let _ = f.read_exact(&mut buf);
    }
    hex_encode(&buf)
}

fn secure_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

pub fn canonical_json(v: &Value) -> String {
    match v {
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string()),
        Value::Array(a) => format!("[{}]", a.iter().map(canonical_json).collect::<Vec<_>>().join(",")),
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .iter()
                .map(|k| format!("{}:{}", serde_json::to_string(k).unwrap(), canonical_json(&map[*k])))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}

// ---------- IP helpers ----------

pub fn normalize_ip(raw: &str) -> String {
    let mut s = raw.trim().to_string();
    if s.starts_with('[') && s.ends_with(']') {
        s = s[1..s.len() - 1].to_string();
    }
    if let Ok(IpAddr::V6(v6)) = s.parse::<IpAddr>() {
        if let Some(v4) = v6.to_ipv4_mapped() {
            return v4.to_string();
        }
    }
    s
}

fn parse_ipc(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u32::from(v4) as u128,
        IpAddr::V6(v6) => u128::from(v6),
    }
}

pub fn ip_in_cidr(ip_raw: &str, cidr_raw: &str) -> bool {
    let ip: IpAddr = match normalize_ip(ip_raw).parse() {
        Ok(v) => v,
        Err(_) => return false,
    };
    let c = normalize_ip(cidr_raw);
    let (addr_s, bits) = match c.split_once('/') {
        Some((a, b)) => (a.to_string(), b.parse::<u32>().ok()),
        None => (c.clone(), None),
    };
    let net: IpAddr = match addr_s.parse() {
        Ok(v) => v,
        Err(_) => return false,
    };
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let width = bits.unwrap_or(32);
            if width > 32 {
                return false;
            }
            if width == 0 {
                return true;
            }
            let mask = if width == 32 { u32::MAX } else { !0u32 << (32 - width) };
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let width = bits.unwrap_or(128);
            if width > 128 {
                return false;
            }
            if width == 0 {
                return true;
            }
            let shift = 128 - width;
            (u128::from(a) >> shift) == (u128::from(b) >> shift)
        }
        _ => false,
    }
}

pub fn ip_subnet(ip_raw: &str) -> String {
    let s = normalize_ip(ip_raw);
    if s.is_empty() || s == "unknown" {
        return "unknown".to_string();
    }
    match s.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            let o = v4.octets();
            format!("v4:{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        Ok(IpAddr::V6(v6)) => {
            let g = v6.segments();
            format!("v6:{:x}:{:x}:{:x}::/48", g[0], g[1], g[2])
        }
        Err(_) => "unknown".to_string(),
    }
}

pub fn verify_pow(nonce: &str, counter: &str, difficulty: u8) -> bool {
    if counter.is_empty() || counter.len() > 32 || !counter.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let h = sha256_hex(&format!("{}:{}", nonce, counter));
    h.starts_with(&"0".repeat(difficulty as usize))
}

pub fn solve_pow(nonce: &str, difficulty: u8, max_iterations: u64) -> Option<String> {
    let prefix = "0".repeat(difficulty as usize);
    for i in 0..max_iterations {
        let c = i.to_string();
        if sha256_hex(&format!("{}:{}", nonce, c)).starts_with(&prefix) {
            return Some(c);
        }
    }
    None
}

// ---------- config ----------

#[derive(Clone, Debug)]
pub struct RateCfg {
    pub limit: u64,
    pub window_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SecureMode {
    Auto,
    Always,
    Never,
}

#[derive(Clone, Debug)]
pub struct GateConfig {
    pub secret: String,
    pub difficulty: u8,
    pub base: u8,
    pub max: u8,
    pub adaptive_enabled: bool,
    pub adaptive_shadow: bool,
    pub violations_to_escalate: u32,
    pub seed_ttl_ms: u64,
    pub pass_ttl_ms: u64,
    pub bind_seed_to_subnet: bool,
    pub bind_pass_to_subnet: bool,
    pub pass_cookie: String,
    pub seed_cookie: String,
    pub verify_path: String,
    pub stats_path: String,
    pub metrics_path: String,
    pub admin_token: Option<String>,
    pub protect_html_only: bool,
    pub allow_paths: Vec<String>,
    pub deny_paths: Vec<String>,
    pub allow_bots: Vec<String>,
    pub allow_extensions: Vec<String>,
    pub allow_ips: Vec<String>,
    pub deny_ips: Vec<String>,
    pub trusted_proxies: Vec<String>,
    pub client_ip_header: Option<String>,
    pub secure_cookies: SecureMode,
    pub rate_limit: Option<RateCfg>,
    pub verify_rate_limit: Option<RateCfg>,
    pub violation_window_seconds: u64,
    pub locale: String,
    pub site_name: String,
    // proxy-level
    pub upstream: Option<String>,
    pub upstreams: BTreeMap<String, String>,
    pub port: u16,
    pub host: String,
    pub max_body_bytes: usize,
    pub policy_hash: String,
}

fn get_str(obj: &Map<String, Value>, key: &str) -> Option<String> {
    obj.get(key).and_then(|v| v.as_str()).map(|s| s.to_string())
}

fn get_bool(obj: &Map<String, Value>, key: &str) -> Option<bool> {
    obj.get(key).and_then(|v| v.as_bool())
}

fn get_u64(obj: &Map<String, Value>, key: &str) -> Option<u64> {
    obj.get(key).and_then(|v| v.as_u64())
}

fn get_str_list(obj: &Map<String, Value>, key: &str) -> Result<Option<Vec<String>>, String> {
    match obj.get(key) {
        None => Ok(None),
        Some(Value::Array(a)) => {
            let mut out = Vec::new();
            for v in a {
                match v.as_str() {
                    Some(s) => out.push(s.to_string()),
                    None => return Err(format!("{} entries must be strings", key)),
                }
            }
            Ok(Some(out))
        }
        Some(_) => Err(format!("{} must be an array", key)),
    }
}

fn parse_rate(obj: &Map<String, Value>, key: &str, default_limit: u64, default_window: u64) -> Result<Option<RateCfg>, String> {
    match obj.get(key) {
        None => Ok(Some(RateCfg { limit: default_limit, window_ms: default_window })),
        Some(Value::Bool(false)) => Ok(None),
        Some(Value::Object(m)) => Ok(Some(RateCfg {
            limit: m.get("limit").and_then(|v| v.as_u64()).unwrap_or(default_limit),
            window_ms: m.get("windowMs").and_then(|v| v.as_u64()).unwrap_or(default_window),
        })),
        Some(_) => Err(format!("{} must be an object or false", key)),
    }
}

impl GateConfig {
    /// Accepts nested `{upstream, gate: {...}}` or flat policy JSON. Environment `POWGATE_SECRET` wins.
    pub fn from_policy_json(raw: &Value) -> Result<GateConfig, String> {
        let top = raw.as_object().ok_or("policy must be a JSON object")?;
        let gate_obj: Map<String, Value> = if let Some(Value::Object(g)) = top.get("gate") {
            g.clone()
        } else {
            let mut g = Map::new();
            for (k, v) in top {
                if !matches!(k.as_str(), "upstream" | "upstreams" | "port" | "host" | "maxBodyBytes" | "allowNoUpstream") {
                    g.insert(k.clone(), v.clone());
                }
            }
            g
        };
        for k in gate_obj.keys() {
            if !ALLOWED_OPTIONS.contains(&k.as_str()) {
                return Err(format!("unknown option: {}", k));
            }
        }

        let mut secret = get_str(&gate_obj, "secret").unwrap_or_default();
        if let Ok(env_secret) = std::env::var("POWGATE_SECRET") {
            if !env_secret.is_empty() {
                secret = env_secret;
            }
        }
        if secret.len() < 16 {
            return Err("secret must be a string of at least 16 characters (set gate.secret or POWGATE_SECRET)".to_string());
        }
        let lower = secret.to_lowercase();
        if lower.contains("replace-with") || lower.contains("change-me") || lower.contains("use-env") {
            return Err("secret looks like a placeholder".to_string());
        }

        let difficulty = get_u64(&gate_obj, "difficulty").unwrap_or(4) as u8;
        let adaptive = gate_obj.get("adaptive").and_then(|v| v.as_object());
        if gate_obj.get("adaptive").is_some() && adaptive.is_none() {
            return Err("adaptive must be an object".to_string());
        }
        let adaptive_enabled = adaptive.and_then(|a| get_bool(a, "enabled")).unwrap_or(false);
        let adaptive_shadow = adaptive.and_then(|a| get_bool(a, "shadow")).unwrap_or(true);
        let base = adaptive.and_then(|a| get_u64(a, "base")).unwrap_or(difficulty as u64) as u8;
        let max = adaptive.and_then(|a| get_u64(a, "max")).unwrap_or((base as u64 + 1).min(6)) as u8;
        let violations_to_escalate = adaptive.and_then(|a| get_u64(a, "violationsToEscalate")).unwrap_or(2) as u32;

        let mut upstreams = BTreeMap::new();
        if let Some(Value::Object(m)) = top.get("upstreams") {
            for (k, v) in m {
                if let Some(s) = v.as_str() {
                    upstreams.insert(k.to_lowercase(), s.trim_end_matches('/').to_string());
                }
            }
        }
        let upstream = get_str(top, "upstream").map(|s| s.trim_end_matches('/').to_string());

        let secure_cookies = match gate_obj.get("secureCookies") {
            None | Some(Value::String(_)) => SecureMode::Auto,
            Some(Value::Bool(true)) => SecureMode::Always,
            Some(Value::Bool(false)) => SecureMode::Never,
            Some(_) => return Err("secureCookies must be true, false or \"auto\"".to_string()),
        };

        let cfg = GateConfig {
            secret,
            difficulty,
            base,
            max,
            adaptive_enabled,
            adaptive_shadow,
            violations_to_escalate,
            seed_ttl_ms: get_u64(&gate_obj, "seedTtlMs").unwrap_or(5 * 60_000),
            pass_ttl_ms: get_u64(&gate_obj, "passTtlMs").unwrap_or(7 * 24 * 60 * 60_000),
            bind_seed_to_subnet: get_bool(&gate_obj, "bindSeedToSubnet").unwrap_or(true),
            bind_pass_to_subnet: get_bool(&gate_obj, "bindPassToSubnet").unwrap_or(false),
            pass_cookie: get_str(&gate_obj, "passCookie").unwrap_or_else(|| "powgate_pass".to_string()),
            seed_cookie: get_str(&gate_obj, "seedCookie").unwrap_or_else(|| "powgate_seed".to_string()),
            verify_path: get_str(&gate_obj, "verifyPath").unwrap_or_else(|| "/__powgate/verify".to_string()),
            stats_path: get_str(&gate_obj, "statsPath").unwrap_or_else(|| "/__powgate/stats".to_string()),
            metrics_path: get_str(&gate_obj, "metricsPath").unwrap_or_else(|| "/__powgate/metrics".to_string()),
            admin_token: get_str(&gate_obj, "adminToken"),
            protect_html_only: get_bool(&gate_obj, "protectHtmlOnly").unwrap_or(true),
            allow_paths: get_str_list(&gate_obj, "allowPaths")?.unwrap_or_else(|| DEFAULT_ALLOW_PATHS.iter().map(|s| s.to_string()).collect()),
            deny_paths: get_str_list(&gate_obj, "denyPaths")?.unwrap_or_default(),
            allow_bots: get_str_list(&gate_obj, "allowBots")?.unwrap_or_else(|| DEFAULT_ALLOW_BOTS.iter().map(|s| s.to_string()).collect()).iter().map(|s| s.to_lowercase()).collect(),
            allow_extensions: get_str_list(&gate_obj, "allowExtensions")?.unwrap_or_else(|| DEFAULT_ALLOW_EXTENSIONS.iter().map(|s| s.to_string()).collect()).iter().map(|s| s.to_lowercase()).collect(),
            allow_ips: get_str_list(&gate_obj, "allowIps")?.unwrap_or_default(),
            deny_ips: get_str_list(&gate_obj, "denyIps")?.unwrap_or_default(),
            trusted_proxies: get_str_list(&gate_obj, "trustedProxies")?.unwrap_or_default(),
            client_ip_header: get_str(&gate_obj, "clientIpHeader").map(|s| s.to_lowercase()),
            secure_cookies,
            rate_limit: parse_rate(&gate_obj, "rateLimit", 120, 60_000)?,
            verify_rate_limit: parse_rate(&gate_obj, "verifyRateLimit", 20, 60_000)?,
            violation_window_seconds: get_u64(&gate_obj, "violationWindowSeconds").unwrap_or(600),
            locale: get_str(&gate_obj, "locale").unwrap_or_else(|| "auto".to_string()),
            site_name: get_str(&gate_obj, "siteName").unwrap_or_default(),
            upstream,
            upstreams,
            port: get_u64(top, "port").unwrap_or(8787) as u16,
            host: get_str(top, "host").unwrap_or_else(|| "127.0.0.1".to_string()),
            max_body_bytes: get_u64(top, "maxBodyBytes").unwrap_or(10 * 1024 * 1024) as usize,
            policy_hash: String::new(),
        };

        let mut stable = Map::new();
        if let Some(Value::Object(g)) = top.get("gate") {
            for k in ALLOWED_OPTIONS {
                if matches!(*k, "store" | "auditSink" | "clock" | "rng" | "ipResolver") {
                    continue;
                }
                if let Some(v) = g.get(*k) {
                    stable.insert((*k).to_string(), v.clone());
                }
            }
        }
        let policy_hash = sha256_hex(&canonical_json(&Value::Object(stable)));
        let mut cfg = cfg;
        cfg.policy_hash = policy_hash;
        let _ = (&cfg.upstream, &cfg.upstreams); // referenced by proxy code
        Ok(cfg)
    }
}

// ---------- memory store ----------

struct MemStore {
    data: HashMap<String, (String, u64)>,
}

impl MemStore {
    fn new() -> Self {
        MemStore { data: HashMap::new() }
    }
    fn get(&mut self, key: &str) -> Option<String> {
        let now = now_ms();
        if let Some((v, exp)) = self.data.get(key) {
            if *exp > 0 && *exp <= now {
                self.data.remove(key);
                return None;
            }
            return Some(v.clone());
        }
        None
    }
    fn set(&mut self, key: &str, value: &str, nx: bool, ex_seconds: Option<u64>) -> Option<String> {
        let exists = self.get(key).is_some();
        if nx && exists {
            return None;
        }
        let exp = ex_seconds.map(|s| now_ms() + s * 1000).unwrap_or(0);
        self.data.insert(key.to_string(), (value.to_string(), exp));
        Some("OK".to_string())
    }
    fn incr(&mut self, key: &str, ex_seconds: Option<u64>) -> u64 {
        let now = now_ms();
        let cur = self.data.get(key).cloned();
        let next = match &cur {
            Some((v, _)) => v.parse::<u64>().unwrap_or(0) + 1,
            None => 1,
        };
        let exp = match cur {
            Some((_, exp)) if exp > now => exp,
            _ => ex_seconds.map(|s| now + s * 1000).unwrap_or(0),
        };
        self.data.insert(key.to_string(), (next.to_string(), exp));
        next
    }
}

// ---------- audit ----------

pub struct AuditLog {
    path: PathBuf,
    prev: String,
    count: usize,
}

impl AuditLog {
    pub fn open(path: &str) -> Result<AuditLog, String> {
        let p = PathBuf::from(path);
        let prev;
        let count;
        if let Ok(text) = fs::read_to_string(&p) {
            let lines: Vec<&str> = text.split('\n').filter(|l| !l.trim().is_empty()).collect();
            if lines.is_empty() {
                prev = GENESIS_HASH.to_string();
                count = 0;
            } else {
                let check = verify_audit_text(&text)?;
                if !check.0 {
                    return Err(format!("audit log {} failed verification at entry {:?}: {}", path, check.1, check.2));
                }
                let last: Value = serde_json::from_str(lines.last().unwrap()).map_err(|e| e.to_string())?;
                prev = last.get("hash").and_then(|v| v.as_str()).unwrap_or("").to_string();
                count = lines.len();
            }
        } else {
            prev = GENESIS_HASH.to_string();
            count = 0;
        }
        Ok(AuditLog { path: p, prev, count })
    }

    pub fn append(&mut self, mut event: Value) -> Result<Value, String> {
        let obj = event.as_object_mut().ok_or("audit event must be an object")?;
        obj.entry("ts".to_string()).or_insert_with(|| json!(now_ms()));
        let mut entry = Map::new();
        entry.insert("seq".to_string(), json!(self.count + 1));
        for (k, v) in obj.iter() {
            entry.insert(k.clone(), v.clone());
        }
        entry.insert("prev".to_string(), json!(self.prev));
        let body_val = Value::Object(entry.clone());
        let hash = sha256_hex(&canonical_json(&body_val));
        entry.insert("hash".to_string(), json!(hash));
        let full = Value::Object(entry);
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        let mut f = OpenOptions::new().create(true).append(true).open(&self.path).map_err(|e| e.to_string())?;
        writeln!(f, "{}", serde_json::to_string(&full).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        self.prev = hash;
        self.count += 1;
        Ok(full)
    }
}

pub fn compute_entry_hash(entry: &Value) -> String {
    let mut obj = entry.as_object().cloned().unwrap_or_default();
    obj.remove("hash");
    sha256_hex(&canonical_json(&Value::Object(obj)))
}

/// Verify a hash-chained audit log text. Returns (ok, bad_at, reason).
pub fn verify_audit_text(text: &str) -> Result<(bool, Option<usize>, String), String> {
    let mut prev = GENESIS_HASH.to_string();
    let mut idx = 0usize;
    for line in text.split('\n') {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        idx += 1;
        let v: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => return Ok((false, Some(idx), "entry is not valid JSON".to_string())),
        };
        let obj = match v.as_object() {
            Some(o) => o,
            None => return Ok((false, Some(idx), "entry is not an object".to_string())),
        };
        if obj.get("seq").and_then(|x| x.as_u64()) != Some(idx as u64) {
            return Ok((false, Some(idx), "seq mismatch".to_string()));
        }
        if obj.get("prev").and_then(|x| x.as_str()) != Some(prev.as_str()) {
            return Ok((false, Some(idx), "prev hash mismatch".to_string()));
        }
        let expected = compute_entry_hash(&v);
        if obj.get("hash").and_then(|x| x.as_str()) != Some(expected.as_str()) {
            return Ok((false, Some(idx), "entry hash mismatch (content was modified)".to_string()));
        }
        prev = expected;
    }
    Ok((true, None, String::new()))
}

// ---------- request/response abstraction ----------

#[derive(Clone, Debug)]
pub struct GateRequest {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: HashMap<String, String>,
    pub cookies: HashMap<String, String>,
    pub body: Vec<u8>,
    pub peer_ip: Option<String>,
    pub scheme: String,
}

impl GateRequest {
    pub fn header(&self, name: &str) -> &str {
        self.headers.get(&name.to_lowercase()).map(|s| s.as_str()).unwrap_or("")
    }
}

#[derive(Clone, Debug)]
pub struct GateResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub set_cookies: Vec<String>,
    pub body: Vec<u8>,
}

impl GateResponse {
    fn json(status: u16, val: &Value) -> GateResponse {
        GateResponse {
            status,
            headers: vec![
                ("content-type".to_string(), "application/json; charset=utf-8".to_string()),
                ("cache-control".to_string(), "no-store".to_string()),
            ],
            set_cookies: vec![],
            body: val.to_string().into_bytes(),
        }
    }
}

pub fn parse_cookie_header(header: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for part in header.split(';') {
        if let Some((k, v)) = part.split_once('=') {
            let k = k.trim();
            if k.is_empty() || out.contains_key(k) {
                continue;
            }
            out.insert(k.to_string(), v.trim().to_string());
        }
    }
    out
}

pub fn serialize_cookie(name: &str, value: &str, max_age: Option<i64>, secure: bool) -> String {
    let mut s = format!("{}={}; Path=/; SameSite=Lax; HttpOnly", name, value);
    if secure {
        s.push_str("; Secure");
    }
    if let Some(ma) = max_age {
        s.push_str(&format!("; Max-Age={}", ma.max(0)));
    }
    s
}

fn pick_locale(accept_language: &str) -> &'static str {
    if accept_language.trim_start().to_lowercase().starts_with("zh") {
        "zh"
    } else {
        "en"
    }
}

fn path_allowed(patterns: &[String], path: &str) -> bool {
    patterns.iter().any(|p| {
        if let Some(prefix) = p.strip_suffix('*') {
            path.starts_with(prefix)
        } else if p.ends_with('/') {
            path.starts_with(p.as_str())
        } else {
            path == p.as_str()
        }
    })
}

struct Stats {
    allowed: u64,
    challenged: u64,
    passed: u64,
    failed: u64,
    denied: u64,
    rate_limited: u64,
    abandoned: u64,
    difficulties: HashMap<u8, u64>,
    shadow: HashMap<String, ShadowStat>,
}

struct ShadowStat {
    count: u64,
    higher: u64,
    reasons: HashMap<String, u64>,
    last_rec: u8,
}

pub struct Gate {
    pub cfg: GateConfig,
    store: Mutex<MemStore>,
    stats: Mutex<Stats>,
    audit: Option<Mutex<AuditLog>>,
}

impl Gate {
    pub fn new(cfg: GateConfig, audit: Option<AuditLog>) -> Gate {
        Gate {
            cfg,
            store: Mutex::new(MemStore::new()),
            stats: Mutex::new(Stats {
                allowed: 0, challenged: 0, passed: 0, failed: 0, denied: 0, rate_limited: 0, abandoned: 0,
                difficulties: HashMap::new(), shadow: HashMap::new(),
            }),
            audit: audit.map(Mutex::new),
        }
    }

    pub fn note_allowed(&self) {
        if let Ok(mut s) = self.stats.lock() {
            s.allowed += 1;
        }
    }

    fn emit(&self, event_type: &str, mut payload: Map<String, Value>) {
        if let Some(a) = &self.audit {
            payload.insert("type".to_string(), json!(event_type));
            payload.insert("policyHash".to_string(), json!(self.cfg.policy_hash));
            payload.insert("ts".to_string(), json!(now_ms()));
            if let Ok(mut log) = a.lock() {
                let _ = log.append(Value::Object(payload));
            }
        }
    }

    fn sign_token(&self, kind: &str, payload: &Value) -> String {
        let body = URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes());
        let sig = hmac_hex(&self.cfg.secret, &format!("{}:{}", kind, body));
        format!("{}.{}", body, sig)
    }

    fn verify_token(&self, kind: &str, token: Option<&String>) -> Option<Value> {
        let token = token?;
        let dot = token.rfind('.')?;
        if dot == 0 {
            return None;
        }
        let (body, sig) = token.split_at(dot);
        let sig = &sig[1..];
        let expected = hmac_hex(&self.cfg.secret, &format!("{}:{}", kind, body));
        if !secure_eq(sig, &expected) {
            return None;
        }
        let bytes = URL_SAFE_NO_PAD.decode(body).ok()?;
        let text = String::from_utf8(bytes).ok()?;
        let payload: Value = serde_json::from_str(&text).ok()?;
        let exp = payload.get("e").and_then(|v| v.as_u64())?;
        if exp <= now_ms() {
            return None;
        }
        Some(payload)
    }

    pub fn hash_id(&self, value: &str) -> String {
        hmac_hex(&self.cfg.secret, &format!("id:{}", value)).chars().take(16).collect()
    }

    pub fn resolve_ip(&self, req: &GateRequest) -> String {
        let peer = req.peer_ip.as_ref().map(|p| normalize_ip(p));
        if let Some(peer_s) = &peer {
            let trusted = self.cfg.trusted_proxies.iter().any(|c| ip_in_cidr(peer_s, c));
            if trusted {
                if let Some(h) = &self.cfg.client_ip_header {
                    let v = req.header(h);
                    if !v.is_empty() {
                        return normalize_ip(v.split(',').next().unwrap_or(""));
                    }
                }
                let xff: Vec<String> = req.header("x-forwarded-for").split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
                for cand in xff.iter().rev() {
                    let c = normalize_ip(cand);
                    if !self.cfg.trusted_proxies.iter().any(|t| ip_in_cidr(&c, t)) {
                        return c;
                    }
                }
                if let Some(first) = xff.first() {
                    return normalize_ip(first);
                }
            }
            return peer_s.clone();
        }
        if let Some(h) = &self.cfg.client_ip_header {
            let v = req.header(h);
            if !v.is_empty() {
                return normalize_ip(v.split(',').next().unwrap_or(""));
            }
        }
        "unknown".to_string()
    }

    fn is_secure(&self, req: &GateRequest) -> bool {
        match self.cfg.secure_cookies {
            SecureMode::Always => true,
            SecureMode::Never => false,
            SecureMode::Auto => {
                if req.scheme.eq_ignore_ascii_case("https") {
                    return true;
                }
                if let Some(peer) = &req.peer_ip {
                    let p = normalize_ip(peer);
                    if self.cfg.trusted_proxies.iter().any(|c| ip_in_cidr(&p, c)) {
                        return req.header("x-forwarded-proto").split(',').next().unwrap_or("").trim().eq_ignore_ascii_case("https");
                    }
                }
                false
            }
        }
    }

    pub fn handle_request(&self, req: &GateRequest) -> Option<GateResponse> {
        // Gate endpoints take precedence.
        if req.path == self.cfg.verify_path {
            return Some(self.verify(req));
        }
        if req.path == self.cfg.stats_path || req.path == self.cfg.metrics_path {
            if let Some(tok) = &self.cfg.admin_token {
                if !secure_eq(req.header("x-powgate-token"), tok) {
                    return Some(GateResponse::json(401, &json!({"error": "unauthorized"})));
                }
            }
            if req.path == self.cfg.stats_path {
                return Some(GateResponse::json(200, &self.stats_json()));
            }
            return Some(self.metrics_response());
        }
        None
    }

    fn has_valid_pass(&self, req: &GateRequest, ip: &str) -> bool {
        let token = req.cookies.get(&self.cfg.pass_cookie);
        let payload = match self.verify_token("pass", token) {
            Some(p) => p,
            None => return false,
        };
        if self.cfg.bind_pass_to_subnet {
            if let Some(b) = payload.get("b").and_then(|v| v.as_str()) {
                if !b.is_empty() && b != self.hash_id(&ip_subnet(ip)) {
                    return false;
                }
            }
        }
        true
    }

    /// Returns (decision map, optional immediate response).
    pub fn decide(&self, req: &GateRequest) -> (Value, Option<GateResponse>) {
        let ip = self.resolve_ip(req);
        let method = req.method.to_uppercase();

        let mut finish = |action: &str, reason: &str, difficulty: Option<u8>, bucket: Option<String>, status: Option<GateResponse>| -> (Value, Option<GateResponse>) {
            let mut ev = Map::new();
            ev.insert("ipHash".to_string(), json!(self.hash_id(&ip)));
            ev.insert("bucket".to_string(), json!(bucket));
            ev.insert("action".to_string(), json!(action));
            ev.insert("reason".to_string(), json!(reason));
            ev.insert("difficulty".to_string(), json!(difficulty));
            ev.insert("method".to_string(), json!(method));
            ev.insert("path".to_string(), json!(req.path));
            self.emit("gate.decision", ev);
            let mut dec = Map::new();
            dec.insert("action".to_string(), json!(action));
            dec.insert("reason".to_string(), json!(reason));
            if let Some(d) = difficulty {
                dec.insert("difficulty".to_string(), json!(d));
            }
            if let Some(b) = bucket {
                dec.insert("bucket".to_string(), json!(b));
            }
            (Value::Object(dec), status)
        };

        if method != "GET" && method != "HEAD" {
            return finish("allow", "method", None, None, None);
        }
        if path_allowed(&self.cfg.allow_paths, &req.path) {
            return finish("allow", "allow-path", None, None, None);
        }
        if path_allowed(&self.cfg.deny_paths, &req.path)
            || self.cfg.deny_ips.iter().any(|c| ip_in_cidr(&ip, c))
        {
            {
                if let Ok(mut s) = self.stats.lock() {
                    s.denied += 1;
                }
            }
            let reason = if path_allowed(&self.cfg.deny_paths, &req.path) { "deny-path" } else { "deny-ip" };
            return finish("deny", reason, None, None, Some(GateResponse::json(403, &json!({"error": "forbidden"}))));
        }
        if self.cfg.allow_ips.iter().any(|c| ip_in_cidr(&ip, c)) {
            return finish("allow", "allow-ip", None, None, None);
        }
        if self.has_valid_pass(req, &ip) {
            return finish("allow", "pass", None, None, None);
        }
        let ua = req.header("user-agent").to_lowercase();
        if !ua.is_empty() && self.cfg.allow_bots.iter().any(|p| ua.contains(p)) {
            return finish("allow", "bot-allow", None, None, None);
        }
        if self.cfg.protect_html_only {
            let ext = if req.path.contains('.') && !req.path.ends_with('/') {
                req.path[req.path.rfind('.').unwrap()..].to_lowercase()
            } else {
                String::new()
            };
            if !ext.is_empty() && self.cfg.allow_extensions.contains(&ext) {
                return finish("allow", "static", None, None, None);
            }
        }

        let bucket = self.hash_id(&ip_subnet(&ip));
        if let Some(rl) = &self.cfg.rate_limit {
            let key = format!("rl:{}", self.hash_id(&ip));
            let count = {
                let mut store = self.store.lock().unwrap();
                store.incr(&key, Some((rl.window_ms + 999) / 1000))
            };
            if count > rl.limit {
                if let Ok(mut s) = self.stats.lock() {
                    s.rate_limited += 1;
                }
                let retry = ((rl.window_ms + 999) / 1000).to_string();
                let mut resp = GateResponse::json(429, &json!({"error": "too many requests"}));
                resp.headers.push(("retry-after".to_string(), retry));
                return finish("rate-limit", "rate-limit", None, Some(bucket), Some(resp));
            }
        }

        let violations: u64 = {
            let mut store = self.store.lock().unwrap();
            store.get(&format!("viol:{}", self.hash_id(&ip))).and_then(|v| v.parse().ok()).unwrap_or(0)
        };
        let rec_d: u8;
        let rec_reason: &str;
        if violations >= self.cfg.violations_to_escalate as u64 {
            rec_d = self.cfg.max;
            rec_reason = "violations";
        } else {
            rec_d = self.cfg.base;
            rec_reason = "baseline";
        }

        if self.cfg.adaptive_shadow {
            if let Ok(mut s) = self.stats.lock() {
                if s.shadow.len() < 5000 || s.shadow.contains_key(&bucket) {
                    let entry = s.shadow.entry(bucket.clone()).or_insert_with(|| ShadowStat {
                        count: 0, higher: 0, reasons: HashMap::new(), last_rec: self.cfg.base,
                    });
                    entry.count += 1;
                    if rec_d > self.cfg.base {
                        entry.higher += 1;
                    }
                    *entry.reasons.entry(rec_reason.to_string()).or_insert(0) += 1;
                    entry.last_rec = rec_d;
                }
            }
            if let Ok(mut s) = self.stats.lock() {
                s.challenged += 1;
                *s.difficulties.entry(self.cfg.base).or_insert(0) += 1;
            }
            let resp = self.challenge(req, &ip, self.cfg.base);
            return finish("challenge", "shadow", Some(self.cfg.base), Some(bucket), Some(resp));
        }

        if let Ok(mut s) = self.stats.lock() {
            s.challenged += 1;
            *s.difficulties.entry(rec_d).or_insert(0) += 1;
        }
        let resp = self.challenge(req, &ip, rec_d);
        let reason_out = if self.cfg.adaptive_enabled { rec_reason } else { "baseline" };
        finish("challenge", reason_out, Some(rec_d), Some(bucket), Some(resp))
    }

    fn challenge(&self, req: &GateRequest, ip: &str, difficulty: u8) -> GateResponse {
        let nonce = random_hex(12);
        let locale = if self.cfg.locale == "auto" { pick_locale(req.header("accept-language")) } else { self.cfg.locale.as_str() };
        let html = render_challenge_page(&nonce, difficulty, &self.cfg.verify_path, locale, &self.cfg.site_name);
        let b = if self.cfg.bind_seed_to_subnet { self.hash_id(&ip_subnet(ip)) } else { String::new() };
        let payload = json!({"n": nonce, "d": difficulty, "e": now_ms() + self.cfg.seed_ttl_ms, "b": b});
        let token = self.sign_token("seed", &payload);
        let secure = self.is_secure(req);
        let cookie = serialize_cookie(&self.cfg.seed_cookie, &token, Some(((self.cfg.seed_ttl_ms + 999) / 1000) as i64), secure);
        GateResponse {
            status: 200,
            headers: vec![
                ("content-type".to_string(), "text/html; charset=utf-8".to_string()),
                ("cache-control".to_string(), "no-store".to_string()),
                ("x-powgate-difficulty".to_string(), difficulty.to_string()),
                ("content-security-policy".to_string(), "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; img-src data:".to_string()),
            ],
            set_cookies: vec![cookie],
            body: html.into_bytes(),
        }
    }

    fn verify(&self, req: &GateRequest) -> GateResponse {
        if req.method.to_uppercase() != "POST" {
            return GateResponse::json(405, &json!({"error": "method not allowed"}));
        }
        let ip = self.resolve_ip(req);
        if let Some(vrl) = &self.cfg.verify_rate_limit {
            let key = format!("vrl:{}", self.hash_id(&ip));
            let count = {
                let mut store = self.store.lock().unwrap();
                store.incr(&key, Some((vrl.window_ms + 999) / 1000))
            };
            if count > vrl.limit {
                let mut ev = Map::new();
                ev.insert("ipHash".to_string(), json!(self.hash_id(&ip)));
                ev.insert("ok".to_string(), json!(false));
                ev.insert("reason".to_string(), json!("rate_limited"));
                self.emit("gate.verify", ev);
                let mut resp = GateResponse::json(429, &json!({"error": "too many attempts"}));
                resp.headers.push(("retry-after".to_string(), ((vrl.window_ms + 999) / 1000).to_string()));
                return resp;
            }
        }
        let seed_cookie = req.cookies.get(&self.cfg.seed_cookie);
        let seed = match self.verify_token("seed", seed_cookie) {
            Some(s) => s,
            None => {
                self.emit_verify(&ip, false, Some("seed_invalid"), None);
                return GateResponse::json(400, &json!({"error": "seed invalid or expired", "retry": true}));
            }
        };
        let bind = seed.get("b").and_then(|v| v.as_str()).unwrap_or("");
        if self.cfg.bind_seed_to_subnet && !bind.is_empty() && bind != self.hash_id(&ip_subnet(&ip)) {
            self.emit_verify(&ip, false, Some("seed_subnet_mismatch"), None);
            return GateResponse::json(400, &json!({"error": "seed does not match network", "retry": true}));
        }
        let nonce = seed.get("n").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let diff = seed.get("d").and_then(|v| v.as_u64()).unwrap_or(0) as u8;
        let parsed_body: Value = String::from_utf8_lossy(&req.body).parse::<Value>().unwrap_or(Value::Null);
        let report = parsed_body.get("report").and_then(|v| v.as_str()).filter(|r| *r == "timeout" || *r == "give_up");
        if let Some(rep) = report {
            if let Ok(mut s) = self.stats.lock() {
                s.abandoned += 1;
            }
            let mut ev = Map::new();
            ev.insert("ipHash".to_string(), json!(self.hash_id(&ip)));
            ev.insert("difficulty".to_string(), json!(diff));
            ev.insert("reason".to_string(), json!(rep));
            if let Some(ms) = parsed_body.get("ms").and_then(|v| v.as_u64()) {
                if ms <= 600_000 {
                    ev.insert("ms".to_string(), json!(ms));
                }
            }
            self.emit("gate.challenge.abandon", ev);
            return GateResponse::json(200, &json!({"recorded": true}));
        }
        let solve_ms = parsed_body.get("ms").and_then(|v| v.as_u64()).filter(|v| *v <= 600_000);
        let counter = parsed_body.get("counter").and_then(|c| c.as_str()).map(|s| s.to_string()).unwrap_or_default();

        if !verify_pow(&nonce, &counter, diff) {
            if let Ok(mut s) = self.stats.lock() {
                s.failed += 1;
            }
            {
                let mut store = self.store.lock().unwrap();
                store.incr(&format!("viol:{}", self.hash_id(&ip)), Some(self.cfg.violation_window_seconds));
            }
            self.emit_verify(&ip, false, Some("invalid_proof"), Some(diff));
            return GateResponse::json(400, &json!({"error": "invalid proof of work", "difficulty": diff}));
        }

        let fresh = {
            let mut store = self.store.lock().unwrap();
            store.set(&format!("used:{}", nonce), "1", true, Some(((self.cfg.seed_ttl_ms + 999) / 1000).max(300))).is_some()
        };
        if !fresh {
            self.emit_verify(&ip, false, Some("replay"), Some(diff));
            return GateResponse::json(400, &json!({"error": "seed already used", "retry": true}));
        }
        if let Ok(mut s) = self.stats.lock() {
            s.passed += 1;
        }
        self.emit_verify_full(&ip, true, None, Some(diff), solve_ms);
        let pass_payload = json!({"e": now_ms() + self.cfg.pass_ttl_ms, "r": random_hex(8), "b": if self.cfg.bind_pass_to_subnet { self.hash_id(&ip_subnet(&ip)) } else { String::new() }});
        let pass_token = self.sign_token("pass", &pass_payload);
        let secure = self.is_secure(req);
        let mut resp = GateResponse::json(200, &json!({"ok": true}));
        resp.set_cookies.push(serialize_cookie(&self.cfg.pass_cookie, &pass_token, Some(((self.cfg.pass_ttl_ms + 999) / 1000) as i64), secure));
        resp.set_cookies.push(serialize_cookie(&self.cfg.seed_cookie, "", Some(0), secure));
        resp
    }

    fn emit_verify(&self, ip: &str, ok: bool, reason: Option<&str>, difficulty: Option<u8>) {
        self.emit_verify_full(ip, ok, reason, difficulty, None);
    }

    fn emit_verify_full(&self, ip: &str, ok: bool, reason: Option<&str>, difficulty: Option<u8>, solve_ms: Option<u64>) {
        let mut ev = Map::new();
        ev.insert("ipHash".to_string(), json!(self.hash_id(ip)));
        ev.insert("ok".to_string(), json!(ok));
        if let Some(r) = reason {
            ev.insert("reason".to_string(), json!(r));
        }
        if let Some(d) = difficulty {
            ev.insert("difficulty".to_string(), json!(d));
        }
        if let Some(ms) = solve_ms {
            ev.insert("solveMs".to_string(), json!(ms));
        }
        self.emit("gate.verify", ev);
    }

    pub fn stats_json(&self) -> Value {
        let s = self.stats.lock().unwrap();
        let mut higher = 0u64;
        let mut reasons: BTreeMap<String, u64> = BTreeMap::new();
        for rec in s.shadow.values() {
            if rec.last_rec > self.cfg.base {
                higher += 1;
            }
            for (k, n) in &rec.reasons {
                *reasons.entry(k.clone()).or_insert(0) += n;
            }
        }
        let mode = if self.cfg.adaptive_shadow { "shadow" } else if self.cfg.adaptive_enabled { "adaptive" } else { "fixed" };
        json!({
            "allowed": s.allowed,
            "challenged": s.challenged,
            "passed": s.passed,
            "failed": s.failed,
            "denied": s.denied,
            "rateLimited": s.rate_limited,
            "abandoned": s.abandoned,
            "difficulties": s.difficulties.iter().map(|(k, v)| (k.to_string(), json!(v))).collect::<Map<String, Value>>(),
            "mode": mode,
            "baseDifficulty": self.cfg.base,
            "policyHash": self.cfg.policy_hash,
            "shadow": { "buckets": s.shadow.len(), "higher": higher, "reasons": reasons },
        })
    }

    fn metrics_response(&self) -> GateResponse {
        let s = self.stats_json();
        let num = |k: &str| s.get(k).and_then(|v| v.as_u64()).unwrap_or(0);
        let mut lines = vec![
            "# HELP powgate_allowed_total Requests allowed without challenge".to_string(),
            "# TYPE powgate_allowed_total counter".to_string(),
            format!("powgate_allowed_total {}", num("allowed")),
            "# HELP powgate_challenged_total Requests served the PoW challenge".to_string(),
            "# TYPE powgate_challenged_total counter".to_string(),
            format!("powgate_challenged_total {}", num("challenged")),
            "# HELP powgate_passed_total PoW verifications passed".to_string(),
            "# TYPE powgate_passed_total counter".to_string(),
            format!("powgate_passed_total {}", num("passed")),
            "# HELP powgate_failed_total PoW verifications failed".to_string(),
            "# TYPE powgate_failed_total counter".to_string(),
            format!("powgate_failed_total {}", num("failed")),
            "# HELP powgate_rate_limited_total Requests rejected by rate limit".to_string(),
            "# TYPE powgate_rate_limited_total counter".to_string(),
            format!("powgate_rate_limited_total {}", num("rateLimited")),
            "# HELP powgate_abandoned_total Client-reported PoW timeouts or give-ups".to_string(),
            "# TYPE powgate_abandoned_total counter".to_string(),
            format!("powgate_abandoned_total {}", num("abandoned")),
        ];
        if let Some(Value::Object(diff)) = s.get("difficulties") {
            for (k, v) in diff {
                lines.push(format!("powgate_challenges_by_difficulty{{difficulty=\"{}\"}} {}", k, v.as_u64().unwrap_or(0)));
            }
        }
        GateResponse {
            status: 200,
            headers: vec![("content-type".to_string(), "text/plain; version=0.0.4; charset=utf-8".to_string())],
            set_cookies: vec![],
            body: (lines.join("\n") + "\n").into_bytes(),
        }
    }
}

// ---------- challenge page ----------

pub fn render_challenge_page(nonce: &str, difficulty: u8, verify_path: &str, locale: &str, site_name: &str) -> String {
    let (title, body_text, working, retrying, timeout, rejected, network, retry_label) = if locale == "zh" {
        ("稍等 — 正在校验浏览器", "本站用一个轻量的工作量证明来拦住批量爬虫。计算在你的浏览器里完成，通常不到一秒。", "正在校验浏览器…", "正在重试…", "用时超出预期，请刷新页面重试。", "校验未通过，请刷新页面重试。", "网络异常，请刷新页面重试。", "重试")
    } else {
        ("One moment — checking your browser", "This site uses a small proof-of-work check to keep bulk scrapers out. It runs in your browser and usually takes under a second.", "Checking your browser…", "Retrying…", "This is taking longer than usual. Reload to try again.", "Verification failed. Reload to try again.", "Network error. Reload to try again.", "Retry")
    };
    let page_title = if site_name.is_empty() { title.to_string() } else { format!("{} · {}", title, site_name) };
    let cfg = json!({
        "nonce": nonce,
        "difficulty": difficulty,
        "verify": verify_path,
        "text": {"working": working, "retrying": retrying, "timeout": timeout, "rejected": rejected, "network": network}
    });
    let cfg_json = cfg.to_string().replace('<', "\\u003c");
    format!(
        "<!doctype html>\n<html lang=\"{loc}\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<meta name=\"robots\" content=\"noindex\">\n<title>{pt}</title>\n<style>\n:root{{color-scheme:light dark}}\n*{{box-sizing:border-box}}\nbody{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;font:15px/1.6 system-ui,-apple-system,\"Segoe UI\",\"PingFang SC\",\"Microsoft YaHei\",sans-serif;background:#f6f7f9;color:#1c1e21}}\n@media (prefers-color-scheme:dark){{body{{background:#0f1115;color:#e6e8eb}}.card{{background:#171a21;border-color:#2a2f3a!important}}.track{{background:#232833!important}}}}\n.card{{max-width:420px;width:100%;background:#fff;border:1px solid #e3e6ea;border-radius:14px;padding:28px 26px;text-align:center}}\nh1{{font-size:17px;margin:0 0 10px;font-weight:600}}\np{{margin:0 0 18px;color:#6b7280;font-size:14px}}\n.track{{height:6px;background:#eceff3;border-radius:99px;overflow:hidden;margin:16px 0 10px}}\n#pg-bar{{height:100%;width:4%;background:#4f7cff;transition:width .2s ease}}\n#pg-status{{font-size:13px;color:#6b7280;margin:0}}\n#pg-retry{{display:none;margin-top:14px;padding:8px 16px;border-radius:8px;border:1px solid #cfd5dd;background:transparent;color:inherit;font:inherit;cursor:pointer}}\n</style>\n</head>\n<body>\n<main class=\"card\">\n<h1>{h1}</h1>\n<p>{p}</p>\n<div class=\"track\"><div id=\"pg-bar\"></div></div>\n<p id=\"pg-status\" role=\"status\" aria-live=\"polite\"></p>\n<button id=\"pg-retry\" type=\"button\">{retry}</button>\n</main>\n<script>window.__POWGATE__={cfg};</script>\n<script>{solver}</script>\n</body>\n</html>",
        loc = if locale == "zh" { "zh" } else { "en" },
        pt = escape_html(&page_title),
        h1 = escape_html(title),
        p = escape_html(body_text),
        retry = retry_label,
        cfg = cfg_json,
        solver = solver_source()
    )
}

pub fn solver_source() -> &'static str {
    include_str!("../../python/powgate/solver.js")
}

// ---------- HTTP upstream client (http:// only; terminate TLS in front) ----------

pub struct RawResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

fn parse_origin(url: &str) -> Result<(String, u16, String), String> {
    let rest = if let Some(r) = url.strip_prefix("http://") {
        r
    } else if url.starts_with("https://") {
        return Err("https upstream is not supported by powgate-proxy; terminate TLS at nginx/Caddy and use http://127.0.0.1".to_string());
    } else {
        return Err(format!("upstream must start with http:// : {}", url));
    };
    let (hostport, base_path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, String::new()),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().map_err(|_| "bad port")?),
        None => (hostport.to_string(), 80),
    };
    Ok((host, port, base_path))
}

fn decode_chunked(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < data.len() {
        let line_end = match data[i..].windows(2).position(|w| w == b"\r\n") {
            Some(p) => i + p,
            None => break,
        };
        let size_str = String::from_utf8_lossy(&data[i..line_end]);
        let size = usize::from_str_radix(size_str.trim().split(';').next().unwrap_or("0"), 16).unwrap_or(0);
        i = line_end + 2;
        if size == 0 {
            break;
        }
        if i + size > data.len() {
            out.extend_from_slice(&data[i..]);
            break;
        }
        out.extend_from_slice(&data[i..i + size]);
        i += size + 2;
    }
    out
}

/// Forward a request to an http:// upstream.
pub fn http_forward(upstream: &str, req: &GateRequest, body: &[u8]) -> Result<RawResponse, String> {
    let (host, port, base_path) = parse_origin(upstream)?;
    let addr: SocketAddr = format!("{}:{}", host, port).parse().map_err(|e| format!("resolve {}: {}", host, e))?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(10)).map_err(|e| format!("connect: {}", e))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(20)));

    let mut head = format!("{} {}{}{} HTTP/1.1\r\n", req.method, base_path, req.path, if req.query.is_empty() { String::new() } else { format!("?{}", req.query) });
    let mut saw_host = false;
    for (k, v) in &req.headers {
        let lk = k.to_lowercase();
        if lk == "host" {
            saw_host = true;
        }
        if matches!(lk.as_str(), "connection" | "keep-alive" | "proxy-authenticate" | "proxy-authorization" | "te" | "trailer" | "transfer-encoding" | "upgrade" | "content-length" | "accept-encoding") {
            continue;
        }
        if lk.starts_with("x-powgate-") {
            continue;
        }
        head.push_str(&format!("{}: {}\r\n", k, v.replace('\r', " ").replace('\n', " ")));
    }
    if !saw_host {
        head.push_str(&format!("Host: {}:{}\r\n", host, port));
    }
    let mut xff = req.header("x-forwarded-for").to_string();
    if let Some(peer) = &req.peer_ip {
        if !xff.is_empty() {
            xff.push_str(", ");
        }
        xff.push_str(peer);
    }
    if !xff.is_empty() {
        head.push_str(&format!("X-Forwarded-For: {}\r\n", xff));
    }
    if !req.header("host").is_empty() {
        head.push_str(&format!("X-Forwarded-Host: {}\r\n", req.header("host")));
    }
    head.push_str(&format!("X-Forwarded-Proto: {}\r\n", if req.scheme.is_empty() { "http" } else { &req.scheme }));
    if !body.is_empty() || req.method.eq_ignore_ascii_case("POST") || req.method.eq_ignore_ascii_case("PUT") || req.method.eq_ignore_ascii_case("PATCH") {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("Connection: close\r\n\r\n");

    stream.write_all(head.as_bytes()).map_err(|e| format!("write: {}", e))?;
    if !body.is_empty() {
        stream.write_all(body).map_err(|e| format!("write body: {}", e))?;
    }
    let _ = stream.flush();

    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).map_err(|e| format!("read: {}", e))?;
    let sep = buf.windows(4).position(|w| w == b"\r\n\r\n").ok_or("malformed upstream response")?;
    let head_text = String::from_utf8_lossy(&buf[..sep]).to_string();
    let mut body_bytes = buf[sep + 4..].to_vec();
    let mut lines = head_text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(502);
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let is_chunked = headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("transfer-encoding") && v.to_lowercase().contains("chunked"));
    if is_chunked {
        body_bytes = decode_chunked(&body_bytes);
        headers.retain(|(k, _)| !k.eq_ignore_ascii_case("transfer-encoding"));
    }
    Ok(RawResponse { status, headers, body: body_bytes })
}

// ---------- tests ----------

#[cfg(test)]
mod tests {
    use super::*;

    fn test_secret() -> String {
        "rust-test-secret-0123456789abcdef".to_string()
    }

    fn test_cfg(extra: Value) -> GateConfig {
        let mut gate = json!({"secret": test_secret(), "difficulty": 2});
        if let (Some(g), Some(e)) = (gate.as_object_mut(), extra.as_object()) {
            for (k, v) in e {
                g.insert(k.clone(), v.clone());
            }
        }
        let mut policy = json!({"gate": gate});
        if let Some(obj) = policy.as_object_mut() {
            obj.insert("upstream".to_string(), json!("http://127.0.0.1:9"));
        }
        GateConfig::from_policy_json(&policy).expect("config")
    }

    fn req(path: &str) -> GateRequest {
        let mut headers = HashMap::new();
        headers.insert("user-agent".to_string(), "Mozilla/5.0".to_string());
        headers.insert("accept".to_string(), "text/html".to_string());
        GateRequest {
            method: "GET".to_string(), path: path.to_string(), query: String::new(),
            headers, cookies: HashMap::new(), body: vec![], peer_ip: Some("203.0.113.7".to_string()), scheme: "http".to_string(),
        }
    }

    #[test]
    fn canonical_json_sorts_and_is_compact() {
        let v = json!({"b": 1, "a": {"z": true, "y": null}, "c": "中"});
        assert_eq!(canonical_json(&v), r#"{"a":{"y":null,"z":true},"b":1,"c":"中"}"#);
    }

    #[test]
    fn token_sign_verify_and_tamper() {
        let gate = Gate::new(test_cfg(json!({})), None);
        let payload = json!({"e": now_ms() + 60_000, "r": "ab", "note": "中文"});
        let token = gate.sign_token("pass", &payload);
        let verified = gate.verify_token("pass", Some(&token)).expect("valid");
        assert_eq!(verified["note"], "中文");
        assert!(gate.verify_token("seed", Some(&token)).is_none());
        let mut chars: Vec<char> = token.chars().collect();
        let last = chars.len() - 1;
        chars[last] = if chars[last] == '0' { '1' } else { '0' };
        let tampered: String = chars.into_iter().collect();
        assert!(gate.verify_token("pass", Some(&tampered)).is_none());
        let expired = gate.sign_token("pass", &json!({"e": now_ms() - 1, "r": "x"}));
        assert!(gate.verify_token("pass", Some(&expired)).is_none());
    }

    #[test]
    fn cidr_and_mapped_ipv6() {
        assert_eq!(normalize_ip("::ffff:10.1.2.3"), "10.1.2.3");
        assert!(ip_in_cidr("::ffff:10.1.2.3", "10.0.0.0/8"));
        assert!(ip_in_cidr("2001:db8:1:2::1", "2001:db8:1:2::/64"));
        assert!(!ip_in_cidr("2001:db8:1:3::1", "2001:db8:1:2::/64"));
        assert!(ip_in_cidr("2001:db8::1", "2001:db8::1"));
        assert_eq!(ip_subnet("203.0.113.77"), "v4:203.0.113.0/24");
        assert_eq!(ip_subnet("2001:db8:1:2::1"), "v6:2001:db8:1::/48");
    }

    #[test]
    fn config_validation() {
        assert!(GateConfig::from_policy_json(&json!({"gate": {"secret": "short"}})).is_err());
        assert!(GateConfig::from_policy_json(&json!({"gate": {"secret": "replace-with-a-long-random-string"}})).is_err());
        assert!(GateConfig::from_policy_json(&json!({"gate": {"secret": test_secret(), "bogus": 1}})).is_err());
    }

    #[test]
    fn challenge_flow_and_audit_chain() {
        let dir = std::env::temp_dir().join(format!("powgate-rust-test-{}", random_hex(6)));
        fs::create_dir_all(&dir).unwrap();
        let audit_path = dir.join("audit.jsonl");
        let audit = AuditLog::open(audit_path.to_str().unwrap()).unwrap();
        let gate = Gate::new(test_cfg(json!({"adaptive": {"shadow": false}, "rateLimit": false})), Some(audit));

        let request = req("/private");
        let (dec, resp) = gate.decide(&request);
        assert_eq!(dec["action"], "challenge");
        assert_eq!(dec["difficulty"], 2);
        let resp = resp.unwrap();
        assert_eq!(resp.status, 200);
        let html = String::from_utf8(resp.body.clone()).unwrap();
        assert!(html.contains("pg-status"));
        let cfg_json = html.split("window.__POWGATE__=").nth(1).unwrap().split(";</script>").next().unwrap();
        let cfg: Value = serde_json::from_str(cfg_json).unwrap();
        let nonce = cfg["nonce"].as_str().unwrap();
        let counter = solve_pow(nonce, 2, 2_000_000).expect("solve");
        let seed_cookie = resp.set_cookies[0].split(';').next().unwrap().to_string();
        let mut cookies = HashMap::new();
        let (k, v) = seed_cookie.split_once('=').unwrap();
        cookies.insert(k.to_string(), v.to_string());
        let mut vreq = req("/__powgate/verify");
        vreq.method = "POST".to_string();
        vreq.cookies = cookies;
        vreq.body = json!({"counter": counter}).to_string().into_bytes();
        let bad = gate.verify(&GateRequest { body: json!({"counter": "nope"}).to_string().into_bytes(), ..vreq.clone() });
        assert_eq!(bad.status, 400);
        let good = gate.verify(&vreq);
        assert_eq!(good.status, 200);
        let pass_cookie = good.set_cookies.iter().find(|c| c.starts_with("powgate_pass=")).unwrap();
        let mut c2 = HashMap::new();
        let (pk, pv) = pass_cookie.split(';').next().unwrap().split_once('=').unwrap();
        c2.insert(pk.to_string(), pv.to_string());
        let mut preq = req("/private");
        preq.cookies = c2;
        let (dec2, _) = gate.decide(&preq);
        assert_eq!(dec2["action"], "allow");
        assert_eq!(dec2["reason"], "pass");
        let replay = gate.verify(&vreq);
        assert_eq!(replay.status, 400);

        let text = fs::read_to_string(&audit_path).unwrap();
        let (ok, bad_at, reason) = verify_audit_text(&text).unwrap();
        assert!(ok, "audit verify failed at {:?}: {}", bad_at, reason);
        assert!(text.contains("\"type\":\"gate.decision\""));
        assert!(text.contains("\"type\":\"gate.verify\""));
        assert!(!text.contains("203.0.113.7"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn abandon_report_is_recorded_without_violation() {
        let gate = Gate::new(test_cfg(json!({"adaptive": {"enabled": true, "shadow": false, "base": 2, "max": 3}, "rateLimit": false})), None);
        let request = req("/private");
        let (_dec, resp) = gate.decide(&request);
        let resp = resp.unwrap();
        let seed_cookie = resp.set_cookies[0].split(';').next().unwrap().to_string();
        let mut cookies = HashMap::new();
        let (k, v) = seed_cookie.split_once('=').unwrap();
        cookies.insert(k.to_string(), v.to_string());
        let mut vreq = req("/__powgate/verify");
        vreq.method = "POST".to_string();
        vreq.cookies = cookies;
        vreq.body = json!({"report": "timeout", "ms": 4321}).to_string().into_bytes();
        let out = gate.verify(&vreq);
        assert_eq!(out.status, 200);
        assert!(String::from_utf8_lossy(&out.body).contains("recorded"));
        let stats = gate.stats_json();
        assert_eq!(stats["abandoned"], 1);
        assert_eq!(stats["failed"], 0);
        assert_eq!(stats["passed"], 0);
    }

    #[test]
    fn accept_is_not_a_bypass_and_rate_limit_works() {
        let gate = Gate::new(test_cfg(json!({"adaptive": {"shadow": false}, "rateLimit": {"limit": 1, "windowMs": 60000}})), None);
        for accept in ["*/*", "application/json", ""] {
            let mut r = req("/private");
            r.headers.insert("accept".to_string(), accept.to_string());
            // fresh IP per attempt so rate limiting does not mask the challenge assertion
            r.peer_ip = Some(format!("198.51.100.{}", 10 + accept.len()));
            let (d, _) = gate.decide(&r);
            assert_eq!(d["action"], "challenge", "Accept {:?}", accept);
        }
        assert_eq!(gate.decide(&req("/style.css")).0["action"], "allow");
        assert_eq!(gate.decide(&req("/robots.txt")).0["action"], "allow");
        let mut post = req("/api/x");
        post.method = "POST".to_string();
        assert_eq!(gate.decide(&post).0["action"], "allow");

        let g2 = Gate::new(test_cfg(json!({"adaptive": {"shadow": false}, "rateLimit": {"limit": 1, "windowMs": 60000}})), None);
        let mut r1 = req("/private");
        r1.peer_ip = Some("203.0.113.50".to_string());
        assert_eq!(g2.decide(&r1).0["action"], "challenge");
        assert_eq!(g2.decide(&r1).0["action"], "rate-limit");
    }

    #[test]
    fn violations_escalate_per_ip() {
        let gate = Gate::new(test_cfg(json!({"difficulty": 4, "adaptive": {"enabled": true, "shadow": false, "base": 4, "max": 5, "violationsToEscalate": 2}, "rateLimit": false})), None);
        let ip = "203.0.113.9";
        {
            let mut store = gate.store.lock().unwrap();
            store.incr(&format!("viol:{}", gate.hash_id(ip)), Some(600));
            store.incr(&format!("viol:{}", gate.hash_id(ip)), Some(600));
        }
        let mut r = req("/private");
        r.peer_ip = Some(ip.to_string());
        assert_eq!(gate.decide(&r).0["difficulty"], 5);
        let mut r2 = req("/private");
        r2.peer_ip = Some("203.0.113.10".to_string());
        let (d2, _) = gate.decide(&r2);
        assert_ne!(d2["difficulty"], 5);
    }

    #[test]
    fn stats_and_admin_token() {
        let gate = Gate::new(test_cfg(json!({"adminToken": "admin-token-0123456789", "rateLimit": false, "adaptive": {"shadow": false}})), None);
        let r = gate.handle_request(&req("/__powgate/stats")).unwrap();
        assert_eq!(r.status, 401);
        let mut ok_req = req("/__powgate/stats");
        ok_req.headers.insert("x-powgate-token".to_string(), "admin-token-0123456789".to_string());
        let r2 = gate.handle_request(&ok_req).unwrap();
        assert_eq!(r2.status, 200);
        let data: Value = serde_json::from_slice(&r2.body).unwrap();
        assert!(data.get("policyHash").is_some());
    }

    #[test]
    fn chunked_decoder() {
        let data = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(data), b"Wikipedia");
    }
}
