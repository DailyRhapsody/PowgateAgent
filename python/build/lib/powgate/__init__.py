"""powgate — proof-of-work bot gate for Python web frameworks (WSGI/ASGI/Django).

Same cookie/HMAC wire format, policy option names, endpoints and hash-chained audit
log format as the JavaScript adaptive-pow-gate package.
"""

from .audit import (
    GENESIS_HASH, FileAuditLog, MemoryAuditLog, b64url_decode, b64url_encode,
    canonical_json, compute_entry_hash, verify_audit_log,
)
from .gate import (
    Gate, GateConfigError, Request, Response, hash_gate_options, ip_in_cidr,
    ip_subnet, normalize_ip, parse_cookie_header, solve_pow, verify_pow,
)
from .policy import DEFAULT_ADAPTIVE, normalize_adaptive, recommend_difficulty
from .store import MemoryStore, RedisStore

__version__ = "0.1.0"

__all__ = [
    "Gate", "GateConfigError", "Request", "Response", "hash_gate_options",
    "ip_in_cidr", "ip_subnet", "normalize_ip", "parse_cookie_header",
    "solve_pow", "verify_pow", "DEFAULT_ADAPTIVE", "normalize_adaptive",
    "recommend_difficulty", "MemoryStore", "RedisStore",
    "GENESIS_HASH", "FileAuditLog", "MemoryAuditLog", "b64url_decode", "b64url_encode",
    "canonical_json", "compute_entry_hash", "verify_audit_log",
]
