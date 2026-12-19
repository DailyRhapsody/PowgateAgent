"""powgate — proof-of-work bot gate for Python web frameworks (WSGI/ASGI/Django).

Same cookie/HMAC wire format, policy option names, endpoints and hash-chained audit
log format as the original Node implementation (available at tag v1.4.0).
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
from .agent import (
    ALLOWED_PATHS, GUARDRAILS_VERSION, LIMITS, analyze, apply_proposal, audit_applied,
    audit_proposal, build_candidates, create_openai_brain, heuristic_brain, policy_hash,
    propose, validate_change,
)
from .sim import compare as compare_policies, simulate
from .autonomy import (
    DEFAULT_AUTONOMY, AutonomousAgent, default_agent_state, evaluate_rollback,
    filter_auto_approvable, normalize_agent_state, normalize_autonomy,
    observations_from_audit, prepare_autonomous_proposal, snapshot_stats,
)

__version__ = "2.2.0"

__all__ = [
    "Gate", "GateConfigError", "Request", "Response", "hash_gate_options",
    "ip_in_cidr", "ip_subnet", "normalize_ip", "parse_cookie_header",
    "solve_pow", "verify_pow", "DEFAULT_ADAPTIVE", "normalize_adaptive",
    "recommend_difficulty", "MemoryStore", "RedisStore",
    "GENESIS_HASH", "FileAuditLog", "MemoryAuditLog", "b64url_decode", "b64url_encode",
    "canonical_json", "compute_entry_hash", "verify_audit_log",
    "ALLOWED_PATHS", "GUARDRAILS_VERSION", "LIMITS", "analyze", "apply_proposal",
    "audit_applied", "audit_proposal", "build_candidates", "create_openai_brain",
    "heuristic_brain", "policy_hash", "propose", "validate_change",
    "DEFAULT_AUTONOMY", "AutonomousAgent", "default_agent_state", "evaluate_rollback",
    "filter_auto_approvable", "normalize_agent_state", "normalize_autonomy",
    "observations_from_audit", "prepare_autonomous_proposal", "snapshot_stats",
    "compare_policies", "simulate",
]
