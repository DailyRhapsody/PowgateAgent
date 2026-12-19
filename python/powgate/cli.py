"""CLI for powgate (Python): policy check, PoW solve helper and the control-plane policy agent.

    python -m powgate agent inspect --policy FILE [--stats FILE|URL]
    python -m powgate agent propose --policy FILE [--stats ...] [--out proposal.json] [--audit audit.jsonl] [--brain heuristic|openai]
    python -m powgate agent apply --policy FILE --proposal proposal.json --approve [--audit audit.jsonl] [--by NAME]
    python -m powgate agent verify --audit audit.jsonl
    python -m powgate sim --buckets 8 --requests 60 --seeds 3
    python -m powgate agent run --policy FILE --audit audit.jsonl [--stats FILE|URL] [--once] [--dry-run] [--interval 300] [--min-interval 1800] [--watch 3600] [--notify-url URL] [--brain ...]
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import shutil
import signal
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional

from . import __version__
from .agent import analyze, apply_proposal, audit_applied, audit_proposal, build_candidates, create_openai_brain, heuristic_brain, policy_hash, propose
from .audit import FileAuditLog, verify_audit_log
from .autonomy import AutonomousAgent, observations_from_audit
from .gate import Gate, solve_pow
from .sim import compare as compare_policies

TOP_LEVEL_POLICY_KEYS = {"upstream", "upstreams", "port", "host", "maxBodyBytes", "allowNoUpstream"}


def normalize_policy(raw: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("policy must be a JSON object")
    if isinstance(raw.get("gate"), dict):
        return raw
    top: Dict[str, Any] = {}
    gate: Dict[str, Any] = {}
    for k, v in raw.items():
        if k in TOP_LEVEL_POLICY_KEYS:
            top[k] = v
        else:
            gate[k] = v
    return {**top, "gate": gate}


def load_policy(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        return normalize_policy(json.load(f))


def _current_user() -> str:
    return os.environ.get("USER") or os.environ.get("USERNAME") or os.environ.get("LOGNAME") or "unknown"


def _read_observations(stats_arg: Optional[str]) -> Dict[str, Any]:
    if not stats_arg:
        return {}
    if stats_arg.startswith("http://") or stats_arg.startswith("https://"):
        headers = {}
        token = os.environ.get("POWGATE_ADMIN_TOKEN")
        if token:
            headers["x-powgate-token"] = token
        req = urllib.request.Request(stats_arg, headers=headers)
        with urllib.request.urlopen(req, timeout=15) as resp:
            return {"stats": json.loads(resp.read().decode("utf-8"))}
    with open(stats_arg, "r", encoding="utf-8") as f:
        return {"stats": json.load(f)}


def _atomic_write(path: str, text: str) -> None:
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


def _agent_brain(args: argparse.Namespace):
    if args.brain == "heuristic":
        return None, "heuristic"
    brain = create_openai_brain(
        url=os.environ.get("POWGATE_LLM_URL"), api_key=os.environ.get("POWGATE_LLM_KEY"),
        model=os.environ.get("POWGATE_LLM_MODEL"),
    )
    return brain, f"openai:{os.environ.get('POWGATE_LLM_MODEL') or 'default'}"


def _cmd_inspect(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    observations = _read_observations(args.stats)
    analysis = analyze(policy, observations)
    candidates = build_candidates(policy, observations)
    print(json.dumps({"policyHash": policy_hash(policy), "findings": analysis["findings"], "candidates": candidates}, indent=2, ensure_ascii=False))
    return 0


def _cmd_propose(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    observations = _read_observations(args.stats)
    brain, brain_name = _agent_brain(args)
    if brain is None:
        proposal = propose(policy, observations)
    else:
        proposal = propose(policy, observations, brain=brain, brain_name=brain_name)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(json.dumps(proposal, indent=2, ensure_ascii=False) + "\n")
    by = args.by or _current_user()
    if args.audit:
        audit_proposal(FileAuditLog(args.audit), proposal, by=by)
    print(json.dumps({
        "ok": True, "id": proposal["id"],
        "changes": [{"path": c["path"], "from": c["from"], "to": c["to"]} for c in proposal["changes"]],
        "rationale": proposal["rationale"], "brain": proposal.get("brain"),
        **({"brainError": proposal["brainError"]} if proposal.get("brainError") else {}),
        "out": args.out or None, "approved": False,
        "next": f"review, then: powgate agent apply --policy {args.policy} --proposal {args.out} --approve" if args.out else None,
    }, indent=2, ensure_ascii=False))
    return 0


def _cmd_apply(args: argparse.Namespace) -> int:
    if not args.proposal:
        print("powgate agent apply: --proposal is required", file=sys.stderr)
        return 2
    with open(args.policy, "r", encoding="utf-8") as f:
        raw = json.load(f)
    current = normalize_policy(raw)
    with open(args.proposal, "r", encoding="utf-8") as f:
        proposal = json.load(f)
    by = args.by or _current_user()
    result = apply_proposal(current, proposal, approve=bool(args.approve), approved_by=by)
    if not result.get("ok"):
        print(f"powgate agent apply: {result.get('error')}", file=sys.stderr)
        return 1
    backup = f"{args.policy}.bak"
    shutil.copyfile(args.policy, backup)
    _atomic_write(args.policy, json.dumps(result["policy"], indent=2, ensure_ascii=False) + "\n")
    if args.audit:
        audit_applied(FileAuditLog(args.audit), result, proposal, by=by)
    print(json.dumps({
        "ok": True, "applied": result["applied"], "basePolicyHash": result["basePolicyHash"],
        "newPolicyHash": result["newPolicyHash"], "approvedBy": result["approvedBy"],
        "backup": backup, "audit": args.audit or None,
    }, indent=2, ensure_ascii=False))
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    try:
        with open(args.audit, "r", encoding="utf-8") as f:
            result = verify_audit_log(f.read())
    except FileNotFoundError:
        print(f"powgate agent verify: {args.audit} does not exist", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0 if result["ok"] else 1


def _cmd_run(args: argparse.Namespace) -> int:
    if not args.audit:
        print("powgate agent run: --audit <audit.jsonl> is required (autonomous changes must be audited)", file=sys.stderr)
        return 2
    policy_path = args.policy
    os.environ.setdefault("POWGATE_SECRET", "")  # Gate config is not instantiated here; policy carries secret
    audit = FileAuditLog(args.audit)
    verify_res = audit.verify()
    if not verify_res["ok"]:
        print(f"powgate agent run: audit log failed verification at entry {verify_res['badAt']}: {verify_res['reason']}", file=sys.stderr)
        return 1
    state_path = args.state or f"{policy_path}.agent-state.json"

    def load_state() -> Any:
        try:
            with open(state_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return None

    def save_state(st: Dict[str, Any]) -> None:
        _atomic_write(state_path, json.dumps(st, indent=2, ensure_ascii=False) + "\n")

    def save_policy(pol: Dict[str, Any]) -> None:
        try:
            if os.path.exists(policy_path):
                shutil.copyfile(policy_path, f"{policy_path}.bak")
        except OSError:
            pass
        _atomic_write(policy_path, json.dumps(pol, indent=2, ensure_ascii=False) + "\n")

    def fetch_observations() -> Dict[str, Any]:
        if args.stats:
            return _read_observations(args.stats)
        return observations_from_audit(audit.read_all())

    brain = None
    brain_name = "heuristic"
    if args.brain == "openai":
        brain = create_openai_brain(url=os.environ.get("POWGATE_LLM_URL"), api_key=os.environ.get("POWGATE_LLM_KEY"), model=os.environ.get("POWGATE_LLM_MODEL"))
        brain_name = f"openai:{os.environ.get('POWGATE_LLM_MODEL') or 'default'}"

    notify_url = args.notify_url or os.environ.get("POWGATE_NOTIFY_URL")

    def notify(payload: Dict[str, Any]) -> None:
        if not notify_url:
            return
        text = f"[powgate {payload.get('type')}] {policy_path}: " + (payload.get("reason") or ", ".join(f"{c['path']} {c['from']}->{c['to']}" for c in payload.get("changes", [])))
        body = {"text": text, **payload}
        req = urllib.request.Request(notify_url, data=json.dumps(body).encode("utf-8"), method="POST", headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            if resp.status >= 300:
                raise RuntimeError(f"notify HTTP {resp.status}")

    auto: Dict[str, Any] = {}
    if args.min_interval is not None:
        auto["minIntervalMs"] = max(0.0, args.min_interval) * 1000
    if args.watch is not None:
        auto["watchMs"] = max(0.0, args.watch) * 1000

    agent = AutonomousAgent(
        load_policy=lambda: load_policy(policy_path), save_policy=save_policy, audit=audit,
        fetch_observations=fetch_observations, notify=notify if notify_url else None,
        brain=brain, brain_name=brain_name, state=load_state(), auto=auto,
        dry_run=bool(args.dry_run), policy_label=policy_path,
        log=lambda line: print(f"[powgate-agent] {line}", file=sys.stderr),
    )

    if args.once:
        summary = agent.step()
        save_state(agent.get_state())
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        return 0

    interval = max(5.0, float(args.interval))
    print(f"powgate agent running: policy={policy_path} interval={interval:.0f}s dryRun={bool(args.dry_run)} state={state_path}", flush=True)
    stopping = {"flag": False}

    def _stop(*_a: Any) -> None:
        stopping["flag"] = True

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)
    while not stopping["flag"]:
        try:
            summary = agent.step()
        except Exception as err:  # noqa: BLE001
            summary = {"status": "error", "error": str(err)}
        save_state(agent.get_state())
        print(json.dumps({"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **summary}, ensure_ascii=False), flush=True)
        if stopping["flag"]:
            break
        until = time.time() + interval
        while time.time() < until and not stopping["flag"]:
            time.sleep(min(1.0, max(0.05, until - time.time())))
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    gate_opts = dict(policy.get("gate") or {})
    gate_opts["secret"] = os.environ.get("POWGATE_SECRET") or gate_opts.get("secret")
    if not gate_opts.get("secret"):
        print("powgate check: set gate.secret in the policy file or POWGATE_SECRET", file=sys.stderr)
        return 1
    gate = Gate(**gate_opts)
    if not policy.get("upstream") and not policy.get("upstreams"):
        print("powgate check: policy must define `upstream` or `upstreams` (set allowNoUpstream:true to skip)", file=sys.stderr)
        return 1
    print(json.dumps({
        "ok": True, "baseDifficulty": gate.difficulty,
        "adaptive": {k: gate.adaptive[k] for k in ("enabled", "shadow", "min", "max", "learnFromFailures")},
        "upstream": policy.get("upstream"), "upstreams": list((policy.get("upstreams") or {}).keys()),
        "trustedProxies": gate.trusted_proxies, "policyHash": gate.policy_hash,
    }, indent=2))
    return 0


def _cmd_sim(args: argparse.Namespace) -> int:
    models = args.models.split(",") if args.models else None
    report = compare_policies(models=models, buckets=args.buckets, requests=args.requests, seeds=args.seeds)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


def _cmd_solve(args: argparse.Namespace) -> int:
    t0 = time.time()
    counter = solve_pow(args.nonce, int(args.difficulty))
    if counter is None:
        print("powgate solve: no counter found within budget", file=sys.stderr)
        return 1
    print(json.dumps({"counter": counter, "ms": int((time.time() - t0) * 1000)}))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="powgate", description="Proof-of-work gate for Python web frameworks + control-plane policy agent")
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="cmd")

    agent = sub.add_parser("agent", help="control-plane policy agent (inspect/propose/apply/verify/run)")
    asub = agent.add_subparsers(dest="subcmd")
    for name, fn in (("inspect", _cmd_inspect), ("propose", _cmd_propose)):
        p = asub.add_parser(name)
        p.add_argument("--policy", required=True)
        p.add_argument("--stats")
        p.add_argument("--brain", choices=["heuristic", "openai"], default="heuristic")
        p.add_argument("--by")
        if name == "propose":
            p.add_argument("--out")
            p.add_argument("--audit")
        p.set_defaults(func=fn)
    p = asub.add_parser("apply")
    p.add_argument("--policy", required=True)
    p.add_argument("--proposal", required=True)
    p.add_argument("--approve", action="store_true")
    p.add_argument("--audit")
    p.add_argument("--by")
    p.set_defaults(func=_cmd_apply)
    p = asub.add_parser("verify")
    p.add_argument("--audit", required=True)
    p.set_defaults(func=_cmd_verify)
    p = asub.add_parser("run")
    p.add_argument("--policy", required=True)
    p.add_argument("--audit", required=True)
    p.add_argument("--stats")
    p.add_argument("--state")
    p.add_argument("--interval", type=float, default=300.0)
    p.add_argument("--min-interval", type=float)
    p.add_argument("--watch", type=float)
    p.add_argument("--once", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--notify-url")
    p.add_argument("--brain", choices=["heuristic", "openai"], default="heuristic")
    p.set_defaults(func=_cmd_run)

    p = sub.add_parser("sim", help="offline simulator: compare fixed / thompson / contextual difficulty policies")
    p.add_argument("--buckets", type=int, default=8)
    p.add_argument("--requests", type=int, default=60, help="requests per bucket")
    p.add_argument("--seeds", type=int, default=3)
    p.add_argument("--models", help="comma list: fixed4,fixed5,thompson,contextual")
    p.set_defaults(func=_cmd_sim)

    p = sub.add_parser("check", help="validate a policy file")
    p.add_argument("--policy", required=True)
    p.set_defaults(func=_cmd_check)

    p = sub.add_parser("solve", help="solve a PoW locally (testing)")
    p.add_argument("--nonce", required=True)
    p.add_argument("--difficulty", required=True, type=int)
    p.set_defaults(func=_cmd_solve)
    return parser


def main(argv: Optional[list] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 2
    try:
        return int(args.func(args) or 0)
    except Exception as err:  # noqa: BLE001
        print(str(err), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
