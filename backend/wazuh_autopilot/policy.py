"""Autonomy policy engine.

Levels (global, per action rule, and capped per agent):
  observe     agents analyze only; action proposals are refused
  recommend   agents propose; a human approves AND executes          -> "manual"
  supervised  a human approves; the platform executes automatically  -> "supervised"
  autonomous  eligible actions auto-execute; others fall back to supervised
Fail-secure: anything uncertain resolves to the more restrictive outcome.
"""

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy.orm import Session

from .catalog import ACTIONS_BY_TYPE, DEFAULT_ACTION_RULES, action_risk, is_fleet_wide, mcp_arguments, norm_agent_id
from .db import utcnow
from .models import Action, Alert
from .settings_store import get_section

LEVELS = ["observe", "recommend", "supervised", "autonomous"]
LEVEL_TO_MODE = {"recommend": "manual", "supervised": "supervised", "autonomous": "autonomous"}
MODE_RANK = {"manual": 1, "supervised": 2, "autonomous": 3}


@dataclass
class Decision:
    allowed: bool
    mode: str = "manual"       # manual | supervised | autonomous
    reasons: list[str] | None = None

    @property
    def reason(self) -> str:
        return "; ".join(self.reasons or [])


def get_policy(db: Session) -> dict:
    policy = get_section(db, "policy")
    rules = {r["type"]: r for r in DEFAULT_ACTION_RULES}
    for r in policy.get("action_rules") or []:
        rules[r["type"]] = {**rules.get(r["type"], {}), **r}
    policy["action_rules"] = [rules[a] for a in ACTIONS_BY_TYPE if a in rules]
    return policy


def _in_network(value: str, entries: list[str]) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    for entry in entries:
        try:
            if ip in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            continue
    return False


IP_ACTIONS = {"block_ip", "firewall_drop", "host_deny"}
HOST_ACTIONS = {"isolate_host", "kill_process", "disable_user", "quarantine_file", "active_response"}


def _sent(action_type: str, target: str, params: dict) -> dict:
    """The arguments the executor would send. Every check below reads these, so what is approved is what runs."""
    try:
        return mcp_arguments(action_type, target, params or {})
    except ValueError:
        return {}


def _action_ip(action_type: str, target: str, params: dict) -> str:
    args = _sent(action_type, target, params)
    return str(args.get("ip_address") or args.get("src_ip") or "")


def _action_agent(action_type: str, target: str, params: dict) -> str:
    return str(_sent(action_type, target, params).get("agent_id") or "")


def ip_check(value: str) -> tuple[str | None, str | None]:
    """(refuse, demote) for the IP an IP action would block. One public address only."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return f"'{value}' is not a single IP address (ranges and hostnames can't be blocked)", None
    if ip.is_unspecified or ip.is_loopback or ip.is_multicast:
        return f"{value} can't be blocked (loopback, unspecified or multicast)", None
    if not ip.is_global:
        return None, f"{value} is an internal or non-public address"
    return None, None


def host_aliases(db: Session, agent_id: str) -> set[str]:
    """Hostnames Wazuh has reported for an agent id, so a protected hostname also covers its agent id."""
    if not agent_id:
        return set()
    return {n.lower() for (n,) in db.query(Alert.agent_name).filter(Alert.agent_id == agent_id).distinct().all() if n}


def protected_hit(policy: dict, action_type: str, target: str, params: dict, aliases: set[str] | None = None) -> str | None:
    pt = policy.get("protected_targets") or {}
    # Everything the action names: the stated target, the model's params, and the arguments that will be sent.
    # Compared the way the MCP server reads them (stripped, agent ids padded), so " 10.0.0.1", "root " or agent
    # "4" can't slip past an entry for 10.0.0.1, root or 004.
    raw = [target] + [v for k, v in (params or {}).items()
                      if k in {"ip_address", "src_ip", "agent_id", "username", "hostname", "host"}]
    raw += [v for k, v in _sent(action_type, target, params).items() if k != "all_agents"]
    values = sorted({str(v).strip() for v in raw if v is not None and str(v).strip()})
    hosts = {str(h).strip().lower() for h in pt.get("hosts") or []}
    users = {str(u).strip().lower() for u in pt.get("users") or []}
    agent_ids = {norm_agent_id(a) for a in pt.get("agent_ids") or []}
    for v in values:
        if _in_network(v, pt.get("ips") or []):
            return f"target {v} is a protected IP"
        if v.lower() in hosts:
            return f"target {v} is a protected host"
        if v.lower() in users:
            return f"target {v} is a protected user"
        if norm_agent_id(v) in agent_ids:
            return f"agent {norm_agent_id(v)} is protected"
    hit = sorted((aliases or set()) & hosts)
    if hit:
        return f"agent {_action_agent(action_type, target, params)} is protected host {hit[0]}"
    return None


def case_evidence(db: Session, case_id: str | None) -> dict | None:
    """Structured fields from the case's Wazuh alerts (not model text): what an action may be grounded in."""
    if not case_id:
        return None
    rows = db.query(Alert.src_ip, Alert.agent_id, Alert.dst_user).filter(Alert.case_id == case_id).all()
    # Raw alerts per agent, as text: a PID or file path has no column of its own, but an alert that is about one
    # carries it (full_log, syscheck.path, data.*).
    text: dict[str, str] = {}
    for agent_id, raw in (db.query(Alert.agent_id, Alert.raw).filter(Alert.case_id == case_id)
                          .order_by(Alert.ts.desc()).limit(500).all()):
        text[agent_id or ""] = text.get(agent_id or "", "") + "\n" + "\n".join(_values(raw or {}))
    return {"ips": {r[0] for r in rows if r[0]}, "agents": {r[1] for r in rows if r[1]},
            "users": {r[2].lower() for r in rows if r[2]}, "text": text}


def _values(node) -> list[str]:
    """Every scalar in an alert, as text."""
    if isinstance(node, dict):
        return [v for child in node.values() for v in _values(child)]
    if isinstance(node, list):
        return [v for child in node for v in _values(child)]
    return [] if node is None or isinstance(node, bool) else [str(node)]


def grounding_gap(action_type: str, target: str, params: dict, evidence: dict | None) -> str | None:
    """Why the target isn't backed by the case's Wazuh alerts, or None when it is."""
    if evidence is None:
        return "no case alerts to ground the target in"
    p = params or {}
    agent = _action_agent(action_type, target, p)
    if action_type in IP_ACTIONS:
        ip = _action_ip(action_type, target, p)
        if ip not in evidence["ips"]:
            return f"{ip} is not a source IP in this case's Wazuh alerts"
        # The agent the block lands on has to be in the case too (a fleet-wide block always goes to a human).
        if agent and agent not in evidence["agents"]:
            return f"agent {agent} is not in this case's Wazuh alerts"
        return None
    if agent and agent not in evidence["agents"]:
        return f"agent {agent} is not in this case's Wazuh alerts"
    if action_type == "disable_user":
        user = str(_sent(action_type, target, p).get("username") or "").lower()
        if user not in evidence["users"]:
            return f"user {user} is not in this case's Wazuh alerts"
    sent = _sent(action_type, target, p)
    seen = (evidence.get("text") or {}).get(agent, "")
    if action_type == "kill_process":
        pid = sent.get("process_id")
        if pid is None or not re.search(rf"(?<!\d){re.escape(str(pid))}(?!\d)", seen):
            return f"process {pid} does not appear in this case's Wazuh alerts for agent {agent}"
    if action_type == "quarantine_file":
        path = str(sent.get("file_path") or "")
        # The whole path, not a prefix of a longer one: /etc must not pass because /etc/passwd was seen.
        if not path or not re.search(re.escape(path) + r"(?![\w\-/\\]|\.\w)", seen):
            return f"file {path} does not appear in this case's Wazuh alerts for agent {agent}"
    return None


def _business_hours(now: datetime, tz_name: str | None = None) -> bool:
    """Monday to Friday, 08:00-18:00 in the organisation's timezone (Settings → Organization; UTC if unset or
    unknown)."""
    try:
        now = now.astimezone(ZoneInfo(tz_name)) if tz_name else now
    except (ZoneInfoNotFoundError, ValueError):
        pass
    return now.weekday() < 5 and 8 <= now.hour < 18


def decide(db: Session, action_type: str, target: str, params: dict, confidence: float,
           agent_cap: str = "autonomous", case_id: str | None = None) -> Decision:
    """The model supplies confidence, target and params. Everything else here is deterministic, and autonomous
    execution additionally needs the target to appear in the case's own Wazuh alerts."""
    policy = get_policy(db)
    spec = ACTIONS_BY_TYPE.get(action_type)
    if not spec:
        return Decision(False, reasons=[f"unknown action type '{action_type}'"])
    level = policy.get("autonomy_level", "recommend")
    if level == "observe":
        return Decision(False, reasons=["autonomy level is 'observe': agents may not propose actions"])

    rule = next((r for r in policy["action_rules"] if r["type"] == action_type), None) or {}
    if not rule.get("enabled", True):
        return Decision(False, reasons=[f"action '{action_type}' is disabled by policy"])
    hit = protected_hit(policy, action_type, target, params,
                        host_aliases(db, _action_agent(action_type, target, params)))
    if hit:
        return Decision(False, reasons=[hit])
    ip_demote = None
    if action_type in IP_ACTIONS:
        refuse, ip_demote = ip_check(_action_ip(action_type, target, params))
        if refuse:
            return Decision(False, reasons=[refuse])

    rule_level = rule.get("autonomy", "inherit")
    mode = LEVEL_TO_MODE.get(level, "manual") if rule_level == "inherit" else rule_level
    if mode not in MODE_RANK:
        mode = "manual"
    cap_mode = LEVEL_TO_MODE.get(agent_cap, "manual") if agent_cap != "observe" else "manual"
    reasons: list[str] = []
    if MODE_RANK[cap_mode] < MODE_RANK[mode]:
        mode = cap_mode
        reasons.append(f"agent autonomy capped at '{agent_cap}'")

    if mode == "autonomous":
        demote = []
        if spec["risk"] == "critical":
            demote.append("critical-risk actions always need a human")
        if is_fleet_wide(action_type, params):
            demote.append("fleet-wide blocks always need a human")
        if ip_demote:
            demote.append(ip_demote)
        gap = grounding_gap(action_type, target, params, case_evidence(db, case_id))
        if gap:
            demote.append(gap)
        if confidence < float(rule.get("min_confidence", 0.9)):
            demote.append(f"confidence {confidence:.2f} below {rule.get('min_confidence')}")
        since = utcnow() - timedelta(hours=1)
        recent = db.query(Action).filter(Action.type == action_type, Action.auto_approved.is_(True),
                                         Action.created_at >= since).count()
        if recent >= int(rule.get("max_per_hour", 10)):
            demote.append(f"hourly auto-execution budget ({rule.get('max_per_hour')}) exhausted")
        if policy.get("business_hours_only") and not _business_hours(utcnow(), get_section(db, "org").get("timezone")):
            demote.append("outside business hours")
        if demote:
            mode = "supervised"
            reasons += demote
        else:
            reasons.append("eligible for autonomous execution")
    return Decision(True, mode=mode, reasons=reasons)


def execution_blocker(db: Session, action_type: str, target: str, params: dict) -> str | None:
    """Re-check the hard policy limits right before execution.

    An action can sit in the approval queue while the policy changes (autonomy set to observe, the action disabled,
    a target added to the protected list). Approval doesn't override those, so the executor checks again.
    """
    policy = get_policy(db)
    if action_type not in ACTIONS_BY_TYPE:
        return f"unknown action type '{action_type}'"
    if policy.get("autonomy_level", "recommend") == "observe":
        return "autonomy level is 'observe'"
    rule = next((r for r in policy["action_rules"] if r["type"] == action_type), None) or {}
    if not rule.get("enabled", True):
        return f"action '{action_type}' is disabled by policy"
    if action_type in IP_ACTIONS:
        refuse, _ = ip_check(_action_ip(action_type, target, params))
        if refuse:
            return refuse
    return protected_hit(policy, action_type, target, params,
                         host_aliases(db, _action_agent(action_type, target, params)))


__all__ = ["Decision", "LEVELS", "action_risk", "decide", "execution_blocker", "get_policy", "protected_hit"]
