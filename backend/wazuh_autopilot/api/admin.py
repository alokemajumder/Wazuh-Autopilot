import asyncio
import time
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.orm import Session

from ..audit import audit_user
from ..catalog import ACTIONS_BY_TYPE
from ..config import VERSION, get_config
from ..db import get_db, utcnow
from ..events import bus
from ..ingest import poller
from ..metrics import timeseries
from ..models import AgentDef, AuditLog, DetectionProposal, Report, Run
from ..orchestrator import orchestrator
from ..policy import LEVELS, get_policy
from ..rbac import has_permission
from ..security import (STREAM_TICKET_TTL_S, Principal, create_stream_ticket, get_principal, require, require_or_setup,
                        stream_principal)
from ..serializers import iso
from ..settings_store import PROVIDERS, PUBLIC_SECTIONS, all_settings, get_section, set_section
from ..settings_store import defaults as settings_defaults
from ..swarm.mcp import wazuh
from ..swarm.providers import build_model
from .common import client_ip, page

router = APIRouter()


# -- policy ------------------------------------------------------------------------------
@router.get("/policy")
def read_policy(_: Principal = Depends(require("policy:read")), db: Session = Depends(get_db)):
    return get_policy(db)


@router.put("/policy")
def write_policy(body: dict, request: Request, principal: Principal = Depends(require("policy:write")),
                 db: Session = Depends(get_db)):
    if "autonomy_level" in body and body["autonomy_level"] not in LEVELS:
        raise HTTPException(400, f"autonomy_level must be one of {LEVELS}")
    for r in body.get("action_rules") or []:
        if r.get("type") not in ACTIONS_BY_TYPE:
            raise HTTPException(400, f"unknown action type {r.get('type')}")
        if r.get("autonomy", "inherit") not in {"inherit", "manual", "supervised", "autonomous"}:
            raise HTTPException(400, "invalid rule autonomy")
    before = get_policy(db)
    allowed = {"autonomy_level", "action_rules", "protected_targets", "approval_expiry_minutes",
               "require_two_person", "business_hours_only"}
    set_section(db, "policy", {k: v for k, v in body.items() if k in allowed})
    audit_user(db, principal, "policy.updated", "autonomy policy",
               {"autonomy_level": [before.get("autonomy_level"), body.get("autonomy_level", before.get("autonomy_level"))]},
               client_ip(request))
    db.commit()
    return get_policy(db)


# -- audit -------------------------------------------------------------------------------
@router.get("/audit")
def audit_log(actor: str = "", action: str = "", since: str = "", limit: int = 100, offset: int = 0,
              _: Principal = Depends(require("audit:read")), db: Session = Depends(get_db)):
    q = db.query(AuditLog).order_by(AuditLog.ts.desc())
    if actor:
        q = q.filter(AuditLog.actor_name.ilike(f"%{actor}%"))
    if action:
        q = q.filter(AuditLog.action.ilike(f"{action}%"))
    if since:
        from ..ingest import _parse_ts
        q = q.filter(AuditLog.ts >= _parse_ts(since))
    return page(q, limit, offset, lambda a: {
        "id": a.id, "ts": iso(a.ts), "actor": {"id": a.actor_id, "name": a.actor_name, "type": a.actor_type},
        "action": a.action, "target": a.target, "detail": a.detail or {}, "ip": a.ip})


# -- settings ------------------------------------------------------------------------------
@router.get("/settings")
def read_settings(_: Principal = Depends(require("settings:read")), db: Session = Depends(get_db)):
    return all_settings(db)


@router.put("/settings")
def write_settings(body: dict, request: Request, principal: Principal = Depends(require("settings:write")),
                   db: Session = Depends(get_db)):
    updates = {s: v for s, v in body.items() if s in PUBLIC_SECTIONS and isinstance(v, dict)}
    if "model" in updates and updates["model"].get("provider") not in {None, *[p["id"] for p in PROVIDERS]}:
        raise HTTPException(400, "unknown model provider")
    # Background loops read these values, so a wrong type is refused here instead of breaking them later.
    for section, value in updates.items():
        base = settings_defaults().get(section, {})
        for field, v in list(value.items()):
            want = base.get(field)
            if isinstance(want, bool):
                ok = isinstance(v, bool)
            elif isinstance(want, (int, float)):
                ok = isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 0
            elif isinstance(want, list):
                ok = isinstance(v, list)
            elif isinstance(want, str):
                ok = isinstance(v, str)
            else:
                ok = True
            if not ok:
                raise HTTPException(422, f"{section}.{field}: expected {type(want).__name__}")
            if isinstance(want, int) and not isinstance(want, bool) and isinstance(v, float) and v.is_integer():
                value[field] = int(v)
    changed = []
    for section, value in updates.items():
        set_section(db, section, value)
        changed.append(section)
    audit_user(db, principal, "settings.updated", ",".join(changed), {"sections": changed}, client_ip(request))
    db.commit()
    if "wazuh" in changed:
        wazuh.close()
    return all_settings(db)


@router.get("/settings/ingest-key")
def reveal_ingest_key(request: Request, principal: Principal = Depends(require("settings:write")),
                      db: Session = Depends(get_db)):
    """The webhook key in full, for pasting into the Wazuh integration. Everywhere else it is masked."""
    audit_user(db, principal, "settings.ingest_key_revealed", "ingestion", {}, client_ip(request))
    db.commit()
    return {"ingest_key": get_section(db, "ingestion").get("ingest_key") or ""}


@router.get("/settings/providers")
def providers(_: Principal | None = Depends(require_or_setup("settings:read"))):
    return PROVIDERS


KEY_WITHHELD = (" (the saved API key was not sent, because this endpoint differs from the saved one: "
                "enter the key to test it)")
# Model settings that don't change where a request goes or whose credentials it carries.
MODEL_TUNING_FIELDS = {"model_id", "temperature", "max_tokens", "top_p", "context_window", "num_ctx"}


def _test_overrides(principal: Principal | None, stored: dict, body: dict | None, allowed: set[str] | None) -> dict:
    """Unsaved values to test with, from the settings form. Changing them is an edit, so it needs settings:write
    once setup is done (the setup wizard runs before anyone can log in)."""
    out = {}
    for k, v in (body or {}).items():
        if allowed is not None and k not in allowed:
            continue
        if v in (None, "") or (isinstance(v, str) and v.startswith("••••")) or stored.get(k) == v:
            continue
        out[k] = v
    if out and principal is not None and not has_permission(principal.role, "settings:write"):
        raise HTTPException(403, "missing permission: settings:write (testing unsaved values)")
    return out


@router.post("/settings/test/wazuh")
def test_wazuh(body: dict | None = None, principal: Principal | None = Depends(require_or_setup("settings:read")),
               db: Session = Depends(get_db)):
    settings = get_section(db, "wazuh")
    over = _test_overrides(principal, settings, body, {"mcp_url", "api_key", "verify_tls"})
    # The saved key only ever goes to the saved server. Otherwise this endpoint would hand it to any URL.
    withheld = bool(settings.get("api_key")) and "api_key" not in over and (
        "mcp_url" in over or over.get("verify_tls") is False)
    settings.update(over)
    if withheld:
        settings["api_key"] = ""
    result = wazuh.test(settings)
    if withheld and not result.get("ok"):
        result["error"] = f"{result.get('error', '')}{KEY_WITHHELD}"
    return result


@router.post("/settings/test/model")
def test_model(body: dict | None = None, principal: Principal | None = Depends(require_or_setup("settings:read")),
               db: Session = Depends(get_db)):
    settings = get_section(db, "model")
    over = _test_overrides(principal, settings, body, None)
    withheld = bool(settings.get("api_key")) and "api_key" not in over and bool(set(over) - MODEL_TUNING_FIELDS)
    settings.update(over)
    if withheld:
        settings["api_key"] = ""
    started = time.time()
    try:
        from strands import Agent
        agent = Agent(model=build_model(settings), callback_handler=None,
                      system_prompt="You are a connectivity check. Reply with exactly: OK")
        sample = str(agent("Reply with OK"))[:200]
        return {"ok": True, "latency_ms": int((time.time() - started) * 1000), "provider": settings.get("provider"),
                "model_id": settings.get("model_id"), "sample": sample.strip()}
    except Exception as e:
        return {"ok": False, "latency_ms": int((time.time() - started) * 1000), "provider": settings.get("provider"),
                "model_id": settings.get("model_id"),
                "error": f"{type(e).__name__}: {str(e)[:400]}{KEY_WITHHELD if withheld else ''}"}


@router.post("/settings/test/notifications")
def test_notifications(_: Principal = Depends(require("settings:write")), db: Session = Depends(get_db)):
    from ..notify import send_slack
    url = get_section(db, "notifications").get("slack_webhook_url")
    if not url:
        return {"ok": False, "error": "No Slack webhook URL configured"}
    ok, err = send_slack(url, ":white_check_mark: Wazuh Autopilot test notification")
    return {"ok": ok, "error": err}


# -- system health & metrics -----------------------------------------------------------------
@router.get("/system/health")
def system_health(_: Principal = Depends(require("dashboard:read")), db: Session = Depends(get_db)):
    now = utcnow()
    comps = []
    t0 = time.time()
    try:
        db.execute(text("SELECT 1"))
        comps.append({"id": "database", "name": "Database", "status": "healthy", "latency_ms": int((time.time() - t0) * 1000),
                      "detail": db.bind.dialect.name})
    except Exception as e:
        comps.append({"id": "database", "name": "Database", "status": "down", "latency_ms": None, "detail": str(e)})
    comps.append({"id": "api", "name": "API", "status": "healthy", "latency_ms": 0, "detail": f"v{VERSION}"})
    w = get_section(db, "wazuh")
    if not wazuh.configured(w):
        comps.append({"id": "wazuh_mcp", "name": "Wazuh MCP Server", "status": "unknown", "latency_ms": None,
                      "detail": "Not configured"})
    else:
        t0 = time.time()
        tools = wazuh.agent_tools(w)
        comps.append({"id": "wazuh_mcp", "name": "Wazuh MCP Server", "status": "healthy" if tools else "down",
                      "latency_ms": int((time.time() - t0) * 1000),
                      "detail": f"{len(tools)} read tools available to agents" if tools else (wazuh.last_error or "unreachable")})
    m = get_section(db, "model")
    recent = db.query(Run.status).filter(Run.started_at >= now - timedelta(hours=1)).all()
    failed = sum(1 for (s,) in recent if s == "failed")
    comps.append({"id": "model", "name": f"Model ({m.get('provider')})",
                  "status": "degraded" if recent and failed / len(recent) > 0.3 else "healthy", "latency_ms": None,
                  "detail": f"{m.get('model_id')} · {failed}/{len(recent)} runs failed in the last hour"})
    seen = orchestrator.scheduler_seen_at
    if not get_config().scheduler_enabled:
        sched_status, sched_detail = "unknown", "Disabled (AUTOPILOT_SCHEDULER=false)"
    elif seen is None or (now - seen).total_seconds() > 120:
        sched_status = "down"
        sched_detail = "The scheduler loop has not run for over two minutes: scheduled workflows and action expiry are stopped"
    else:
        sched_status, sched_detail = "healthy", f"{orchestrator.running} runs in progress"
    comps.append({"id": "scheduler", "name": "Scheduler", "status": sched_status, "latency_ms": None,
                  "detail": sched_detail})
    ing = get_section(db, "ingestion")
    poll_status = "healthy" if not poller.last_error else "degraded"
    if ing.get("mode") == "webhook":
        detail = "Webhook mode"
    else:
        detail = (f"Last poll {iso(poller.last_poll_at)} · {poller.last_count} new" if poller.last_poll_at else "Waiting for first poll")
        if poller.last_error:
            detail = poller.last_error
    comps.append({"id": "ingestion", "name": "Alert ingestion", "status": poll_status, "latency_ms": None, "detail": detail})
    for c in comps:
        c["checked_at"] = iso(now)
    from ..metrics import agent_health
    health = agent_health(db)
    return {"components": comps, "swarm": {
        "agents_total": db.query(AgentDef).count(),
        "agents_healthy": sum(1 for h in health.values() if h["status"] in {"healthy", "idle"}),
        "runs_running": orchestrator.running,
        "queue_depth": db.query(Run).filter(Run.status == "queued").count()}}


@router.get("/metrics/timeseries")
def metrics_timeseries(metric: str = "runs", range: str = "24h", agent_id: str = "",
                       _: Principal = Depends(require("runs:read")), db: Session = Depends(get_db)):
    if metric not in {"runs", "tokens", "latency", "errors", "cost", "tool_calls"}:
        raise HTTPException(400, "unknown metric")
    return timeseries(db, metric, range, agent_id or None)


# -- reports & detections -----------------------------------------------------------------------
@router.get("/reports")
def list_reports(kind: str = "", limit: int = 50, offset: int = 0, _: Principal = Depends(require("cases:read")),
                 db: Session = Depends(get_db)):
    q = db.query(Report).order_by(Report.created_at.desc())
    if kind:
        q = q.filter(Report.kind == kind)
    return page(q, limit, offset, lambda r: {"id": r.id, "kind": r.kind, "title": r.title, "body_md": r.body_md,
                                             "agent": r.agent, "run_id": r.run_id, "created_at": iso(r.created_at)})


@router.get("/detections")
def list_detections(_: Principal = Depends(require("cases:read")), db: Session = Depends(get_db)):
    rows = db.query(DetectionProposal).order_by(DetectionProposal.created_at.desc()).limit(200).all()
    return {"items": [{"id": d.id, "title": d.title, "rule_format": d.rule_format, "rule_body": d.rule_body,
                       "rationale": d.rationale, "mitre": d.mitre, "agent": d.agent, "status": d.status,
                       "created_at": iso(d.created_at)} for d in rows], "total": len(rows)}


class DetectionStatus(BaseModel):
    status: str


@router.patch("/detections/{det_id}")
def review_detection(det_id: str, body: DetectionStatus, principal: Principal = Depends(require("cases:write")),
                     db: Session = Depends(get_db)):
    d = db.get(DetectionProposal, det_id)
    if not d:
        raise HTTPException(404, "detection not found")
    if body.status not in {"proposed", "accepted", "rejected"}:
        raise HTTPException(400, "invalid status")
    d.status = body.status
    audit_user(db, principal, f"detection.{body.status}", d.title)
    db.commit()
    return {"id": d.id, "status": d.status}


# -- live events -----------------------------------------------------------------------------------
@router.post("/events/ticket")
def event_ticket(principal: Principal = Depends(get_principal)):
    return {"ticket": create_stream_ticket(principal), "expires_in": STREAM_TICKET_TTL_S}


@router.get("/events/stream")
async def event_stream(request: Request, principal: Principal = Depends(stream_principal)):
    queue = bus.subscribe()

    async def gen():
        try:
            yield "event: hello\ndata: {}\n\n"
            while True:
                if await request.is_disconnected():
                    break
                try:
                    msg = await asyncio.wait_for(queue.get(), timeout=15)
                    yield msg
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            bus.unsubscribe(queue)

    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})
