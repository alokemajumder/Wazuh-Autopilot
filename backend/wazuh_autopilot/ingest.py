"""Alert ingestion (webhook + MCP polling), deterministic case grouping and workflow triggering."""

import logging
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from sqlalchemy import func
from sqlalchemy.orm import Session

from .audit import audit
from .cases import add_case
from .db import session_scope, utcnow
from .events import bus
from .models import Alert, Case, Run, TimelineEvent, Workflow
from .serializers import alert_out, case_out
from .settings_store import get_section, set_section

log = logging.getLogger(__name__)

SEVERITY_ORDER = ["informational", "low", "medium", "high", "critical"]
_lane_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="lane")


def level_to_severity(level: int) -> str:
    if level >= 15:
        return "critical"
    if level >= 12:
        return "high"
    if level >= 8:
        return "medium"
    if level >= 5:
        return "low"
    return "informational"


def _parse_ts(value) -> datetime:
    if not value:
        return utcnow()
    try:
        s = str(value).replace("Z", "+00:00")
        if len(s) > 5 and s[-5] in "+-" and s[-3] != ":":  # +0000 → +00:00
            s = s[:-2] + ":" + s[-2:]
        dt = datetime.fromisoformat(s)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return utcnow()


def normalize(raw: dict) -> dict:
    rule = raw.get("rule") or {}
    agent = raw.get("agent") or {}
    data = raw.get("data") or {}
    geo = raw.get("GeoLocation") or {}
    mitre = []
    m = rule.get("mitre") or {}
    ids, tactics, techniques = m.get("id") or [], m.get("tactic") or [], m.get("technique") or []
    for i, tid in enumerate(ids):
        mitre.append({"technique_id": tid, "name": techniques[i] if i < len(techniques) else "",
                      "tactic": tactics[i] if i < len(tactics) else (tactics[0] if tactics else "")})
    try:
        level = int(rule.get("level") or 0)
    except (TypeError, ValueError):  # one malformed alert must not roll back the whole batch
        level = 0
    loc = geo.get("location") or {}
    wazuh_id = str(raw.get("id") or raw.get("_id") or f"{raw.get('timestamp')}-{rule.get('id')}-{agent.get('id')}")
    return {
        "wazuh_id": wazuh_id, "ts": _parse_ts(raw.get("timestamp") or raw.get("@timestamp")),
        "rule_id": str(rule.get("id") or ""), "rule_level": level,
        "rule_description": str(rule.get("description") or "")[:2000], "rule_groups": rule.get("groups") or [],
        "severity": level_to_severity(level), "agent_id": str(agent.get("id")) if agent.get("id") is not None else None,
        "agent_name": agent.get("name"), "agent_ip": agent.get("ip"),
        "src_ip": data.get("srcip") or data.get("src_ip") or (data.get("win", {}).get("eventdata", {}) or {}).get("ipAddress"),
        "src_country": geo.get("country_name"), "src_lat": loc.get("lat"), "src_lon": loc.get("lon"),
        "dst_user": data.get("dstuser") or data.get("user") or (data.get("win", {}).get("eventdata", {}) or {}).get("targetUserName"),
        "mitre": mitre, "raw": raw,
    }


def _pick_workflow(db: Session, severity: str) -> Workflow | None:
    rank = SEVERITY_ORDER.index(severity)
    best, best_rank = None, -1
    for wf in db.query(Workflow).filter_by(enabled=True).all():
        trig = wf.trigger or {}
        if trig.get("type") != "alert":
            continue
        need = SEVERITY_ORDER.index(trig.get("severity_min", "high")) if trig.get("severity_min") in SEVERITY_ORDER else 3
        if rank >= need and need > best_rank:
            best, best_rank = wf, need
    return best


def _top_lane(db: Session) -> Workflow | None:
    """The alert workflow with the highest severity bar: the full investigation."""
    return _pick_workflow(db, SEVERITY_ORDER[-1])


def _start_run(wf_id: str, case_id: str, payload: dict, alert_id: str, escalate_to: str | None,
               model_settings: dict | None = None) -> None:
    """Start the run for a new case. With an escalation target, first ask the decision model whether the alert
    belongs in the full swarm instead (lanes.should_escalate): it can move the run up, never down."""
    from .orchestrator import orchestrator
    try:
        if escalate_to:
            from .lanes import should_escalate
            escalate, why = should_escalate(payload["alerts"][0], model_settings or {})
            if escalate:
                with session_scope() as db:
                    db.add(TimelineEvent(case_id=case_id, kind="status", actor="autopilot",
                                         text=f"Escalated to the full investigation workflow ({why})"))
                    audit(db, "run.escalated", target=escalate_to, detail={"case_id": case_id, "from": wf_id, "why": why})
                wf_id = escalate_to
        orchestrator.start_run(wf_id, payload, trigger="alert", case_id=case_id, alert_ids=[alert_id])
    except Exception:
        log.exception("failed to start workflow %s", wf_id)


def ingest(raws: list[dict], source: str = "webhook") -> dict:
    """Store alerts, group into cases, and start workflows for new incidents."""
    to_start: list[tuple[str, str, dict, str, str | None]] = []
    accepted, case_ids = 0, []
    model_settings: dict = {}
    with session_scope() as db:
        cfg = get_section(db, "ingestion")
        top = _top_lane(db) if cfg.get("lane_classifier") == "llm" else None
        if top:
            model_settings = get_section(db, "model")
        min_level = int(cfg.get("min_level", 10))
        group_window = timedelta(minutes=int(cfg.get("group_window_min", 60)))
        max_runs = int(cfg.get("max_runs_per_hour", 30))
        runs_last_hour = db.query(func.count(Run.id)).filter(Run.trigger == "alert",
                                                              Run.started_at >= utcnow() - timedelta(hours=1)).scalar() or 0
        for raw in raws:
            if not isinstance(raw, dict):
                continue
            fields = normalize(raw)
            if db.query(Alert.id).filter_by(wazuh_id=fields["wazuh_id"]).first():
                continue
            alert = Alert(**fields)
            db.add(alert)
            db.flush()
            accepted += 1
            if alert.rule_level < min_level:
                bus.publish("alert.ingested", alert_out(alert))
                continue
            group_key = f"{alert.rule_id}|{alert.src_ip or alert.agent_id or '-'}"
            case = (db.query(Case).filter(Case.group_key == group_key, Case.updated_at >= utcnow() - group_window,
                                          Case.status.notin_(["resolved", "closed", "false_positive"]))
                    .order_by(Case.updated_at.desc()).first())
            if case:
                alert.case_id, alert.status = case.id, "grouped"
                case.updated_at = utcnow()
                if SEVERITY_ORDER.index(alert.severity) > SEVERITY_ORDER.index(case.severity):
                    case.severity = alert.severity
                db.add(TimelineEvent(case_id=case.id, kind="alert", actor="wazuh", ref_id=alert.id,
                                     text=f"Grouped alert {alert.rule_id}: {alert.rule_description[:120]}"))
                bus.publish("alert.ingested", alert_out(alert))
                continue
            host = alert.agent_name or f"agent {alert.agent_id}"
            case = Case(title=f"{alert.rule_description.rstrip('.')[:180]} on {host}",
                        summary="Opened automatically from Wazuh; awaiting triage.", severity=alert.severity,
                        status="open", confidence=0.5, group_key=group_key, mitre=alert.mitre,
                        entities=[e for e in [
                            {"type": "host", "value": alert.agent_name, "role": "victim", "enrichment": {"agent_id": alert.agent_id}} if alert.agent_name else None,
                            {"type": "ip", "value": alert.src_ip, "role": "attacker", "enrichment": {"country": alert.src_country}} if alert.src_ip else None,
                        ] if e])
            add_case(db, case)
            number = case.number
            alert.case_id = case.id
            db.add(TimelineEvent(case_id=case.id, kind="alert", actor="wazuh", ref_id=alert.id,
                                 text=f"Alert {alert.rule_id} (level {alert.rule_level}) on {host}"))
            audit(db, "case.created", target=f"INC-{number:04d}", detail={"source": source, "alert": alert.wazuh_id})
            case_ids.append(case.id)
            bus.publish("case.created", case_out(case, 1))
            bus.publish("alert.ingested", alert_out(alert))
            wf = _pick_workflow(db, alert.severity)
            if wf and runs_last_hour < max_runs:
                runs_last_hour += 1
                to_start.append((wf.id, case.id, {"alerts": [raw]}, alert.id,
                                 top.id if top and top.id != wf.id else None))
            elif wf:
                db.add(TimelineEvent(case_id=case.id, kind="status", actor="autopilot",
                                     text="Automatic triage skipped: hourly run budget reached"))
    for wf_id, case_id, payload, alert_id, escalate_to in to_start:
        if escalate_to:  # one model call per alert: keep it off the webhook's request thread
            _lane_pool.submit(_start_run, wf_id, case_id, payload, alert_id, escalate_to, model_settings)
        else:
            _start_run(wf_id, case_id, payload, alert_id, None)
    if case_ids:
        from .notify import notify
        notify("critical_case", f":rotating_light: {len(case_ids)} new incident(s) opened by Autopilot")
    return {"accepted": accepted, "case_ids": case_ids}


def _extract_alerts(text: str) -> tuple[list[dict], str | None]:
    """Alerts in a get_wazuh_alerts result, and why the result is partial (None when it is complete)."""
    from .swarm.mcp import parse_result
    data, partial = parse_result(text)
    if isinstance(data, list):
        return [a for a in data if isinstance(a, dict)], partial
    for path in (("alerts",), ("data", "affected_items"), ("data", "alerts"), ("hits", "hits"), ("items",)):
        cur = data
        for p in path:
            cur = cur.get(p) if isinstance(cur, dict) else None
        if isinstance(cur, list):
            return [a.get("_source", a) if isinstance(a, dict) else a for a in cur], partial
    return [], partial


class Poller:
    """Polls get_wazuh_alerts. The server returns the newest alerts first and caps each call at `limit`, so a burst
    bigger than one page is walked backwards with timestamp_end until it reaches the cursor."""

    PAGE = 500
    MAX_PAGES = 20

    def __init__(self) -> None:
        self.last_poll_at: datetime | None = None
        self.last_error: str | None = None
        self.last_count = 0
        self._cursor: datetime | None = None

    def _fetch(self, wazuh, settings: dict, since: datetime) -> tuple[list[dict], bool, str | None]:
        """All alerts newer than `since`, oldest page last. Second value is False when MAX_PAGES was hit; the third
        says why a page was partial (Wazuh MCP Server 5.3+ completeness notice), or None."""
        from .swarm.mcp import result_text
        out: list[dict] = []
        end: datetime | None = None
        partial: str | None = None
        for _ in range(self.MAX_PAGES):
            args = {"limit": self.PAGE, "compact": False, "timestamp_start": since.strftime("%Y-%m-%dT%H:%M:%SZ")}
            if end is not None:
                args["timestamp_end"] = end.strftime("%Y-%m-%dT%H:%M:%SZ")
            page, why = _extract_alerts(result_text(wazuh.execute(settings, "get_wazuh_alerts", args)))
            partial = partial or why
            out.extend(page)
            if len(page) < self.PAGE:
                return out, True, partial
            oldest = min(_parse_ts(a.get("timestamp")) for a in page)
            # Bounds have second granularity, so end the next page just after the oldest alert's second. That
            # re-reads part of this page (ingest drops duplicates by wazuh_id) but can't skip the rest of that second.
            nxt = oldest.replace(microsecond=0) + timedelta(seconds=1)
            if end is not None and nxt >= end:
                nxt = end - timedelta(seconds=1)  # a full page inside one second; move on rather than loop
            if nxt <= since:
                return out, True, partial
            end = nxt
        return out, False, partial

    def poll_once(self) -> int:
        from .swarm.mcp import wazuh
        with session_scope() as db:
            cfg = get_section(db, "ingestion")
            wazuh_settings = get_section(db, "wazuh")
        if cfg.get("mode") not in {"poll", "both"} or not wazuh.configured(wazuh_settings):
            return 0
        if self._cursor is None:
            self._cursor = self._load_cursor()  # survive a restart: read on from where the last process stopped
        since = self._cursor or (utcnow() - timedelta(minutes=15))
        before = self._cursor
        try:
            alerts, complete, partial = self._fetch(wazuh, wazuh_settings, since)
            alerts.sort(key=lambda a: _parse_ts(a.get("timestamp")))  # ingest oldest first
            result = ingest(alerts, source="poll")
            if partial:
                # Some alerts in this window were not returned. Ingest what came back (duplicates are dropped by
                # alert ID) and keep the cursor, so the window is read again once the server can answer in full.
                self._cursor = since
            elif alerts:
                newest = max(_parse_ts(a.get("timestamp")) for a in alerts)
                self._cursor = max(since, newest - timedelta(seconds=1))
            self.last_count = result["accepted"]
            self.last_error = None
            if partial:
                self.last_error = f"Wazuh MCP returned incomplete alerts ({partial}); this window will be read again"
            elif not complete:
                self.last_error = (
                    f"alert backlog exceeded {self.PAGE * self.MAX_PAGES} alerts in one poll; older alerts were skipped")
            if self.last_error:
                log.warning(self.last_error)
            return result["accepted"]
        except Exception as e:
            self.last_error = f"{type(e).__name__}: {e}"
            log.warning("poll failed: %s", self.last_error)
            return 0
        finally:
            self.last_poll_at = utcnow()
            if self._cursor is not None and self._cursor != before:
                self._save_cursor()

    # The cursor lives in the settings table so a restart resumes where polling stopped, instead of looking back
    # 15 minutes and losing whatever arrived during a longer outage. Capped: a week-old cursor is not replayed.
    MAX_RESUME = timedelta(hours=24)

    def _load_cursor(self) -> datetime | None:
        try:
            with session_scope() as db:
                raw = get_section(db, "poller_state").get("cursor")
            cursor = _parse_ts(raw) if raw else None
        except Exception:
            return None
        if cursor is None:
            return None
        return max(cursor, utcnow() - self.MAX_RESUME)

    def _save_cursor(self) -> None:
        try:
            with session_scope() as db:
                set_section(db, "poller_state", {"cursor": self._cursor.isoformat()})
        except Exception:
            log.exception("could not save the poll cursor")


poller = Poller()


def cron_matches(expr: str, dt: datetime) -> bool:
    """Minimal 5-field cron matcher (minute hour day month weekday; supports *, */n, a-b, a,b)."""
    try:
        fields = str(expr).split()
        if len(fields) != 5:
            return False
        values = [dt.minute, dt.hour, dt.day, dt.month, (dt.weekday() + 1) % 7]
        for field, value in zip(fields, values):
            ok = False
            for part in field.split(","):
                step = 1
                if "/" in part:
                    part, s = part.split("/")
                    step = int(s)
                if part == "*":
                    ok = ok or value % step == 0
                elif "-" in part:
                    a, b = map(int, part.split("-"))
                    ok = ok or (a <= value <= b and (value - a) % step == 0)
                else:
                    ok = ok or value == int(part)
            if not ok:
                return False
        return True
    except (ValueError, ZeroDivisionError):  # "*/0" and the like: an invalid expression never matches
        return False
