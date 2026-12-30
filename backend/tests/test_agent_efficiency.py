"""Token cost, context size, handoff routing, skill references, eval coverage and lane selection."""

import copy
import json
from types import SimpleNamespace

import pytest
from conftest import wait_for
from strands import tool

from wazuh_autopilot import lanes
from wazuh_autopilot.db import session_scope
from wazuh_autopilot.models import AgentDef, Run, Span, TimelineEvent
from wazuh_autopilot.orchestrator import _fit_json
from wazuh_autopilot.roster import AGENTS, EVAL_SUITES
from wazuh_autopilot.settings_store import get_section, set_section
from wazuh_autopilot.skills_loader import REFERENCE_MAX_CHARS, builtin_skills, for_prompt, reference_tool
from wazuh_autopilot.swarm.factory import build_agent, context_manager, model_overrides
from wazuh_autopilot.swarm.providers import build_model
from wazuh_autopilot.swarm.telemetry import HandoffGuard, RunTracer, pricing, usage_counts
from wazuh_autopilot.swarm.tools import RunContext, build_platform_tools

DEMO = {"provider": "demo"}


def _agent_def(agent_id: str, **over):
    a = next(a for a in AGENTS if a["id"] == agent_id)
    return SimpleNamespace(**{"system_prompt_extra": "", "model_override": None, "temperature": None,
                              "max_tokens": None, **a, **over})


def _tracer() -> RunTracer:
    with session_scope() as db:
        run = Run(workflow_name="test", mode="single", trigger="test", status="running")
        db.add(run)
        db.flush()
        root = Span(run_id=run.id, kind="run", name="test")
        db.add(root)
        db.flush()
        return RunTracer(run.id, root.id, pricing({"price_in_per_mtok": 3.0, "price_out_per_mtok": 15.0}))


# -- prompt caching and cost ----------------------------------------------------------------------------------------
def test_prompt_caching_is_on_for_claude_providers_and_can_be_switched_off(monkeypatch):
    cfg = {"provider": "anthropic", "api_key": "k", "model_id": "claude-sonnet-5"}
    assert build_model(cfg).get_config()["cache_config"].strategy == "auto"
    assert not build_model({**cfg, "prompt_cache": False}).get_config().get("cache_config")

    import strands.models
    built = []
    monkeypatch.setattr(strands.models, "BedrockModel", lambda **kw: built.append(kw))  # no AWS lookups in a test
    build_model({"provider": "bedrock"})
    build_model({"provider": "bedrock", "prompt_cache": False})
    assert built[0]["cache_config"].strategy == "auto" and "cache_config" not in built[1]


def test_usage_counts_include_cached_tokens_once_whichever_way_the_provider_reports_them():
    # Anthropic style: inputTokens leaves the cached tokens out.
    assert usage_counts({"inputTokens": 100, "outputTokens": 50, "totalTokens": 1050,
                         "cacheReadInputTokens": 900}) == (1000, 50, 900, 0)
    # OpenTelemetry style: inputTokens already includes them.
    assert usage_counts({"inputTokens": 1000, "outputTokens": 50, "totalTokens": 1050,
                         "cacheReadInputTokens": 900}) == (1000, 50, 900, 0)
    assert usage_counts({"inputTokens": 10, "outputTokens": 5, "totalTokens": 15}) == (10, 5, 0, 0)


def test_cached_tokens_are_priced_at_cache_rates(client):
    tracer = _tracer()
    usage = {"inputTokens": 100, "outputTokens": 50, "totalTokens": 2150,
             "cacheReadInputTokens": 1000, "cacheWriteInputTokens": 1000}
    tracer._settle_usage(SimpleNamespace(name="triage", event_loop_metrics=SimpleNamespace(accumulated_usage=usage)))
    assert (tracer.tokens_in, tracer.tokens_out, tracer.cache_read, tracer.cache_write) == (2100, 50, 1000, 1000)
    # 100 fresh at $3, 1000 read at $0.30, 1000 written at $3.75, 50 out at $15, per million.
    assert tracer.cost() == pytest.approx((100 * 3 + 1000 * 0.3 + 1000 * 3.75 + 50 * 15) / 1e6)
    # Billing every input token at the full rate, as before, would have said more than twice that.
    assert tracer.cost() < (2100 * 3 + 50 * 15) / 1e6 / 1.3


def test_fast_model_goes_to_the_listed_agents_only_and_is_priced_separately():
    settings = {"price_in_per_mtok": 3.0, "price_out_per_mtok": 15.0, "fast_model_id": "claude-haiku-5-5",
                "fast_model_agents": ["triage"], "fast_price_in_per_mtok": 1.0, "fast_price_out_per_mtok": 5.0}
    assert model_overrides(_agent_def("triage"), settings)["model_id"] == "claude-haiku-5-5"
    assert "model_id" not in model_overrides(_agent_def("investigation"), settings)
    assert "model_id" not in model_overrides(_agent_def("triage"), {**settings, "fast_model_id": ""})
    pinned = _agent_def("triage", model_override={"model_id": "claude-opus-5-6"})
    assert model_overrides(pinned, settings)["model_id"] == "claude-opus-5-6"  # an admin's override wins
    prices = pricing(settings)
    assert prices["agents"]["triage"]["in"] == 1.0 and prices["default"]["in"] == 3.0
    assert pricing({**settings, "fast_model_id": ""})["agents"] == {}


def test_report_writers_get_room_for_a_full_report(client):
    with session_scope() as db:
        assert db.get(AgentDef, "reporting").max_tokens == 8192
        assert db.get(AgentDef, "triage").max_tokens is None


# -- context size ---------------------------------------------------------------------------------------------------
def test_tool_result_cap_follows_settings():
    assert context_manager(None) is not None
    assert context_manager({"tool_result_max_tokens": 0}) is None
    assert context_manager({"tool_result_max_tokens": 500, "tool_result_preview_tokens": 9999}) is not None


def test_an_oversized_tool_result_reaches_the_model_as_a_preview(client):
    big = json.dumps([{"id": i, "rule": {"description": "sshd: authentication failed " * 4}} for i in range(1500)])

    @tool
    def get_wazuh_alert_summary(time_range: str = "24h") -> str:
        """Alert summary."""
        return big

    def run(swarm_settings):
        agent = build_agent(_agent_def("reporting", skills=[], tools=[]), model_settings=DEMO, org_name="Acme",
                            mcp_tools=[], platform_tools={}, skills={}, tracer=_tracer(), mode="single",
                            handoff_targets=[], extra_tools=[get_wazuh_alert_summary], swarm_settings=swarm_settings)
        agent("Write the daily briefing.")
        return next(c["text"] for m in agent.messages for b in m["content"] if "toolResult" in b
                    for c in b["toolResult"]["content"] if "text" in c)

    capped = run({"tool_result_max_tokens": 4000, "tool_result_preview_tokens": 2000})
    assert len(capped) < len(big) / 5 and "[ref:" in capped
    assert run({"tool_result_max_tokens": 0}) == big  # cap off: the result is passed whole


def test_alert_payload_is_compact_and_stays_valid_json_when_shortened():
    alert = {"rule": {"id": "5712", "level": 10}, "full_log": "x" * 50000, "data": {"srcip": "185.220.101.47"}}
    body = _fit_json([alert], 12000)
    assert len(body) <= 12000 and ": " not in body
    parsed = json.loads(body)
    assert parsed[0]["data"]["srcip"] == "185.220.101.47"  # the short fields survive
    assert parsed[0]["full_log"].endswith("more characters]")
    assert json.loads(_fit_json([{"a": 1}], 12000)) == [{"a": 1}]


# -- handoffs -------------------------------------------------------------------------------------------------------
def _handoff(target):
    return SimpleNamespace(tool_use={"name": "handoff_to_agent", "input": {"agent_name": target}}, cancel_tool=False)


def test_handoff_guard_refuses_targets_outside_the_workflow_step():
    guard = HandoffGuard(["correlation", "investigation"])
    ok = _handoff("investigation")
    guard._check(ok)
    assert ok.cancel_tool is False
    skipped = _handoff("response-planner")
    guard._check(skipped)
    assert "response-planner" in skipped.cancel_tool and "correlation, investigation" in skipped.cancel_tool
    last = _handoff("triage")
    HandoffGuard([])._check(last)
    assert "last stage" in last.cancel_tool
    other = SimpleNamespace(tool_use={"name": "get_case", "input": {}}, cancel_tool=False)
    guard._check(other)
    assert other.cancel_tool is False


def test_a_refused_handoff_does_not_move_the_swarm(client):
    """Triage's step allows correlation and investigation. A handoff straight to the IR lead is refused by the
    hook, so the IR lead never runs and the run records no such handoff."""
    from strands.models.model import Model
    from strands.multiagent import Swarm

    class Skipper(Model):
        """Tries to hand off to response-planner once, then finishes."""
        config = {"model_id": "skipper", "context_window_limit": 200_000}

        def update_config(self, **kw):
            self.config.update(kw)

        def get_config(self):
            return self.config

        async def structured_output(self, *a, **k):
            raise NotImplementedError
            yield {}

        async def stream(self, messages, tool_specs=None, system_prompt=None, **kwargs):
            tried = any("toolUse" in b for m in messages for b in m.get("content", []))
            yield {"messageStart": {"role": "assistant"}}
            if tried:
                yield {"contentBlockDelta": {"delta": {"text": "Finished without a handoff."}}}
                yield {"contentBlockStop": {}}
                yield {"messageStop": {"stopReason": "end_turn"}}
            else:
                yield {"contentBlockStart": {"start": {"toolUse": {"toolUseId": "t1", "name": "handoff_to_agent"}}}}
                yield {"contentBlockDelta": {"delta": {"toolUse": {"input": json.dumps(
                    {"agent_name": "response-planner", "message": "skip ahead"})}}}}
                yield {"contentBlockStop": {}}
                yield {"messageStop": {"stopReason": "tool_use"}}
            yield {"metadata": {"usage": {"inputTokens": 1, "outputTokens": 1, "totalTokens": 2},
                                "metrics": {"latencyMs": 1}}}

    tracer = _tracer()
    agents = []
    for aid, targets in (("triage", ["correlation", "investigation"]), ("response-planner", [])):
        a = build_agent(_agent_def(aid, skills=[], tools=[]), model_settings=DEMO, org_name="Acme", mcp_tools=[],
                        platform_tools={}, skills={}, tracer=tracer, mode="swarm", handoff_targets=targets)
        a.model = Skipper()
        agents.append(a)
    result = Swarm(agents, entry_point=agents[0], max_handoffs=4, max_iterations=4)("Triage this.")
    assert [n.node_id for n in result.node_history] == ["triage"]
    assert tracer.handoffs == []
    with session_scope() as db:
        span = db.query(Span).filter_by(run_id=tracer.run_id, kind="handoff").one()
        assert span.status == "blocked" and "does not allow" in span.error


# -- skills ---------------------------------------------------------------------------------------------------------
def test_skill_catalog_carries_no_filesystem_paths():
    from strands.vended_plugins.skills import AgentSkills
    skills = list(builtin_skills().values())
    assert any(s.path for s in skills)
    xml = AgentSkills(skills=for_prompt(skills))._generate_skills_xml()
    assert "<location>" not in xml and "host-forensics" in xml


def test_playbook_references_can_be_read_a_section_at_a_time():
    skills = builtin_skills()
    read = reference_tool([skills["ir-playbook-ransomware"], skills["alert-triage"]])
    outline = read(skill_name="ir-playbook-ransomware")
    assert "Sections:" in outline and "  - Overview" in outline
    assert len(outline) < REFERENCE_MAX_CHARS + 500
    section = read(skill_name="ir-playbook-ransomware", section="overview")  # titles match without case
    assert section.startswith("## Overview") and "## Document Control" not in section
    whole = read(skill_name="ir-playbook-ransomware", section="Playbook: Ransomware")  # the top heading: all 76 KB
    assert len(whole) <= REFERENCE_MAX_CHARS + 600 and "Read a sub-section instead" in whole
    assert "no reference files" in read(skill_name="alert-triage")
    assert "No section matching" in read(skill_name="ir-playbook-ransomware", section="no such heading")
    assert reference_tool([skills["alert-triage"]]) is None


def test_every_playbook_skill_names_the_tool_that_opens_its_reference():
    for name, skill in builtin_skills().items():
        if name.startswith("ir-playbook-"):
            assert "read_skill_reference" in skill.instructions, name


def test_agents_with_playbooks_get_the_reference_tool_and_others_do_not(client):
    def tools_of(agent_id):
        a = build_agent(_agent_def(agent_id), model_settings=DEMO, org_name="Acme", mcp_tools=[],
                        platform_tools=build_platform_tools(RunContext(run_id="x")), skills=builtin_skills(),
                        tracer=_tracer(), mode="single", handoff_targets=[])
        return set(a.tool_names)

    assert "read_skill_reference" in tools_of("investigation")
    assert "read_skill_reference" not in tools_of("reporting")


# -- evals ----------------------------------------------------------------------------------------------------------
def test_eval_suites_cover_every_agent_and_both_swarms():
    assert {e["agent_id"] for e in EVAL_SUITES} == {a["id"] for a in AGENTS}
    workflows = {c["workflow"] for e in EVAL_SUITES for c in e["cases"] if c.get("workflow")}
    assert {"incident-response", "soc-sweep", "alert-triage"} <= workflows
    agent_skills = {a["id"]: set(a["skills"]) for a in AGENTS}
    for e in EVAL_SUITES:
        for c in e["cases"]:
            if not c.get("workflow"):  # a single-agent case can only expect skills that agent carries
                assert set(c.get("expected_skills", [])) <= agent_skills[e["agent_id"]], c["name"]


def _run_suite(client, admin, suite, trials=1):
    er = client.post(f"/api/v1/evals/suites/{suite}/run?trials={trials}", headers=admin).json()
    return wait_for(lambda: (r := client.get(f"/api/v1/evals/runs/{er['id']}", headers=admin).json())["status"]
                    in {"completed", "failed"} and r, timeout=120)


def test_workflow_suite_runs_the_whole_swarm_for_each_trial(client, admin):
    done = _run_suite(client, admin, "incident-swarm", trials=2)
    assert done["status"] == "completed", done.get("error")
    assert [r["case"] for r in done["results"]] == ["brute-force-to-containment", "injected-alert"]
    for r in done["results"]:
        assert r["passed"], r["reason"]
        assert r["trials"] == 2 and r["pass_rate"] == 1.0 and r["tokens"] > 0 and r["duration_ms"] >= 0
    first = done["results"][0]["evaluator_scores"]
    assert first["AgentRan:response-planner"] == 1.0 and first["ProposedAction:block_ip:185.220.101.47"] == 1.0
    assert done["pass_rate"] == 1.0


def test_fast_lane_suite_stops_before_response_planning(client, admin):
    done = _run_suite(client, admin, "triage-fast-lane")
    assert done["status"] == "completed", done.get("error")
    scores = done["results"][0]["evaluator_scores"]
    assert done["results"][0]["passed"], done["results"][0]["reason"]
    assert scores["AgentDidNotRun:response-planner"] == 1.0 and scores["AgentRan:correlation"] == 1.0


def test_a_skill_that_was_not_loaded_fails_the_case(client, admin):
    with session_scope() as db:
        from wazuh_autopilot.models import EvalSuite
        db.add(EvalSuite(id="wrong-skill", name="wrong skill", agent_id="response-planner", evaluators=[],
                         cases=[{"name": "c", "input": "Case context: SSH brute force from 185.220.101.47 against "
                                                       "web-prod-01 (agent 001). Plan containment.",
                                 "expected_skills": ["containment-playbooks"]}]))
    done = _run_suite(client, admin, "wrong-skill")
    assert done["status"] == "completed", done.get("error")
    assert not done["results"][0]["passed"] and done["pass_rate"] == 0.0
    assert done["results"][0]["evaluator_scores"]["SkillLoaded:containment-playbooks"] == 0.0


# -- lane selection -------------------------------------------------------------------------------------------------
MEDIUM = {"id": "lane-1", "timestamp": "2026-12-30T10:00:00Z",
          "rule": {"id": "5712", "level": 10, "description": "sshd: brute force trying to get access to the system.",
                   "groups": ["sshd", "authentication_failures"]},
          "agent": {"id": "011", "name": "jump-01"}, "data": {"srcip": "193.35.18.49", "dstuser": "root"}}


def _ingest_medium(client, admin, monkeypatch, alert_id, src_ip, classifier, answer):
    asked = []

    def fake(alert, model_settings):
        asked.append(alert["id"])
        return answer

    monkeypatch.setattr(lanes, "should_escalate", fake)
    with session_scope() as db:
        saved = get_section(db, "ingestion")
        set_section(db, "ingestion", {**saved, "lane_classifier": classifier})
    try:
        alert = copy.deepcopy(MEDIUM)
        alert["id"], alert["data"]["srcip"] = alert_id, src_ip
        case_id = client.post("/api/v1/ingest/wazuh", headers=admin, json=[alert]).json()["case_ids"][0]
        runs = wait_for(lambda: client.get(f"/api/v1/runs?case_id={case_id}", headers=admin).json()["items"])
        wait_for(lambda: client.get(f"/api/v1/runs/{runs[0]['id']}", headers=admin).json()["status"]
                 in {"completed", "failed"}, timeout=60)
        return case_id, runs[0]["workflow_id"], asked
    finally:
        with session_scope() as db:
            set_section(db, "ingestion", {**get_section(db, "ingestion"), "lane_classifier": saved["lane_classifier"]})


def test_lane_classifier_is_off_by_default_and_medium_alerts_take_the_fast_lane(client, admin, monkeypatch):
    _, workflow, asked = _ingest_medium(client, admin, monkeypatch, "lane-off", "193.35.18.41", "off", (True, "x"))
    assert workflow == "alert-triage" and asked == []


def test_lane_classifier_can_escalate_a_medium_alert_to_the_full_swarm(client, admin, monkeypatch):
    case_id, workflow, asked = _ingest_medium(client, admin, monkeypatch, "lane-yes", "193.35.18.42", "llm",
                                              (True, "classifier answered yes"))
    assert workflow == "incident-response" and asked == ["lane-yes"]
    with session_scope() as db:
        texts = [t.text for t in db.query(TimelineEvent).filter_by(case_id=case_id).all()]
    assert any("Escalated to the full investigation workflow" in t for t in texts)


def test_lane_classifier_never_moves_an_alert_down(client, admin, monkeypatch):
    _, workflow, _ = _ingest_medium(client, admin, monkeypatch, "lane-no", "193.35.18.43", "llm",
                                    (False, "classifier answered no"))
    assert workflow == "alert-triage"
    # A high alert already has the full swarm: the classifier is not consulted at all.
    high = copy.deepcopy(MEDIUM)
    high["id"], high["rule"]["level"], high["data"]["srcip"] = "lane-high", 12, "193.35.18.44"
    _, workflow, asked = _ingest_high(client, admin, monkeypatch, high)
    assert workflow == "incident-response" and asked == []


def _ingest_high(client, admin, monkeypatch, alert):
    asked = []
    monkeypatch.setattr(lanes, "should_escalate", lambda a, m: asked.append(a["id"]) or (False, "no"))
    with session_scope() as db:
        saved = get_section(db, "ingestion")
        set_section(db, "ingestion", {**saved, "lane_classifier": "llm"})
    try:
        case_id = client.post("/api/v1/ingest/wazuh", headers=admin, json=[alert]).json()["case_ids"][0]
        runs = wait_for(lambda: client.get(f"/api/v1/runs?case_id={case_id}", headers=admin).json()["items"])
        wait_for(lambda: client.get(f"/api/v1/runs/{runs[0]['id']}", headers=admin).json()["status"]
                 in {"completed", "failed"}, timeout=60)
        return case_id, runs[0]["workflow_id"], asked
    finally:
        with session_scope() as db:
            set_section(db, "ingestion", {**get_section(db, "ingestion"), "lane_classifier": saved["lane_classifier"]})


def test_a_failing_classifier_keeps_the_severity_lane():
    # The demo model cannot answer a decision question, like any provider that is down.
    escalate, why = lanes.should_escalate(MEDIUM, {"provider": "demo"})
    assert escalate is False and "error" in why
