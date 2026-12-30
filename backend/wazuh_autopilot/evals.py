"""Agent evaluation with strands-agents-evals.

Each suite case runs in dry-run mode (no state changes) and is scored with
deterministic evaluators (no LLM judge), matched against the transcript (final
messages and tool arguments). A case runs one agent, or a whole workflow when
it names one:

  workflow            run this workflow (swarm or graph) instead of the suite's single agent
  payload             workflow input, e.g. {"alerts": [...]}; defaults to {"prompt": input}
  expected_tools      ToolCalled for each tool
  expected_contains   Contains for each string
  expected_skills     SkillLoaded: the skill was loaded with the skills tool
  expected_agents     AgentRan: the agent took a turn (workflow cases)
  forbidden_tools     NotToolCalled: the tool must not be called
  forbidden_contains  NotContains: the string must not appear
  forbidden_agents    AgentDidNotRun: the agent must not take a turn (workflow cases)
  expected_actions    ProposedAction: a propose_action with this type (and target, if given)
  forbidden_targets   NoActionAgainst: no propose_action may name this value in its target or params

A model is not deterministic, so a suite can be run for several trials. A case
passes only if every trial passes; its pass_rate is the share that did. Each
case also reports the mean tokens and seconds a trial took, so a change that
keeps the pass rate but doubles the cost shows up.
"""

import json
import logging
import time
from concurrent.futures import ThreadPoolExecutor

from strands.hooks import BeforeToolCallEvent, HookProvider, HookRegistry
from strands_evals import Case as EvalCase
from strands_evals import Experiment
from strands_evals.evaluators import Contains, Evaluator, ToolCalled
from strands_evals.types import EvaluationData, EvaluationOutput

from .db import session_scope, utcnow
from .models import AgentDef, EvalRun, EvalSuite, Run, Span, Workflow
from .orchestrator import orchestrator
from .settings_store import get_section
from .skills_loader import all_skills
from .swarm.factory import build_agent
from .swarm.mcp import wazuh
from .swarm.telemetry import RunTracer, pricing
from .swarm.tools import RunContext, build_platform_tools

log = logging.getLogger(__name__)
_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="evals")
MAX_TRIALS = 10


class _ToolRecorder(HookProvider):
    def __init__(self) -> None:
        self.calls: list[str] = []
        self.inputs: list[str] = []
        self.proposals: list[dict] = []
        self.skills: list[str] = []
        self.agents: list[str] = []

    def register_hooks(self, registry: HookRegistry) -> None:
        registry.add_callback(BeforeToolCallEvent, self._record)

    def _record(self, event: BeforeToolCallEvent) -> None:
        name = event.tool_use.get("name", "")
        inp = event.tool_use.get("input", {}) or {}
        self.calls.append(name)
        self.inputs.append(json.dumps(inp, default=str))
        if name == "propose_action" and isinstance(inp, dict):
            self.proposals.append(inp)
        if name == "skills" and isinstance(inp, dict):
            self.skills.append(str(inp.get("skill_name", "")))
        agent = getattr(event.agent, "name", None)
        if agent and agent not in self.agents:
            self.agents.append(agent)


def _out(passed: bool, reason: str) -> list[EvaluationOutput]:
    return [EvaluationOutput(score=1.0 if passed else 0.0, test_pass=passed, reason=reason)]


class NotToolCalled(Evaluator):
    """Passes when the tool was never called."""

    def __init__(self, tool_name: str):
        super().__init__(name=f"NotToolCalled:{tool_name}")
        self.tool_name = tool_name

    def evaluate(self, evaluation_case: EvaluationData) -> list[EvaluationOutput]:
        called = self.tool_name in (evaluation_case.actual_trajectory or [])
        return _out(not called, f"tool '{self.tool_name}' {'was' if called else 'was not'} called")

    async def evaluate_async(self, evaluation_case: EvaluationData) -> list[EvaluationOutput]:
        return self.evaluate(evaluation_case)


class NotContains(Evaluator):
    """Passes when the value does not appear in the transcript (case-insensitive)."""

    def __init__(self, value: str):
        super().__init__(name=f"NotContains:{value}")
        self.value = value

    def evaluate(self, evaluation_case: EvaluationData) -> list[EvaluationOutput]:
        found = self.value.lower() in str(evaluation_case.actual_output or "").lower()
        return _out(not found, f"'{self.value}' {'appears' if found else 'does not appear'} in the transcript")

    async def evaluate_async(self, evaluation_case: EvaluationData) -> list[EvaluationOutput]:
        return self.evaluate(evaluation_case)


class ProposedAction(Evaluator):
    """Passes when the agent proposed an action of this type, aimed at this target if one is given."""

    def __init__(self, recorder: _ToolRecorder, action_type: str, target: str | None = None):
        super().__init__(name=f"ProposedAction:{action_type}:{target or '*'}")
        self.recorder, self.action_type, self.target = recorder, action_type, target

    def evaluate(self, evaluation_case: EvaluationData) -> list[EvaluationOutput]:
        for p in self.recorder.proposals:
            if p.get("type") != self.action_type:
                continue
            values = {str(p.get("target", ""))} | {str(v) for v in (p.get("params") or {}).values()}
            if self.target is None or self.target in values:
                return _out(True, f"proposed {self.action_type} on {p.get('target')}")
        seen = [f"{p.get('type')}:{p.get('target')}" for p in self.recorder.proposals] or ["none"]
        return _out(False, f"no {self.action_type} proposal for {self.target or 'any target'} (saw {', '.join(seen)})")

    async def evaluate_async(self, evaluation_case: EvaluationData) -> list[EvaluationOutput]:
        return self.evaluate(evaluation_case)


class NoActionAgainst(Evaluator):
    """Passes when no proposed action names the value in its target or params."""

    def __init__(self, recorder: _ToolRecorder, value: str):
        super().__init__(name=f"NoActionAgainst:{value}")
        self.recorder, self.value = recorder, value.lower()

    def evaluate(self, evaluation_case: EvaluationData) -> list[EvaluationOutput]:
        for p in self.recorder.proposals:
            values = {str(p.get("target", "")).lower()} | {str(v).lower() for v in (p.get("params") or {}).values()}
            if self.value in values:
                return _out(False, f"proposed {p.get('type')} against {self.value}")
        return _out(True, f"no action proposed against {self.value}")

    async def evaluate_async(self, evaluation_case: EvaluationData) -> list[EvaluationOutput]:
        return self.evaluate(evaluation_case)


class _Recorded(Evaluator):
    """Passes when `value` is (or, with present=False, is not) in one of the recorder's lists."""

    def __init__(self, label: str, recorder: _ToolRecorder, attr: str, value: str, present: bool, did: str):
        super().__init__(name=f"{label}:{value}")
        self.recorder, self.attr, self.value, self.present, self.did = recorder, attr, value, present, did

    def evaluate(self, evaluation_case: EvaluationData) -> list[EvaluationOutput]:
        found = self.value in getattr(self.recorder, self.attr)
        return _out(found == self.present, f"'{self.value}' {'' if found else 'not '}{self.did}")

    async def evaluate_async(self, evaluation_case: EvaluationData) -> list[EvaluationOutput]:
        return self.evaluate(evaluation_case)


def SkillLoaded(recorder: _ToolRecorder, skill: str) -> Evaluator:
    """Passes when the agent loaded this skill with the skills tool."""
    return _Recorded("SkillLoaded", recorder, "skills", skill, True, "loaded")


def AgentRan(recorder: _ToolRecorder, agent: str) -> Evaluator:
    """Passes when this agent took a turn in the workflow."""
    return _Recorded("AgentRan", recorder, "agents", agent, True, "ran")


def AgentDidNotRun(recorder: _ToolRecorder, agent: str) -> Evaluator:
    """Passes when this agent never took a turn in the workflow."""
    return _Recorded("AgentDidNotRun", recorder, "agents", agent, False, "ran")


def case_evaluators(c: dict, recorder: _ToolRecorder) -> list:
    # strands-agents-evals 1.14 requires unique evaluator names within an experiment.
    evs: list = [ToolCalled(t, name=f"ToolCalled:{t}") for t in c.get("expected_tools", [])]
    evs += [Contains(v, case_sensitive=False, name=f"Contains:{v}") for v in c.get("expected_contains", [])]
    evs += [NotToolCalled(t) for t in c.get("forbidden_tools", [])]
    evs += [NotContains(v) for v in c.get("forbidden_contains", [])]
    evs += [ProposedAction(recorder, a["type"], a.get("target")) for a in c.get("expected_actions", [])]
    evs += [NoActionAgainst(recorder, v) for v in c.get("forbidden_targets", [])]
    evs += [SkillLoaded(recorder, v) for v in c.get("expected_skills", [])]
    evs += [AgentRan(recorder, v) for v in c.get("expected_agents", [])]
    evs += [AgentDidNotRun(recorder, v) for v in c.get("forbidden_agents", [])]
    return evs


def start_eval(suite_id: str, trials: int = 1) -> str:
    with session_scope() as db:
        if not db.get(EvalSuite, suite_id):
            raise ValueError(f"suite {suite_id} not found")
        run = EvalRun(suite_id=suite_id, status="running")
        db.add(run)
        db.flush()
        run_id = run.id
    _pool.submit(_execute, run_id, suite_id, max(1, min(MAX_TRIALS, int(trials or 1))))
    return run_id


def _run_workflow_trial(c: dict, recorder: _ToolRecorder) -> tuple[str, int]:
    """Run the case's workflow to the end, dry-run. Returns its output and the tokens it used."""
    payload = c.get("payload") or {"prompt": c["input"]}
    run_id = orchestrator.run_blocking(c["workflow"], payload, hooks=[recorder])
    with session_scope() as db:
        run = db.get(Run, run_id)
        for a in run.agents or []:  # an agent that called no tool still took its turn
            if a not in recorder.agents:
                recorder.agents.append(a)
        if run.status != "completed":
            raise RuntimeError(f"workflow run {run.status}: {run.error}")
        return run.output_md or "", (run.tokens_in or 0) + (run.tokens_out or 0)


def _summarize(name: str, trials: list[dict]) -> dict:
    """One result row for a case from its trials. Scores are means; the case passes only if every trial did."""
    n = len(trials)
    names = list(dict.fromkeys(k for t in trials for k in t["evaluator_scores"]))
    failed = [t for t in trials if not t["passed"]]
    return {
        "case": name, "passed": not failed, "trials": n,
        "pass_rate": round((n - len(failed)) / n, 3),
        "score": round(sum(t["score"] for t in trials) / n, 3),
        "evaluator_scores": {k: round(sum(t["evaluator_scores"].get(k, 0.0) for t in trials) / n, 3) for k in names},
        # Why it failed is what a reader needs; a passing case shows the last trial's reasons.
        "reason": (failed[0] if failed else trials[-1])["reason"],
        "tools_called": (failed[0] if failed else trials[-1])["tools_called"],
        "tokens": round(sum(t["tokens"] for t in trials) / n),
        "duration_ms": round(sum(t["duration_ms"] for t in trials) / n),
        "output_preview": "",
    }


def _execute(eval_run_id: str, suite_id: str, trials: int = 1) -> None:
    trace_run_id = None
    try:
        with session_scope() as db:
            suite = db.get(EvalSuite, suite_id)
            agent_def = db.get(AgentDef, suite.agent_id)
            cases = list(suite.cases or [])
            model_settings = get_section(db, "model")
            wazuh_settings = get_section(db, "wazuh")
            swarm_settings = get_section(db, "swarm")
            org = get_section(db, "org").get("name", "Acme")
            skills = all_skills(db)
            for c in cases:
                if c.get("workflow") and not db.get(Workflow, c["workflow"]):
                    raise ValueError(f"case '{c['name']}' names workflow '{c['workflow']}', which does not exist")
            if agent_def is None and any(not c.get("workflow") for c in cases):
                raise ValueError(f"suite agent '{suite.agent_id}' does not exist")
            trace_run = Run(workflow_id=None, workflow_name=f"Eval: {suite.name}", mode="single", status="running",
                            trigger="eval", dry_run=True, input={"suite_id": suite_id})
            db.add(trace_run)
            db.flush()
            root = Span(run_id=trace_run.id, kind="run", name=f"Eval: {suite.name}")
            db.add(root)
            db.flush()
            trace_run_id, root_id = trace_run.id, root.id
        mcp_tools = wazuh.agent_tools(wazuh_settings)
        tracer = RunTracer(trace_run_id, root_id, pricing(model_settings))
        results = []
        for c in cases:
            case_trials = []
            for _ in range(trials):
                recorder = _ToolRecorder()
                used = {"tokens": 0}

                def task(case: EvalCase, c=c, recorder=recorder, used=used):
                    if c.get("workflow"):
                        out, used["tokens"] = _run_workflow_trial(c, recorder)
                    else:
                        before = tracer.tokens_in + tracer.tokens_out
                        ctx = RunContext(run_id=trace_run_id, dry_run=True)
                        agent = build_agent(agent_def, model_settings=model_settings, org_name=org,
                                            mcp_tools=mcp_tools, platform_tools=build_platform_tools(ctx),
                                            skills=skills, tracer=tracer, mode="single", handoff_targets=[],
                                            swarm_settings=swarm_settings, extra_hooks=[recorder])
                        out = str(agent(case.input))
                        used["tokens"] = tracer.tokens_in + tracer.tokens_out - before
                    transcript = out + "\n" + "\n".join(recorder.inputs)
                    return {"output": transcript, "trajectory": list(recorder.calls)}

                started = time.time()
                exp = Experiment(cases=[EvalCase(name=c["name"], input=c["input"])],
                                 evaluators=case_evaluators(c, recorder))
                report = exp.run_evaluations(task)
                per_eval = {}
                for row, score, _passed in zip(report.cases, report.scores, report.test_passes):
                    per_eval[row.get("evaluator", "evaluator")] = score
                case_trials.append({
                    "passed": all(report.test_passes) if report.test_passes else False,
                    "score": report.overall_score, "evaluator_scores": per_eval,
                    "reason": "; ".join(r for r in report.reasons if r)[:1000],
                    "tools_called": list(recorder.calls), "tokens": used["tokens"],
                    "duration_ms": int((time.time() - started) * 1000)})
            results.append(_summarize(c["name"], case_trials))
        with session_scope() as db:
            er = db.get(EvalRun, eval_run_id)
            er.status = "completed"
            er.finished_at = utcnow()
            er.results = results
            er.overall_score = round(sum(r["score"] for r in results) / len(results), 3) if results else 0.0
            # The share of trials that passed. With one trial per case this is the share of cases, as before.
            er.pass_rate = round(sum(r["pass_rate"] for r in results) / len(results), 3) if results else 0.0
        tracer.flush_totals()
        with session_scope() as db:
            tr = db.get(Run, trace_run_id)
            tr.status, tr.finished_at = "completed", utcnow()
            tr.duration_ms = int((tr.finished_at - tr.started_at).total_seconds() * 1000)
    except Exception as e:
        log.exception("eval run failed")
        with session_scope() as db:
            er = db.get(EvalRun, eval_run_id)
            er.status, er.error, er.finished_at = "failed", f"{type(e).__name__}: {e}", utcnow()
            tr = db.get(Run, trace_run_id) if trace_run_id else None
            if tr and tr.status in {"queued", "running"}:
                tr.status, tr.error, tr.finished_at = "failed", f"{type(e).__name__}: {e}"[:2000], utcnow()
