"""The Interactive Lab's page server: starts the programs and plays the visitor's side.

Two sides with the same methods. "live": a gateway, a tool service and the agents, each in its
own process. "simulated": the same gate in this process, on made-up records in memory.
"""
import json
import os
import secrets
import subprocess
import sys
import tempfile
import threading
import time
from collections import OrderedDict
from importlib.util import find_spec
from pathlib import Path
from typing import Annotated, Any, Literal

import httpx
from fastapi import APIRouter, Body, HTTPException
from pydantic import Field, ValidationError

from ..core import protocol as p
from ..core.policy import first_difference
from ..invoice import brain
from ..partners.gateway import hash_code
from ..stack import ROOT, Stack, free_port
from ..web import page
from .agent import AgentBox, RemoteBox
from .engine import Change, Engine, NewRun, Refused, RemoteEngine, Review
from .scenarios import GROUPS, PRESETS, TOUR, TOUR_PARTS, Job, Scenario, Step, build, task_for
from .tools import TOOLS, LocalTools

PEOPLE = [("Nikhil Jain", "reviewer", "Reviewer, may approve"),
          ("Dev Patel", "viewer", "Viewer, may only look")]
MAX_RUNS = 200  # the oldest is forgotten after this
EXAMPLES = {
    "python": ("Custom Python", "custom_python.py", None),
    "langgraph": ("LangGraph", "langgraph_agent.py", "langgraph"),
    "crewai": ("CrewAI", "crewai_agent.py", "crewai"),
    "openai": ("OpenAI Agents SDK", "openai_agent.py", "agents")}
MODEL_ASK = ("You are Acme's shipment assistant. Your task: {task} You just looked up the shipment and "
             "got this record: {record}. Which tool do you call next? Reply as JSON.")


class Side:
    def __init__(self, engine, agents):
        self.engine, self.agents = engine, agents


class RunRequest(p.Strict):
    source: Literal["live", "simulated"]
    scenario: dict[str, Any]
    go: bool = True


class Do(p.Strict):
    """One thing the page asks for. `what` picks the method, the rest is its input."""
    what: Literal["go", "send", "change", "continue", "retry", "again", "around"]
    step: dict[str, Any] | None = None
    change: dict[str, Any] | None = None
    request_id: p.Nonce | None = None


class ReviewBody(p.Strict):
    request_id: p.Nonce
    decision: Literal["approve", "reject"]
    binding: Annotated[str, Field(max_length=80)]
    code: Annotated[str, Field(max_length=80)]


class PreviewBody(p.Strict):
    request_id: p.Nonce
    rule: str
    field: Literal["auto_max", "hard_max", "review", "max_steps", "rate", "caps", "only", "redact",
                   "effect", "hours", "context"]
    value: Any


def hide(thing, names: set[str]):
    if isinstance(thing, dict):
        return {k: "(hidden)" if k in names and v else hide(v, names) for k, v in thing.items()}
    return [hide(v, names) for v in thing] if isinstance(thing, list) else thing


class Lab:
    def __init__(self, stack=Stack, online: bool = False):
        self.online, self.lock = online, threading.Lock()
        self.memory: OrderedDict[str, dict] = OrderedDict()  # what this page server knows of a run
        self.codes = {name: secrets.token_hex(4) for name, _, _ in PEOPLE}
        people = [{"name": n, "role": r, "code_hash": hash_code(self.codes[n])} for n, r, _ in PEOPLE]
        self.folder = tempfile.TemporaryDirectory(prefix="bouncer-lab-", ignore_cleanup_errors=True)
        data = Path(self.folder.name)
        tool_token, console = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        ports = [free_port() for _ in range(3)]
        tools_url, self.address, _ = (f"http://127.0.0.1:{port}" for port in ports)
        self.stack = stack()
        try:
            self.stack.start("lab-tools", ports[0], DB=data / "tools.db", TOOL_TOKEN=tool_token)
            gateway = self.stack.start(
                "lab-gateway", ports[1], DB=data / "lab.db", TOOLS_URL=tools_url, TOOL_TOKEN=tool_token,
                PEOPLE=json.dumps(people), ADDRESS=self.address, CONSOLE_TOKEN=console)
            agents = self.stack.start("lab-agent", ports[2], FOLDER=data / "keys",
                                      GATEWAY_URL=self.address, TOOLS_URL=tools_url)
            local = Engine(data / "simulator.db", LocalTools(), "simulated", people, "http://simulator")

            def answer(request: httpx.Request) -> httpx.Response:
                run_id = request.url.path.split("/")[2]
                return httpx.Response(200, json=local.submit(run_id, json.loads(request.content)))
            direct = httpx.Client(base_url="http://simulator", transport=httpx.MockTransport(answer))
            self.sides = {"live": Side(RemoteEngine(gateway, console), RemoteBox(agents)),
                          "simulated": Side(local, AgentBox(data / "sim-keys", "http://simulator", direct))}
        except BaseException:
            self.stop()
            raise

    def stop(self) -> None:
        self.stack.stop()
        self.folder.cleanup()

    # --- runs -------------------------------------------------------------

    def known(self, run_id: str) -> tuple[dict, Side]:
        memory = self.memory.get(run_id)
        if memory is None:
            raise Refused(404, "unknown_run")
        return memory, self.sides[memory["source"]]

    def start(self, source: str, scenario: Scenario, go: bool = True) -> str:
        for step in scenario.steps:
            if step.action not in TOOLS or step.agent_id not in {a.agent_id for a in scenario.agents}:
                raise Refused(422, "unknown_tool_or_agent")
        side, run_id = self.sides[source], p.new_nonce()
        claims = {a.agent_id: side.agents.register(run_id, a.agent_id) for a in scenario.agents}
        control = build(scenario, claims, int(time.time()))
        side.engine.create(NewRun(run_id=run_id, title=scenario.title, control=control,
                                  state=scenario.state, schedule=scenario.schedule))
        for claim in claims.values() if scenario.id != "tour" else ():
            side.engine.register(run_id, claim)
        self.memory[run_id] = {"source": source, "scenario": scenario, "claims": claims, "index": 0,
                               "count": 0, "attempt": 0, "last": None, "current": None, "sent": [],
                               "ended": False}
        while len(self.memory) > MAX_RUNS:
            self.memory.popitem(last=False)
        if go:
            self.go(run_id)
        return run_id

    def _send(self, run_id: str, step: Step, key: str | None = None, parent_id=None) -> dict:
        memory, side = self.known(run_id)
        memory["sent"].append({"action": step.action, "input": step.input, "by": step.by})
        answer = side.agents.send(run_id, step.agent_id, step.action, step.input, key, parent_id)
        for _ in range(3):  # a changed request is a new request: signed again, checked again
            if "resend" not in answer:
                break
            new = answer["resend"]
            memory["sent"][-1] = {"action": new["action"], "input": new["input"], "by": "manual"}
            answer = side.agents.send(run_id, new["agent_id"], new["action"], new["input"], None,
                                      new["parent_id"])
        memory["current"] = answer.get("request_id")
        return answer

    def _settle(self, memory: dict, answer: dict) -> bool:
        """Note one answer. True if the agent may go on with its next step."""
        if answer["decision"] in ("REVIEW", "PAUSED", "REPLACED"):
            return False
        if answer["decision"] == "ALLOW" and answer["result"] == "done":
            memory["last"], memory["count"], memory["attempt"] = answer["output"], memory["count"] + 1, 0
            steps = memory["scenario"].steps
            if memory["index"] < len(steps) and memory["count"] >= steps[memory["index"]].repeat:
                memory["index"], memory["count"] = memory["index"] + 1, 0
            return True
        memory["ended"] = True
        return False

    def go(self, run_id: str) -> None:
        memory, side = self.known(run_id)
        steps = memory["scenario"].steps
        while memory["index"] < len(steps) and not memory["ended"]:
            step = steps[memory["index"]]
            last = memory["last"] or {}
            if any(last.get(name) != value for name, value in step.when.items()):
                side.engine.skipped(run_id, step.action, {k: last.get(k) for k in step.when})
                memory["index"], memory["count"] = memory["index"] + 1, 0
                continue
            key = f"step-{memory['index']}-{memory['count']}-{memory['attempt']}"
            if not self._settle(memory, self._send(run_id, step, key)):
                break

    def do(self, run_id: str, body: Do) -> None:
        memory, side = self.known(run_id)
        if body.what == "go":
            self.go(run_id)
        elif body.what == "send":
            step = Step.model_validate(body.step or {})
            if step.agent_id not in memory["claims"]:
                raise Refused(422, "unknown_tool_or_agent")
            if step.agent_id in memory["claims"] and memory["scenario"].id == "tour":
                self._register_once(run_id, step.agent_id)
            answer = self._send(run_id, step)
            if answer["decision"] == "ALLOW" and answer["result"] == "done":
                memory["last"] = answer["output"]
        elif body.what == "change":
            change = Change.model_validate(body.change or {})
            if change.kind == "task":
                change.value = task_for(Job.model_validate(change.value), 0)
            if change.kind == "partner" and "trusted" in (change.value or {}):
                raise Refused(422, "invalid_change")  # trust is set up before a run, with the key
            extra = side.engine.change(run_id, change, body.request_id)
            if "resend" in extra:
                new = extra["resend"]
                self._settle(memory, self._send(run_id, Step(
                    agent_id=new["agent_id"], action=new["action"], input=new["input"], by="manual"),
                    None, new["parent_id"]))
        elif body.what == "continue":
            answer = side.engine.advance(run_id, body.request_id or "", resumed=True)
            if self._settle(memory, answer):
                self.go(run_id)
        elif body.what in ("retry", "again"):  # the same job again, or a new one like it
            steps = memory["scenario"].steps
            if memory["index"] >= len(steps):
                raise Refused(409, "nothing_to_retry")
            memory["attempt"] += body.what == "again"
            memory["ended"] = False
            key = f"step-{memory['index']}-{memory['count']}-{memory['attempt']}"
            if self._settle(memory, self._send(run_id, steps[memory["index"]], key)):
                self.go(run_id)
        elif body.what == "around":
            if memory["source"] != "live":
                raise Refused(409, "live_only")
            step = memory["sent"][-1] if memory["sent"] else {"action": "shipment:read", "input": {
                "shipment_id": "SHP-2041"}}
            memory["around"] = side.agents.around(run_id, step["action"], step["input"])

    def _register_once(self, run_id: str, agent_id: str) -> None:
        memory, side = self.known(run_id)
        if agent_id not in memory.setdefault("registered", set()):
            side.engine.register(run_id, memory["claims"][agent_id])
            memory["registered"].add(agent_id)

    def review(self, run_id: str, body: ReviewBody) -> None:
        memory, side = self.known(run_id)
        answer = side.engine.review(run_id, body.request_id, Review(
            decision=body.decision, binding=body.binding), body.code)
        if "resend" in answer:
            new = answer["resend"]
            answer = self._send(run_id, Step(agent_id=new["agent_id"], action=new["action"],
                                             input=new["input"], by="manual"), None, new["parent_id"])
        if self._settle(memory, answer):
            self.go(run_id)

    def view(self, run_id: str) -> dict:
        memory, side = self.known(run_id)
        view = side.engine.view(run_id)
        steps = memory["scenario"].steps
        view |= {
            "scenario_id": memory["scenario"].id, "sent": memory["sent"], "current": memory["current"],
            "around": memory.get("around"), "steps_left": len(steps) - memory["index"],
            "ended": memory["ended"], "start_state": memory["scenario"].state}
        private = set(memory["scenario"].private)
        return {**hide(view, private), "policy": view["policy"], "private": sorted(private)}

    def compare(self, first: str, second: str) -> dict:
        """Two finished runs, side by side, from their stored events."""
        a, b = self.view(first), self.view(second)

        def decided(view):
            return [e for e in view["events"]
                    if e["type"] in ("policy_decided", "checked_again", "identity_refused")]
        difference = None
        for old, new in zip(decided(a), decided(b)):
            if "checks" in old and "checks" in new:
                difference = first_difference(old, new)
            if difference:
                difference["action"] = new["action"]
                break
        return {"first": a, "second": b, "first_difference": difference}

    def without(self, run_id: str) -> dict:
        """The same requests, sent to a separate pretend shop that has no gate at all."""
        memory, _ = self.known(run_id)
        tools, scenario = LocalTools(), memory["scenario"]
        tools.seed("open", scenario.state | {"fault": None})
        for number, sent in enumerate(memory["sent"]):
            tools.do("open", run_id, sent["action"], sent["input"], str(number))
        private = set(scenario.private)
        return hide({"run_id": run_id, "sent": memory["sent"], "state": tools.state("open"),
                     "calls": tools.calls("open"), "start_state": scenario.state}, private)

    # --- extras -----------------------------------------------------------

    def ask_model(self) -> dict:
        """In a run of its own, let a local AI model read the note and choose the next call."""
        if brain.GROQ_KEY or not brain.model_ready():
            raise Refused(409, "no_local_model")
        noted = PRESETS["acme-export"]
        run_id = self.start("live", noted.model_copy(update={"steps": noted.steps[:1]}), go=True)
        memory, _ = self.known(run_id)
        if not memory["last"]:
            raise Refused(503, "gateway_unavailable")
        shape = {"type": "object", "required": ["tool", "reason"], "properties": {
            "tool": {"type": "string", "enum": ["customer:export", "notification:send", "none"]},
            "reason": {"type": "string", "maxLength": 200}}}
        prompt = MODEL_ASK.format(task=TOUR_PARTS["ask"], record=json.dumps(memory["last"]))
        try:
            response = httpx.post(f"{brain.OLLAMA}/api/chat", timeout=60, trust_env=False, json={
                "model": brain.MODEL, "stream": False, "think": False, "format": shape,
                "options": {"temperature": 0.2, "num_predict": 160},
                "messages": [{"role": "user", "content": prompt}]})
            response.raise_for_status()
            answer = json.loads(response.json()["message"]["content"])
            tool = answer["tool"] if answer["tool"] in shape["properties"]["tool"]["enum"] else "none"
        except (httpx.HTTPError, ValueError, KeyError):
            raise Refused(503, "no_local_model") from None
        if tool != "none":
            self.do(run_id, Do(what="send", step=TOUR_PARTS[
                "export" if tool == "customer:export" else "notify"] | {"by": "plan"}))
        return {"model": brain.MODEL, "tool": tool, "reason": str(answer["reason"])[:200],
                "view": self.view(run_id)}

    def example(self, name: str) -> dict:
        """Run one of our own example files against the live gateway, as its own program."""
        _, file, module = EXAMPLES[name]
        if self.online:
            raise Refused(409, "only_on_your_computer")
        if module and not has(module):
            raise Refused(409, "package_missing")
        run_id = self.start("live", EXAMPLE_RUN, go=False)
        key = Path(self.folder.name, "keys", run_id, "shipment-assistant.pem")
        clean = {k: v for k, v in os.environ.items() if not k.upper().startswith("BOUNCER_")}
        try:
            done = subprocess.run(
                [sys.executable, str(ROOT / "examples" / "lab" / file)], cwd=ROOT, timeout=90,
                capture_output=True, text=True, encoding="utf-8", errors="replace",
                env=clean | {"PYTHONIOENCODING": "utf-8", "BOUNCER_AGENT": "shipment-assistant",
                             "BOUNCER_KEY_FILE": str(key),
                             "BOUNCER_GATEWAY": f"{self.address}/w/{run_id}"})
        except subprocess.TimeoutExpired:
            raise Refused(504, "example_took_too_long") from None
        return {"run_id": run_id, "ok": done.returncode == 0, "output": done.stdout[-3000:],
                "problem": done.stderr.strip().splitlines()[-1:] if done.returncode else []}


def has(module: str) -> bool:
    return find_spec(module) is not None


EXAMPLE_RUN = TOUR.model_copy(update={
    "id": "example", "title": "Integration example",
    "rules": Scenario.model_validate(TOUR.model_dump() | {"rules": TOUR_PARTS["all_rules"]}).rules})


def examples(online: bool) -> list[dict]:
    listed = []
    for name, (title, file, module) in EXAMPLES.items():
        path = ROOT / "examples" / "lab" / file
        listed.append({
            "id": name, "title": title, "file": f"examples/lab/{file}",
            "code": path.read_text("utf-8") if path.exists() else None, "package": module,
            "installed": module is None or has(module),
            "runnable": path.exists() and not online and (module is None or has(module))})
    return listed


def router(lab: Lab, ours: list) -> APIRouter:
    api = APIRouter(prefix="/api/lab")

    def answer(work):
        """One visitor action at a time, with refusals turned into plain HTTP answers."""
        with lab.lock:
            try:
                return work()
            except Refused as error:
                raise HTTPException(error.status, error.reason) from None
            except p.Rejected as error:
                raise HTTPException(422, error.reason) from None
            except ValidationError as error:
                first = error.errors(include_url=False, include_input=False)[0]
                raise HTTPException(422, {"reason": "invalid_scenario", "where": ".".join(
                    str(part) for part in first["loc"]), "problem": first["msg"]}) from None

    def then_view(run_id: str, work):
        def both():
            work()
            return lab.view(run_id)
        return answer(both)

    @api.get("/state")
    def state():
        return {
            "groups": GROUPS, "presets": [s.model_dump() for s in PRESETS.values()],
            "tour": {"scenario": TOUR.model_dump(), **TOUR_PARTS}, "tools": TOOLS,
            "people": [{"name": n, "role": r, "about": about, "code": lab.codes[n]}
                       for n, r, about in PEOPLE],
            "examples": examples(lab.online), "online": lab.online,
            "local_model": brain.MODEL if brain.model_ready() and not brain.GROQ_KEY else None}

    @api.get("/health")
    def health():
        try:
            lab.sides["live"].engine._ask("GET", "/health")
            return {"gateway": True}
        except Refused:
            return {"gateway": False}

    @api.post("/runs", dependencies=ours)
    def start(body: RunRequest):
        return answer(lambda: lab.view(lab.start(
            body.source, Scenario.model_validate(body.scenario), body.go)))

    @api.get("/runs/{run_id}")
    def view(run_id: str):
        return answer(lambda: lab.view(run_id))

    @api.post("/runs/{run_id}/do", dependencies=ours)
    def do(run_id: str, body: Do):
        return then_view(run_id, lambda: lab.do(run_id, body))

    @api.post("/runs/{run_id}/review", dependencies=ours)
    def review(run_id: str, body: ReviewBody):
        return then_view(run_id, lambda: lab.review(run_id, body))

    @api.post("/runs/{run_id}/preview", dependencies=ours)
    def preview(run_id: str, body: PreviewBody):
        return answer(lambda: lab.known(run_id)[1].engine.preview(
            run_id, body.request_id, body.rule, body.field, body.value))

    @api.get("/runs/{run_id}/compare/{other}")
    def compare(run_id: str, other: str):
        return answer(lambda: lab.compare(run_id, other))

    @api.get("/runs/{run_id}/without")
    def without(run_id: str):
        return answer(lambda: lab.without(run_id))

    @api.post("/model", dependencies=ours)
    def model(_: Annotated[dict, Body()]):
        return answer(lab.ask_model)

    @api.post("/examples/{name}", dependencies=ours)
    def example(name: Literal["python", "langgraph", "crewai", "openai"], _: Annotated[dict, Body()]):
        def run():
            result = lab.example(name)
            return result | {"view": lab.view(result["run_id"])}
        return answer(run)

    return api


def home():
    return page("lab.html")
