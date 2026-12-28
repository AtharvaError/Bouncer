"""The gate behind the Interactive Lab: identity, policy, review, a last check, then the tool.

One engine does both jobs. The live gateway runs it over HTTP in front of a separate tool
service. The simulator runs it in memory with made-up records. Every run has its own records,
rules, clock and event list, and an agent's signature names the run it is meant for.
"""
import hmac
import json
import time
from typing import Annotated, Any, Literal

import httpx
from fastapi import Body, Depends, FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import Field, ValidationError

from ..core import protocol as p
from ..core.policy import Control, Partner, Rule, Task, evaluate, first_difference
from ..core.store import SEALS, Database
from ..invoice.gateway import require_secret
from ..partners.gateway import hash_code
from .tools import TOOLS

REVIEW_TIME = 600  # seconds on the demo clock before a waiting request ends
SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY, title TEXT NOT NULL, control TEXT NOT NULL, schedule TEXT NOT NULL,
    created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS requests (
    request_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, parent_id TEXT, agent_id TEXT NOT NULL,
    action TEXT NOT NULL, input TEXT NOT NULL, key TEXT NOT NULL, status TEXT NOT NULL,
    reason TEXT NOT NULL, facts TEXT, verdict TEXT, binding TEXT, approved_by TEXT, answer TEXT,
    at INTEGER NOT NULL, expires_at INTEGER, UNIQUE (run_id, agent_id, key));
CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, n INTEGER NOT NULL, body TEXT NOT NULL,
    UNIQUE (run_id, n));
CREATE TABLE IF NOT EXISTS used_nonces (
    agent_id TEXT NOT NULL, nonce TEXT NOT NULL, expires_at INTEGER NOT NULL,
    PRIMARY KEY (agent_id, nonce))
""" + SEALS
# A request in one of these used up a step, even if its outcome is not known yet.
COUNTED = "('running','done','unknown')"
Checkpoint = Literal["before_policy", "during_review", "before_execution"]


class LabAction(p.ActionRequest):
    key: Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")] | None = None  # same key, same job
    parent_id: p.Nonce | None = None


class Change(p.Strict):
    """One thing a visitor may change. The kinds are fixed, and each is checked again below."""
    kind: Literal["revoke_agent", "policy", "rule", "advance", "context", "task", "close_task",
                  "partner", "revoke_link", "note", "fault", "exhaust", "record", "amount"]
    value: Any = None


class Scheduled(Change):
    at: Checkpoint


class NewRun(p.Strict):
    run_id: p.Nonce
    title: Annotated[str, Field(max_length=120)]
    control: Control
    state: dict[str, Any]
    schedule: Annotated[list[Scheduled], Field(max_length=5)] = []


class Review(p.Strict):
    decision: Literal["approve", "reject"]
    binding: str


class Refused(Exception):
    """A console or reviewer request that cannot be done. Not a decision about an agent."""

    def __init__(self, status: int, reason: str):
        super().__init__(reason)
        self.status, self.reason = status, reason


def check_input(action: str, given: dict) -> None:
    fields = TOOLS[action]["fields"] if action in TOOLS else None
    if fields is None:
        raise p.Rejected("unknown_tool")
    if set(given) != set(fields):
        raise p.Rejected("wrong_fields")
    for name, field in fields.items():
        value, kind = given[name], field["type"]
        ok = (type(value) is int and 0 < value <= 10**12 if kind in ("money", "number")
              else isinstance(value, list) and 0 < len(value) <= 20
              and all(isinstance(v, str) and len(v) <= 120 for v in value) if kind == "list"
              else isinstance(value, str) and len(value) <= 300)
        if not ok:
            raise p.Rejected(f"invalid_{name}")


def clean(action: str, given: dict) -> dict:
    """What may appear in events and on the page."""
    fields = TOOLS.get(action, {"fields": {}})["fields"]
    return {k: "(hidden)" if fields.get(k, {}).get("secret") and v else v for k, v in given.items()}


def tidy(verdict: dict, action: str) -> dict:
    """A verdict without private field values."""
    secret = {k for k, f in TOOLS[action]["fields"].items() if f.get("secret")}
    return {**verdict, "checks": [c | {"observed": "(hidden)"} if c.get("field") in secret else c
                                  for c in verdict["checks"]]}


class Engine:
    def __init__(self, path: str, tools, source: str, people: list[dict], address: str,
                 clock=time.time):
        self.store, self.tools, self.source = Database(path, SCHEMA), tools, source
        self.people, self.address, self.clock = people, address, clock

    # --- small helpers ----------------------------------------------------

    def _run(self, db, run_id: str) -> dict:
        row = db.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
        if row is None:
            raise Refused(404, "unknown_run")
        return dict(row) | {"control": json.loads(row["control"]),
                            "schedule": json.loads(row["schedule"])}

    def _request(self, db, run_id: str, request_id: str) -> dict:
        row = db.execute("SELECT * FROM requests WHERE run_id=? AND request_id=?",
                         (run_id, request_id)).fetchone()
        if row is None:
            raise Refused(404, "unknown_request")
        return dict(row) | {"input": json.loads(row["input"])}

    def now(self, control: dict) -> int:
        """The demo clock. Signatures always use the real one."""
        return int(self.clock()) + control["clock_offset"]

    def _event(self, db, run: dict, kind: str, request: dict | None = None, **facts) -> None:
        n = db.execute("SELECT COALESCE(MAX(n),0)+1 FROM events WHERE run_id=?",
                       (run["run_id"],)).fetchone()[0]
        event_id = p.new_nonce()
        body = {"event_id": event_id, "run_id": run["run_id"], "n": n, "at": self.clock(),
                "demo_time": self.now(run["control"]), "source": self.source, "type": kind,
                "policy_version": run["control"]["policy"]["version"]}
        if request:
            body |= {"request_id": request["request_id"], "parent_id": request["parent_id"],
                     "agent_id": request["agent_id"], "action": request["action"],
                     "input": clean(request["action"], request["input"])}
        db.execute("INSERT INTO events VALUES (?,?,?,?)",
                   (event_id, run["run_id"], n, json.dumps(body | facts)))
        self.store.seal(db, "events", "event_id", event_id)

    def _set(self, db, request: dict, **values) -> None:
        request.update(values)
        names = ", ".join(f"{name}=?" for name in values)
        db.execute(f"UPDATE requests SET {names} WHERE request_id=?",
                   (*values.values(), request["request_id"]))

    def _save(self, db, run: dict) -> None:
        run["control"] = Control.model_validate(run["control"]).model_dump()
        db.execute("UPDATE runs SET control=?, schedule=? WHERE run_id=?",
                   (json.dumps(run["control"]), json.dumps(run["schedule"]), run["run_id"]))

    # --- setting up -------------------------------------------------------

    def create(self, new: NewRun) -> None:
        for change in new.schedule:
            self._check_change(change)
        control = new.control.model_dump()
        for agent in control["agents"].values():
            agent["public_key"] = ""  # only `register` sets this, after proof of possession
        self.tools.seed(new.run_id, new.state)
        with self.store.tx() as db:
            db.execute("INSERT INTO runs VALUES (?,?,?,?,?)", (
                new.run_id, new.title, json.dumps(control),
                json.dumps([c.model_dump() for c in new.schedule]), self.clock()))
            self._event(db, self._run(db, new.run_id), "run_started", title=new.title)

    def register(self, run_id: str, registration: Any) -> dict:
        try:
            claim = p.parse(p.Registration, registration)
        except p.Rejected as rejection:
            raise Refused(400, rejection.reason) from None
        if not p.signature_ok(claim.public_key, registration):
            raise Refused(400, "key_possession_not_proven")
        with self.store.tx() as db:
            run = self._run(db, run_id)
            agent = run["control"]["agents"].get(claim.agent_id)
            if agent is None or agent["public_key"]:
                raise Refused(409, "already_registered" if agent else "agent_not_expected")
            agent["public_key"] = claim.public_key
            self._save(db, run)
            self._event(db, run, "agent_registered", agent_id=claim.agent_id, owner=agent["owner"],
                        tools=agent["tools"])
        return {"agent_id": claim.agent_id}

    # --- an agent's request -----------------------------------------------

    def submit(self, run_id: str, envelope: Any) -> dict:
        with self.store.tx() as db:
            run = self._run(db, run_id)
            seen = {"agent_id": None, "action": None}
            try:
                request, repeated = self._receive(db, run, envelope, seen)
            except p.Rejected as rejection:
                self._event(db, run, "identity_refused", **seen, decision="DENY",
                            reason=rejection.reason)
                return {"decision": "DENY", "reason": rejection.reason, "request_id": None}
        return self._again(run_id, request) if repeated else self.advance(run_id, request["request_id"])

    def _receive(self, db, run: dict, envelope: Any, seen: dict) -> tuple[dict, bool]:
        message = p.parse(LabAction, envelope)
        seen.update(agent_id=message.agent_id, action=message.action)
        agent = run["control"]["agents"].get(message.agent_id)
        if agent is None or not agent["public_key"]:
            raise p.Rejected("unknown_agent")
        if not p.signature_ok(agent["public_key"], envelope):
            raise p.Rejected("invalid_signature")
        if message.gateway != f"{self.address}/w/{run['run_id']}":
            raise p.Rejected("wrong_gateway")
        real = int(self.clock())
        p.check_window(message, real)
        db.execute("DELETE FROM used_nonces WHERE expires_at <= ?", (real,))
        if db.execute("INSERT OR IGNORE INTO used_nonces VALUES (?,?,?)",
                      (message.agent_id, message.nonce, message.expires_at)).rowcount == 0:
            raise p.Rejected("replayed")
        check_input(message.action, message.input)
        request_id = p.new_nonce()
        key = message.key or request_id
        old = db.execute("SELECT request_id FROM requests WHERE run_id=? AND agent_id=? AND key=?",
                         (run["run_id"], message.agent_id, key)).fetchone()
        if old:
            earlier = self._request(db, run["run_id"], old["request_id"])
            if (earlier["action"], earlier["input"]) != (message.action, message.input):
                raise p.Rejected("key_used_for_another_request")
            self._event(db, run, "request_repeated", earlier, status=earlier["status"])
            return earlier, True
        db.execute(
            "INSERT INTO requests (request_id, run_id, parent_id, agent_id, action, input, key, "
            "status, reason, at) VALUES (?,?,?,?,?,?,?,'checked','identity_verified',?)",
            (request_id, run["run_id"], message.parent_id, message.agent_id, message.action,
             json.dumps(message.input), key, self.now(run["control"])))
        request = self._request(db, run["run_id"], request_id)
        self._event(db, run, "request_received", request)
        self._event(db, run, "identity_verified", request, owner=agent["owner"])
        return request, False

    def _again(self, run_id: str, request: dict) -> dict:
        """The same job sent twice. Find out what happened before doing anything."""
        if request["status"] == "unknown":
            answer = self.tools.find(run_id, request["key"])
            if answer is not None:
                with self.store.tx() as db:
                    run, request = self._run(db, run_id), self._request(db, run_id, request["request_id"])
                    self._set(db, request, status="done", answer=json.dumps(answer))
                    self._event(db, run, "tool_answered", request, execution="executed",
                                answer=answer, already_done=True)
            else:
                return self.advance(run_id, request["request_id"], retry=True)
        elif request["status"] == "failed":
            return self.advance(run_id, request["request_id"], retry=True)
        return self.outcome(run_id, request["request_id"])

    def outcome(self, run_id: str, request_id: str) -> dict:
        with self.store.tx() as db:
            request = self._request(db, run_id, request_id)
        status = request["status"]
        decision = {"waiting": "REVIEW", "paused": "PAUSED", "approved": "PAUSED", "checked": "PAUSED",
                    "replaced": "REPLACED"}.get(status) or (
            "ALLOW" if status in ("running", "done", "failed", "unknown") else "DENY")
        body = {"decision": decision, "reason": request["reason"], "request_id": request_id}
        if decision == "ALLOW":
            body |= {"result": status, "output": json.loads(request["answer"] or "null")}
        return body

    def _case(self, db, run: dict, request: dict, facts: dict) -> dict:
        control = run["control"]
        now = self.now(control)
        rate = next((r["rate"] for r in control["policy"]["rules"].values()
                     if r["action"] == request["action"] and r["rate"]), None)
        mine = (run["run_id"], request["agent_id"], request["action"], request["request_id"])
        where = ("FROM requests WHERE run_id=? AND agent_id=? AND action=? AND request_id!=? "
                 f"AND status IN {COUNTED}")
        times = [r["at"] for r in db.execute(f"SELECT at {where} ORDER BY at", mine)]
        recent = [t for t in times if rate and t > now - rate["per"]]
        return {
            "proposal": {"action": request["action"], "input": request["input"]}, "now": now,
            "agent": control["agents"][request["agent_id"]], "task": control["task"],
            "policy": control["policy"], "context": control["context"],
            "partner": control["partner"], "delegation": control["delegation"], "facts": facts,
            "counts": {"steps": len(times), "recent": len(recent),
                       "next_at": recent[0] + rate["per"] if recent else None}}

    @staticmethod
    def _binding(case: dict, request_id: str) -> str:
        """What an approval covers: this request, these values, these rules. Nothing else."""
        return p.digest({"payload": {
            "request_id": request_id, "proposal": case["proposal"], "task": case["task"],
            "agent": case["agent"]["agent_id"], "policy_version": case["policy"]["version"]}})

    def _pause(self, db, run: dict, request: dict, at: str) -> list[dict]:
        """Take the changes planned for this point. They are applied once the pause is saved."""
        due = [c for c in run["schedule"] if c["at"] == at]
        if due:
            run["schedule"] = [c for c in run["schedule"] if c["at"] != at]
            self._save(db, run)
            if at != "during_review":
                if at == "before_policy":
                    self._set(db, request, status="paused")
                self._event(db, run, "request_paused", request, checkpoint=at)
        return due

    def advance(self, run_id: str, request_id: str, resumed: bool = False, retry: bool = False) -> dict:
        """Move a request as far as it may go. Every way forward ends in a fresh check."""
        with self.store.tx() as db:
            request = self._request(db, run_id, request_id)
        try:
            facts = self.tools.facts(run_id, request["action"], request["input"])
        except Exception:
            facts = {}  # a rule that needs one of these then refuses
        due: list[dict] = []
        execute, redact = False, []
        with self.store.tx() as db:
            run, request = self._run(db, run_id), self._request(db, run_id, request_id)
            status = request["status"]
            if resumed and status in ("paused", "approved"):
                self._event(db, run, "request_continued", request)
            if status == "checked":
                due = self._pause(db, run, request, "before_policy")
            if not due and (status in ("checked", "paused", "approved")
                            or (retry and status in ("failed", "unknown"))):
                try:
                    case = self._case(db, run, request, facts)
                    verdict = evaluate(case)
                except Exception:  # could not decide: do not act
                    case, verdict = None, {"decision": "DENY", "reason": "internal_error",
                                           "rule": None, "checks": [], "redact": []}
                approved = request["approved_by"] is not None
                if approved and verdict["decision"] != "DENY" and (
                        self._binding(case, request_id) != request["binding"]):
                    verdict |= {"decision": "DENY", "reason": "approval_out_of_date"}
                elif approved and verdict["decision"] == "REVIEW":
                    verdict |= {"decision": "ALLOW", "reason": "approved"}
                first = request["verdict"] is None
                if first:  # what a preview uses later; a second check never replaces it
                    self._set(db, request, verdict=json.dumps(verdict), facts=json.dumps(case))
                self._event(db, run, "policy_decided" if first else "checked_again", request,
                            decision=verdict["decision"], reason=verdict["reason"],
                            **{k: tidy(verdict, request["action"])[k] for k in ("rule", "checks")})
                if verdict["decision"] == "DENY":
                    self._set(db, request, status="denied", reason=verdict["reason"])
                elif verdict["decision"] == "REVIEW":
                    expires = case["now"] + REVIEW_TIME
                    self._set(db, request, status="waiting", reason=verdict["reason"],
                              binding=self._binding(case, request_id), expires_at=expires)
                    self._event(db, run, "review_requested", request, expires_at=expires,
                                rule=verdict["rule"])
                    due = self._pause(db, run, request, "during_review")
                else:
                    due = self._pause(db, run, request, "before_execution")
                    if due:
                        self._set(db, request, status="approved", reason=verdict["reason"])
                    else:
                        execute, redact = True, verdict["redact"]
                        self._set(db, request, status="running", reason=verdict["reason"])
                        self._event(db, run, "tool_called", request, redacted=redact)
        extra = self._apply(run_id, due, request_id)
        if execute:
            result, answer = self.tools.do(run_id, run_id, request["action"], request["input"],
                                           request["key"], redact)
            with self.store.tx() as db:
                run = self._run(db, run_id)
                self._set(db, request, status={"executed": "done"}.get(result, result),
                          answer=json.dumps(answer))
                self._event(db, run, "tool_answered", request, execution=result,
                            answer=clean(request["action"], answer),
                            already_done=bool(answer.get("repeated")))
        return self.outcome(run_id, request_id) | extra

    def _apply(self, run_id: str, due: list[dict], request_id: str) -> dict:
        extra: dict = {}
        for change in due:
            extra |= self.change(run_id, Change(kind=change["kind"], value=change["value"]), request_id)
        return extra

    # --- a person's decision ----------------------------------------------

    def review(self, run_id: str, request_id: str, review: Review, code: str) -> dict:
        person = next((one for one in self.people
                       if hmac.compare_digest(one["code_hash"], hash_code(code))), None)
        if person is None:
            raise Refused(401, "sign_in_required")
        with self.store.tx() as db:
            run, request = self._run(db, run_id), self._request(db, run_id, request_id)
            if person["role"] != "reviewer":
                self._event(db, run, "review_refused", request, actor=person["name"],
                            reason="not_a_reviewer")
                refused = Refused(403, "not_a_reviewer")
            elif request["status"] != "waiting":
                refused = Refused(409, "not_waiting")
            elif self.now(run["control"]) >= request["expires_at"]:
                self._expire(db, run, request)
                refused = Refused(409, "approval_expired")
            elif not hmac.compare_digest(review.binding.encode(), request["binding"].encode()):
                refused = Refused(409, "different_request")
            else:
                refused = None
                ok = review.decision == "approve"
                self._set(db, request, status="approved" if ok else "rejected",
                          approved_by=person["name"] if ok else None,
                          reason="approved" if ok else "rejected_by_reviewer")
                self._event(db, run, "review_approved" if ok else "review_rejected", request,
                            actor=person["name"], reason=request["reason"])
                due = self._pause(db, run, request, "before_execution") if ok else []
        if refused:
            raise refused
        extra = self._apply(run_id, due, request_id)
        if due or review.decision == "reject":
            return self.outcome(run_id, request_id) | extra
        return self.advance(run_id, request_id)

    def _expire(self, db, run: dict, request: dict) -> None:
        self._set(db, request, status="expired", reason="approval_expired")
        self._event(db, run, "review_expired", request, decision="DENY", reason="approval_expired")

    # --- changes made on the page -----------------------------------------

    @staticmethod
    def _check_change(change: Change) -> None:
        """Refuse a value that makes no sense before anything is saved."""
        value, kind = change.value, change.kind
        ok = {"advance": lambda: type(value) is int and 0 < value <= 30 * 86400,
              "amount": lambda: type(value) is int and 0 < value <= 10**12,
              "note": lambda: isinstance(value, str) and len(value) <= 300,
              "fault": lambda: value in (None, "unavailable", "lost_response"),
              "record": lambda: isinstance(value, dict) and set(value) == {"book", "set"},
              "rule": lambda: isinstance(value, dict) and set(value) == {"rule", "field", "value"},
              "partner": lambda: isinstance(value, dict),
              "context": lambda: isinstance(value, dict), "policy": lambda: isinstance(value, dict),
              "task": lambda: isinstance(value, dict), "revoke_link": lambda: type(value) is int,
              "revoke_agent": lambda: isinstance(value, str)}.get(kind, lambda: value is None)()
        if not ok:
            raise Refused(422, "invalid_change")

    def change(self, run_id: str, change: Change, request_id: str | None = None) -> dict:
        self._check_change(change)
        kind, value, before = change.kind, change.value, None
        if kind in ("note", "fault", "exhaust", "record"):
            with self.store.tx() as db:
                run = self._run(db, run_id)
            state = self.tools.state(run_id)
            before = self._change_records(state, run["control"], kind, value)
            self.tools.put(run_id, state)
        with self.store.tx() as db:
            run = self._run(db, run_id)
            control = run["control"]
            if kind == "amount":
                request = self._request(db, run_id, request_id or "")
                if request["status"] not in ("paused", "waiting", "approved") or "amount" not in request["input"]:
                    raise Refused(409, "nothing_to_change")
                before = request["input"]["amount"]
                self._set(db, request, status="replaced", reason="request_changed")
                self._event(db, run, "request_replaced", request, before=before, after=value)
                return {"resend": {"agent_id": request["agent_id"], "action": request["action"],
                                   "input": request["input"] | {"amount": value},
                                   "parent_id": request["request_id"]}}
            try:
                if kind not in ("note", "fault", "exhaust", "record"):
                    before = self._change_control(control, kind, value)
                self._save(db, run)
            except (KeyError, IndexError, TypeError, ValidationError):
                raise Refused(422, "invalid_change") from None
            self._event(db, run, "change_applied", change=kind, before=before,
                        value=value if kind != "partner" else {"changed": sorted(value)})
            for row in db.execute("SELECT request_id FROM requests WHERE run_id=? AND status='waiting' "
                                  "AND expires_at<=?", (run_id, self.now(run["control"]))).fetchall():
                self._expire(db, run, self._request(db, run_id, row["request_id"]))
        return {}

    @staticmethod
    def _change_control(control: dict, kind: str, value: Any):
        """Returns the old value, for the event list."""
        policy = control["policy"]
        if kind == "revoke_agent":
            before, control["agents"][value]["status"] = control["agents"][value]["status"], "revoked"
        elif kind == "policy":
            before, policy["rules"] = sorted(policy["rules"]), value
        elif kind == "rule":
            rule = policy["rules"][value["rule"]]
            before, rule[value["field"]] = rule[value["field"]], value["value"]
        elif kind == "advance":
            before = control["clock_offset"]
            control["clock_offset"] += value
        elif kind == "context":
            before = {k: control["context"].get(k) for k in value}
            control["context"] |= value
        elif kind == "task":
            before = control["task"] and control["task"]["task_id"]
            control["task"] = Task.model_validate(value).model_dump()
        elif kind == "close_task":
            before, control["task"]["status"] = control["task"]["status"], "closed"
        elif kind == "partner":
            before = control["partner"]["status"]
            control["partner"] = Partner.model_validate(control["partner"] | value).model_dump()
        elif kind == "revoke_link":
            before = "active"
            control["delegation"]["revoked"].append(
                control["delegation"]["links"][value]["payload"]["link_id"])
        if kind in ("policy", "rule"):
            policy["version"] += 1
        return before

    @staticmethod
    def _change_records(state: dict, control: dict, kind: str, value: Any):
        if kind == "fault":
            before, state["fault"] = state.get("fault"), value
            return before
        if kind in ("note", "record"):
            book = value["book"] if kind == "record" else next(
                (TOOLS[r["action"]]["book"] for r in control["policy"]["rules"].values()
                 if TOOLS[r["action"]]["kind"] == "read" and TOOLS[r["action"]]["book"]), None)
            if not state.get(book):
                raise Refused(422, "no_record_to_change")
            new = value["set"] if kind == "record" else {"note": value}
            if not isinstance(new, dict) or not all(
                    isinstance(v, (str, int)) and len(str(v)) <= 300 for v in new.values()):
                raise Refused(422, "invalid_change")
            record = state[book][0]
            before = {k: record.get(k) for k in new}
            record.update(new)
            return before
        # exhaust: use up whatever this run's rules count
        for rule in control["policy"]["rules"].values():
            if rule["within"] and state.get("payments_taken"):
                paid = state["payments_taken"][0]
                state.setdefault("refunds", []).append(
                    {"receipt": "EARLIER", "payment_id": paid["payment_id"], "amount": paid["amount"]})
                return None
            if rule["within"] and state.get("account"):
                state["account"][0]["balance"] = 0
                return None
            if "total_after_this" in rule["caps"]:
                state.setdefault("usage", []).append(
                    {"receipt": "EARLIER", "cost": rule["caps"]["total_after_this"]})
                return None
        raise Refused(422, "no_budget_here")

    def skipped(self, run_id: str, action: str, because: dict) -> None:
        """The agent looked at the last answer and had nothing to ask for."""
        with self.store.tx() as db:
            self._event(db, self._run(db, run_id), "agent_skipped", action=action, because=because)

    # --- reading ----------------------------------------------------------

    def preview(self, run_id: str, request_id: str, rule: str, field: str, value: Any) -> dict:
        """The same request under another rule. Reads the saved case and writes nothing."""
        with self.store.tx() as db:
            request = self._request(db, run_id, request_id)
        case = json.loads(request["facts"] or "null")
        if not case or rule not in case["policy"]["rules"]:
            raise Refused(409, "nothing_to_preview")
        proposed = json.loads(json.dumps(case))
        try:
            proposed["policy"]["rules"][rule] = Rule.model_validate(
                case["policy"]["rules"][rule] | {field: value}).model_dump()
        except ValidationError:
            raise Refused(422, "invalid_change") from None
        proposed["policy"]["version"] += 1
        before, after = (tidy(evaluate(one), request["action"]) for one in (case, proposed))
        return {"request_id": request_id, "historical": True, "before": before, "after": after,
                "first_difference": first_difference(before, after),
                "changed": {"rule": rule, "field": field, "after": value,
                            "before": case["policy"]["rules"][rule][field]},
                "policy_version": case["policy"]["version"]}

    def events(self, run_id: str, after: int = 0) -> list[dict]:
        return [json.loads(row["body"]) for row in self.store.rows(
            "SELECT body FROM events WHERE run_id=? AND n>? ORDER BY n", (run_id, after))]

    def view(self, run_id: str) -> dict:
        with self.store.tx() as db:
            run = self._run(db, run_id)
            requests = [dict(row) for row in db.execute(
                "SELECT * FROM requests WHERE run_id=? ORDER BY rowid", (run_id,))]
        control = run["control"]
        try:
            state, calls = self.tools.state(run_id), self.tools.calls(run_id)
        except Exception:
            state = calls = None  # shown as unavailable, never as empty
        return {
            "run_id": run_id, "title": run["title"], "source": self.source,
            "now": self.now(control), "events": self.events(run_id), "schedule": run["schedule"],
            "agents": [{k: a[k] for k in ("agent_id", "name", "owner", "tools", "status")}
                       | {"registered": bool(a["public_key"])} for a in control["agents"].values()],
            "task": control["task"], "policy": control["policy"], "context": control["context"],
            "partner": control["partner"] and {
                "org": control["partner"]["org"], "status": control["partner"]["status"],
                "trusted": sorted(control["partner"]["issuers"]),
                **{k: control["partner"][k] for k in ("trusts_us", "requested", "offered")}},
            "delegation": control["delegation"] and [
                {k: link["payload"][k] for k in ("issuer", "subject", "actions", "max_amount")}
                | {"revoked": link["payload"]["link_id"] in control["delegation"]["revoked"]}
                for link in control["delegation"]["links"]],
            "requests": [{
                "input": clean(r["action"], json.loads(r["input"])),
                **{k: r[k] for k in ("request_id", "parent_id", "agent_id", "action", "status",
                                     "reason", "approved_by", "expires_at")},
                "binding": r["binding"] if r["status"] == "waiting" else None} for r in requests],
            "state": state, "calls": calls,
            "records": self.store.check_seals("events", "event_id")}


def create_app(engine: Engine, console_token: str) -> FastAPI:
    """The live lab gateway. Agents prove who they are; the page's own server uses a token."""
    require_secret(console_token)
    app = FastAPI(title="Bouncer lab gateway", docs_url=None, redoc_url=None, openapi_url=None)

    def console(x_console_token: Annotated[str, Header()] = ""):
        if not hmac.compare_digest(x_console_token.encode(), console_token.encode()):
            raise HTTPException(401, "console_token_required")

    guarded = [Depends(console)]

    @app.exception_handler(Refused)
    def refused(_request, error: Refused):
        return JSONResponse({"detail": error.reason}, error.status)

    @app.get("/health")
    def health():
        return {"ok": True}

    @app.post("/w/{run_id}/actions")
    def submit(run_id: str, envelope: Annotated[Any, Body()]):
        try:
            answer = engine.submit(run_id, envelope)
        except Refused:
            raise
        except Exception:  # could not decide or could not record
            return JSONResponse({"decision": "DENY", "reason": "internal_error"}, 503)
        return JSONResponse(answer, {"DENY": 403, "ALLOW": 200}.get(answer["decision"], 202))

    @app.get("/w/{run_id}/actions/{request_id}")
    def outcome(run_id: str, request_id: str):  # both IDs are long and random
        return engine.outcome(run_id, request_id)

    @app.post("/w/{run_id}/actions/{request_id}/review")
    def review(run_id: str, request_id: str, body: Review,
               x_access_code: Annotated[str, Header()] = ""):
        return engine.review(run_id, request_id, body, x_access_code)

    @app.post("/runs", status_code=201, dependencies=guarded)
    def create(body: NewRun):
        engine.create(body)
        return {"run_id": body.run_id}

    @app.post("/w/{run_id}/agents", status_code=201, dependencies=guarded)
    def register(run_id: str, registration: Annotated[Any, Body()]):
        return engine.register(run_id, registration)

    @app.post("/w/{run_id}/changes", dependencies=guarded)
    def change(run_id: str, body: Change, request_id: str | None = None):
        return engine.change(run_id, body, request_id)

    @app.post("/w/{run_id}/actions/{request_id}/continue", dependencies=guarded)
    def resume(run_id: str, request_id: str):
        return engine.advance(run_id, request_id, resumed=True)

    @app.post("/w/{run_id}/skipped", dependencies=guarded)
    def skipped(run_id: str, action: Annotated[str, Body()], because: Annotated[dict, Body()]):
        engine.skipped(run_id, action, because)
        return {}

    @app.get("/w/{run_id}/preview/{request_id}", dependencies=guarded)
    def preview(run_id: str, request_id: str, rule: str, field: str, value: str):
        return engine.preview(run_id, request_id, rule, field, json.loads(value))

    @app.get("/w/{run_id}", dependencies=guarded)
    def view(run_id: str):
        return engine.view(run_id)

    return app


class RemoteEngine:
    """The page's own server talking to the live gateway. Same methods as `Engine`."""

    def __init__(self, http: httpx.Client, token: str):
        self.http, self.auth = http, {"X-Console-Token": token}

    def _ask(self, method: str, path: str, body=None, headers=None, **options):
        try:
            response = self.http.request(method, path, json=body, headers=headers or self.auth, **options)
        except httpx.HTTPError:
            raise Refused(503, "gateway_unavailable") from None
        if response.status_code >= 400:
            try:
                raise Refused(response.status_code, response.json()["detail"])
            except (ValueError, KeyError):
                raise Refused(503, "gateway_unavailable") from None
        return response.json()

    def create(self, new):
        self._ask("POST", "/runs", new.model_dump())

    def register(self, run_id, registration):
        return self._ask("POST", f"/w/{run_id}/agents", registration)

    def advance(self, run_id, request_id, resumed=True):
        return self._ask("POST", f"/w/{run_id}/actions/{request_id}/continue")

    def review(self, run_id, request_id, review, code):
        return self._ask("POST", f"/w/{run_id}/actions/{request_id}/review", review.model_dump(),
                         {"X-Access-Code": code})

    def change(self, run_id, change, request_id=None):
        return self._ask("POST", f"/w/{run_id}/changes", change.model_dump(),
                         params={"request_id": request_id} if request_id else None)

    def skipped(self, run_id, action, because):
        self._ask("POST", f"/w/{run_id}/skipped", {"action": action, "because": because})

    def preview(self, run_id, request_id, rule, field, value):
        return self._ask("GET", f"/w/{run_id}/preview/{request_id}", params={
            "rule": rule, "field": field, "value": json.dumps(value)})

    def view(self, run_id):
        return self._ask("GET", f"/w/{run_id}")
