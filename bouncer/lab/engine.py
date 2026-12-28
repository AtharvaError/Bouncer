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
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Body, Depends, FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import Field, ValidationError

from ..core import passport
from ..core import protocol as p
from ..core.policy import (
    SOURCES,
    Control,
    Grant,
    Link,
    Partner,
    Rule,
    Stop,
    Task,
    Whole,
    delegate,
    evaluate,
    first_difference,
    judge_handoff,
    recorder,
)
from ..core.store import SEALS, Database
from ..invoice.gateway import require_secret
from ..partners.gateway import hash_code
from .tools import TOOLS

WORKSPACE = "workspace"  # the event list for changes that belong to no single run
REVIEW_TIME = 600  # seconds on the demo clock before a waiting request ends
SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY, title TEXT NOT NULL, control TEXT NOT NULL, schedule TEXT NOT NULL,
    created_at REAL NOT NULL, room TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS register (
    agent_id TEXT PRIMARY KEY, name TEXT NOT NULL, owner TEXT NOT NULL, tools TEXT NOT NULL,
    blocked TEXT NOT NULL, status TEXT NOT NULL, fingerprint TEXT NOT NULL, changed_by TEXT,
    changed_at REAL);
CREATE TABLE IF NOT EXISTS rule_changes (
    rule_id TEXT NOT NULL, field TEXT NOT NULL, value TEXT NOT NULL, changed_by TEXT NOT NULL,
    changed_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS requests (
    request_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, parent_id TEXT, agent_id TEXT NOT NULL,
    action TEXT NOT NULL, input TEXT NOT NULL, key TEXT NOT NULL, status TEXT NOT NULL,
    reason TEXT NOT NULL, facts TEXT, verdict TEXT, binding TEXT, approved_by TEXT, answer TEXT,
    at INTEGER NOT NULL, expires_at INTEGER, made_at REAL NOT NULL, UNIQUE (run_id, agent_id, key));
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
    # A lesson has its own agents. Everything else shares the company's register and rules.
    room: Literal["workspace", "lesson"] = "workspace"


class Authorize(p.Strict):
    """A manager opens a task. The company's own key then signs the first grant."""
    task_id: Annotated[str, Field(pattern=r"^[A-Z0-9-]{1,40}$")]
    text: Annotated[str, Field(max_length=300)]
    agent_id: p.AgentId
    grants: Annotated[dict[p.ActionName, Grant], Field(min_length=1, max_length=5)]
    max_amount: Whole
    minutes: Annotated[int, Field(ge=1, le=1440)]
    depth: Annotated[int, Field(ge=0, le=6)] = 2


class Proof(p.Strict):
    """An agent's answer to a fresh challenge: it holds the key named in its passport."""
    type: Literal["possession"]
    agent_id: p.AgentId
    passport_id: p.Nonce
    challenge: p.Nonce
    gateway: str
    issued_at: int
    expires_at: int


class Admin(p.Strict):
    """One change an administrator may make for the whole company."""
    kind: Literal["revoke", "restore", "block", "unblock", "rule"]
    agent_id: p.AgentId | None = None
    tool: p.ActionName | None = None
    rule: str | None = None
    field: Literal["auto_max", "hard_max", "review", "effect"] | None = None
    value: Any = None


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


def passport_facts(envelope: dict) -> dict:
    """What a passport says, without the key itself."""
    said = envelope["payload"]
    return {k: said[k] for k in ("issuer", "agent_id", "capabilities", "issued_at", "expires_at")} | {
        "fingerprint": passport.fingerprint(said["public_key"])}


class Engine:
    def __init__(self, path: str, tools, source: str, people: list[dict], address: str,
                 clock=time.time):
        self.store, self.tools, self.source = Database(path, SCHEMA), tools, source
        self.people, self.address, self.clock = people, address, clock
        self.company_key = Ed25519PrivateKey.generate()  # signs grants and passports; never stored
        self.company_public = p.public_key_of(self.company_key)
        with self.store.tx() as db:
            db.execute("INSERT OR IGNORE INTO runs VALUES (?,?,?,?,?,?)", (
                WORKSPACE, "Company workspace",
                json.dumps(Control(agents={}, policy={"rules": {}}).model_dump()), "[]", clock(),
                "workspace"))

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
            if new.room == "workspace":
                control["policy"]["version"] = self._version(db)
            db.execute("INSERT INTO runs VALUES (?,?,?,?,?,?)", (
                new.run_id, new.title, json.dumps(control),
                json.dumps([c.model_dump() for c in new.schedule]), self.clock(), new.room))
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
            fingerprint = passport.fingerprint(claim.public_key)
            if run["room"] == "workspace":
                self._enrol(db, claim.agent_id, agent, fingerprint)
            them = run["control"]["partner"]
            if them and them["buyer"] == claim.agent_id:
                org = run["control"]["org"]
                them["ours"] = passport.issue(self.company_key, org, registration, them["requested"],
                                              self.now(run["control"]))
                them["their_issuers"] = {org: self.company_public}
            self._save(db, run)
            self._event(db, run, "agent_registered", agent_id=claim.agent_id, owner=agent["owner"],
                        tools=agent["tools"], fingerprint=fingerprint)
        return {"agent_id": claim.agent_id}

    # --- the company's register and rules, shared by every run -------------

    @staticmethod
    def _version(db) -> int:
        return 1 + db.execute("SELECT COUNT(*) FROM rule_changes").fetchone()[0]

    @staticmethod
    def _enrol(db, agent_id: str, agent: dict, fingerprint: str) -> None:
        """Remember the agent. A revoked one stays revoked, whatever run it turns up in."""
        old = db.execute("SELECT tools FROM register WHERE agent_id=?", (agent_id,)).fetchone()
        tools = json.dumps(sorted({*agent["tools"], *(json.loads(old["tools"]) if old else [])}))
        db.execute(
            "INSERT INTO register VALUES (?,?,?,?,'[]','active',?,NULL,NULL) ON CONFLICT (agent_id) "
            "DO UPDATE SET tools=excluded.tools, fingerprint=excluded.fingerprint",
            (agent_id, agent["name"], agent["owner"], tools, fingerprint))

    def enrol(self, registration: Any, name: str, owner: str, tools: list[str], code: str) -> None:
        """Add an agent before it has done anything. It has to prove it holds its key."""
        claim = p.parse(p.Registration, registration)
        if not p.signature_ok(claim.public_key, registration):
            raise Refused(400, "key_possession_not_proven")
        if not tools or set(tools) - set(TOOLS):
            raise Refused(422, "unknown_tool_or_agent")
        person = self._person(code, "admin", "not_an_administrator")
        with self.store.tx() as db:
            if db.execute("SELECT 1 FROM register WHERE agent_id=?", (claim.agent_id,)).fetchone():
                raise Refused(409, "already_registered")
            self._enrol(db, claim.agent_id, {"name": name, "owner": owner, "tools": tools},
                        passport.fingerprint(claim.public_key))
            self._event(db, self._run(db, WORKSPACE), "agent_registered", agent_id=claim.agent_id,
                        owner=owner, tools=tools, actor=person["name"])

    def _person(self, code: str, role: str, refusal: str) -> dict:
        person = next((one for one in self.people
                       if hmac.compare_digest(one["code_hash"], hash_code(code))), None)
        if person is None:
            raise Refused(401, "sign_in_required")
        if person["role"] != role:
            raise Refused(403, refusal)
        return person

    def admin(self, change: Admin, code: str) -> None:
        person = self._person(code, "admin", "not_an_administrator")
        by = (person["name"], self.clock())
        with self.store.tx() as db:
            company = self._run(db, WORKSPACE)
            open_runs = [self._run(db, r["run_id"]) for r in db.execute(
                "SELECT DISTINCT requests.run_id FROM requests JOIN runs USING (run_id) WHERE "
                "room='workspace' AND status IN ('waiting','paused','approved')").fetchall()]
            if change.kind == "rule":
                try:
                    Rule.model_validate({"action": "a:a", "title": "", change.field: change.value})
                except (ValidationError, TypeError):
                    raise Refused(422, "invalid_change") from None
                db.execute("INSERT INTO rule_changes VALUES (?,?,?,?,?)",
                           (change.rule, change.field, json.dumps(change.value), *by))
                about = {"change": "rule", "value": {
                    "rule": change.rule, "field": change.field, "value": change.value}}
                version = company["control"]["policy"]["version"] = self._version(db)
                self._save(db, company)
                touched = [r for r in open_runs if change.rule in r["control"]["policy"]["rules"]]
                for run in touched:
                    run["control"]["policy"]["rules"][change.rule][change.field] = change.value
                    run["control"]["policy"]["version"] = max(
                        version, run["control"]["policy"]["version"] + 1)
                    self._save(db, run)
            else:
                row = db.execute("SELECT * FROM register WHERE agent_id=?",
                                 (change.agent_id,)).fetchone()
                if row is None or (change.kind.endswith("block") and change.tool not in TOOLS):
                    raise Refused(422, "unknown_tool_or_agent")
                blocked = set(json.loads(row["blocked"]))
                blocked = {"block": blocked | {change.tool},
                           "unblock": blocked - {change.tool}}.get(change.kind, blocked)
                status = {"revoke": "revoked", "restore": "active"}.get(change.kind, row["status"])
                db.execute("UPDATE register SET status=?, blocked=?, changed_by=?, changed_at=? "
                           "WHERE agent_id=?",
                           (status, json.dumps(sorted(blocked)), *by, change.agent_id))
                about = {"change": f"{change.kind}_agent" if change.tool is None
                         else f"{change.kind}_tool", "value": change.agent_id, "tool": change.tool,
                         "agent_id": change.agent_id}
                touched = [r for r in open_runs if change.agent_id in r["control"]["agents"]]
            for run in [company, *touched]:
                self._event(db, run, "change_applied", before=None, actor=person["name"], **about)

    def _agent_now(self, db, run: dict, agent_id: str) -> dict:
        """This run's agent, with whatever the company decided about it since."""
        agent = run["control"]["agents"][agent_id]
        row = run["room"] == "workspace" and db.execute(
            "SELECT status, blocked FROM register WHERE agent_id=?", (agent_id,)).fetchone()
        if not row:
            return agent
        blocked = json.loads(row["blocked"])
        return agent | {"tools": [t for t in agent["tools"] if t not in blocked],
                        "status": "revoked" if row["status"] == "revoked" else agent["status"]}

    def workspace(self) -> dict:
        """The register, the changed rules and every request, newest first."""
        with self.store.tx() as db:
            register = [dict(r) | {"tools": json.loads(r["tools"]), "blocked": json.loads(r["blocked"])}
                        for r in db.execute("SELECT * FROM register ORDER BY name")]
            rules = [dict(r) | {"value": json.loads(r["value"])} for r in db.execute(
                "SELECT * FROM rule_changes ORDER BY rowid")]
            rows = [dict(r) for r in db.execute(
                "SELECT requests.*, title, room, control FROM requests JOIN runs USING (run_id) "
                "ORDER BY requests.rowid DESC LIMIT 300")]
            refused = [json.loads(r["body"]) | {"title": r["title"], "room": r["room"]}
                       for r in db.execute(
                "SELECT body, title, room FROM events JOIN runs USING (run_id) WHERE "
                "json_extract(body,'$.type') IN ('identity_refused','handoff_refused') "
                "ORDER BY events.rowid DESC LIMIT 50")]
            changes = [json.loads(r["body"]) for r in db.execute(
                "SELECT body FROM events WHERE run_id=? AND n>1 ORDER BY n DESC LIMIT 50", (WORKSPACE,))]
        activity = []
        for r in rows:
            control = json.loads(r["control"])
            verdict = tidy(json.loads(r["verdict"]), r["action"]) if r["verdict"] else None
            last = verdict["checks"][-1] if verdict and verdict["checks"] else None
            agent = control["agents"][r["agent_id"]]
            late = r["status"] == "waiting" and r["expires_at"] <= self.now(control)
            activity.append({
                **{k: r[k] for k in ("run_id", "request_id", "parent_id", "agent_id", "action", "status",
                                     "reason", "approved_by", "expires_at", "title", "room")},
                "at": r["made_at"], "demo_time": r["at"], "input": clean(r["action"], json.loads(r["input"])),
                "agent": agent["name"], "owner": agent["owner"], "now": self.now(control),
                "decision": verdict and verdict["decision"], "rule": verdict and verdict["rule"],
                "check": next((c for c in verdict["checks"] if c["result"] != "pass"), last)
                if verdict else None,
                "binding": r["binding"] if r["status"] == "waiting" else None}
                | ({"status": "expired", "reason": "approval_expired", "binding": None} if late else {}))
        return {"source": self.source, "agents": register, "rules": rules, "activity": activity,
                "refused": refused, "changes": changes, "version": 1 + len(rules)}

    # --- one task, handed from agent to agent -----------------------------

    def authorize(self, run_id: str, body: Authorize, code: str) -> dict:
        person = self._person(code, "manager", "not_a_manager")
        with self.store.tx() as db:
            run = self._run(db, run_id)
            control = run["control"]
            if not control["org"] or body.agent_id not in control["agents"]:
                raise Refused(422, "unknown_tool_or_agent")
            now = self.now(control)
            control["task"] = Task(
                task_id=body.task_id, text=body.text, by=f"{person['name']}, manager",
                agent_id=body.agent_id, grants=body.grants, expires_at=now + body.minutes * 60).model_dump()
            root = delegate(
                self.company_key, control["org"], body.agent_id, list(body.grants), body.max_amount, None,
                task_id=body.task_id, only={a: g.only for a, g in body.grants.items()},
                depth=body.depth, issued_at=now, expires_at=now + body.minutes * 60)
            control["delegation"] = {
                "root": control["org"], "revoked": [], "links": [root],
                "keys": {control["org"]: self.company_public,
                         **{i: a["public_key"] for i, a in control["agents"].items() if a["public_key"]}}}
            self._save(db, run)
            self._event(db, run, "task_authorized", actor=person["name"], agent_id=body.agent_id,
                        task_id=body.task_id, handoff=self._handoff(root))
        return {}

    @staticmethod
    def _handoff(envelope: dict) -> dict:
        return {k: v for k, v in envelope["payload"].items() if k not in ("type", "link_id", "prev")}

    def handoffs(self, run_id: str) -> list[dict]:
        """The signed handoffs themselves, so an agent can build on the one it received."""
        with self.store.tx() as db:
            chain = self._run(db, run_id)["control"]["delegation"]
        return chain["links"] if chain else []

    def handoff(self, run_id: str, envelope: Any) -> dict:
        """An agent passes on part of what it holds. Anything more is refused and not kept."""
        link = p.parse(Link, envelope)
        with self.store.tx() as db:
            run = self._run(db, run_id)
            control, chain = run["control"], run["control"]["delegation"]
            if chain is None:
                raise Refused(409, "no_task_to_pass_on")
            if {link.issuer, link.subject} - set(control["agents"]) or link.issuer == link.subject:
                raise Refused(422, "unknown_tool_or_agent")
            verdict = judge_handoff(self._chain_now(db, run), envelope, self.now(control))
            ok = verdict["decision"] == "ALLOW"
            if ok:
                chain["links"].append(envelope)
                self._save(db, run)
            self._event(db, run, "handoff_recorded" if ok else "handoff_refused", agent_id=link.issuer,
                        handoff=self._handoff(envelope), **verdict)
        return {k: verdict[k] for k in ("decision", "reason")}

    def _chain_now(self, db, run: dict) -> dict | None:
        chain = run["control"]["delegation"]
        if not chain or not run["control"]["org"]:
            return chain
        return chain | {"inactive": [i for i in run["control"]["agents"]
                                     if self._agent_now(db, run, i)["status"] == "revoked"]}

    def challenge(self, run_id: str) -> dict:
        """A fresh question for both agents. Answering it needs the key in their passport."""
        with self.store.tx() as db:
            run = self._run(db, run_id)
            them = run["control"]["partner"]
            if not them or not them["ours"]:
                raise Refused(409, "no_partner_here")
            them["challenge"] = p.new_nonce()
            self._save(db, run)
        return {"challenge": them["challenge"], "agents": {
            them["buyer"]: them["ours"]["payload"]["passport_id"],
            them["peer"]: them["passport"]["payload"]["passport_id"]}}

    def meet(self, run_id: str, proofs: dict[str, Any]) -> dict:
        """Each company checks the other's passport, status and proof of the key."""
        with self.store.tx() as db:
            run = self._run(db, run_id)
            them = run["control"]["partner"]
            if not them or not them["challenge"]:
                raise Refused(409, "no_partner_here")
            checks: list[dict] = []
            sides = [("Buyer checks the supplier", them["passport"], them["issuers"], them["peer"],
                      them["status"] == "active"),
                     ("Supplier checks the buyer", them["ours"], them["their_issuers"], them["buyer"],
                      them["trusts_us"])]
            try:
                for side, envelope, issuers, agent_id, is_open in sides:
                    self._check_peer(recorder(checks), side, envelope, issuers, agent_id, is_open,
                                     proofs.get(agent_id), them["challenge"], run)
            except Stop:
                pass
            ok = checks[-1]["result"] == "pass"
            them |= {"proved": ok, "challenge": ""}
            self._save(db, run)
            self._event(db, run, "partner_verified" if ok else "partner_refused", checks=checks,
                        decision="ALLOW" if ok else "DENY", reason=checks[-1]["reason"] if not ok
                        else "partner_verified", requested=them["requested"],
                        granted=sorted(set(them["requested"]) & set(them["offered"])))
        return {}

    def _check_peer(self, check, side, envelope, issuers, agent_id, is_open, proof, challenge, run):
        def step(reason, label, ok, observed, required, source):
            check(reason, "partner", f"{side}: {label}", ok, observed, required, source=source, side=side)
        passport_source = f"Passport of {agent_id}"
        try:
            seen = passport.verify(envelope, issuers, self.now(run["control"]))
            problem = None
        except p.Rejected as rejection:
            seen, problem = None, rejection.reason
        step(problem or "passport_ok", "passport issuer and dates", seen is not None,
             problem or f"signed by {seen.issuer}", "signed by " + (", ".join(issuers) or "a listed company"),
             passport_source)
        key = run["control"]["agents"][agent_id]["public_key"]
        step("identity_mismatch", "key in the passport", (seen.agent_id, seen.public_key) == (agent_id, key),
             passport.fingerprint(seen.public_key), passport.fingerprint(key), "Agent register")
        try:
            answer = p.parse(Proof, proof)
            p.check_window(answer, int(self.clock()))
            good = (p.signature_ok(key, proof) and answer.challenge == challenge
                    and answer.agent_id == agent_id and answer.passport_id == seen.passport_id
                    and answer.gateway == f"{self.address}/w/{run['run_id']}")
        except p.Rejected:
            good = False
        step("invalid_signature", "holds the private key", good,
             "signed the fresh challenge" if good else "no valid signature", "signed the fresh challenge",
             "Signed answer to a fresh challenge")
        step("partner_access_withdrawn", "partnership is open", is_open, "open" if is_open else "closed",
             "open", "Partner settings")

    # --- an agent's request -----------------------------------------------

    def submit(self, run_id: str, envelope: Any) -> dict:
        with self.store.tx() as db:
            run = self._run(db, run_id)
            seen = {"agent_id": None, "action": None, "checks": []}
            try:
                request, repeated = self._receive(db, run, envelope, seen)
            except p.Rejected as rejection:
                self._event(db, run, "identity_refused", **seen, decision="DENY",
                            reason=rejection.reason)
                return {"decision": "DENY", "reason": rejection.reason, "request_id": None}
        return self._again(run_id, request) if repeated else self.advance(run_id, request["request_id"])

    def _receive(self, db, run: dict, envelope: Any, seen: dict) -> tuple[dict, bool]:
        def check(reason, label, ok, observed, required, source=SOURCES["request"]):
            seen["checks"].append({
                "reason": reason, "group": "request", "label": label, "result": "pass" if ok else "fail",
                "observed": observed, "required": required, "rule": None, "source": source})
            if not ok:
                raise p.Rejected(reason)

        message = p.parse(LabAction, envelope)
        seen.update(agent_id=message.agent_id, action=message.action)
        agent = run["control"]["agents"].get(message.agent_id)
        known = agent is not None and bool(agent["public_key"])
        check("unknown_agent", "The agent is registered", known, message.agent_id, "a registered agent",
              SOURCES["identity"])
        check("invalid_signature", "The signature matches the registered key",
              p.signature_ok(agent["public_key"], envelope), "checked",
              f"key {passport.fingerprint(agent['public_key'])}")
        check("wrong_gateway", "It was meant for this gateway and run",
              message.gateway == f"{self.address}/w/{run['run_id']}", "address in the signed request",
              "this gateway and run")
        real = int(self.clock())
        try:
            p.check_window(message, real)
            window = "fresh"
        except p.Rejected as rejection:
            window = rejection.reason
        check("expired" if window == "fresh" else window, "It was signed within the last minute",
              window == "fresh", window.replace("_", " "), "fresh", "Gateway clock")
        db.execute("DELETE FROM used_nonces WHERE expires_at <= ?", (real,))
        check("replayed", "It was not used before", db.execute(
            "INSERT OR IGNORE INTO used_nonces VALUES (?,?,?)",
            (message.agent_id, message.nonce, message.expires_at)).rowcount == 1,
            "one-time number", "not seen before", "Gateway's list of used numbers")
        try:
            check_input(message.action, message.input)
            shape = "complete"
        except p.Rejected as rejection:
            shape = rejection.reason
        check(shape, "Its fields fit the tool", shape == "complete", shape.replace("_", " "), "complete",
              "Tool description")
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
            "status, reason, at, made_at) VALUES (?,?,?,?,?,?,?,'checked','identity_verified',?,?)",
            (request_id, run["run_id"], message.parent_id, message.agent_id, message.action,
             json.dumps(message.input), key, self.now(run["control"]), self.clock()))
        request = self._request(db, run["run_id"], request_id)
        self._event(db, run, "request_received", request)
        self._event(db, run, "identity_verified", request, owner=agent["owner"], checks=seen["checks"])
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
        used = control["task"] and db.execute(
            "SELECT COUNT(*) FROM requests WHERE run_id=? AND action=? AND request_id!=? AND "
            f"json_extract(facts,'$.task.task_id')=? AND status IN {COUNTED}",
            (run["run_id"], request["action"], request["request_id"],
             control["task"]["task_id"])).fetchone()[0]
        them = control["partner"]
        if them and them["peer"]:
            them = them | {"holder": control["agents"][them["peer"]]}
        return {
            "proposal": {"action": request["action"], "input": request["input"]}, "now": now,
            "agent": self._agent_now(db, run, request["agent_id"]), "task": control["task"],
            "policy": control["policy"], "context": control["context"],
            "partner": them, "delegation": self._chain_now(db, run), "facts": facts,
            "counts": {"steps": len(times), "recent": len(recent), "used": used or 0,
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
            agents = [self._agent_now(db, run, agent_id) for agent_id in run["control"]["agents"]]
        control = run["control"]
        try:
            state, calls = self.tools.state(run_id), self.tools.calls(run_id)
        except Exception:
            state = calls = None  # shown as unavailable, never as empty
        return {
            "run_id": run_id, "title": run["title"], "source": self.source,
            "now": self.now(control), "events": self.events(run_id), "schedule": run["schedule"],
            "agents": [{k: a[k] for k in ("agent_id", "name", "owner", "tools", "status")}
                       | {"registered": bool(a["public_key"]), "fingerprint": a["public_key"]
                          and passport.fingerprint(a["public_key"])} for a in agents],
            "room": run["room"], "org": control["org"],
            "task": control["task"], "policy": control["policy"], "context": control["context"],
            "partner": control["partner"] and {
                "org": control["partner"]["org"], "status": control["partner"]["status"],
                "trusted": sorted(control["partner"]["issuers"]),
                "passports": [passport_facts(x) for x in (control["partner"]["ours"],
                                                          control["partner"]["passport"]) if x],
                **{k: control["partner"][k] for k in (
                    "trusts_us", "requested", "offered", "peer", "buyer", "proved")}},
            "delegation": control["delegation"] and [
                {k: link["payload"].get(k) for k in ("issuer", "subject", "actions", "max_amount",
                                                     "only", "depth", "issued_at", "expires_at")}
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

    @app.post("/w/{run_id}/authorize", dependencies=guarded)
    def authorize(run_id: str, body: Authorize, x_access_code: Annotated[str, Header()] = ""):
        return engine.authorize(run_id, body, x_access_code)

    @app.get("/w/{run_id}/handoffs", dependencies=guarded)
    def handoffs(run_id: str):
        return engine.handoffs(run_id)

    @app.post("/w/{run_id}/handoffs")
    def handoff(run_id: str, envelope: Annotated[Any, Body()]):  # signed by the agent that gives
        try:
            return engine.handoff(run_id, envelope)
        except p.Rejected as rejection:
            raise Refused(400, rejection.reason) from None

    @app.post("/w/{run_id}/challenge", dependencies=guarded)
    def challenge(run_id: str):
        return engine.challenge(run_id)

    @app.post("/w/{run_id}/meet", dependencies=guarded)
    def meet(run_id: str, proofs: Annotated[dict[str, Any], Body()]):
        return engine.meet(run_id, proofs)

    @app.get("/workspace", dependencies=guarded)
    def workspace():
        return engine.workspace()

    @app.post("/admin", dependencies=guarded)
    def admin(body: Admin, x_access_code: Annotated[str, Header()] = ""):
        engine.admin(body, x_access_code)
        return {}

    @app.post("/register", dependencies=guarded)
    def enrol(registration: Annotated[Any, Body()], name: Annotated[str, Body(max_length=60)],
              owner: Annotated[str, Body(max_length=60)], tools: Annotated[list[str], Body(max_length=20)],
              x_access_code: Annotated[str, Header()] = ""):
        try:
            engine.enrol(registration, name, owner, tools, x_access_code)
        except p.Rejected as rejection:
            raise Refused(400, rejection.reason) from None
        return {}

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

    def authorize(self, run_id, body, code):
        return self._ask("POST", f"/w/{run_id}/authorize", body.model_dump(),
                         self.auth | {"X-Access-Code": code})

    def handoffs(self, run_id):
        return self._ask("GET", f"/w/{run_id}/handoffs")

    def challenge(self, run_id):
        return self._ask("POST", f"/w/{run_id}/challenge")

    def meet(self, run_id, proofs):
        return self._ask("POST", f"/w/{run_id}/meet", proofs)

    def workspace(self):
        return self._ask("GET", "/workspace")

    def admin(self, change, code):
        self._ask("POST", "/admin", change.model_dump(), self.auth | {"X-Access-Code": code})

    def enrol(self, registration, name, owner, tools, code):
        self._ask("POST", "/register", {
            "registration": registration, "name": name, "owner": owner, "tools": tools},
            self.auth | {"X-Access-Code": code})

    def skipped(self, run_id, action, because):
        self._ask("POST", f"/w/{run_id}/skipped", {"action": action, "because": because})

    def preview(self, run_id, request_id, rule, field, value):
        return self._ask("GET", f"/w/{run_id}/preview/{request_id}", params={
            "rule": rule, "field": field, "value": json.dumps(value)})

    def view(self, run_id):
        return self._ask("GET", f"/w/{run_id}")
