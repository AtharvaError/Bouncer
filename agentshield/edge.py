"""Gateway a customer runs beside their own tools.

It holds the tool credentials, decides locally with rules fetched from
Aegis Agent cloud, and reports each decision without the request's contents.
"""
import os
import sqlite3
import sys
import threading
import time
import tomllib
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlsplit

import httpx
from fastapi import Body, FastAPI
from fastapi.responses import JSONResponse
from pydantic import Field, ValidationError

from . import protocol as p
from .store import Database

SYNC_EVERY = 2  # seconds; a revocation normally lands within this
MAX_RULES_AGE = 30  # without contact for this long, everything is denied
DAY = 24 * 60 * 60
SCHEMA = """
CREATE TABLE IF NOT EXISTS used_nonces (
    agent_id TEXT NOT NULL, nonce TEXT NOT NULL, expires_at INTEGER NOT NULL,
    PRIMARY KEY (agent_id, nonce));
CREATE TABLE IF NOT EXISTS decisions (
    decision_id TEXT PRIMARY KEY, at INTEGER NOT NULL, agent_id TEXT, verified INTEGER NOT NULL,
    action TEXT, amount INTEGER, decision TEXT NOT NULL, reason TEXT NOT NULL,
    version INTEGER, result TEXT NOT NULL, sent INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS decisions_spend ON decisions (agent_id, action, at)
"""


class Action(p.Strict):
    url: Annotated[str, Field(pattern=r"^https?://")]
    credential_env: str
    fields: list[str]  # the only inputs passed on
    amount_field: str | None = None


class Settings(p.Strict):
    cloud_url: str
    url: str
    port: int = 8500
    database: str = "gateway.db"
    actions: dict[p.ActionName, Action]


def load_settings(path: str) -> Settings:
    try:
        settings = Settings.model_validate(tomllib.loads(Path(path).read_text("utf-8")))
    except (OSError, tomllib.TOMLDecodeError, ValidationError) as error:
        sys.exit(f"Cannot use {path}: {error}")
    cloud = urlsplit(settings.cloud_url)
    if cloud.scheme != "https" and cloud.hostname not in ("127.0.0.1", "localhost"):
        sys.exit("cloud_url must start with https://")
    return settings


def secret(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        sys.exit(f"Environment variable {name} is not set; refusing to start")
    return value


class Gateway:
    def __init__(self, settings: Settings, credentials: dict[str, str],
                 cloud: httpx.Client, tools: httpx.Client, clock=time.time):
        self.settings, self.credentials = settings, credentials
        self.cloud, self.tools, self.clock = cloud, tools, clock
        self.store = Database(settings.database, SCHEMA)
        self.rules: tuple[float, dict] | None = None  # (fetched at, rules); memory only
        with self.store.tx() as db:  # interrupted last time, so the outcome is unknown
            db.execute("UPDATE decisions SET result='unknown', sent=0 WHERE result='pending'")

    def now(self) -> int:
        return int(self.clock())

    def sync(self) -> None:
        """Fetch the rules, then report decisions. Failures leave the old rules to expire."""
        started = self.clock()
        response = self.cloud.get("/v1/gateway/config")
        if response.status_code == 401:
            self.rules = None  # this gateway's key was replaced: stop now
        response.raise_for_status()
        rules = response.json()
        self.rules = (started, {
            "version": rules["version"],
            "agents": {a["agent_id"]: a for a in rules["agents"]},
            "rules": {(r["agent_id"], r["action"]): r for r in rules["rules"]}})
        rows = self.store.rows("SELECT * FROM decisions WHERE sent=0 ORDER BY rowid LIMIT 500")
        if rows:
            for row in rows:
                del row["sent"]
            self.cloud.post("/v1/gateway/decisions", json=rows).raise_for_status()
            with self.store.tx() as db:
                db.executemany(  # a result that changed meanwhile is sent again
                    "UPDATE decisions SET sent=1 WHERE decision_id=? AND result=?",
                    [(row["decision_id"], row["result"]) for row in rows])

    def _evaluate(self, db, envelope: Any, facts: dict) -> tuple[Action, dict]:
        request = p.parse(p.ActionRequest, envelope)
        facts.update(agent_id=request.agent_id, action=request.action)
        if self.rules is None or self.clock() - self.rules[0] > MAX_RULES_AGE:
            raise p.Rejected("rules_out_of_date")
        rules = self.rules[1]
        facts["version"] = rules["version"]
        agent = rules["agents"].get(request.agent_id)
        if agent is None:
            raise p.Rejected("unknown_agent")
        if not p.signature_ok(agent["public_key"], envelope):
            raise p.Rejected("invalid_signature")
        facts["verified"] = 1
        if agent["status"] != "active":
            raise p.Rejected("agent_revoked")
        if request.gateway.rstrip("/") != self.settings.url.rstrip("/"):
            raise p.Rejected("wrong_gateway")
        p.check_window(request, self.now())
        db.execute("DELETE FROM used_nonces WHERE expires_at <= ?", (self.now(),))
        try:
            db.execute("INSERT INTO used_nonces VALUES (?,?,?)",
                       (request.agent_id, request.nonce, request.expires_at))
        except sqlite3.IntegrityError:
            raise p.Rejected("replayed") from None
        rule = rules["rules"].get((request.agent_id, request.action))
        if rule is None:
            raise p.Rejected("no_permission")
        action = self.settings.actions.get(request.action)
        if action is None:
            raise p.Rejected("action_not_configured")
        if set(request.input) - set(action.fields):
            raise p.Rejected("unexpected_field")
        # Read from the exact input the tool receives; an agent cannot declare another amount.
        if action.amount_field:
            amount = request.input.get(action.amount_field)
            if type(amount) is not int or not 0 < amount <= 10**12:
                raise p.Rejected("invalid_amount")
            facts["amount"] = amount
        elif rule["max_amount"] is not None or rule["daily_max"] is not None:
            raise p.Rejected("amount_not_configured")
        if rule["max_amount"] is not None and amount > rule["max_amount"]:
            raise p.Rejected("amount_exceeds_limit")
        if rule["daily_max"] is not None:
            spent = db.execute(
                "SELECT COALESCE(SUM(amount),0) FROM decisions WHERE agent_id=? AND action=? "
                "AND at>? AND decision='ALLOW' AND result!='refused'",
                (request.agent_id, request.action, self.now() - DAY)).fetchone()[0]
            if spent + amount > rule["daily_max"]:
                raise p.Rejected("daily_limit_exceeded")
        return action, request.input

    def handle(self, envelope: Any) -> tuple[int, dict]:
        facts = {"agent_id": None, "action": None, "amount": None, "verified": 0, "version": None}
        decision_id = p.new_nonce()
        try:
            with self.store.tx() as db:
                try:
                    action, tool_input = self._evaluate(db, envelope, facts)
                    decision, reason = "ALLOW", "allowed"
                except p.Rejected as rejection:
                    decision, reason = "DENY", rejection.reason
                db.execute(
                    "INSERT INTO decisions VALUES (?,?,?,?,?,?,?,?,?,?,0)",
                    (decision_id, self.now(), facts["agent_id"], facts["verified"],
                     facts["action"], facts["amount"], decision, reason, facts["version"],
                     "pending" if decision == "ALLOW" else "not_run"))
        except Exception:  # could not decide or could not record: do not act
            return 503, {"decision": "DENY", "reason": "internal_error"}
        answer = {"decision": decision, "reason": reason, "decision_id": decision_id}
        if decision == "DENY":
            return 403, answer
        output = None
        try:
            response = self.tools.post(action.url, json=tool_input, headers={
                "Authorization": f"Bearer {self.credentials[action.credential_env]}",
                "Idempotency-Key": decision_id})
            result = ("done" if response.is_success
                      else "refused" if response.is_client_error else "unknown")
            output = response.json()
        except ValueError:
            pass  # the tool answered with something other than JSON; the status stands
        except Exception:
            result = "unknown"  # it may have reached the tool
        with self.store.tx() as db:
            db.execute("UPDATE decisions SET result=?, sent=0 WHERE decision_id=?",
                       (result, decision_id))
        return 200 if result == "done" else 502, {**answer, "result": result, "output": output}


def create_app(gateway: Gateway) -> FastAPI:
    stop = threading.Event()

    def keep_in_sync():
        lost = False
        while not stop.wait(SYNC_EVERY):
            try:
                gateway.sync()
                if lost:
                    print("Connected to Aegis Agent cloud again", file=sys.stderr)
                lost = False
            except Exception as error:
                if not lost:
                    print(f"Cannot sync with Aegis Agent cloud ({type(error).__name__}). "
                          f"Actions stop {MAX_RULES_AGE} s after the last sync.", file=sys.stderr)
                lost = True

    @asynccontextmanager
    async def lifespan(_app):
        try:
            gateway.sync()
        except Exception as error:
            print(f"First sync failed ({type(error).__name__}); denying everything until "
                  "it works.", file=sys.stderr)
        threading.Thread(target=keep_in_sync, daemon=True).start()
        yield
        stop.set()

    app = FastAPI(title="Aegis Agent gateway", lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/health")
    def health():
        return {"ok": True}

    @app.post("/actions")
    def act(envelope: Annotated[Any, Body()]):
        status, body = gateway.handle(envelope)
        return JSONResponse(body, status)

    return app


def from_settings(path: str) -> tuple[FastAPI, int]:
    settings = load_settings(path)
    credentials = {a.credential_env: secret(a.credential_env) for a in settings.actions.values()}
    cloud = httpx.Client(base_url=settings.cloud_url, timeout=10, headers={
        "Authorization": f"Bearer {secret('AGENTSHIELD_GATEWAY_KEY')}"})
    return create_app(Gateway(settings, credentials, cloud, httpx.Client(timeout=30))), settings.port
