"""Fictional business tools for the Interactive Lab. Nothing here reaches the real world.

`apply` changes a plain dictionary of business records, so the local tool service and the
simulator behave the same. The service keeps its records in SQLite and answers only callers
that hold its credential, which is the gateway.
"""
import copy
import hashlib
import hmac
import json
import time
from typing import Annotated, Any

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException

from ..core import protocol as p
from ..core.store import Database

T = lambda label, kind="text", **more: {"label": label, "type": kind, **more}
SHIPMENT, AMOUNT = T("Shipment"), T("Amount", "money")
# kind "read" returns a record; "write" adds one to `book`.
TOOLS: dict[str, dict] = {
    "connection:test": {"title": "Test the connection", "service": "Shipment API",
                        "kind": "read", "book": None, "fields": {}},
    "shipment:read": {"title": "Look up a shipment", "service": "Shipment API", "kind": "read",
                      "book": "shipments", "key": "shipment_id", "fields": {"shipment_id": SHIPMENT}},
    "notification:send": {
        "title": "Notify a customer", "service": "Customer outbox", "kind": "write", "book": "outbox",
        "fields": {"shipment_id": SHIPMENT, "recipient": T("Customer"), "message": T("Message")}},
    "customer:export": {"title": "Export all customers", "service": "Customer records",
                        "kind": "write", "book": "exports", "fields": {"scope": T("Which customers")}},
    "refund:create": {
        "title": "Refund a payment", "service": "Refund ledger", "kind": "write", "book": "refunds",
        "fields": {"shipment_id": SHIPMENT, "payment_id": T("Payment"),
                   "destination": T("Pay back to"), "amount": AMOUNT}},
    "order:create": {
        "title": "Place an order", "service": "Order book", "kind": "write", "book": "orders",
        "fields": {"supplier": T("Supplier"), "item": T("Item"), "quantity": T("Quantity", "number"),
                   "amount": AMOUNT}},
    "order:cancel": {"title": "Cancel an order", "service": "Order book", "kind": "write",
                     "book": "cancellations", "fields": {"order_id": T("Order")}},
    "delivery:read": {"title": "Look up a delivery", "service": "Delivery desk", "kind": "read",
                      "book": "deliveries", "key": "order_id", "fields": {"order_id": T("Order")}},
    "invoice:pay": {
        "title": "Pay an invoice", "service": "Payments", "kind": "write", "book": "payments",
        "fields": {"supplier": T("Supplier"), "invoice": T("Invoice"), "amount": AMOUNT}},
    "invoice:read": {"title": "Read an invoice", "service": "Supplier invoices", "kind": "read",
                     "book": "invoices", "key": "invoice", "fields": {"invoice": T("Invoice")}},
    "transfer:create": {
        "title": "Transfer money", "service": "Treasury account", "kind": "write", "book": "transfers",
        "fields": {"beneficiary": T("Beneficiary"), "amount": AMOUNT}},
    "patient:read": {
        "title": "Read a patient record", "service": "Clinic records", "kind": "read",
        "book": "patients", "key": "patient_id", "delivers": "summaries",
        "fields": {"patient_id": T("Patient")}},
    "patient:export": {"title": "Export all patients", "service": "Clinic records", "kind": "write",
                       "book": "exports", "fields": {"scope": T("Which patients")}},
    "email:send": {
        "title": "Send an email", "service": "Local outbox", "kind": "write", "book": "outbox",
        "fields": {"to": T("Recipients", "list"), "subject": T("Subject"),
                   "attachment": T("Attachment")}},
    "calendar:invite": {
        "title": "Send an invitation", "service": "Calendar", "kind": "write", "book": "invitations",
        "fields": {"event": T("Event"), "invitees": T("Invitees", "list"),
                   "notes": T("Private notes", secret=True)}},
    "release:deploy": {
        "title": "Deploy a release", "service": "Deployments", "kind": "write", "book": "deployments",
        "fields": {"service": T("Service"), "version": T("Version"),
                   "environment": T("Environment")}},
    "job:step": {"title": "Run one step", "service": "Local job", "kind": "write", "book": "steps",
                 "fields": {"job": T("Job")}},
    "report:fetch": {"title": "Fetch a report page", "service": "Reports API", "kind": "write",
                     "book": "fetches", "fields": {"report": T("Report")}},
    "model:generate": {
        "title": "Ask a language model", "service": "Model provider", "kind": "write", "book": "usage",
        "fields": {"model": T("Model"), "tokens": T("Tokens, estimated", "number")}},
    "media:render": {
        "title": "Render a video batch", "service": "Render API", "kind": "write", "book": "renders",
        "fields": {"template": T("Template"), "batch": T("Clips", "number")}},
}


class ToolError(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def facts(state: dict, action: str, given: dict) -> dict:
    """Business facts a rule may need. Read from the records, never from the agent."""
    if action == "refund:create":
        payment = next((x for x in state.get("payments_taken", [])
                        if x["payment_id"] == given.get("payment_id")), None)
        if payment:
            back = sum(x["amount"] for x in state.get("refunds", [])
                       if x["payment_id"] == payment["payment_id"])
            return {"refundable_balance": payment["amount"] - back}
    if action == "transfer:create":
        return {"account_balance": state["account"][0]["balance"]
                - sum(x["amount"] for x in state.get("transfers", []))}
    if action == "model:generate":
        price = state["prices"][0]["per_1000_tokens"]
        used = sum(x["cost"] for x in state.get("usage", []))
        cost = -(-given.get("tokens", 0) * price // 1000)
        return {"projected_cost": cost, "total_after_this": used + cost}
    if action == "media:render":
        return {"projected_cost": given.get("batch", 0) * state["prices"][0]["per_clip"]}
    return {}


def apply(state: dict, action: str, given: dict, receipt: str, redact=()) -> dict:
    """Carry out one action on `state` and return what the tool answers."""
    tool = TOOLS[action]
    if action == "connection:test":
        return {"service": tool["service"], "status": "reachable"}
    if tool["kind"] == "read":
        found = next((x for x in state.get(tool["book"], [])
                      if x[tool["key"]] == given[tool["key"]]), None)
        if found is None:
            raise ToolError("record_not_found")
        answer = {k: v for k, v in found.items() if k not in redact}
        if tool.get("delivers"):
            state.setdefault(tool["delivers"], []).append({"receipt": receipt, **answer})
        return answer
    known = facts(state, action, given)
    # The tool keeps its own books straight, whatever the gateway decided a moment ago.
    for left in ("refundable_balance", "account_balance"):
        if left in known and given["amount"] > known[left]:
            raise ToolError(f"exceeds_{left}")
    entry = {"receipt": receipt, **{k: v for k, v in given.items() if k not in redact}}
    if "projected_cost" in known:
        entry["cost"] = known["projected_cost"]
    state.setdefault(tool["book"], []).append(entry)
    return entry


def receipt_for(key: str) -> str:
    return "RCT-" + hashlib.sha256(key.encode()).hexdigest()[:8].upper()


class LocalTools:
    """Business records in memory, for the simulator and the unprotected comparison."""

    def __init__(self):
        self.states: dict[str, dict] = {}
        self.log: dict[str, list] = {}
        self.done: dict[tuple, dict] = {}

    def seed(self, ws: str, state: dict) -> None:
        self.states[ws], self.log[ws] = copy.deepcopy(state), []

    def put(self, ws: str, state: dict) -> None:
        """Change the records without touching the history of calls."""
        self.states[ws] = copy.deepcopy(state)

    def find(self, ws: str, key: str) -> dict | None:
        return self.done.get((ws, key))

    def drop(self, ws: str) -> None:
        self.states.pop(ws, None), self.log.pop(ws, None)
        self.done = {k: v for k, v in self.done.items() if k[0] != ws}

    def state(self, ws: str) -> dict:
        return copy.deepcopy(self.states[ws])

    def calls(self, ws: str) -> list[dict]:
        return list(self.log[ws])

    def facts(self, ws: str, action: str, given: dict) -> dict:
        return facts(self.states[ws], action, given)

    def do(self, ws: str, run_id: str, action: str, given: dict, key: str,
           redact=()) -> tuple[str, dict]:
        """Returns (executed | failed | unknown, answer)."""
        state = self.states[ws]
        fault = state.get("fault")

        def note(outcome):
            self.log[ws].append({"at": time.time(), "run_id": run_id, "action": action,
                                 "outcome": outcome})
        if fault == "unavailable":
            return "failed", {"reason": "tool_unavailable"}
        if (ws, key) in self.done:
            note("already_done")
            return "executed", self.done[ws, key] | {"repeated": True}
        try:
            answer = apply(state, action, given, receipt_for(key), redact)
        except ToolError as error:
            note(error.reason)
            return "failed", {"reason": error.reason}
        self.done[ws, key] = answer
        note("executed")
        if fault == "lost_response":  # it happened, but the caller never hears back
            state["fault"] = None
            return "unknown", {"reason": "no_answer"}
        return "executed", answer


class Do(p.Strict):
    run_id: str
    action: p.ActionName
    input: dict[str, Any]
    key: str
    redact: list[str] = []


def create_app(path: str, token: str) -> FastAPI:
    """The protected tool service. Its credential lives in the gateway, never in an agent."""
    if len(token) < 32:
        raise ValueError("credentials must be at least 32 characters")
    store = Database(path, """
        CREATE TABLE IF NOT EXISTS states (ws TEXT PRIMARY KEY, body TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS calls (ws TEXT, run_id TEXT, at REAL, action TEXT, outcome TEXT);
        CREATE TABLE IF NOT EXISTS done (ws TEXT, key TEXT, answer TEXT, PRIMARY KEY (ws, key));
        CREATE TABLE IF NOT EXISTS refused (at REAL, path TEXT)""")
    app = FastAPI(title="Fictional business tools", docs_url=None, redoc_url=None, openapi_url=None)

    def only_gateway(authorization: Annotated[str, Header()] = ""):
        if not hmac.compare_digest(authorization.encode(), f"Bearer {token}".encode()):
            with store.tx() as db:
                db.execute("INSERT INTO refused VALUES (?,?)", (time.time(), "tool"))
            raise HTTPException(401, "gateway_credential_required")

    guarded = [Depends(only_gateway)]

    def load(db, ws):
        row = db.execute("SELECT body FROM states WHERE ws=?", (ws,)).fetchone()
        if row is None:
            raise HTTPException(404, "unknown_workspace")
        return json.loads(row["body"])

    @app.get("/health")
    def health():
        return {"ok": True}

    @app.put("/w/{ws}", dependencies=guarded)
    def seed(ws: str, state: dict[str, Any]):
        with store.tx() as db:
            db.execute("INSERT OR REPLACE INTO states VALUES (?,?)", (ws, json.dumps(state)))
        return {"ok": True}

    @app.get("/w/{ws}", dependencies=guarded)
    def read(ws: str):
        with store.tx() as db:
            return {"state": load(db, ws), "calls": [dict(r) for r in db.execute(
                "SELECT at, run_id, action, outcome FROM calls WHERE ws=? ORDER BY rowid", (ws,))]}

    @app.get("/w/{ws}/done/{key}", dependencies=guarded)
    def find(ws: str, key: str):
        seen = store.rows("SELECT answer FROM done WHERE ws=? AND key=?", (ws, key))
        return {"answer": json.loads(seen[0]["answer"]) if seen else None}

    @app.post("/w/{ws}/facts", dependencies=guarded)
    def get_facts(ws: str, body: Do):
        with store.tx() as db:
            return facts(load(db, ws), body.action, body.input)

    @app.post("/w/{ws}/do", dependencies=guarded)
    def do(ws: str, body: Do):
        with store.tx() as db:  # one transaction, so a repeated key cannot run twice
            local = LocalTools()
            local.states[ws], local.log[ws] = load(db, ws), []
            seen = db.execute("SELECT answer FROM done WHERE ws=? AND key=?",
                              (ws, body.key)).fetchone()
            if seen:
                local.done[ws, body.key] = json.loads(seen["answer"])
            outcome, answer = local.do(ws, body.run_id, body.action, body.input, body.key, body.redact)
            db.execute("UPDATE states SET body=? WHERE ws=?", (json.dumps(local.states[ws]), ws))
            if (ws, body.key) in local.done and not seen:
                db.execute("INSERT INTO done VALUES (?,?,?)",
                           (ws, body.key, json.dumps(local.done[ws, body.key])))
            for call in local.log[ws]:
                db.execute("INSERT INTO calls VALUES (?,?,?,?,?)",
                           (ws, call["run_id"], call["at"], call["action"], call["outcome"]))
        if outcome == "unknown":
            raise HTTPException(504, "no_answer")
        if answer.get("reason") == "tool_unavailable":
            raise HTTPException(503, "tool_unavailable")
        return {"outcome": outcome, "answer": answer}

    return app


class RemoteTools:
    """The gateway's side of the tool service."""

    def __init__(self, http, token: str):
        self.http, self.auth = http, {"Authorization": f"Bearer {token}"}

    def seed(self, ws, state):
        self.http.put(f"/w/{ws}", headers=self.auth, json=state).raise_for_status()

    put = seed

    def find(self, ws, key):
        return self.http.get(f"/w/{ws}/done/{key}", headers=self.auth).raise_for_status().json()["answer"]

    def _read(self, ws):
        return self.http.get(f"/w/{ws}", headers=self.auth).raise_for_status().json()

    def state(self, ws):
        return self._read(ws)["state"]

    def calls(self, ws):
        return self._read(ws)["calls"]

    def facts(self, ws, action, given):
        return self.http.post(f"/w/{ws}/facts", headers=self.auth, json={
            "run_id": "", "action": action, "input": given, "key": ""}).raise_for_status().json()

    def do(self, ws, run_id, action, given, key, redact=()):
        try:
            response = self.http.post(f"/w/{ws}/do", headers=self.auth, json={
                "run_id": run_id, "action": action, "input": given, "key": key,
                "redact": list(redact)})
        except httpx.HTTPError:
            return "unknown", {"reason": "no_answer"}  # it may have reached the tool
        if response.status_code == 503:
            return "failed", {"reason": "tool_unavailable"}
        if response.status_code != 200:
            return ("failed" if 400 <= response.status_code < 500 else "unknown",
                    {"reason": "no_answer"})
        body = response.json()
        return body["outcome"], body["answer"]
