"""The judge view for two companies: passports, approval, and a last check before payment.

Four separate local processes do the work. This module plays the two companies' own
systems: it holds their issuer keys and administrator codes, and starts each run.
"""
import json
import secrets
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated, Literal

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import APIRouter, Header, HTTPException, Response
from pydantic import Field

from ..core import passport
from ..core.protocol import PURCHASE, Strict, public_key_of
from ..core.trace import RUN
from ..stack import Stack, free_port
from . import analyst
from .gateway import hash_code

BUYER, SUPPLIER = "demo-startup", "northwind-parts"
READ = "invoice:read"
ITEM = "2 refurbished laptops"
OVER = 1_200_000
POLICY = {
    BUYER: {"capabilities": [PURCHASE, READ], "review_above": 500_000, "max_amount": 1_000_000,
            "daily_max": 10_000_000},
    SUPPLIER: {"capabilities": [PURCHASE], "review_above": 500_000, "max_amount": 1_000_000,
               "daily_max": 10_000_000}}
PEOPLE = [("Finance approver", BUYER, "reviewer"), ("Office assistant", BUYER, "viewer"),
          ("Demo Startup admin", BUYER, "admin"), ("Northwind admin", SUPPLIER, "admin"),
          ("Judge view", BUYER, "viewer")]


class NewOrder(Strict):
    amount: Annotated[int, Field(gt=0, le=10**12)]


class Control(Strict):
    kind: Literal["withdraw", "revoke", "policy"]


class Probe(Strict):
    kind: Literal["read_invoices", "three_over", "direct"]


class ReviewBody(Strict):
    order_id: Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{22,64}$")]
    decision: Literal["approve", "reject"]
    binding: str


class PartnerWorld:
    def __init__(self, stack=Stack, show_codes: bool = False):
        self.show_codes = show_codes  # only online, where nobody can see the start window
        self.lock = threading.Lock()
        self.issuer = {org: Ed25519PrivateKey.generate() for org in (BUYER, SUPPLIER)}
        self.codes = {name: secrets.token_hex(5) if name in ("Finance approver", "Office assistant")
                      else secrets.token_urlsafe(32) for name, _, _ in PEOPLE}
        self.stack = stack()
        self.folder = tempfile.TemporaryDirectory(prefix="bouncer-", ignore_cleanup_errors=True)
        data, token = Path(self.folder.name), secrets.token_urlsafe(32)
        ports = [free_port() for _ in range(4)]
        urls = [f"http://127.0.0.1:{port}" for port in ports]
        public = {org: public_key_of(key) for org, key in self.issuer.items()}
        names = {BUYER: "Demo Startup", SUPPLIER: "Northwind Parts"}
        config = {
            "orgs": {org: {"name": names[org], "issuer_key": public[org], "policy": POLICY[org],
                           "trusts": [other]} for org, other in ((BUYER, SUPPLIER), (SUPPLIER, BUYER))},
            "people": [{"name": name, "org": org, "role": role, "code_hash": hash_code(self.codes[name])}
                       for name, org, role in PEOPLE]}
        try:
            self.stack.start("service", ports[0], DB=data / "ledger.db", SERVICE_TOKEN=token)
            self.gateway = self.stack.start(
                "partner-gateway", ports[1], DB=data / "gateway.db", SERVICE_URL=urls[0],
                SERVICE_TOKEN=token, CONFIG=json.dumps(config))
            self.supplier = self.stack.start(
                "partner-supplier", ports[2], AGENT_ID="supplier-agent", GATEWAY_URL=urls[1],
                ISSUERS=json.dumps({BUYER: public[BUYER]}), OFFERS=json.dumps([PURCHASE, READ]))
            self.buyer = self.stack.start(
                "partner-buyer", ports[3], AGENT_ID="buyer-agent", GATEWAY_URL=urls[1],
                ISSUERS=json.dumps({SUPPLIER: public[SUPPLIER]}), OFFERS="[]",
                PEER_ID="supplier-agent", SUPPLIER_URL=urls[2], SERVICE_URL=urls[0])
            self.changed = False
            self.fresh()
        except BaseException:
            self.stop()
            raise

    def stop(self) -> None:
        self.stack.stop()
        self.folder.cleanup()

    @contextmanager
    def labelled(self):
        label = RUN.set(self.run_id)
        try:
            yield
        finally:
            RUN.reset(label)

    def call(self, method: str, path: str, who: str, body=None, **options) -> httpx.Response:
        return self.gateway.request(method, path, json=body, **options,
                                    headers={"X-Access-Code": self.codes[who]})

    def fresh(self) -> None:
        """New passports and a new session. Every earlier record stays."""
        self.run_id = f"run-{secrets.token_hex(6)}"
        self.order_id = None
        with self.labelled():
            if self.changed:  # put both companies back to their starting trust and policy
                for who, partner in (("Demo Startup admin", SUPPLIER), ("Northwind admin", BUYER)):
                    self.call("PUT", f"/partners/{partner}", who,
                              {"status": "active"}).raise_for_status()
                self.call("PUT", "/policy", "Demo Startup admin", POLICY[BUYER]).raise_for_status()
                self.changed = False
            self.passport_id = None
            for org, agent, who in ((SUPPLIER, self.supplier, "Northwind admin"),
                                    (BUYER, self.buyer, "Demo Startup admin")):
                signed = passport.issue(
                    self.issuer[org], org, agent.get("/registration").raise_for_status().json(),
                    [PURCHASE, READ], int(time.time()))
                self.call("POST", "/passports", who, signed).raise_for_status()
                agent.post("/my-passport", json=signed).raise_for_status()
                self.passport_id = signed["payload"]["passport_id"]
            self.buyer.post("/tasks/connect", json=[PURCHASE, READ]).raise_for_status()

    def order(self, amount: int) -> None:
        # A page left open outlives its session. Shake hands again, but never undo a withdrawal.
        view = self.overview(self.run_id)
        if not self.changed and view["session"] and view["now"] >= view["session"]["expires_at"]:
            self.fresh()
        with self.labelled():
            answer = self.buyer.post("/tasks/order", json={"item": ITEM, "amount": amount}).json()
        self.order_id = answer.get("order_id")

    def pay(self) -> None:
        with self.labelled():
            self.buyer.post("/tasks/retry", json={"order_id": self.order_id or ""})

    def control(self, kind: str) -> None:
        self.changed = True
        with self.labelled():
            if kind == "withdraw":
                self.call("PUT", f"/partners/{BUYER}", "Northwind admin",
                          {"status": "withdrawn"}).raise_for_status()
            elif kind == "revoke":
                answer = self.call("POST", f"/passports/{self.passport_id}/revoke",
                                   "Demo Startup admin")
                if answer.status_code != 404:  # 404: already revoked
                    answer.raise_for_status()
            else:
                self.call("PUT", "/policy", "Demo Startup admin",
                          POLICY[BUYER] | {"review_above": 400_000}).raise_for_status()

    def probe(self, kind: str) -> None:
        with self.labelled():
            if kind == "direct":
                self.buyer.post("/tasks/bypass", json={"amount": 900_000})
            elif kind == "read_invoices":
                self.buyer.post("/tasks/order", json={"item": ITEM, "amount": 0, "action": READ})
            else:
                for extra in range(3):
                    self.buyer.post("/tasks/order", json={
                        "item": ITEM, "amount": OVER + extra * 100_000})

    def events(self, run_id: str | None = None) -> list[dict]:
        return self.call("GET", "/events", "Judge view",
                         params={"run_id": run_id} if run_id else {}).raise_for_status().json()

    def overview(self, run_id: str) -> dict:
        return self.call("GET", "/overview", "Judge view",
                         params={"run_id": run_id}).raise_for_status().json()

    def state(self) -> dict:
        """Everything here is read back from the processes that recorded it."""
        view = self.overview(self.run_id)
        timeline = [event | {"recorded_by": "gateway",
                             "text": analyst.describe(event, view["names"])}
                    for event in self.events(self.run_id)]
        for agent in (self.buyer, self.supplier):
            timeline += agent.get("/events", params={"run_id": self.run_id}).raise_for_status().json()
        timeline += [call | {"recorded_by": "purchase-service", "event": "service_call"}
                     for call in view.pop("service_calls") or []]
        everything = self.events()
        found = analyst.incidents(everything)
        cited = {i for incident in found for i in incident["event_ids"]}
        return view | {
            "codes": {name: self.codes[name] for name in ("Finance approver", "Office assistant")}
                     if self.show_codes else None,
            "run_id": self.run_id, "order_id": self.order_id, "simulated": True,
            "timeline": sorted(timeline, key=lambda event: event["at"]), "incidents": found,
            "cited": {e["event_id"]: analyst.describe(e, view["names"])
                      for e in everything if e["event_id"] in cited}}

    def find(self, event_id: str) -> tuple[list[dict], dict]:
        events = self.events()
        focus = next((e for e in events if e["event_id"] == event_id), None)
        if focus is None:
            raise HTTPException(404, "unknown_event")
        return events, focus


def router(world: PartnerWorld, ours: list) -> APIRouter:
    api = APIRouter(prefix="/api/partners")

    def after(work, *args) -> dict:
        with world.lock:
            work(*args)
            return world.state()

    @api.get("/state")
    def state():
        return after(lambda: None)

    @api.post("/fresh", dependencies=ours)
    def fresh():
        return after(world.fresh)

    @api.post("/order", dependencies=ours)
    def order(body: NewOrder):
        return after(world.order, body.amount)

    @api.post("/pay", dependencies=ours)
    def pay():
        return after(world.pay)

    @api.post("/control", dependencies=ours)
    def control(body: Control):
        return after(world.control, body.kind)

    @api.post("/probe", dependencies=ours)
    def probe(body: Probe):
        return after(world.probe, body.kind)

    Code = Annotated[str, Header(max_length=100, pattern=r"^[\x21-\x7e]*$")]

    @api.post("/sign-in", dependencies=ours)
    def sign_in(response: Response, x_access_code: Code = ""):
        answer = world.gateway.get("/me", headers={"X-Access-Code": x_access_code})
        response.status_code = answer.status_code
        return answer.json()

    @api.post("/review", dependencies=ours)
    def review(body: ReviewBody, x_access_code: Code = ""):
        """The code goes to the gateway untouched. Only the gateway decides what it allows."""
        with world.lock, world.labelled():
            answer = world.gateway.post(
                f"/orders/{body.order_id}/review", headers={"X-Access-Code": x_access_code},
                json={"decision": body.decision, "binding": body.binding})
            if answer.status_code == 401:
                raise HTTPException(401, "access_code_required")
            return {"answer": answer.json(), "state": world.state()}

    @api.get("/events/{event_id}")
    def one_event(event_id: str):
        return world.find(event_id)[1]

    # Neither explanation takes the lock, so a slow model never holds up an order.

    @api.get("/explain/{event_id}")
    def explain(event_id: str):
        events, focus = world.find(event_id)
        view = world.overview(focus["run_id"])
        return analyst.explain(events, focus, view["purchases"], view["names"])

    @api.get("/explain/{event_id}/ai")
    def explain_ai(event_id: str):
        return analyst.read_with_ai(*world.find(event_id))

    return api
