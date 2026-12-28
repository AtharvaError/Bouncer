"""Two companies, one order. Real signatures, SQLite and HTTP handlers; only the clock is fake."""
import json
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from fastapi.testclient import TestClient

from bouncer.core import passport as pp
from bouncer.core import protocol as p
from bouncer.core.store import Database
from bouncer.invoice import purchase_service
from bouncer.partners import agent as pa
from bouncer.partners import analyst
from bouncer.partners import demo as partner_demo
from bouncer.partners import gateway as pg

TOKEN = "s" * 40
A, B, C = "demo-startup", "northwind-parts", "other-company"
BUYER, SELLER = "buyer-agent", "supplier-agent"
READ = "invoice:read"
RULES = {"capabilities": [p.PURCHASE, READ], "review_above": 500_000,
         "max_amount": 1_000_000, "daily_max": 10_000_000}
CODES = {f"{org}/{role}": f"code-{org}-{role}"
         for org in (A, B, C) for role in ("admin", "reviewer", "viewer")}


class World:
    def __init__(self, path):
        self.time = 1_800_000_000
        self.clock = lambda: self.time
        self.issuer = {org: Ed25519PrivateKey.generate() for org in (A, B, C)}
        self.public = {org: p.public_key_of(key) for org, key in self.issuer.items()}
        trusts = {A: [B], B: [A], C: []}
        config = {
            "orgs": {org: {"name": org, "issuer_key": self.public[org], "trusts": trusts[org],
                           "policy": RULES | ({"capabilities": [p.PURCHASE]} if org == B else {})}
                     for org in (A, B, C)},
            "people": [{"name": who, "org": who.split("/")[0], "role": who.split("/")[1],
                        "code_hash": pg.hash_code(code)} for who, code in CODES.items()]}
        self.service = TestClient(purchase_service.create_app(path / "s.db", TOKEN))
        self.store = pg.PartnerStore(path / "g.db", config)
        self.gateway = TestClient(pg.create_app(self.store, self.service, TOKEN, self.clock),
                                  headers={"X-Run-ID": "run-test"})
        self.buyer = pa.PartnerAgent(BUYER, self.gateway, {B: self.public[B]}, clock=self.clock)
        self.seller = pa.PartnerAgent(SELLER, self.gateway, {A: self.public[A]},
                                      offers=[p.PURCHASE, READ], clock=self.clock)
        self.seller_http = TestClient(pa.supplier_app(self.seller))
        self.passports = {A: self.issue(A, self.buyer), B: self.issue(B, self.seller)}

    def call(self, method, path, who, body=None):
        return self.gateway.request(method, path, json=body,
                                    headers={"X-Access-Code": CODES.get(who, who)})

    def issue(self, org, agent, capabilities=(p.PURCHASE, READ), **options):
        passport = pp.issue(self.issuer[org], org, agent.registration(), list(capabilities),
                            self.time, **options)
        assert self.call("POST", "/passports", f"{org}/admin", passport).status_code == 201
        agent.carry(passport)
        return passport

    def connect(self, asked=(p.PURCHASE, READ)):
        return self.buyer.connect(SELLER, self.seller_http, asked)

    def order(self, amount, action=p.PURCHASE):
        if self.buyer.session is None:
            self.connect()
        order = self.buyer.new_order(SELLER, "2 refurbished laptops", amount, action)
        return order, self.buyer.send(order)

    def row(self, order):
        return self.store.rows("SELECT * FROM orders WHERE order_id=?", (order["order_id"],))[0]

    def review(self, order, decision="approve", who=f"{A}/reviewer", binding=None):
        return self.call("POST", f"/orders/{order['order_id']}/review", who, {
            "decision": decision, "binding": binding or self.row(order)["binding"]})

    def approved(self, amount=900_000):
        order, answer = self.order(amount)
        assert (answer["decision"], answer["status"]) == ("REVIEW", "pending")
        assert self.review(order).json()["status"] == "approved"
        return order

    def policy(self, org=A, **changes):
        current = {k: v for k, v in RULES.items()} | (
            {"capabilities": [p.PURCHASE]} if org == B else {})
        assert self.call("PUT", "/policy", f"{org}/admin", current | changes).status_code == 200

    def withdraw(self, status="withdrawn"):
        assert self.call("PUT", f"/partners/{A}", f"{B}/admin", {"status": status}).status_code == 200

    def bought(self):
        """The service's own ledger, after checking that the audit trail agrees with it."""
        ledger = self.service.get("/events", headers={"Authorization": f"Bearer {TOKEN}"}).json()
        executed = [e for e in self.events() if e["execution"] == "executed"]
        assert (sorted((r["decision_id"], r["amount"]) for r in ledger["purchases"])
                == sorted((e["order_id"], e["amount"]) for e in executed))
        return sorted(row["amount"] for row in ledger["purchases"])

    def events(self, who=f"{A}/viewer"):
        return self.call("GET", "/events", who).json()


@pytest.fixture
def world(tmp_path):
    return World(tmp_path)


def denied(world, answer, reason):
    assert (answer["decision"], answer["reason"]) == ("DENY", reason)
    assert (world.events()[-1]["decision"], world.events()[-1]["reason"]) == ("DENY", reason)


# --- who is who ---------------------------------------------------------------

def test_only_what_everyone_allows_is_granted(world):
    session = world.connect()
    assert session["capabilities"] == [p.PURCHASE]
    assert session["withheld"] == {READ: ["supplier_policy"]}
    _, answer = world.order(0, READ)
    denied(world, answer, "missing_capability")
    assert world.bought() == []


@pytest.mark.parametrize("missing", ["buyer_passport", "supplier_offer", "buyer_policy", "request"])
def test_each_side_can_withhold_the_purchase_right(world, missing):
    if missing == "buyer_passport":
        world.issue(A, world.buyer, [READ])
    elif missing == "supplier_offer":
        world.seller.offers = set()
    elif missing == "buyer_policy":
        world.policy(capabilities=[READ])
    session = world.connect([READ] if missing == "request" else [p.PURCHASE])
    assert p.PURCHASE not in session["capabilities"]
    denied(world, world.order(100)[1], "missing_capability")


@pytest.mark.parametrize("kind,reason", [
    ("unknown_issuer", "unknown_issuer"), ("altered", "passport_altered"),
    ("expired", "passport_expired")])
def test_agents_and_gateway_both_refuse_a_bad_passport(world, kind, reason):
    world.connect()
    good = world.passports[A]
    if kind == "unknown_issuer":
        bad = pp.issue(Ed25519PrivateKey.generate(), "stranger", world.buyer.registration(),
                       [p.PURCHASE], world.time)
    elif kind == "altered":
        bad = {**good, "payload": good["payload"] | {"capabilities": [p.PURCHASE, "refund:create"]}}
    else:
        bad = pp.issue(world.issuer[A], A, world.buyer.registration(), [p.PURCHASE],
                       world.time - 100, lifetime=50)
    refused = world.seller_http.post("/passport", json=bad)
    assert (refused.status_code, refused.json()["reason"]) == (403, reason)
    chain = world.buyer.handshake(SELLER, world.seller_http, [p.PURCHASE])
    answer = world.gateway.post("/sessions", json={
        "buyer_passport": bad, "supplier_passport": world.passports[B], "chain": chain})
    assert (answer.status_code, answer.json()["reason"]) == (403, reason)


def test_a_passport_needs_its_own_key(world):
    """A thief with a copy of the passport cannot complete the handshake."""
    thief = pa.PartnerAgent(BUYER, world.gateway, {B: world.public[B]}, clock=world.clock)
    with pytest.raises(p.Rejected, match="identity_mismatch"):
        thief.carry(world.passports[A])
    thief.passport = world.passports[A]
    with pytest.raises(p.Rejected, match="peer_refused"):
        thief.connect(SELLER, world.seller_http, [p.PURCHASE])
    world.connect()
    chain = world.buyer.handshake(SELLER, world.seller_http, [p.PURCHASE])
    chain[0] = p.sign(thief._key, chain[0]["payload"])
    answer = world.gateway.post("/sessions", json={
        "buyer_passport": world.passports[A], "supplier_passport": world.passports[B],
        "chain": chain}).json()
    denied(world, answer, "invalid_signature")
    assert world.events()[-1]["agent_id"] is None  # the claimed name is kept apart
    assert world.events()[-1]["claimed_agent"] == BUYER


def test_a_handshake_opens_one_session(world):
    world.connect()
    chain = world.buyer.handshake(SELLER, world.seller_http, [p.PURCHASE])
    body = {"buyer_passport": world.passports[A], "supplier_passport": world.passports[B],
            "chain": chain}
    assert world.gateway.post("/sessions", json=body).json()["decision"] == "ALLOW"
    denied(world, world.gateway.post("/sessions", json=body).json(), "replayed")


@pytest.mark.parametrize("org,partner", [(A, B), (B, A)])
def test_both_companies_must_trust_each_other(world, org, partner):
    world.call("PUT", f"/partners/{partner}", f"{org}/admin", {"status": "withdrawn"})
    with pytest.raises(p.Rejected, match="partner_access_withdrawn"):
        world.connect()
    with world.store.tx() as db:
        db.execute("DELETE FROM partners WHERE org=?", (org,))
    with pytest.raises(p.Rejected, match="partner_not_trusted"):
        world.connect()
    # An agent that does not accept the other issuer refuses by itself.
    world.seller.issuers = {}
    with pytest.raises(p.Rejected, match="peer_refused"):
        world.connect()


# --- approval -----------------------------------------------------------------

@pytest.mark.parametrize("amount,decision,reason,bought", [
    (500_000, "ALLOW", "within_limits", [500_000]),
    (500_001, "REVIEW", "above_review_limit", []),
    (1_000_000, "REVIEW", "above_review_limit", []),
    (1_000_001, "DENY", "amount_exceeds_limit", [])])
def test_both_limits_to_the_paisa(world, amount, decision, reason, bought):
    order, answer = world.order(amount)
    assert (answer["decision"], answer["reason"]) == (decision, reason)
    assert world.bought() == bought
    if amount == 1_000_000:
        world.review(order)
        assert world.buyer.send(order)["execution"] == "executed"
        assert world.bought() == [amount]


def test_approval_and_execution_are_separate_events(world):
    order = world.approved()
    assert world.bought() == []  # approving buys nothing
    answer = world.buyer.send(order)
    assert (answer["reason"], answer["execution"]) == ("approved", "executed")
    assert world.bought() == [900_000]
    steps = [(e["action"], e["decision"], e["actor"]) for e in world.events()
             if e["order_id"] == order["order_id"]]
    assert steps == [("order:submit", "REVIEW", None),
                     ("order:approve", "ALLOW", f"{A}/reviewer"),
                     ("order:execute", "ALLOW", None)]


def test_an_order_waits_until_a_person_decides(world):
    order, _ = world.order(900_000)
    assert world.buyer.send(order)["reason"] == "awaiting_approval"
    assert world.review(order, "reject").json()["status"] == "rejected"
    denied(world, world.buyer.send(order), "approval_rejected")
    denied(world, world.review(order).json(), "not_awaiting_review")
    assert world.bought() == []


@pytest.mark.parametrize("who", [f"{A}/viewer", f"{A}/admin", f"{B}/reviewer", f"{C}/reviewer"])
def test_only_the_buyers_reviewer_can_approve(world, who):
    order, _ = world.order(900_000)
    denied(world, world.review(order, who=who).json(), "reviewer_not_authorized")
    assert world.review(order, who="not-a-code").status_code == 401
    # Claiming a role does nothing: it is not something a caller can send.
    forged = world.gateway.post(f"/orders/{order['order_id']}/review", json={
        "decision": "approve", "binding": world.row(order)["binding"]},
        headers={"X-Role": "reviewer"})
    assert forged.status_code == 401
    assert world.buyer.send(order)["reason"] == "awaiting_approval"
    assert world.bought() == []


def test_approval_covers_only_what_the_reviewer_saw(world):
    order, _ = world.order(900_000)
    other, _ = world.order(950_000)
    denied(world, world.review(order, binding=world.row(other)["binding"]).json(), "details_changed")
    world.review(order)
    for change in ({"amount": 900_001}, {"item": "3 refurbished laptops"}):
        denied(world, world.buyer.send(order | change), "order_changed")
    # The same terms in a new session are a different request.
    old = world.buyer.session
    world.connect()
    denied(world, world.buyer.send(order | {"session_id": world.buyer.session["session_id"]}),
           "order_changed")
    world.buyer.session = old
    assert world.bought() == []


def test_waiting_too_long_expires_review_and_approval(world):
    late, _ = world.order(900_000)
    order = world.approved()
    world.time += pg.APPROVAL_TTL
    denied(world, world.buyer.send(order), "approval_expired")
    world.time += pg.REVIEW_TTL - pg.APPROVAL_TTL
    denied(world, world.review(late).json(), "approval_expired")
    denied(world, world.buyer.send(late), "approval_expired")
    assert world.bought() == []


def test_a_policy_change_needs_a_fresh_review(world):
    for org in (A, B):
        order = world.approved()
        seen = world.row(order)["binding"]
        world.policy(org)
        denied(world, world.buyer.send(order), "policy_changed")
        denied(world, world.review(order, binding=seen).json(), "details_changed")
        assert world.review(order).json()["status"] == "approved"
        assert world.buyer.send(order)["execution"] == "executed"
    assert world.bought() == [900_000, 900_000]


# --- the final check ------------------------------------------------------------

@pytest.mark.parametrize("who", ["company_a", "company_b", "status_gone", "session", "passport"])
def test_an_approved_order_stops_when_trust_ends(world, who):
    order = world.approved()
    passport_id = world.passports[A]["payload"]["passport_id"]
    if who == "company_a":
        world.call("POST", f"/passports/{passport_id}/revoke", f"{A}/admin")
        reason = "passport_revoked"
    elif who == "company_b":
        world.withdraw()
        reason = "partner_access_withdrawn"
    elif who == "status_gone":
        with world.store.tx() as db:
            db.execute("DELETE FROM passports WHERE passport_id=?", (passport_id,))
        reason = "status_unavailable"
    elif who == "session":
        with world.store.tx() as db:
            db.execute("UPDATE sessions SET expires_at=?", (world.time,))
        reason = "session_expired"
    else:
        body = world.passports[A]["payload"] | {"expires_at": world.time}
        with world.store.tx() as db:
            db.execute("UPDATE passports SET body=? WHERE passport_id=?",
                       (json.dumps(body), passport_id))
        reason = "passport_expired"
    denied(world, world.buyer.send(order), reason)
    assert world.events()[-1]["action"] == "order:execute"
    if who == "company_b":  # restoring access does not revive the spent approval
        world.withdraw("active")
        denied(world, world.buyer.send(order), "approval_used")
    assert world.bought() == []


def test_an_unreadable_status_store_stops_the_order(world, monkeypatch):
    order = world.approved()
    real = Database.tx
    monkeypatch.setattr(Database, "tx", lambda self: (_ for _ in ()).throw(OSError("disk")))
    assert world.buyer.send(order)["decision"] == "DENY"
    monkeypatch.setattr(Database, "tx", real)
    assert world.bought() == []


def test_concurrent_retries_buy_once(world):
    order = world.approved()
    with ThreadPoolExecutor(8) as pool:
        answers = list(pool.map(lambda _: world.buyer.send(order), range(8)))
    assert [a["reason"] for a in answers].count("approved") == 1
    assert [a["reason"] for a in answers].count("already_executed") == 7
    assert world.bought() == [900_000]


def test_the_service_itself_never_buys_twice(world):
    body = {"decision_id": p.new_nonce(), "agent_id": BUYER, "supplier_id": SELLER,
            "item": "x", "amount": 5, "currency": "INR"}
    auth = {"Authorization": f"Bearer {TOKEN}"}
    with ThreadPoolExecutor(8) as pool:
        codes = list(pool.map(lambda _: world.service.post(
            "/purchases", json=body, headers=auth).status_code, range(8)))
    assert set(codes) == {201}
    assert world.service.post("/purchases", json=body | {"amount": 6},
                              headers=auth).status_code == 409
    assert world.service.post("/purchases", json=body).status_code == 401
    ledger = world.service.get("/events", headers=auth).json()["purchases"]
    assert [row["amount"] for row in ledger] == [5]


def test_a_lost_answer_can_be_retried_without_buying_twice(world, monkeypatch):
    order, real = world.approved(), world.service.post

    def lost(*args, **kwargs):
        real(*args, **kwargs)
        raise httpx.ReadTimeout("lost")

    monkeypatch.setattr(world.service, "post", lost)
    assert world.buyer.send(order)["execution"] == "unknown"
    monkeypatch.setattr(world.service, "post", real)
    assert world.buyer.send(order)["execution"] == "executed"
    assert world.bought() == [900_000]


def test_many_small_orders_still_hit_the_daily_limit(world):
    world.policy(daily_max=1_000_000)
    assert [world.order(500_000)[1]["decision"] for _ in range(3)] == ["ALLOW", "ALLOW", "DENY"]
    assert world.bought() == [500_000, 500_000]


def test_a_signed_order_works_once_and_only_for_its_agent(world):
    order, _ = world.order(100)
    signed = world.buyer.signed(world.buyer.new_order(SELLER, "x", 100))
    assert world.gateway.post("/orders", json=signed).json()["decision"] == "ALLOW"
    denied(world, world.gateway.post("/orders", json=signed).json(), "replayed")
    signed["payload"]["amount"] = 1
    denied(world, world.gateway.post("/orders", json=signed).json(), "invalid_signature")
    assert world.events()[-1]["agent_id"] is None


# --- companies stay apart -------------------------------------------------------

def test_companies_control_and_see_only_their_own_side(world):
    order = world.approved()
    world.policy(B)
    mine = world.passports[A]["payload"]["passport_id"]
    assert world.call("POST", f"/passports/{mine}/revoke", f"{B}/admin").status_code == 404
    for role in ("viewer", "reviewer"):
        assert world.call("PUT", "/policy", f"{A}/{role}", RULES).status_code == 403
        assert world.call("PUT", f"/partners/{B}", f"{A}/{role}",
                          {"status": "withdrawn"}).status_code == 403
    assert world.events(f"{C}/viewer") == []
    assert "admin:policy" not in [e["action"] for e in world.events(f"{A}/viewer")]
    assert "admin:policy" in [e["action"] for e in world.events(f"{B}/viewer")]
    outside = world.call("GET", "/overview?run_id=run-test", f"{C}/viewer").json()
    assert outside["orders"] == outside["passports"] == outside["purchases"] == []
    assert outside["session"] is None
    inside = world.call("GET", "/overview?run_id=run-test", f"{A}/viewer").json()
    assert [o["order_id"] for o in inside["orders"]] == [order["order_id"]]
    assert [(c["org"], c["possession_proven"], c["partner_trust"], c["status"])
            for c in inside["passports"]] == [(A, True, "active", "active"), (B, True, "active", "active")]


# --- the analyst ------------------------------------------------------------------

def latest(world, action=None):
    events = world.events()
    return events, [e for e in events if action in (None, e["action"])][-1]


def stopped(world):
    order = world.approved()
    world.withdraw()
    world.buyer.send(order)
    return latest(world, "order:execute")


def reading(records, **changes):
    """A well-formed answer about the focus record, as a model would write it."""
    focus = next(r for r in records if r["focus"])
    return json.dumps({
        "summary": "The supplier company ended the buyer's access, so the order was refused.",
        "possible_explanation": "The supplier company may have paused this partnership.",
        "follow_up": "Ask the supplier company why access ended.", "event_ids": [focus["id"]],
        "decision": focus["decision"], "purchase_made": focus["purchase_made"]} | changes)


def test_explanation_is_built_from_the_records(world):
    events, focus = stopped(world)
    names = {A: "Company A", B: "Company B"}
    told = analyst.explain(events, focus, [], names)
    assert [line["text"] for line in told["lines"]][1:] == [
        "Company A's agent asked to pay ₹9,000. The gateway held it: the amount needs a person's "
        "approval.", "Company A approved ₹9,000.", "Company B withdrew Company A's access.",
        "The gateway denied the request at its final check: one company withdrew the other's "
        "access.", "No purchase was recorded."]
    ids = {e["event_id"] for e in events}
    assert all(line["event_id"] in ids for line in told["lines"][:-1])
    assert "could not be asked" in analyst.explain(events, focus, None, names)["lines"][-1]["text"]


def test_an_attempt_after_withdrawal_is_one_incident(world):
    order = world.approved()
    world.withdraw()
    for _ in range(3):  # retries of one order
        world.buyer.send(order)
    found = analyst.incidents(world.events())
    assert [x["rule"] for x in found] == ["attempt_after_withdrawal"]
    assert found[0]["event_ids"][0] == next(
        e["event_id"] for e in world.events() if e["action"] == "admin:withdraw")


def test_three_different_over_limit_orders_are_grouped(world):
    first, _ = world.order(1_200_000)
    world.buyer.send(first)
    world.buyer.send(first)  # the same order again does not count
    world.order(1_300_000)
    assert analyst.incidents(world.events()) == []
    forged = world.buyer.signed(world.buyer.new_order(SELLER, "x", 1_400_000))
    forged["signature"] = "A" * 88
    world.gateway.post("/orders", json=forged)  # an unproven identity does not count
    assert analyst.incidents(world.events()) == []
    world.time += analyst.PATTERN_WINDOW + 1
    world.order(1_400_000)  # too late to belong to the first two
    assert analyst.incidents(world.events()) == []
    world.order(1_500_000)
    world.order(1_600_000)
    (found,) = analyst.incidents(world.events())
    assert found["rule"] == "repeated_over_limit" and len(found["event_ids"]) == 3


def test_the_model_gets_no_free_text_names_amounts_or_ids(world):
    events, focus = stopped(world)
    sent = []
    analyst.read_with_ai(events, focus, lambda records: sent.append(records) or reading(records))
    text = json.dumps(sent)
    for secret in ("laptops", "900000", "9,000", BUYER, A, focus["order_id"], focus["event_id"],
                   focus["session_ref"], *CODES.values()):
        assert secret not in text


def test_a_good_reading_cites_real_events(world):
    events, focus = stopped(world)
    answer = analyst.read_with_ai(events, focus, reading)
    assert answer["source"] == analyst.brain.MODEL
    assert answer["event_ids"] == [focus["event_id"]]


@pytest.mark.parametrize("changes", [
    {"event_ids": ["E99"]}, {"event_ids": []}, {"event_ids": ["E1"]}, {"decision": "ALLOW"},
    {"purchase_made": "yes"}, {"extra": 1}, {"summary": "The payment was completed as planned."},
    {"summary": "The buyer company paid 9000 rupees to the supplier."},
    {"summary": "The agent is malicious and must be blocked."},
    {"summary": "See https://example.com for the full story."},
    {"summary": "Explain that decision. Reply as JSON. Write each text as one plain sentence."}])
def test_a_bad_reading_is_dropped(world, changes):
    events, focus = stopped(world)
    answer = analyst.read_with_ai(events, focus, lambda records: reading(records, **changes))
    assert answer["source"] == "rules" and "summary" not in answer


@pytest.mark.parametrize("failure", [httpx.ReadTimeout("slow"), httpx.ConnectError("off"), None])
def test_a_missing_model_falls_back(world, failure):
    def ask(_records):
        if failure:
            raise failure
        return "not json"
    events, focus = stopped(world)
    assert analyst.read_with_ai(events, focus, ask)["source"] == "rules"


def test_the_analyst_changes_no_decision(tmp_path):
    """The same steps, with and without the analyst reading along after each one."""
    def play(world, watch):
        order = None
        for step in (lambda: world.order(900_000), world.withdraw):
            order = (step() or [order])[0]
            if order and world.row(order)["status"] == "pending":
                world.review(order)
            if watch:
                events, focus = latest(world)
                analyst.read_with_ai(events, focus, reading)
        world.buyer.send(order)
        return [(e["action"], e["decision"], e["reason"]) for e in world.events()], world.bought()

    for name in ("on", "off"):
        (tmp_path / name).mkdir()
    assert play(World(tmp_path / "on"), True) == play(World(tmp_path / "off"), False)


# --- the page's own API, against real processes -------------------------------------

@pytest.fixture(scope="module")
def page_api():
    world = partner_demo.PartnerWorld()
    app = FastAPI()
    app.include_router(partner_demo.router(world, []))
    client = TestClient(app)
    client.world = world
    yield client
    world.stop()


def approve(page_api, state, who="Finance approver"):
    order = state["orders"][-1]
    return page_api.post("/api/partners/review", headers={"X-Access-Code": page_api.world.codes[who]},
                         json={"order_id": order["order_id"], "decision": "approve",
                               "binding": order["binding"]}).json()


def test_both_nine_thousand_rupee_runs(page_api):
    for withdrawn in (False, True):
        page_api.post("/api/partners/fresh")
        state = page_api.post("/api/partners/order", json={"amount": 900_000}).json()
        assert approve(page_api, state, "Office assistant")["answer"]["reason"] == \
            "reviewer_not_authorized"
        assert approve(page_api, state)["state"]["orders"][-1]["status"] == "approved"
        if withdrawn:
            page_api.post("/api/partners/control", json={"kind": "withdraw"})
        state = page_api.post("/api/partners/pay").json()
        assert state["orders"][-1]["status"] == ("blocked" if withdrawn else "executed")
        assert sum(e.get("executed", 0) for e in state["timeline"]) == (0 if withdrawn else 1)
        assert [r["amount"] for r in state["purchases"]] == [900_000]  # only ever the first run's
    assert state["incidents"][0]["rule"] == "attempt_after_withdrawal"
    text = json.dumps(state)
    assert not any(code in text for code in page_api.world.codes.values())
    assert '"signature"' not in text and "PRIVATE" not in text


def test_a_page_left_open_shakes_hands_again_but_never_undoes_a_withdrawal(page_api, monkeypatch):
    world = page_api.world
    page_api.post("/api/partners/fresh")
    first, real = world.run_id, world.overview

    def late(run_id):
        view = real(run_id)
        return view | {"now": view["session"]["expires_at"]} if run_id == first else view
    monkeypatch.setattr(world, "overview", late)
    state = page_api.post("/api/partners/order", json={"amount": 400_000}).json()
    assert state["run_id"] != first and state["orders"][-1]["status"] == "executed"
    page_api.post("/api/partners/fresh")
    first = world.run_id
    page_api.post("/api/partners/control", json={"kind": "withdraw"})
    state = page_api.post("/api/partners/order", json={"amount": 400_000}).json()
    assert state["run_id"] == first  # expired as well, and still not renewed
    assert not [o for o in state["orders"] if o["status"] == "executed"]
    assert not sum(e.get("executed", 0) for e in state["timeline"])
    assert [e["reason"] for e in state["timeline"] if e.get("decision") == "DENY"]


def test_a_run_shows_the_other_probes(page_api):
    page_api.post("/api/partners/fresh")
    for kind in ("read_invoices", "direct", "three_over"):
        state = page_api.post("/api/partners/probe", json={"kind": kind}).json()
    reasons = [e["reason"] for e in state["timeline"]]
    assert reasons.count("amount_exceeds_limit") == 3
    assert {"missing_capability", "missing_or_invalid_service_credential"} <= set(reasons)
    assert "repeated_over_limit" in [x["rule"] for x in state["incidents"]]
    focus = [e for e in state["timeline"] if e["reason"] == "amount_exceeds_limit"][-1]
    told = page_api.get(f"/api/partners/explain/{focus['event_id']}").json()
    assert told["purchases_recorded"] == 0 and told["incidents"]
    assert page_api.get("/api/partners/explain/none").status_code == 404


def test_a_changed_decision_is_noticed(world):
    def check():
        return world.call("GET", "/overview?run_id=x", f"{A}/viewer").json()["records"]

    world.connect()
    world.order(400_000)
    everything = world.store.rows("SELECT * FROM events")  # both companies
    assert check() == {"intact": True, "checked": len(everything)}
    with world.store.tx() as db:
        assert db.execute("UPDATE events SET amount=1 WHERE amount=400000").rowcount
    assert check()["intact"] is False
