"""Real signatures, real SQLite, real HTTP handlers. Only the clock is simulated."""
import base64
import logging
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from bouncer.core import protocol as p
from bouncer.core.store import Store
from bouncer.invoice import agent as agents
from bouncer.invoice import gateway, purchase_service

SERVICE_TOKEN, ADMIN_TOKEN = "s" * 40, "a" * 40
BUYER, SELLER = "procurement-agent", "supplier-agent"


class World:
    def __init__(self, path):
        self.time = 1_800_000_000
        clock = lambda: self.time
        self.path = path
        self.service = TestClient(purchase_service.create_app(path / "s.db", SERVICE_TOKEN))
        self.store = Store(path / "g.db")
        self.gateway = TestClient(gateway.create_app(
            self.store, self.service, SERVICE_TOKEN, ADMIN_TOKEN, clock))
        self.admin = {"X-Admin-Token": ADMIN_TOKEN}
        self.buyer = agents.Agent(BUYER, self.gateway, clock=clock)
        self.seller = agents.Agent(SELLER, self.gateway, [p.PURCHASE], clock=clock)
        self.seller_http = TestClient(agents.responder_app(self.seller))
        self.register(self.buyer)
        self.register(self.seller)

    def register(self, agent, capabilities=(p.PURCHASE,)):
        response = self.gateway.post("/admin/agents", headers=self.admin, json={
            "owner": "test", "capabilities": list(capabilities),
            "registration": agent.registration()})
        assert response.status_code == 201, response.text

    def connect(self, capabilities=(p.PURCHASE,)):
        return self.buyer.connect(SELLER, self.seller_http, capabilities)

    def chain(self):
        return self.buyer.handshake(SELLER, self.seller_http, [p.PURCHASE])

    def open(self, chain):
        return self.gateway.post("/sessions", json=chain)

    def revoke(self, agent_id):
        assert self.gateway.post(
            f"/admin/agents/{agent_id}/revoke", headers=self.admin).status_code == 200

    def audit(self):
        return self.gateway.get("/admin/audit", headers=self.admin).json()

    def executed(self):
        events = self.service.get(
            "/events", headers={"Authorization": f"Bearer {SERVICE_TOKEN}"}).json()
        return [row["amount"] for row in events["purchases"]]


@pytest.fixture
def world(tmp_path):
    return World(tmp_path)


def assert_denied(world, result, reason):
    assert (result["decision"], result["reason"]) == ("DENY", reason)
    assert (world.audit()[0]["decision"], world.audit()[0]["reason"]) == ("DENY", reason)


# --- authentication -------------------------------------------------------

def test_mutual_authentication_opens_a_scoped_session(world):
    session = world.connect([p.PURCHASE, "invoice:read"])
    assert session["capabilities"] == [p.PURCHASE]
    assert session["expires_at"] == world.time + gateway.SESSION_TTL


@pytest.mark.parametrize("index", range(4))
def test_gateway_rejects_a_bad_signature_on_any_message(world, index):
    chain = world.chain()
    chain[index] = p.sign(Ed25519PrivateKey.generate(), chain[index]["payload"])
    assert_denied(world, world.open(chain).json(), "invalid_signature")


def test_supplier_rejects_an_impostor(world):
    impostor = agents.Agent(BUYER, world.gateway, clock=world.buyer.clock)
    hello = p.handshake_message(impostor._key, [], BUYER, SELLER, world.time)
    response = world.seller_http.post("/handshake/hello", json=hello)
    assert (response.status_code, response.json()["reason"]) == (403, "invalid_signature")


def test_procurement_rejects_a_fake_supplier(world):
    fake = agents.Agent(SELLER, world.gateway, [p.PURCHASE], clock=world.buyer.clock)
    with pytest.raises(p.Rejected, match="invalid_signature"):
        world.buyer.handshake(SELLER, TestClient(agents.responder_app(fake)), [p.PURCHASE])


@pytest.mark.parametrize("field,value,reason", [
    ("purpose", "something-else", "wrong_purpose"),
    ("recipient", "other-agent", "identity_mismatch"),
    ("prev", "0" * 64, "challenge_mismatch"),
    ("handshake_id", "x" * 43, "challenge_mismatch"),
])
def test_correctly_signed_message_with_wrong_binding_is_rejected(world, field, value, reason):
    chain = world.chain()
    chain[2] = p.sign(world.buyer._key, chain[2]["payload"] | {field: value})
    assert_denied(world, world.open(chain).json(), reason)


def test_used_handshake_cannot_open_a_second_session(world):
    chain = world.chain()
    assert world.open(chain).status_code == 200
    assert_denied(world, world.open(chain).json(), "replayed")


def test_supplier_challenge_accepts_one_answer_only(world):
    chain = world.chain()
    response = world.seller_http.post("/handshake/proof", json=chain[2])
    assert response.json()["reason"] == "unknown_or_used_challenge"


def test_expired_handshake_is_rejected_by_gateway(world):
    chain = world.chain()
    world.time += p.MAX_LIFETIME
    assert_denied(world, world.open(chain).json(), "expired")


def test_expired_challenge_is_rejected_by_supplier(world):
    hello = p.handshake_message(world.buyer._key, [], BUYER, SELLER, world.time)
    challenge = world.seller_http.post("/handshake/hello", json=hello).json()
    world.time += p.MAX_LIFETIME
    proof = p.handshake_message(
        world.buyer._key, [hello, challenge], BUYER, SELLER, world.time)
    response = world.seller_http.post("/handshake/proof", json=proof)
    assert (response.status_code, response.json()["reason"]) == (403, "expired")


def test_agent_cannot_extend_its_own_message_lifetime(world):
    chain = world.chain()
    chain[2] = p.sign(world.buyer._key, chain[2]["payload"] | {
        "expires_at": world.time + 10 * p.MAX_LIFETIME})
    assert_denied(world, world.open(chain).json(), "invalid_lifetime")


def test_registration_requires_admin_and_proof_of_key(world):
    stranger = agents.Agent("stranger", world.gateway)
    body = {"owner": "x", "capabilities": [], "registration": stranger.registration()}
    assert world.gateway.post("/admin/agents", json=body).status_code == 401
    body["registration"]["payload"]["public_key"] = p.public_key_of(Ed25519PrivateKey.generate())
    assert world.gateway.post("/admin/agents", json=body, headers=world.admin).status_code == 400


# --- authorization --------------------------------------------------------

@pytest.mark.parametrize("amount", [1, 10_000])
def test_purchase_within_limit_is_executed(world, amount):
    world.connect()
    result = world.buyer.purchase("Laptops", amount)
    assert (result["decision"], result["execution"]) == ("ALLOW", "executed")
    assert world.executed() == [amount]


@pytest.mark.parametrize("amount", [10_001, 70_000])
def test_excessive_purchase_is_denied(world, amount):
    world.connect()
    assert_denied(world, world.buyer.purchase("Laptops", amount), "amount_exceeds_limit")
    assert world.executed() == []


@pytest.mark.parametrize("amount", [0, -5, 9999.5, "5", True, None])
def test_malformed_amount_is_denied(world, amount):
    world.connect()
    assert_denied(world, world.buyer.purchase("Laptops", amount), "malformed_request")
    assert world.executed() == []


def test_authentication_alone_grants_nothing(world):
    assert world.connect([])["capabilities"] == []
    assert_denied(world, world.buyer.purchase("Laptops", 1), "missing_capability")


def test_supplier_must_agree_to_the_capability(world):
    world.seller.offers = set()
    assert world.connect()["capabilities"] == []
    assert_denied(world, world.buyer.purchase("Laptops", 1), "missing_capability")


def test_administrator_must_permit_the_capability(world):
    world.buyer = agents.Agent("limited-agent", world.gateway, clock=world.buyer.clock)
    world.register(world.buyer, capabilities=["invoice:read"])
    assert world.connect()["capabilities"] == []
    assert_denied(world, world.buyer.purchase("Laptops", 1), "missing_capability")


@pytest.mark.parametrize("revoked", [BUYER, SELLER])
def test_revocation_blocks_the_next_purchase(world, revoked):
    world.connect()
    assert world.buyer.purchase("Laptops", 7000)["decision"] == "ALLOW"
    world.revoke(revoked)
    assert_denied(world, world.buyer.purchase("Laptops", 7000), "agent_revoked")
    assert world.executed() == [7000]


def test_revoked_agent_cannot_finish_a_handshake(world):
    chain = world.chain()
    world.revoke(BUYER)
    assert_denied(world, world.open(chain).json(), "agent_revoked")


def test_expired_session_is_denied(world):
    world.connect()
    world.time += gateway.SESSION_TTL
    assert_denied(world, world.buyer.purchase("Laptops", 1), "session_expired")


def test_purchase_request_cannot_be_replayed(world):
    world.connect()
    request = world.buyer.purchase_request("Laptops", 7000)
    assert world.gateway.post("/purchases", json=request).status_code == 201
    assert_denied(world, world.gateway.post("/purchases", json=request).json(), "replayed")
    world.time += p.MAX_LIFETIME
    assert_denied(world, world.gateway.post("/purchases", json=request).json(), "expired")
    assert world.executed() == [7000]


def test_tampered_purchase_is_denied(world):
    world.connect()
    request = world.buyer.purchase_request("Laptops", 9000)
    request["payload"]["amount"] = 1
    assert_denied(world, world.gateway.post("/purchases", json=request).json(),
                  "invalid_signature")


def test_another_agent_cannot_use_a_stolen_session_id(world):
    world.connect()
    world.seller.session = world.buyer.session
    assert_denied(world, world.seller.purchase("Laptops", 1), "invalid_session")


def test_unknown_agent_is_denied(world):
    world.connect()
    stranger = agents.Agent("stranger", world.gateway, clock=world.buyer.clock)
    stranger.session = world.buyer.session
    assert_denied(world, stranger.purchase("Laptops", 1), "unknown_agent")


def test_policy_change_applies_to_the_next_purchase(world):
    world.connect()
    response = world.gateway.put("/admin/policy", headers=world.admin, json={
        "max_amount": 500, "daily_max": 20_000})
    assert response.json()["version"] == 2
    assert_denied(world, world.buyer.purchase("Laptops", 501), "amount_exceeds_limit")
    assert world.audit()[0]["policy_version"] == 2


def test_daily_limit_stops_repeated_purchases(world):
    world.connect()
    assert world.buyer.purchase("Laptops", 10_000)["decision"] == "ALLOW"
    assert world.buyer.purchase("Laptops", 9_999)["decision"] == "ALLOW"
    assert_denied(world, world.buyer.purchase("Laptops", 2), "daily_limit_exceeded")
    assert world.buyer.purchase("Laptops", 1)["decision"] == "ALLOW"  # exactly 20,000
    assert sum(world.executed()) == 20_000


def test_new_session_does_not_reset_the_daily_limit(world):
    for _ in range(2):
        world.connect()
        assert world.buyer.purchase("Laptops", 10_000)["decision"] == "ALLOW"
    world.connect()
    assert_denied(world, world.buyer.purchase("Laptops", 1), "daily_limit_exceeded")


def test_daily_limit_is_a_rolling_24_hours(world):
    for _ in range(2):
        world.connect()
        world.buyer.purchase("Laptops", 10_000)
    world.time += gateway.SPEND_WINDOW - 1
    world.connect()
    assert_denied(world, world.buyer.purchase("Laptops", 1), "daily_limit_exceeded")
    world.time += 1
    assert world.buyer.purchase("Laptops", 1)["decision"] == "ALLOW"


def test_daily_limit_is_separate_for_each_agent(world):
    world.connect()
    for _ in range(2):
        world.buyer.purchase("Laptops", 10_000)
    world.buyer = agents.Agent("second-agent", world.gateway, clock=world.buyer.clock)
    world.register(world.buyer)
    world.connect()
    assert world.buyer.purchase("Laptops", 10_000)["decision"] == "ALLOW"


def test_simultaneous_purchases_cannot_beat_the_daily_limit(world):
    world.connect()
    requests = [world.buyer.purchase_request("Laptops", 7000) for _ in range(6)]
    with ThreadPoolExecutor(6) as pool:
        results = list(pool.map(
            lambda r: world.gateway.post("/purchases", json=r).json()["reason"], requests))
    assert sorted(results) == ["allowed"] * 2 + ["daily_limit_exceeded"] * 4
    assert world.executed() == [7000, 7000]


@pytest.mark.parametrize("status,execution,next_decision", [
    (400, "failed", "ALLOW"), (500, "unknown", "DENY")])
def test_only_a_definite_refusal_frees_the_daily_limit(
        world, monkeypatch, status, execution, next_decision):
    world.connect()
    with monkeypatch.context() as patch:
        patch.setattr(world.service, "post", lambda *a, **k: httpx.Response(status))
        for _ in range(2):
            assert world.buyer.purchase("Laptops", 10_000)["execution"] == execution
    assert world.buyer.purchase("Laptops", 10_000)["decision"] == next_decision


# --- failing closed and bypass --------------------------------------------

def test_missing_policy_denies(world):
    world.connect()
    with world.store.tx() as db:
        db.execute("DELETE FROM policies")
    assert_denied(world, world.buyer.purchase("Laptops", 1), "no_policy")


@pytest.mark.parametrize("table", ["policies", "audit"])
def test_storage_failure_denies(world, table):
    world.connect()
    with world.store.tx() as db:
        db.execute(f"DROP TABLE {table}")
    response = world.gateway.post("/purchases", json=world.buyer.purchase_request("Laptops", 1))
    assert (response.status_code, response.json()["decision"]) == (503, "DENY")
    assert world.executed() == []


def test_unreachable_service_is_not_reported_as_success(world, monkeypatch):
    world.connect()

    def down(*_args, **_kwargs):
        raise httpx.ConnectError("down")

    monkeypatch.setattr(world.service, "post", down)
    response = world.gateway.post("/purchases", json=world.buyer.purchase_request("Laptops", 1))
    assert (response.status_code, response.json()["execution"]) == (502, "unknown")
    assert world.audit()[0]["execution"] == "unknown"


@pytest.mark.parametrize("headers", [
    {}, {"Authorization": "Bearer wrong"}, {"Authorization": f"Bearer {ADMIN_TOKEN}"}])
def test_direct_request_to_the_service_is_rejected(world, headers):
    order = {"decision_id": p.new_nonce(), "agent_id": BUYER, "supplier_id": SELLER,
             "item": "Laptops", "amount": 1}
    assert world.service.post("/purchases", json=order, headers=headers).status_code == 401
    assert world.executed() == []


def test_admin_endpoints_need_the_token(world):
    for method, path in [("GET", "/admin/audit"), ("GET", "/admin/overview"),
                         ("PUT", "/admin/policy"), ("POST", f"/admin/agents/{BUYER}/revoke")]:
        assert world.gateway.request(method, path, json={}).status_code == 401


# --- audit and secrets ----------------------------------------------------

def test_audit_records_the_facts_of_a_decision(world):
    session = world.connect()
    world.buyer.purchase("Laptops", 7000)
    row = world.audit()[0]
    assert row["agent_id"] == BUYER and row["identity_verified"] == 1
    assert row["action"] == p.PURCHASE and row["amount"] == 7000
    assert row["session_id"] == session["session_id"] and row["policy_version"] == 1
    assert (row["decision"], row["reason"], row["execution"]) == ("ALLOW", "allowed", "executed")


def test_no_private_key_or_credential_is_stored_or_logged(world, caplog):
    caplog.set_level(logging.DEBUG)
    world.connect()
    world.buyer.purchase("Laptops", 7000)
    world.buyer.purchase("Laptops", 70000)
    secrets = [SERVICE_TOKEN.encode(), ADMIN_TOKEN.encode()]
    for agent in (world.buyer, world.seller):
        raw = agent._key.private_bytes_raw()
        secrets += [raw, raw.hex().encode(), base64.b64encode(raw)]
    stored = b"".join(f.read_bytes() for f in Path(world.path).iterdir())
    assert p.public_key_of(world.buyer._key).encode() in stored
    for secret in secrets:
        assert secret not in stored and secret not in caplog.text.encode()


def test_demo_runs_across_separate_processes():
    result = subprocess.run([sys.executable, "-m", "bouncer.invoice.demo", "--port", "0"],
                            cwd=Path(__file__).parent.parent, capture_output=True,
                            text=True, timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Demo passed." in result.stdout


def test_an_agreed_order_is_paid_once_and_never_for_more(world):
    world.connect()

    def agree(amount):
        answer = world.gateway.post("/admin/orders", headers=world.admin, json={"amount": amount})
        assert answer.status_code == 201
        return answer.json()["order_ref"]

    assert world.gateway.post("/admin/orders", json={"amount": 5}).status_code == 401
    ref = agree(7000)
    assert_denied(world, world.buyer.purchase("Laptops", 7000), "no_matching_order")
    assert_denied(world, world.buyer.purchase("Laptops", 7000, p.new_nonce()), "no_matching_order")
    assert_denied(world, world.buyer.purchase("Laptops", 7001, ref), "more_than_agreed")
    assert world.buyer.purchase("Laptops", 4000, ref)["decision"] == "ALLOW"
    assert_denied(world, world.buyer.purchase("Laptops", 3001, ref), "more_than_agreed")
    assert world.buyer.purchase("Laptops", 3000, ref)["decision"] == "ALLOW"
    assert_denied(world, world.buyer.purchase("Laptops", 1, ref), "order_already_paid")
    assert sorted(world.executed()) == [3000, 4000]


@pytest.mark.parametrize("change", [
    "UPDATE audit SET amount=1 WHERE decision='DENY' AND amount=10001",
    "UPDATE audit SET execution='failed' WHERE execution='executed'",
    "DELETE FROM audit WHERE decision='DENY'",
    "INSERT INTO audit SELECT 'extra', at, agent_id, identity_verified, target, action, amount, "
    "session_id, scope, decision, reason, policy_version, execution FROM audit LIMIT 1",
    "DELETE FROM seals WHERE seq=2",
    # Changing a record and its own seal's copy still breaks the chain.
    "UPDATE seals SET body=replace(body, '10001', '1')"])
def test_a_record_changed_afterwards_is_noticed(world, change):
    def check():
        return world.gateway.get("/admin/overview", headers=world.admin).json()["records"]

    world.connect()
    assert world.buyer.purchase("Laptops", 7000)["decision"] == "ALLOW"
    assert_denied(world, world.buyer.purchase("Laptops", 10_001), "amount_exceeds_limit")
    assert check() == {"intact": True, "checked": len(world.audit())}
    with world.store.tx() as db:
        assert db.execute(change).rowcount
    assert check()["intact"] is False
