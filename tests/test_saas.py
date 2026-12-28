"""Cloud, customer gateway and SDK together. Real crypto, SQLite and HTTP handlers."""
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

from agentshield import cloud, edge, protocol as p
from agentshield.sdk import AgentShield, Denied, ToolFailed, new_agent
from agentshield.ui import page

TOOL_KEY, PASSWORD = "tool-secret-" + "k" * 30, "a long enough password"
URL, REFUND = "http://gateway.test", "refund:create"


class Tool:
    def __init__(self):
        self.calls, self.status = [], 200
        app = FastAPI()

        @app.post("/refunds")
        async def refunds(request: Request):
            self.calls.append((await request.json(), dict(request.headers)))
            return JSONResponse({"refunded": True}, self.status)

        self.http = TestClient(app)


class Company:
    """A customer: dashboard user, gateway, tool and one agent."""

    def __init__(self, world, name):
        self.world, self.name, self.tool = world, name, Tool()
        self.web = TestClient(world.app, headers={"X-AgentShield": "1"})
        assert self.web.post("/api/signup", json={
            "company": name, "email": f"owner@{name}.example",
            "password": PASSWORD}).status_code == 201
        self.key = self.web.post("/api/gateway-key").json()["key"]
        self.gateway = edge.Gateway(
            edge.Settings(cloud_url="http://localhost", url=URL,
                          database=str(world.path / f"{name}.db"),
                          actions={REFUND: edge.Action(
                              url="http://testserver/refunds", credential_env="TOOL",
                              fields=["order_id", "amount"], amount_field="amount"),
                              "note:add": edge.Action(
                              url="http://testserver/refunds", credential_env="TOOL",
                              fields=["text"])}),
            {"TOOL": TOOL_KEY},
            TestClient(world.app, headers={"Authorization": f"Bearer {self.key}"}),
            self.tool.http, world.clock)
        self.edge = TestClient(edge.create_app(self.gateway))  # no lifespan: tests call sync()
        self.agent = self.add_agent("support-agent")
        self.allow()

    def add_agent(self, agent_id):
        key_file, code = new_agent(agent_id, str(self.world.path / self.name))
        assert self.web.post("/api/agents", json={"code": code}).status_code == 201
        return AgentShield(agent_id, str(key_file), URL, self.edge, self.world.clock)

    def allow(self, action=REFUND, max_amount=5000, daily_max=8000):
        assert self.web.put("/api/rules", json={
            "agent_id": "support-agent", "action": action,
            "max_amount": max_amount, "daily_max": daily_max}).status_code == 200
        self.gateway.sync()

    def refund(self, amount=100, **more):
        return self.agent.call(REFUND, order_id="A-1", amount=amount, **more)

    def history(self):
        self.gateway.sync()
        return self.web.get("/api/overview").json()["decisions"]


class World:
    def __init__(self, path):
        self.time, self.path = 1_800_000_000, path
        self.clock = lambda: self.time
        self.app = cloud.create_app(str(path / "cloud.db"), secure_cookies=False, clock=self.clock)


@pytest.fixture(autouse=True)
def quick_passwords(monkeypatch):
    real = cloud.hashlib.scrypt
    monkeypatch.setattr(cloud.hashlib, "scrypt",
                        lambda pw, **k: real(pw, **(k | {"n": 2**4, "p": 1})))


@pytest.fixture
def world(tmp_path):
    return World(tmp_path)


@pytest.fixture
def acme(world):
    return Company(world, "acme")


def stopped(company, reason, action):
    before = len(company.tool.calls)
    with pytest.raises(Denied) as error:
        action()
    assert error.value.reason == reason
    assert len(company.tool.calls) == before


# --- an agent using a customer's tool -------------------------------------

def test_allowed_action_reaches_the_tool_with_its_credential(acme):
    assert acme.refund(2500) == {"refunded": True}
    (body, headers), = acme.tool.calls
    assert body == {"order_id": "A-1", "amount": 2500}
    assert headers["authorization"] == f"Bearer {TOOL_KEY}"
    row, = acme.history()
    assert (row["decision"], row["amount"], row["verified"], row["result"]) == ("ALLOW", 2500, 1, "done")


def test_limits(acme):
    acme.refund(5000)
    stopped(acme, "amount_exceeds_limit", lambda: acme.refund(5001))
    stopped(acme, "daily_limit_exceeded", lambda: acme.refund(3001))
    acme.refund(3000)
    acme.world.time += edge.DAY
    acme.gateway.sync()
    acme.refund(5000)


def test_simultaneous_actions_cannot_beat_the_daily_limit(acme):
    requests = [acme.agent.request(REFUND, {"order_id": "A", "amount": 4000}) for _ in range(6)]
    with ThreadPoolExecutor(6) as pool:
        answers = list(pool.map(lambda r: acme.gateway.handle(r)[1]["reason"], requests))
    assert sorted(answers) == ["allowed"] * 2 + ["daily_limit_exceeded"] * 4


def test_actions_without_a_rule_or_configuration_are_stopped(acme):
    stopped(acme, "no_permission", lambda: acme.agent.call("note:add", text="hi"))
    acme.allow("customer:delete", None, None)
    stopped(acme, "action_not_configured", lambda: acme.agent.call("customer:delete"))
    acme.allow("note:add", 10, None)
    stopped(acme, "amount_not_configured", lambda: acme.agent.call("note:add", text="hi"))
    acme.allow("note:add", None, None)
    assert acme.agent.call("note:add", text="hi") == {"refunded": True}


@pytest.mark.parametrize("amount", [0, -1, 10.5, "10", True, None, 10**13])
def test_bad_amounts_are_stopped_even_without_limits(acme, amount):
    acme.allow(REFUND, None, None)
    stopped(acme, "invalid_amount", lambda: acme.refund(amount))


def test_unlisted_fields_are_stopped(acme):
    stopped(acme, "unexpected_field", lambda: acme.refund(10, amount_override=99999))


def test_forged_changed_replayed_expired_or_misdirected_requests_are_stopped(acme, world):
    def reason(envelope):
        status, body = acme.gateway.handle(envelope)
        assert status == 403
        return body["reason"]

    good = acme.agent.request(REFUND, {"order_id": "A", "amount": 10})
    changed = {**good, "payload": good["payload"] | {"input": {"order_id": "A", "amount": 4999}}}
    assert reason(changed) == "invalid_signature"
    assert reason({"nonsense": 1}) == "malformed_request"
    assert acme.gateway.handle(good)[0] == 200
    assert reason(good) == "replayed"
    acme.agent.gateway_url = "http://other-gateway.test"
    assert reason(acme.agent.request(REFUND, {"amount": 10})) == "wrong_gateway"
    acme.agent.gateway_url = URL
    late = acme.agent.request(REFUND, {"amount": 10})
    world.time += p.MAX_LIFETIME
    acme.gateway.sync()
    assert reason(late) == "expired"
    assert len(acme.tool.calls) == 1


def test_revoking_or_removing_a_rule_works_after_the_next_sync(acme):
    acme.refund()
    acme.web.delete("/api/rules", params={"agent_id": "support-agent", "action": REFUND})
    acme.gateway.sync()
    stopped(acme, "no_permission", acme.refund)
    acme.allow()
    acme.web.post("/api/agents/support-agent/revoke")
    acme.gateway.sync()
    stopped(acme, "agent_revoked", acme.refund)


# --- failing closed -------------------------------------------------------

def test_gateway_stops_everything_when_rules_are_old_or_missing(acme, world):
    world.time += edge.MAX_RULES_AGE
    acme.refund()
    world.time += 1
    stopped(acme, "rules_out_of_date", acme.refund)
    acme.gateway.rules = None
    stopped(acme, "rules_out_of_date", acme.refund)


def test_replaced_gateway_key_stops_the_old_gateway_at_once(acme):
    acme.web.post("/api/gateway-key")
    with pytest.raises(httpx.HTTPStatusError):
        acme.gateway.sync()
    stopped(acme, "rules_out_of_date", acme.refund)


def test_unrecorded_decisions_do_not_run(acme):
    with acme.gateway.store.tx() as db:
        db.execute("DROP TABLE decisions")
    stopped(acme, "internal_error", acme.refund)


@pytest.mark.parametrize("status,result,next_is_allowed", [(400, "refused", True), (500, "unknown", False)])
def test_tool_failures_are_reported_and_counted_safely(acme, status, result, next_is_allowed):
    acme.tool.status = status
    for _ in range(2):
        with pytest.raises(ToolFailed) as error:
            acme.refund(4000)
        assert error.value.result == result
    assert acme.history()[0]["result"] == result
    acme.tool.status = 200
    if next_is_allowed:
        acme.refund(4000)
    else:
        stopped(acme, "daily_limit_exceeded", lambda: acme.refund(4000))


def test_history_waits_for_the_cloud_and_is_sent_once(acme):
    acme.refund()
    good, acme.gateway.cloud = acme.gateway.cloud, httpx.Client(base_url="http://127.0.0.1:1")
    with pytest.raises(httpx.HTTPError):
        acme.gateway.sync()
    acme.gateway.cloud = good
    assert len(acme.history()) == len(acme.history()) == 1


# --- companies are kept apart ---------------------------------------------

def test_companies_cannot_see_or_change_each_other(acme, world):
    acme.refund()
    acme.gateway.sync()
    other = Company(world, "globex")
    seen = other.web.get("/api/overview").json()
    assert seen["decisions"] == [] and seen["counts"] == {} and "acme" not in str(seen)
    acme.add_agent("acme-only")
    assert other.web.post("/api/agents/acme-only/revoke").status_code == 404
    assert other.web.put("/api/rules", json={"agent_id": "acme-only", "action": REFUND}).status_code == 404
    # Same agent and rule names exist in both companies.
    other.web.post("/api/agents/support-agent/revoke")
    other.web.delete("/api/rules", params={"agent_id": "support-agent", "action": REFUND})
    acme.gateway.sync()
    acme.refund()


def test_an_agent_cannot_use_another_companys_gateway(acme, world):
    other = Company(world, "globex")
    acme.agent._http = other.edge
    stopped(other, "invalid_signature", acme.refund)


def test_a_gateway_cannot_write_into_another_companys_history(acme, world):
    other = Company(world, "globex")
    acme.refund()
    row = acme.gateway.store.rows("SELECT * FROM decisions")[0]
    row.pop("sent")
    fake = row | {"decision": "DENY", "reason": "faked", "result": "not_run"}
    assert other.gateway.cloud.post("/v1/gateway/decisions", json=[fake]).status_code == 200
    assert [r["reason"] for r in acme.history()] == ["allowed"]


def test_a_gateway_cannot_rewrite_finished_history(acme):
    acme.refund()
    row = acme.history()[0]
    acme.gateway.cloud.post("/v1/gateway/decisions",
                            json=[row | {"amount": 1, "result": "refused"}])
    assert acme.history()[0] == row


# --- accounts -------------------------------------------------------------

def test_every_dashboard_endpoint_needs_a_login(acme, world):
    stranger = TestClient(world.app, headers={"X-AgentShield": "1"})
    for method, path in [("GET", "overview"), ("POST", "gateway-key"), ("POST", "agents"),
                         ("POST", "agents/support-agent/revoke"), ("PUT", "rules"),
                         ("DELETE", "rules?agent_id=support-agent&action=refund:create")]:
        assert stranger.request(method, f"/api/{path}", json={}).status_code == 401, path
    for headers in ({}, {"Authorization": "Bearer "}, {"Authorization": "Bearer wrong"}):
        assert stranger.get("/v1/gateway/config", headers=headers).status_code == 401
        assert stranger.post("/v1/gateway/decisions", headers=headers, json=[]).status_code == 401


def test_changes_from_other_websites_are_refused(acme):
    assert acme.web.post("/api/gateway-key", headers={"X-AgentShield": ""}).status_code == 403


def test_login_logout_and_expiry(acme, world):
    web = TestClient(world.app, headers={"X-AgentShield": "1"})
    details = {"email": "OWNER@acme.example", "password": PASSWORD}
    assert web.post("/api/login", json=details | {"password": "wrong"}).status_code == 401
    assert web.post("/api/login", json=details).status_code == 200
    token = web.cookies[cloud.COOKIE]
    assert web.get("/api/overview").json()["company"] == "acme"
    web.post("/api/logout")
    web.cookies.set(cloud.COOKIE, token)
    assert web.get("/api/overview").status_code == 401
    world.time += cloud.LOGIN_TTL
    assert acme.web.get("/api/overview").status_code == 401


def test_password_guessing_is_slowed(acme, world):
    details = {"email": "owner@acme.example", "password": "wrong"}
    for _ in range(cloud.MAX_FAILURES):
        assert acme.web.post("/api/login", json=details).status_code == 401
    details["password"] = PASSWORD
    assert acme.web.post("/api/login", json=details).status_code == 429
    world.time += cloud.FAILURE_WINDOW
    assert acme.web.post("/api/login", json=details).status_code == 200


def test_login_cookie_is_protected_by_default(tmp_path):
    web = TestClient(cloud.create_app(str(tmp_path / "c.db")), headers={"X-AgentShield": "1"})
    cookie = web.post("/api/signup", json={
        "company": "x", "email": "a@b.example", "password": PASSWORD}).headers["set-cookie"].lower()
    assert "httponly" in cookie and "; secure" in cookie and "samesite=strict" in cookie


# --- secrets --------------------------------------------------------------

def test_cloud_never_receives_secrets_or_request_contents(acme, world):
    acme.agent.call(REFUND, order_id="PRIVATE-ORDER-77", amount=10)
    acme.history()
    stored = b"".join(f.read_bytes() for f in world.path.glob("cloud.db*"))
    assert b"support-agent" in stored
    key = acme.agent._key.private_bytes_raw()
    for secret in (TOOL_KEY.encode(), acme.key.encode(), PASSWORD.encode(), b"PRIVATE-ORDER-77",
                   key, key.hex().encode(), acme.web.cookies[cloud.COOKIE].encode()):
        assert secret not in stored
    assert TOOL_KEY.encode() not in (world.path / "acme.db").read_bytes()


def test_existing_agent_key_is_never_overwritten(tmp_path):
    path, _ = new_agent("a", str(tmp_path))
    before = path.read_bytes()
    with pytest.raises(FileExistsError):
        new_agent("a", str(tmp_path))
    assert path.read_bytes() == before


@pytest.mark.parametrize("url,ok", [("http://cloud.example", False), ("https://cloud.example", True),
                                    ("http://127.0.0.1:8600", True)])
def test_gateway_key_is_only_sent_over_https(tmp_path, url, ok):
    config = tmp_path / "gateway.toml"
    config.write_text(f'cloud_url="{url}"\nurl="{URL}"\n[actions]\n')
    if ok:
        assert edge.load_settings(str(config)).cloud_url == url
    else:
        with pytest.raises(SystemExit, match="https"):
            edge.load_settings(str(config))


@pytest.mark.parametrize("name", ["cloud.html", "dashboard.html"])
def test_pages_are_complete(name):
    html = page(name).body.decode()
    assert "/*ui." not in html and "function el(" in html and "--gate" in html


def test_example_customer_runs_across_separate_processes():
    root = Path(__file__).parent.parent
    result = subprocess.run([sys.executable, "-m", "examples.run_refund_company"], cwd=root,
                            capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Example passed." in result.stdout
