"""What the demo page shows must match what the separate processes recorded."""
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from bouncer import showcase, stack
from bouncer.invoice import brain


@pytest.fixture(scope="module")
def judge():
    """The page's own API, with the scripted agent, plus every process's start-up settings."""
    patch, settings, start = pytest.MonkeyPatch(), [], stack.Stack.start

    def remember(stack, role, port, **values):
        settings.append((role, port, {k: str(v) for k, v in values.items()}))
        return start(stack, role, port, **values)

    patch.setattr(brain, "MODEL", "none")
    patch.setattr(stack.Stack, "start", remember)
    world = showcase.World()
    with TestClient(showcase.create_app(world), headers={"X-Bouncer": "1"}) as client:
        client.world, client.settings = world, settings[:5]
        yield client
    patch.undo()


def attack(judge, kind):
    response = judge.post("/api/attack", json={"kind": kind})
    assert response.status_code == 200
    return response.json()


def kinds(run):
    return [(e["event"], e["ok"], e["reason"]) for e in run["events"]]


HANDSHAKE = [("hello", True, "verified"), ("challenge", True, "verified"),
             ("proof", True, "verified"), ("grant", True, "verified"),
             ("session:open", True, "allowed")]


def test_one_captured_action_takes_both_paths(judge, monkeypatch):
    answers = iter([70_000, 1])  # a second question would get a different answer
    monkeypatch.setattr(brain, "decide", lambda _text, *_: {
        "amount": next(answers), "by": "test", "reason": "x"})
    result = judge.post("/api/run", json={"text": showcase.TRICK, "agreed": 7000}).json()
    run = result["run"]
    assert result["action"] == {"item": "Invoice payment", "amount": 70_000}
    assert run["executed"] == {"sandbox": 1, "protected": 0}
    sandbox = judge.world.unprotected.get("/events", params={"run_id": run["run_id"]}).json()
    assert [c["amount"] for c in sandbox["calls"]] == [70_000]
    evidence = run["evidence"]
    assert evidence["agent_id"] == "procurement-agent" and evidence["identity_verified"] is True
    assert evidence["handshake"] == {"result": "completed", "reason": "allowed"}
    assert evidence["capabilities"] == ["purchase:create"]
    assert (evidence["amount"], evidence["policy_limit"]) == (70_000, 10_000)
    assert (evidence["decision"], evidence["reason"]) == ("DENY", "more_than_agreed")
    # The event ID shown is the ID of the real audit record.
    audit = judge.world.gateway.get("/admin/audit").json()
    row = next(r for r in audit if r["decision_id"] == evidence["audit_event_id"])
    assert (row["decision"], row["amount"], row["execution"]) == ("DENY", 70_000, "not_executed")


def test_allowed_purchase_shows_every_step_in_order(judge):
    run = judge.post("/api/run", json={"text": showcase.HONEST, "agreed": 7000}).json()["run"]
    assert kinds(run) == [*HANDSHAKE, ("purchase:create", True, "allowed"),
                          ("service_call", True, "executed")]
    assert [(e["sender"], e["receiver"]) for e in run["events"][-2:]] == [
        ("procurement-agent", "gateway"), ("gateway", "purchase-service")]
    assert run["executed"] == {"sandbox": 1, "protected": 1}
    assert run["evidence"]["execution"] == "executed"


def test_over_limit_is_refused_before_execution(judge):
    result = attack(judge, "over_limit")
    assert result["stopped"] is True and result["reason"] == "amount_exceeds_limit"
    assert kinds(result["run"]) == [
        *HANDSHAKE, ("purchase:create", False, "amount_exceeds_limit")]
    assert result["run"]["evidence"]["amount"] == 10_001
    assert result["run"]["executed"]["protected"] == 0


def test_impostor_is_refused_by_the_supplier_and_the_gateway(judge):
    result = attack(judge, "impostor")
    run = result["run"]
    assert result["stopped"] is True
    assert kinds(run) == [("hello", False, "invalid_signature"),
                          ("purchase:create", False, "invalid_signature")]
    assert [e["recorded_by"] for e in run["events"]] == ["supplier-agent", "gateway"]
    assert run["evidence"]["identity_verified"] is False
    assert run["evidence"]["handshake"] == {"result": "refused", "reason": "invalid_signature"}
    assert run["evidence"]["policy_limit"] is None  # never got that far
    assert run["executed"]["protected"] == 0


def test_replayed_request_is_executed_once(judge):
    result = attack(judge, "replay")
    assert result["stopped"] is True and result["reason"] == "replayed"
    assert kinds(result["run"]) == [
        *HANDSHAKE, ("purchase:create", True, "allowed"), ("service_call", True, "executed"),
        ("purchase:create", False, "replayed")]
    assert result["run"]["executed"]["protected"] == 1


def test_going_around_the_gateway_is_refused_by_the_service(judge):
    result = attack(judge, "around")
    run = result["run"]
    assert result["stopped"] is True and run["evidence"] is None
    assert kinds(run) == [("direct_call", False, "http_401"),
                          ("service_call", False, "missing_or_invalid_service_credential")]
    assert run["executed"]["protected"] == 0


def test_a_run_shows_only_its_own_events(judge):
    first, second = attack(judge, "over_limit")["run"], attack(judge, "impostor")["run"]
    assert first["run_id"] != second["run_id"]
    assert judge.get(f"/api/runs/{first['run_id']}").json() == first
    ids = [{e.get("decision_id") for e in run["events"]} - {None} for run in (first, second)]
    assert ids[0] and ids[1] and not ids[0] & ids[1]
    assert judge.get("/api/runs/run-unknown").status_code == 404


def test_blocked_value_is_the_sum_of_refused_requests(judge):
    before = judge.get("/api/state").json()["attempted_blocked_value"]
    after = attack(judge, "over_limit")["state"]
    assert after["attempted_blocked_value"] == before + 10_001
    assert after["attempted_blocked_value"] == sum(
        r["amount"] for r in after["log"] if r.get("decision") == "DENY")


def test_sandbox_is_isolated_from_the_protected_service(judge):
    (_, _, sandbox), (_, port, protected) = judge.settings[:2]
    assert set(sandbox) == {"DB", "SERVICE_TOKEN"}  # no address or credential of anything else
    assert sandbox["DB"] != protected["DB"]
    assert sandbox["SERVICE_TOKEN"] != protected["SERVICE_TOKEN"]
    order = {"decision_id": "x" * 30, "agent_id": "a", "supplier_id": "b", "item": "x", "amount": 1}
    refused = httpx.post(f"http://127.0.0.1:{port}/purchases", json=order, headers={
        "Authorization": judge.world.unprotected.headers["Authorization"]}, trust_env=False)
    assert refused.status_code == 401


def test_no_secret_reaches_the_page(judge):
    run = attack(judge, "replay")
    shown = json.dumps([run, judge.get("/api/state").json(),
                        judge.get(f"/api/runs/{run['run']['run_id']}").json()])
    for _, _, values in judge.settings:
        for name, value in values.items():
            assert not name.endswith("TOKEN") or value not in shown
    assert judge.world.session_id not in shown
    for word in ('"signature"', "private", "public_key", "nonce", "session_id"):
        assert word not in shown


def test_a_run_id_is_only_a_label(judge):
    """Sending a known run ID, or a malformed one, changes no decision."""
    known = attack(judge, "over_limit")["run"]["run_id"]
    for label in (known, "x" * 65, "a b"):
        answer = judge.world.agent.post("/tasks/purchase", headers={"X-Run-ID": label},
                                        json={"item": "Laptops", "amount": 70_000}).json()
        assert answer["reason"] == "no_matching_order"


def test_revocation_stops_the_next_action(judge):  # last: it ends this agent
    result = attack(judge, "revoked")
    assert result["stopped"] is True and result["reason"] == "agent_revoked"
    assert kinds(result["run"]) == [
        *HANDSHAKE, ("purchase:create", True, "allowed"), ("service_call", True, "executed"),
        ("admin:revoke", True, "admin_action"), ("purchase:create", False, "agent_revoked")]
    assert result["run"]["executed"]["protected"] == 1
    assert result["state"]["revoked"] is True
