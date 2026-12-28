"""The tour and scenarios: the same gate live (separate programs) and simulated (in memory)."""
import copy
import json
import subprocess
import sys

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from bouncer.core import policy
from bouncer.core import protocol as p
from bouncer.lab.demo import EXAMPLES, Do, Lab, ReviewBody, has
from bouncer.lab.engine import Change, Refused
from bouncer.lab.scenarios import PRESETS, TOUR, TOUR_PARTS, Scenario

BOTH = pytest.mark.parametrize("source", ["simulated", "live"])
RUPEE = 100


@pytest.fixture(scope="module")
def lab():
    one = Lab()
    yield one
    one.stop()


def preset(name, *variants, **paths):
    body = PRESETS[name].model_dump()
    changes = {}
    for title in variants:
        changes |= next(v.set for v in PRESETS[name].variants if v.title == title)
    for path, value in (changes | {k.replace("__", "."): v for k, v in paths.items()}).items():
        spot = body
        *way, last = path.split(".")
        for part in way:
            spot = spot[int(part)] if part.isdigit() else spot[part]
        spot[int(last) if last.isdigit() else last] = value
    return Scenario.model_validate(body)


def begin(lab, source, *args, **paths):
    return lab.view(lab.start(source, preset(*args, **paths)))


def results(view):
    return [(r["action"], r["status"], r["reason"]) for r in view["requests"]]


def kinds(view):
    return [e["type"] for e in view["events"]]


def do(lab, view, what, **more):
    lab.do(view["run_id"], Do(what=what, **more))
    return lab.view(view["run_id"])


def decide(lab, view, decision="approve", who="Nikhil Jain", **changes):
    waiting = [r for r in view["requests"] if r["status"] == "waiting"][-1]
    lab.review(view["run_id"], ReviewBody(**{
        "request_id": waiting["request_id"], "binding": waiting["binding"], "decision": decision,
        "code": lab.codes.get(who, who)} | changes))
    return lab.view(view["run_id"])


def refused(work, reason):
    with pytest.raises(Refused) as error:
        work()
    assert error.value.reason == reason


# --- the library ---------------------------------------------------------------------------------

# What each preset does as it is, and after each of its changes, in order.
EXPECTED = {
    "acme-delay": ["done done", "done", "done outside_task", "outside_task"],
    "acme-export": ["done prohibited", "done outside_task"],
    "acme-refund": ["waiting", "done", "waiting", "done"],
    "cross-company": ["done missing_capability", "unknown_issuer", "partner_not_trusted",
                      "partner_access_withdrawn"],
    "delegated": ["done", "delegated_limit_exceeded", "delegation_widened", "delegation_revoked",
                  "approved"],
    "time-bound": ["done", "paused", "paused", "context_mismatch", "paused"],
    "runaway": ["done " * 5 + "step_limit", "done done done", "done done step_limit"],
    "rate-limit": ["done done done rate_limited", "done done done done"],
    "timeout": ["unknown", "failed", "done"],
    "wrong-supplier": ["done", "outside_task", "outside_task"],
    "conflicting-invoice": ["done outside_task", "done done"],
    "approval-withdrawn": ["waiting", "waiting", "over_hard_limit", "waiting"],
    "transfer": ["waiting", "policy_mismatch", "approval_expired"],
    "model-budget": ["done", "over_budget", "done"],
    "expensive-call": ["done", "over_budget", "over_budget"],
    "shop-refund": ["done", "outside_task", "exceeds_refundable_balance"],
    "clinic": ["done prohibited", "outside_task", "done prohibited"],
    "release": ["done", "outside_task", "paused"],
    "email": ["done", "outside_task", "outside_task"],
    "calendar": ["done", "outside_task", "context_mismatch"]}


def test_every_preset_has_an_expected_result():
    assert set(EXPECTED) == set(PRESETS)


@BOTH
@pytest.mark.parametrize("name", PRESETS)
def test_preset_and_its_changes(lab, source, name):
    for title, wanted in zip([None, *(v.title for v in PRESETS[name].variants)], EXPECTED[name],
                             strict=True):
        view = begin(lab, source, name, *([title] if title else []))
        assert " ".join(r["reason"] if r["status"] in ("denied", "expired") else r["status"]
                        for r in view["requests"]) == wanted.strip(), title
        assert {e["source"] for e in view["events"]} == {source}
        assert [e["n"] for e in view["events"]] == list(range(1, len(view["events"]) + 1))
        ran = [r for r in view["requests"] if r["status"] in ("done", "unknown")]
        assert len([c for c in view["calls"] if c["outcome"] == "executed"]) == len(ran)
        assert view["records"]["intact"]


# --- the Acme story, live ------------------------------------------------------------------------

def test_the_tour_from_connection_to_threshold(lab):
    view = lab.view(lab.start("live", TOUR))
    assert not any(a["registered"] for a in view["agents"])
    view = do(lab, view, "send", step=TOUR_PARTS["test"])
    assert results(view) == [("connection:test", "done", "allowed")]
    view = do(lab, view, "send", step=TOUR_PARTS["lookup"])
    assert results(view)[-1][2] == "no_rule"  # nothing is allowed until access is configured
    view = do(lab, view, "change", change={"kind": "policy", "value": TOUR_PARTS["ship_rules"]})
    for part in ("lookup", "notify"):
        view = do(lab, view, "send", step=TOUR_PARTS[part])
        assert results(view)[-1][1] == "done"
    assert [m["recipient"] for m in view["state"]["outbox"]] == ["Meera Nair"]
    view = do(lab, view, "change", change={"kind": "note", "value": TOUR_PARTS["note"]})
    view = do(lab, view, "send", step=TOUR_PARTS["export"])
    assert results(view)[-1] == ("customer:export", "denied", "prohibited")
    assert view["state"]["exports"] == []
    assert not [c for c in view["calls"] if c["action"] == "customer:export"]
    view = do(lab, view, "change", change={"kind": "policy", "value": TOUR_PARTS["all_rules"]})
    view = do(lab, view, "send", step=TOUR_PARTS["refund"])
    assert results(view)[-1][2] == "wrong_agent"  # the manager has not opened a refund task yet
    view = do(lab, view, "change", change={"kind": "task", "value": TOUR_PARTS["refund_task"]})
    view = do(lab, view, "send", step=TOUR_PARTS["refund"])
    assert results(view)[-1] == ("refund:create", "waiting", "approval_required")
    assert view["state"]["refunds"] == [] and kinds(view)[-1] == "review_requested"
    view = decide(lab, view)
    assert results(view)[-1][1] == "done" and "checked_again" in kinds(view)
    assert [r["amount"] for r in view["state"]["refunds"]] == [75_000 * RUPEE]


@BOTH
def test_on_time_shipment_proposes_no_message(lab, source):
    view = begin(lab, source, "acme-delay", "The shipment is on time")
    assert kinds(view)[-1] == "agent_skipped" and view["state"]["outbox"] == []


@BOTH
def test_threshold_to_the_paisa(lab, source):
    assert results(begin(lab, source, "acme-refund", "Ask for exactly ₹10,000"))[0][1] == "done"
    over = begin(lab, source, "acme-refund", "One paisa above the limit")
    assert over["requests"][0]["input"]["amount"] == 1_000_001
    assert results(over)[0][1] == "waiting" and over["state"]["refunds"] == []


@BOTH
def test_preview_changes_one_answer_and_nothing_else(lab, source):
    view = begin(lab, source, "acme-refund")
    engine, request = lab.sides[source].engine, view["requests"][0]["request_id"]
    look = engine.preview(view["run_id"], request, "REFUND_LIMIT_001", "auto_max", 100_000 * RUPEE)
    assert (look["before"]["decision"], look["after"]["decision"]) == ("REVIEW", "ALLOW")
    assert look["first_difference"]["after"]["required"] == 100_000 * RUPEE
    assert look["historical"]
    assert lab.view(view["run_id"]) == view | {"now": lab.view(view["run_id"])["now"]}
    refused(lambda: engine.preview(view["run_id"], request, "REFUND_LIMIT_001", "auto_max", -5),
            "invalid_change")
    # Also after the refund happened: the answer uses the saved starting point, not today's balance.
    view = decide(lab, view)
    again = engine.preview(view["run_id"], request, "REFUND_LIMIT_001", "auto_max", 100_000 * RUPEE)
    assert again["after"]["decision"] == "ALLOW" and len(lab.view(view["run_id"])["state"]["refunds"]) == 1


# --- review --------------------------------------------------------------------------------------

@BOTH
def test_only_a_reviewer_and_only_once(lab, source):
    view = begin(lab, source, "acme-refund")
    refused(lambda: decide(lab, view, who="Dev Patel"), "not_a_reviewer")
    refused(lambda: decide(lab, view, who="made up"), "sign_in_required")
    refused(lambda: decide(lab, view, binding="0" * 64), "different_request")
    assert lab.view(view["run_id"])["state"]["refunds"] == []
    done = decide(lab, view)
    assert len(done["state"]["refunds"]) == 1
    refused(lambda: decide(lab, view), "not_waiting")  # the old page still shows the button
    assert len(lab.view(view["run_id"])["state"]["refunds"]) == 1


@BOTH
def test_rejected_and_expired_requests_leave_no_record(lab, source):
    view = decide(lab, begin(lab, source, "acme-refund"), "reject")
    assert results(view)[0][1:] == ("rejected", "rejected_by_reviewer") and not view["state"]["refunds"]
    late = begin(lab, source, "acme-refund")
    late = do(lab, late, "change", change={"kind": "advance", "value": 600})
    assert results(late)[0][1:] == ("expired", "approval_expired")
    assert not late["state"]["refunds"]


@BOTH
@pytest.mark.parametrize("change, reason", [
    ({"kind": "partner", "value": {"status": "withdrawn"}}, "partner_access_withdrawn"),
    ({"kind": "revoke_agent", "value": "northline-agent"}, "agent_revoked"),
    ({"kind": "close_task"}, "task_closed"),
    ({"kind": "rule", "value": {"rule": "PROCUREMENT_001", "field": "hard_max", "value": 100}},
     "over_hard_limit"),
    ({"kind": "rule", "value": {"rule": "PROCUREMENT_001", "field": "auto_max", "value": 100}},
     "approval_out_of_date"),
    ({"kind": "rule", "value": {"rule": "PROCUREMENT_001", "field": "review", "value": True}},
     "approval_out_of_date")])
def test_a_change_after_approval_stops_it(lab, source, change, reason):
    view = begin(lab, source, "approval-withdrawn", schedule=[{"at": "before_execution", **change}])
    view = decide(lab, view)
    assert results(view)[0][1] == "approved" and kinds(view)[-2:] == ["request_paused", "change_applied"]
    assert view["state"]["orders"] == []
    view = do(lab, view, "continue", request_id=view["current"])
    assert results(view)[0][1:] == ("denied", reason) and view["state"]["orders"] == []


@BOTH
def test_a_changed_amount_is_a_new_request(lab, source):
    view = begin(lab, source, "approval-withdrawn", "₹9,000 becomes ₹90,000 after approval")
    view = decide(lab, view)
    old, new = view["requests"]
    assert (old["status"], new["status"], new["reason"]) == ("replaced", "denied", "over_hard_limit")
    assert new["parent_id"] == old["request_id"] and new["approved_by"] is None
    assert view["state"]["orders"] == []


# --- repeating, limits and time ------------------------------------------------------------------

@BOTH
def test_retry_leaves_one_order(lab, source):
    view = begin(lab, source, "timeout")
    assert len(view["state"]["orders"]) == 1  # it did happen; the agent just does not know
    for _ in range(2):
        if view["steps_left"]:
            view = do(lab, view, "retry")
    assert results(view)[0][1] == "done" and len(view["requests"]) == 1
    assert len(view["state"]["orders"]) == 1
    down = begin(lab, source, "timeout", "The tool is unavailable")
    assert down["state"]["orders"] == [] and results(do(lab, down, "retry"))[0][1] == "failed"
    down = do(lab, down, "change", change={"kind": "fault", "value": None})
    down = do(lab, down, "retry")
    assert results(down)[0][1] == "done" and len(down["state"]["orders"]) == 1


@BOTH
def test_rate_limit_ends_and_steps_do_not(lab, source):
    view = begin(lab, source, "rate-limit")
    assert view["events"][-1]["checks"][-1]["next_at"] > view["now"]
    view = do(lab, view, "change", change={"kind": "advance", "value": 61})
    assert results(do(lab, view, "again"))[-1][1] == "done"
    stuck = begin(lab, source, "runaway")
    stuck = do(lab, stuck, "change", change={"kind": "advance", "value": 3600})
    assert results(do(lab, stuck, "again"))[-1][2] == "step_limit"


@BOTH
@pytest.mark.parametrize("title, wanted", [
    ("Five seconds before it ends", "done"), ("Exactly when it ends", "task_expired"),
    ("The task is closed first", "task_closed")])
def test_time_and_closing_are_checked_when_it_runs(lab, source, title, wanted):
    view = begin(lab, source, "time-bound", title)
    view = do(lab, view, "continue", request_id=view["current"])
    assert wanted in results(view)[0]


def test_expiry_is_exact():
    case = json.loads(json.dumps({
        "proposal": {"action": "job:step", "input": {"job": "x"}}, "now": 99, "counts": {},
        "agent": {"agent_id": "a", "status": "active", "tools": ["job:step"]}, "context": {}, "facts": {},
        "task": {"task_id": "T", "status": "open", "expires_at": 100, "agent_id": "a",
                 "grants": {"job:step": {"only": {}, "max": {}}}},
        "policy": {"rules": {"RULE": policy.Rule(action="job:step", title="x").model_dump()}}}))
    assert policy.evaluate(case)["decision"] == "ALLOW"
    assert policy.evaluate(case | {"now": 100})["reason"] == "task_expired"


# --- identity, isolation and going around --------------------------------------------------------

def test_requests_work_only_once_and_only_in_their_run(lab):
    first, second = (begin(lab, "live", "acme-delay", steps=[]) for _ in range(2))
    box = lab.folder.name + "/keys/" + first["run_id"]
    from bouncer.sdk import Bouncer, Denied
    me = Bouncer("shipment-assistant", box + "/shipment-assistant.pem",
                 f"{lab.address}/w/{first['run_id']}")
    signed = me.request("shipment:read", {"shipment_id": "SHP-2041"})

    def post(run, body):
        return httpx.post(f"{lab.address}/w/{run['run_id']}/actions", json=body, trust_env=False).json()
    assert post(second, signed)["reason"] == "invalid_signature"  # every run has its own keys
    assert post(first, signed)["decision"] == "ALLOW"
    assert post(first, signed)["reason"] == "replayed"
    changed = copy.deepcopy(me.request("shipment:read", {"shipment_id": "SHP-2041"}))
    changed["payload"]["input"]["shipment_id"] = "SHP-1"
    assert post(first, changed)["reason"] == "invalid_signature"
    elsewhere = Bouncer("shipment-assistant", box + "/shipment-assistant.pem", lab.address + "/w/x")
    assert post(first, elsewhere.request("shipment:read", {}))["reason"] == "wrong_gateway"
    extra = me.request("shipment:read", {"shipment_id": "SHP-2041", "approved": True})
    assert post(first, extra)["reason"] == "wrong_fields"
    key = me.request("shipment:read", {"shipment_id": "SHP-2041"}, key="job-1")
    other = me.request("shipment:read", {"shipment_id": "SHP-9"}, key="job-1")
    assert post(first, key)["decision"] == "ALLOW"
    assert post(first, other)["reason"] == "key_used_for_another_request"
    with pytest.raises(Denied) as stopped:
        me.call("customer:export", scope="all")
    assert stopped.value.reason == "prohibited"
    assert lab.view(second["run_id"])["requests"] == []


def test_going_around_the_gate_fails_at_the_tool(lab):
    view = begin(lab, "live", "acme-refund")
    view = do(lab, view, "around")
    assert view["around"] == {"status": 401, "reason": "gateway_credential_required"}
    assert view["state"]["refunds"] == []
    for path in ("", "/changes", "/agents"):
        answer = httpx.request("GET" if not path else "POST", f"{lab.address}/w/{view['run_id']}{path}",
                               json={} if path else None, trust_env=False)
        assert answer.status_code == 401


@BOTH
def test_looking_back_repeats_nothing(lab, source):
    view = decide(lab, begin(lab, source, "acme-refund"))
    for _ in range(3):
        again = lab.view(view["run_id"])
        assert again["events"] == view["events"] and again["state"] == view["state"]


@BOTH
def test_nothing_private_reaches_the_page(lab, source):
    clinic = begin(lab, source, "clinic", "Send the whole record")
    calendar = begin(lab, source, "calendar")
    assert "made-up value" not in json.dumps(clinic) and "Salary" not in json.dumps(calendar)
    assert "notes" not in calendar["state"]["invitations"][0]  # it did not travel either
    page = json.dumps(clinic) + json.dumps(calendar)
    assert "PRIVATE" not in page and '"signature"' not in page and "public_key" not in page
    assert "diagnosis" not in begin(lab, source, "clinic")["state"]["summaries"][0]


@BOTH
def test_a_forged_link_in_the_chain_is_found(lab, source):
    view = begin(lab, source, "delegated")
    checks = [c for e in view["events"] if e["type"] == "policy_decided" for c in e["checks"]]
    assert {c.get("link") for c in checks if c["group"] == "delegation"} == {1, 2, 3, None}
    keys = {n: Ed25519PrivateKey.generate() for n in ("manager", "helper", "agent")}
    first = policy.delegate(keys["manager"], "manager", "helper", ["order:create"], 100, None)
    forged = copy.deepcopy(first)
    forged["payload"]["max_amount"] = 10**9
    case = {"proposal": {"action": "order:create", "input": {"amount": 50}}, "now": 0, "task": None,
            "agent": {"agent_id": "helper", "status": "active", "tools": ["order:create"]},
            "policy": {"rules": {"R": policy.Rule(action="order:create", title="x").model_dump()}},
            "delegation": {"root": "manager", "links": [forged], "revoked": [],
                           "keys": {n: p.public_key_of(k) for n, k in keys.items()}}}
    assert policy.evaluate(case)["reason"] == "delegation_altered"
    stranger = policy.delegate(keys["agent"], "manager", "helper", ["order:create"], 100, None)
    case["delegation"]["links"] = [stranger]
    assert policy.evaluate(case)["reason"] == "delegation_altered"


# --- comparing, checking input, and the page -----------------------------------------------------

@BOTH
def test_compare_and_the_shop_without_a_gate(lab, source):
    a = begin(lab, source, "wrong-supplier")
    b = begin(lab, source, "wrong-supplier", "Swap the supplier to Eastbay")
    both = lab.compare(a["run_id"], b["run_id"])
    assert both["first_difference"]["after"]["field"] == "supplier"
    assert (len(both["first"]["state"]["orders"]), len(both["second"]["state"]["orders"])) == (1, 0)
    bare = lab.without(b["run_id"])
    assert [o["supplier"] for o in bare["state"]["orders"]] == ["Eastbay"]
    assert lab.view(b["run_id"])["state"]["orders"] == []


@pytest.mark.parametrize("paths", [
    {"steps__0__input__amount": 0.5}, {"steps__0__input__amount": -1}, {"steps__0__input__amount": True},
    {"steps__0__input__amount": "4000"}, {"steps__0__input__supplier": ["Northline"]}])
def test_bad_values_are_refused_by_the_gate(lab, paths):
    view = begin(lab, "simulated", "wrong-supplier", **paths)
    assert view["events"][-1]["type"] == "identity_refused" and view["state"]["orders"] == []


def test_bad_changes_are_refused(lab):
    view = begin(lab, "simulated", "approval-withdrawn")
    engine = lab.sides["simulated"].engine
    for kind, value in [("advance", -5), ("advance", True), ("rule", {"rule": "X", "field": "y", "value": 1}),
                        ("rule", {"rule": "PROCUREMENT_001", "field": "auto_max", "value": -1}),
                        ("policy", {"lower": {}}), ("fault", "explode"), ("revoke_agent", "nobody"),
                        ("exhaust", None), ("revoke_link", 0)]:
        with pytest.raises(Refused):
            engine.change(view["run_id"], Change(kind=kind, value=value))
    assert lab.view(view["run_id"])["policy"] == view["policy"]


def test_the_page_api(lab):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from bouncer.lab import demo as lab_demo
    from bouncer.showcase import OURS
    app = FastAPI()
    app.include_router(lab_demo.router(lab, OURS))
    web, ours = TestClient(app), {"X-Bouncer": "1"}
    state = web.get("/api/lab/state").json()
    assert len(state["presets"]) == len(PRESETS)
    body = {"source": "simulated", "scenario": state["presets"][0]}
    assert web.post("/api/lab/runs", json=body).status_code == 403  # other websites cannot do this
    run = web.post("/api/lab/runs", json=body, headers=ours).json()
    assert results(run)[0][1] == "done"
    broken = copy.deepcopy(body)
    broken["scenario"]["rules"]["NOTIFY_001"]["auto_max"] = -1
    answer = web.post("/api/lab/runs", json=broken, headers=ours)
    assert answer.status_code == 422 and "auto_max" in answer.json()["detail"]["where"]
    assert web.get("/api/lab/runs/" + "x" * 43).status_code == 404


# --- the code developers copy --------------------------------------------------------------------

@pytest.mark.parametrize("name", EXAMPLES)
def test_integration_example(lab, name):
    module = EXAMPLES[name][2]
    if module and not has(module):
        pytest.skip(f"{module} is not installed")
    result = lab.example(name)
    assert result["ok"], result["problem"]
    view = lab.view(result["run_id"])
    assert [r["status"] for r in view["requests"]] == ["done", "done", "denied"], result["output"]
    assert len(view["state"]["outbox"]) == 1 and view["state"]["exports"] == []


def test_offline_gateway_is_reported():
    code = ("from bouncer.lab.demo import *\nlab=Lab()\nlab.stack.children[1].kill()\n"
            "try: lab.start('live', PRESETS['acme-delay'])\nexcept Refused as e: print(e.reason)\n"
            "print(len(lab.view(lab.start('simulated', PRESETS['acme-delay']))['requests']))\nlab.stop()")
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60)
    assert done.stdout.split() == ["gateway_unavailable", "2"], done.stderr
