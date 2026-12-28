"""One task passed from agent to agent, and the company workspace that every run shares."""
import copy

import pytest

from bouncer.core import policy
from bouncer.invoice import brain
from bouncer.lab.demo import AdminBody, NewAgent, PreviewBody
from bouncer.lab.scenarios import PO, TOGETHER, TOGETHER_PARTS
from tests.test_lab import BOTH, RUPEE, begin, decide, do, kinds, lab, refused, results  # noqa: F401

MANAGER, ADMIN = "Tara Bose", "Anita Desai"
NORTHLINE = {"order:create": {"supplier": ["Northline"]}}


def order(agent="order-agent", rupees=4_000, supplier="Northline"):
    return {"agent_id": agent, "action": "order:create", "input": {
        "supplier": supplier, "item": "Desk lamps", "quantity": 4, "amount": rupees * RUPEE}}


def lookup(agent):
    return {"agent_id": agent, "action": "delivery:read", "input": {"order_id": PO}}


def authorize(lab, view, who=MANAGER, lookup=True):  # noqa: F811
    grants = {"order:create": {"only": {"supplier": ["Northline"]}, "times": 1}}
    if lookup:
        grants["delivery:read"] = {"only": {"order_id": [PO]}}
    return do(lab, view, "authorize", code=lab.codes.get(who, who), grant={
        "task_id": PO, "text": TOGETHER_PARTS["text"], "agent_id": "procurement-agent", "grants": grants,
        "max_amount": 10_000 * RUPEE, "minutes": 15})


def give(lab, view, giver, to, rupees, minutes, depth=0, actions=("order:create",), only=NORTHLINE):  # noqa: F811
    return do(lab, view, "hand_over", grant={
        "giver": giver, "to": to, "actions": list(actions), "max_amount": rupees * RUPEE,
        "minutes": minutes, "depth": depth, "only": only})


def team(lab, source, **scenario):  # noqa: F811
    """A task that is authorised, met and handed to both the order and the shipping agent."""
    view = lab.view(lab.start(source, TOGETHER.model_copy(update=scenario)))
    view = do(lab, authorize(lab, view), "meet")
    view = give(lab, view, "procurement-agent", "sourcing-agent", 6_000, 10, depth=1)
    view = give(lab, view, "sourcing-agent", "order-agent", 4_000, 5)
    return give(lab, view, "procurement-agent", "shipping-agent", 0, 10, actions=["delivery:read"],
                only={"delivery:read": {"order_id": [PO]}})


def failed(view):
    return next(c for c in view["events"][-1]["checks"] if c["result"] == "fail")


@BOTH
def test_one_rupee_too_much_then_exactly_enough(lab, source):  # noqa: F811
    view = do(lab, team(lab, source), "send", step=order(rupees=4_001))
    assert results(view)[-1][1:] == ("denied", "delegated_limit_exceeded") and not view["state"]["orders"]
    bad = failed(view)
    assert (bad["link"], bad["observed"], bad["required"]) == (3, 400_100, 400_000)
    assert bad["source"] == "Signed handoff 3"
    assert [link["max_amount"] // RUPEE for link in view["delegation"][:3]] == [10_000, 6_000, 4_000]
    view = do(lab, view, "send", step=order())
    assert results(view)[-1][1] == "done" and len(view["state"]["orders"]) == 1
    view = do(lab, view, "send", step=order())  # the manager allowed one purchase
    assert results(view)[-1][2] == "task_used" and len(view["state"]["orders"]) == 1
    view = do(lab, view, "send", step=order(rupees=1, supplier="Eastbay"))
    assert results(view)[-1][2] == "delegated_resource" and len(view["state"]["orders"]) == 1


@BOTH
def test_a_handoff_cannot_give_more_than_it_got(lab, source):  # noqa: F811
    view = do(lab, authorize(lab, lab.view(lab.start(source, TOGETHER))), "meet")
    view = give(lab, view, "procurement-agent", "sourcing-agent", 6_000, 10, depth=1)
    tries = [
        (dict(rupees=7_000, minutes=5), "delegation_widened"),
        (dict(rupees=4_000, minutes=11), "delegation_outlives"),
        (dict(rupees=4_000, minutes=5, depth=1), "delegation_too_deep"),
        (dict(rupees=4_000, minutes=5, actions=["order:create", "delivery:read"]), "delegation_widened"),
        (dict(rupees=4_000, minutes=5, only={"order:create": {"supplier": ["Eastbay"]}}),
         "delegation_resource_changed"),
        (dict(rupees=4_000, minutes=5, only={}), "delegation_resource_changed")]
    for more, reason in tries:
        view = give(lab, view, "sourcing-agent", "order-agent", **more)
        assert view["events"][-1]["type"] == "handoff_refused" and view["events"][-1]["reason"] == reason
        assert len(view["delegation"]) == 2
    view = do(lab, view, "send", step=order())
    assert results(view)[-1][2] == "delegation_missing" and view["state"]["orders"] == []
    view = give(lab, view, "sourcing-agent", "order-agent", 4_000, 5)
    view = give(lab, view, "order-agent", "shipping-agent", 100, 5)
    assert view["events"][-1]["reason"] == "delegation_too_deep"


@BOTH
def test_each_sibling_has_only_its_own_grant(lab, source):  # noqa: F811
    view = team(lab, source)
    for step, reason in [(order("shipping-agent"), "delegated_permission_missing"),
                         (lookup("order-agent"), "delegated_permission_missing")]:
        view = do(lab, view, "send", step=step)
        assert results(view)[-1][1:] == ("denied", reason)
    assert view["state"]["orders"] == [] and view["calls"] == []
    for step in (order(), lookup("shipping-agent")):
        view = do(lab, view, "send", step=step)
        assert results(view)[-1][1] == "done"
    view = do(lab, view, "send", step=order("shipping-agent"))  # a sibling's success gives it nothing
    assert results(view)[-1][1] == "denied" and len(view["state"]["orders"]) == 1


@BOTH
@pytest.mark.parametrize("change, reason, sibling", [
    ({"kind": "revoke_link", "value": 1}, "delegation_revoked", "done"),
    ({"kind": "advance", "value": 300}, "delegation_expired", "done"),
    ({"kind": "revoke_agent", "value": "sourcing-agent"}, "issuer_revoked", "done"),
    ({"kind": "partner", "value": {"status": "withdrawn"}}, "partner_access_withdrawn", "denied")])
def test_authority_can_end_just_before_the_order(lab, source, change, reason, sibling):  # noqa: F811
    from bouncer.lab.engine import Scheduled
    view = do(lab, team(lab, source, schedule=[Scheduled(at="before_execution", **change)]),
              "send", step=order())
    assert results(view)[-1][1] == "approved" and view["state"]["orders"] == []
    view = do(lab, view, "continue", request_id=view["current"])
    assert results(view)[-1][1:] == ("denied", reason) and view["state"]["orders"] == []
    assert results(do(lab, view, "send", step=lookup("shipping-agent")))[-1][1] == sibling


@BOTH
def test_who_may_authorise_and_what_a_verified_partner_gets(lab, source):  # noqa: F811
    view = lab.view(lab.start(source, TOGETHER))
    refused(lambda: authorize(lab, view, "Nikhil Jain"), "not_a_manager")
    refused(lambda: authorize(lab, view, "made up"), "sign_in_required")
    refused(lambda: give(lab, view, "procurement-agent", "order-agent", 1, 1), "nothing_to_pass_on")
    one = authorize(lab, view, lookup=False)
    one = give(lab, one, "procurement-agent", "order-agent", 4_000, 5)
    assert results(do(lab, one, "send", step=order()))[-1][2] == "partner_not_verified"
    one = do(lab, one, "meet")
    met = one["events"][-1]
    assert met["type"] == "partner_verified" and met["granted"] == ["delivery:read", "order:create"]
    assert {c["side"] for c in met["checks"]} == {"Buyer checks the supplier", "Supplier checks the buyer"}
    assert {x["issuer"] for x in one["partner"]["passports"]} == {"paperkite-studio", "northline-supplies"}
    # Being verified is not permission: the supplier's agent was handed nothing.
    assert results(do(lab, one, "send", step=order("northline-sales")))[-1][1] == "denied"


def test_a_forged_or_borrowed_proof_is_refused(lab):  # noqa: F811
    side = lab.sides["simulated"]
    run_id = lab.start("simulated", TOGETHER)
    asked = side.engine.challenge(run_id)
    proofs = {a: side.agents.prove(run_id, a, x, asked["challenge"]) for a, x in asked["agents"].items()}
    wrong = copy.deepcopy(proofs)
    wrong["northline-sales"]["payload"]["challenge"] = "x" * 43
    side.engine.meet(run_id, wrong)
    assert lab.view(run_id)["events"][-1]["reason"] == "invalid_signature"
    side.engine.challenge(run_id)  # a new question: the old answers no longer fit
    side.engine.meet(run_id, proofs)
    assert lab.view(run_id)["events"][-1]["type"] == "partner_refused"
    assert not lab.view(run_id)["partner"]["proved"]


def test_a_stolen_grant_is_no_use_without_the_key():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from bouncer.core import protocol as p
    keys = {n: Ed25519PrivateKey.generate() for n in ("org", "a", "b")}
    root = policy.delegate(keys["org"], "org", "a", ["order:create"], 100, None, depth=1)
    chain = {"root": "org", "links": [root], "revoked": [],
             "keys": {n: p.public_key_of(k) for n, k in keys.items()}}
    good = policy.delegate(keys["a"], "a", "b", ["order:create"], 50, root, depth=0)
    assert policy.judge_handoff(chain, good, 0)["decision"] == "ALLOW"
    forged = policy.delegate(keys["b"], "a", "b", ["order:create"], 50, root, depth=0)
    assert policy.judge_handoff(chain, forged, 0)["reason"] == "delegation_altered"


# --- the shared workspace ------------------------------------------------------------------------

def admin(lab, who=ADMIN, **change):  # noqa: F811
    return lab.admin(AdminBody(change=change, code=lab.codes.get(who, who)))


def test_revoking_in_one_place_stops_a_waiting_refund_and_the_next_run(lab):  # noqa: F811
    waiting = begin(lab, "live", "acme-refund")
    refused(lambda: admin(lab, "Nikhil Jain", kind="revoke", agent_id="refund-assistant"),
            "not_an_administrator")
    pending = [r for r in lab.workspace()["activity"] if r["status"] == "waiting"]
    assert waiting["run_id"] in [r["run_id"] for r in pending]
    try:
        admin(lab, kind="revoke", agent_id="refund-assistant")
        after = decide(lab, waiting)  # approved, and still stopped by the last check
        assert results(after)[0][1:] == ("denied", "agent_revoked") and after["state"]["refunds"] == []
        row = next(r for r in lab.workspace()["activity"] if r["run_id"] == waiting["run_id"])
        assert (row["status"], row["reason"]) == ("denied", "agent_revoked")
        for source in ("live", "simulated"):
            assert results(begin(lab, source, "acme-refund"))[0][2] == "agent_revoked"
        lesson = lab.view(lab.start("live", TOGETHER))
        assert lesson["room"] == "lesson"
    finally:
        space = admin(lab, kind="restore", agent_id="refund-assistant")
    assert next(a for a in space["agents"] if a["agent_id"] == "refund-assistant")["status"] == "active"
    assert results(begin(lab, "live", "acme-refund"))[0][1] == "waiting"


def test_company_rules_and_tools_reach_new_and_waiting_requests(lab):  # noqa: F811
    waiting = begin(lab, "live", "acme-refund")
    try:
        admin(lab, kind="rule", rule="REFUND_LIMIT_001", field="auto_max", value=100_000 * RUPEE)
        assert results(decide(lab, waiting))[0][2] == "approval_out_of_date"
        now = next(x for x in lab.presets() if x["id"] == "acme-refund")
        assert now["rules"]["REFUND_LIMIT_001"]["auto_max"] == 100_000 * RUPEE
        refused(lambda: admin(lab, kind="rule", rule="REFUND_LIMIT_001", field="auto_max", value=-1),
                "invalid_change")
        refused(lambda: admin(lab, kind="rule", rule="NOPE_001", field="auto_max", value=1), "invalid_change")
    finally:
        admin(lab, kind="rule", rule="REFUND_LIMIT_001", field="auto_max", value=10_000 * RUPEE)
    begin(lab, "live", "email")
    admin(lab, kind="block", agent_id="mail-agent", tool="email:send")
    assert results(begin(lab, "live", "email"))[0][2] == "tool_not_permitted"
    admin(lab, kind="unblock", agent_id="mail-agent", tool="email:send")
    assert results(begin(lab, "live", "email"))[0][1] == "done"


def test_an_agent_added_by_an_administrator(lab):  # noqa: F811
    new = dict(name="Stock Clerk", owner="Paperkite Studio", tools=["order:create"])
    refused(lambda: lab.enrol(NewAgent(**new, code=lab.codes["Dev Patel"])), "not_an_administrator")
    space = lab.enrol(NewAgent(**new, code=lab.codes[ADMIN]))
    assert next(a for a in space["agents"] if a["agent_id"] == "stock-clerk")["fingerprint"]
    refused(lambda: lab.enrol(NewAgent(**new, code=lab.codes[ADMIN])), "already_registered")


@BOTH
def test_a_what_if_leaves_every_record_alone(lab, source, monkeypatch):  # noqa: F811
    monkeypatch.setattr(brain, "MODEL", "none")  # the recorded facts come without an AI
    view = begin(lab, source, "acme-refund")
    before, request = lab.workspace(), view["requests"][0]["request_id"]
    for limit in (10_000, 100_000):
        PreviewBody(request_id=request, rule="REFUND_LIMIT_001", field="auto_max", value=limit * RUPEE)
        lab.sides[source].engine.preview(view["run_id"], request, "REFUND_LIMIT_001", "auto_max",
                                         limit * RUPEE)
    told = lab.explain(view["run_id"], request)
    assert told["decision"] == "REVIEW" and told["facts"] and told["reading"]["source"] == "rules"
    after = lab.view(view["run_id"])
    assert [after[k] for k in ("events", "requests", "state", "calls", "policy")] == [
        view[k] for k in ("events", "requests", "state", "calls", "policy")]
    now = lab.workspace()
    assert [now[k] for k in ("agents", "rules", "changes", "refused")] == [
        before[k] for k in ("agents", "rules", "changes", "refused")]


def test_one_click_starts_one_run():
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from bouncer.lab import demo
    from bouncer.showcase import OURS
    one = demo.Lab()
    try:
        app = FastAPI()
        app.include_router(demo.router(one, OURS))
        web, ours = TestClient(app), {"X-Bouncer": "1"}
        body = {"source": "live", "scenario": web.get("/api/lab/state").json()["presets"][0], "key": "click-0001"}
        runs = {web.post("/api/lab/runs", json=body, headers=ours).json()["run_id"] for _ in range(3)}
        assert len(runs) == 1 and len(one.workspace()["activity"]) == 2
        shown = web.get("/api/lab/workspace").text
        assert '"signature"' not in shown and "public_key" not in shown and "code" not in shown
    finally:
        one.stop()


@BOTH
def test_the_queue_does_not_offer_a_request_that_ran_out_of_time(lab, source, monkeypatch):  # noqa: F811
    view = begin(lab, source, "acme-refund")
    row = lambda: next(r for r in lab.workspace()["activity"] if r["run_id"] == view["run_id"])  # noqa: E731
    assert row()["status"] == "waiting" and row()["binding"]
    engine = type(lab.sides[source].engine)
    if source == "simulated":
        now = engine.now
        monkeypatch.setattr(engine, "now", lambda self, control: now(self, control) + 600)
        assert (row()["status"], row()["reason"], row()["binding"]) == ("expired", "approval_expired", None)
