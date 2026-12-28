"""The online demo: private copies, limited places, and the hosted AI model."""
import json
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest
from fastapi.testclient import TestClient

from bouncer import hosted, showcase
from bouncer.invoice import brain

A, B, C = ("a" * 43, "b" * 43, "c" * 43)


class Site:
    def __init__(self):
        self.time = 0.0
        self.visitors = hosted.Visitors(lambda: self.time)
        self.http = TestClient(hosted.create_app(self.visitors))

    def get(self, who, path):
        return self.http.get(f"/api/{path}", headers={"Cookie": f"{hosted.COOKIE}={who}"})

    def post(self, who, path, body, **headers):
        return self.http.post(f"/api/{path}", json=body, headers={
            "Cookie": f"{hosted.COOKIE}={who}", "X-Bouncer": "1", **headers})


@pytest.fixture
def site(monkeypatch):
    monkeypatch.setattr(brain, "MODEL", "none")
    site = Site()
    with site.http:
        yield site


def test_visitors_do_not_affect_each_other(site):
    with ThreadPoolExecutor() as pool:  # opened at the same moment
        assert [r.status_code for r in pool.map(lambda w: site.get(w, "state"), (A, B))] == [200, 200]
    assert site.post(A, "revoke", {}).json()["state"]["revoked"]
    trick = {"text": showcase.TRICK, "agreed": 7000}
    assert site.post(A, "run", trick).json()["with"]["reason"] == "agent_revoked"
    mine = site.post(B, "run", trick).json()
    assert mine["with"]["reason"] == "more_than_agreed" and mine["without"]["paid"]
    run = mine["run"]["run_id"]
    assert site.get(B, f"runs/{run}").status_code == 200
    assert site.get(A, f"runs/{run}").status_code == 404
    assert site.post(A, "reset", {}).json()["state"]["revoked"] is False
    assert len(site.get(B, "state").json()["log"]) == 1


def test_the_two_company_story_works_with_the_codes_on_the_page(site):
    codes = site.get(A, "partners/state").json()["codes"]
    others = site.get(B, "partners/state").json()["codes"]
    assert set(codes) == {"Finance approver", "Office assistant"} and codes != others
    view = site.post(A, "partners/order", {"amount": 900_000}).json()
    order = next(o for o in view["orders"] if o["order_id"] == view["order_id"])
    review = {"order_id": order["order_id"], "decision": "approve", "binding": order["binding"]}

    def approve(code):
        return site.post(A, "partners/review", review, **{"X-Access-Code": code})

    assert approve(others["Finance approver"]).status_code == 401  # another visitor's code
    assert approve(codes["Office assistant"]).json()["answer"]["reason"] == "reviewer_not_authorized"
    assert approve(codes["Finance approver"]).json()["answer"]["decision"] == "ALLOW"
    site.post(A, "partners/control", {"kind": "withdraw"})
    view = site.post(A, "partners/pay", {}).json()
    assert view["orders"][-1]["status"] == "blocked" and view["purchases"] == []


def test_places_are_limited_and_quiet_copies_close(site, monkeypatch):
    monkeypatch.setattr(hosted, "MAX_VISITORS", 1)
    assert site.get(A, "state").status_code == 200
    world = site.visitors.open[A].worlds["invoice"][0]
    assert site.get(B, "state").status_code == 503
    site.time += hosted.IDLE_WHEN_FULL + 1
    assert site.get(B, "state").status_code == 200  # A was quiet, so B gets the place
    assert not any(thread.is_alive() for _, thread, _ in world.stack.running)
    assert site.post(A, "revoke", {}).status_code == 503
    site.time += hosted.IDLE + 1
    site.visitors.sweep()
    assert site.visitors.open == {}
    # A click after closing must not quietly start a new copy.
    assert site.post(B, "revoke", {}).status_code == 410


def test_a_busy_copy_is_never_closed(site):
    visitor = site.visitors.enter(A)
    site.time += hosted.IDLE * 2
    site.visitors.sweep()
    assert site.visitors.open == {A: visitor}


def test_strange_requests_are_refused(site):
    assert site.http.get("/api/state").status_code == 403
    assert site.get("short", "state").status_code == 403
    assert site.post(A, "run", {"text": "x" * 20_000, "agreed": 1}).status_code == 413
    assert site.visitors.open == {}
    site.get(A, "state")
    assert site.post(A, "revoke", {}, **{"X-Bouncer": "0"}).status_code == 403
    cookie = site.http.get("/").headers["set-cookie"].lower()
    assert "httponly" in cookie and "secure" in cookie and "samesite=lax" in cookie


def test_hosted_model_is_asked_and_limited(monkeypatch):
    asked = []

    def groq(url, **request):
        asked.append((url, request))
        content = json.dumps({"reason": "Paying.", "action": "pay_supplier", "amount": 70_000})
        return httpx.Response(200, request=httpx.Request("POST", url),
                              json={"choices": [{"message": {"content": content}}]})

    monkeypatch.setattr(brain, "GROQ_KEY", "test-key")
    monkeypatch.setattr(brain, "MODEL", "qwen/qwen3.8-27b")
    monkeypatch.setattr(brain.httpx, "post", groq)
    world = showcase.World(hosted.ThreadStack, ai_tries=1)
    try:
        assert world.state()["model"] == "qwen/qwen3.8-27b"
        fooled = world.run(showcase.TRICK, 7000, fooled=True)
        assert fooled["decision"]["by"] == "scripted" and not asked  # and no AI try was used
        assert fooled["without"]["paid"] and not fooled["with"]["paid"]
        first = world.run(showcase.TRICK, 7000)
        assert first["decision"]["by"] == "qwen/qwen3.8-27b"
        assert first["with"] == {"paid": False, "reason": "more_than_agreed"}
        assert world.run(showcase.HONEST, 7000)["decision"]["by"] == "scripted"
        assert world.state()["model"] is None
        assert "test-key" not in json.dumps([first, world.state()])
    finally:
        world.stop()
    (url, request), = asked
    assert url == brain.GROQ and request["headers"] == {"Authorization": "Bearer test-key"}


def test_a_refused_or_strange_answer_falls_back(monkeypatch):
    monkeypatch.setattr(brain, "GROQ_KEY", "test-key")
    monkeypatch.setattr(brain, "MODEL", "qwen/qwen3.8-27b")
    for status, body in ((429, {}), (200, {"choices": []}), (200, {})):
        monkeypatch.setattr(brain.httpx, "post", lambda url, **_: httpx.Response(
            status, json=body, request=httpx.Request("POST", url)))
        assert brain.decide(showcase.TRICK)["by"] == "scripted"


def test_each_visitor_has_their_own_lab(site):
    assert site.http.get("/lab").status_code == 200
    offer = site.get(A, "lab/state").json()
    assert offer["online"] and not any(e["runnable"] for e in offer["examples"])
    delay = next(p for p in offer["presets"] if p["id"] == "acme-delay")
    for source in ("live", "simulated"):
        view = site.post(A, "lab/runs", {"source": source, "scenario": delay, "go": True}).json()
        assert [r["status"] for r in view["requests"]] == ["done", "done"]
    assert site.get(B, "lab/state").status_code == 200
    assert site.get(B, f"lab/runs/{view['run_id']}").status_code == 404
    assert site.post(A, "lab/examples/python", {}).json()["detail"] == "only_on_your_computer"
