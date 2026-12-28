"""Security gateway: agent registry, sessions, per-action policy, audit log."""
import hmac
import json
import sqlite3
import time
from typing import Annotated, Any

import httpx
from fastapi import Body, Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import Field

from ..core import protocol as p
from ..core.store import Store
from ..core.trace import RUN, tag_run
from ..web import page

SESSION_TTL = 300
SPEND_WINDOW = 24 * 60 * 60  # rolling, so there is no midnight reset to exploit
# Everything allowed counts, including orders whose outcome is still unknown.
SPENT = ("SELECT COALESCE(SUM(amount), 0) FROM audit WHERE agent_id={agent} AND at > ? "
         "AND action='purchase:create' AND decision='ALLOW' AND execution != 'failed'")


class NewAgent(p.Strict):
    owner: Annotated[str, Field(min_length=1, max_length=80)]
    capabilities: Annotated[list[p.Capability], Field(max_length=20)]
    registration: dict[str, Any]


class AgreedOrder(p.Strict):
    amount: Annotated[int, Field(gt=0, le=10**12)]


class PolicyUpdate(p.Strict):
    max_amount: Annotated[int, Field(ge=0, le=10**12)]
    daily_max: Annotated[int, Field(ge=0, le=10**12)]


def require_secret(value: str) -> str:
    if len(value) < 32:
        raise ValueError("credentials must be at least 32 characters")
    return value


def create_app(store: Store, service: httpx.Client, service_token: str,
               admin_token: str, clock=time.time) -> FastAPI:
    require_secret(service_token)
    require_secret(admin_token)
    app = FastAPI(title="Bouncer gateway", dependencies=[Depends(tag_run)])
    service_auth = {"Authorization": f"Bearer {service_token}"}

    def now() -> int:
        return int(clock())

    def record(db, facts: dict, decision: str, reason: str) -> str:
        decision_id = p.new_nonce()
        db.execute(
            "INSERT INTO audit VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (decision_id, now(), facts.get("agent_id"),
             int(facts.get("identity_verified", False)), facts["target"],
             facts["action"], facts.get("amount"), facts.get("session_id"),
             facts.get("scope"), decision, reason, facts.get("policy_version"),
             "pending" if decision == "ALLOW" and facts["action"] == p.PURCHASE
             else "not_executed" if decision == "DENY" else "n/a"))
        store.seal(db, "audit", "decision_id", decision_id)
        if RUN.get():  # a label for the demo page, never part of a decision
            db.execute("INSERT INTO audit_runs VALUES (?,?,?)",
                       (decision_id, RUN.get(), time.time()))
        return decision_id

    def decide(facts: dict, evaluate):
        """Evaluate and record in one transaction. Any error is a denial."""
        try:
            with store.tx() as db:
                try:
                    result, decision, reason = evaluate(db, facts), "ALLOW", "allowed"
                except p.Rejected as rejection:
                    result, decision, reason = None, "DENY", rejection.reason
                decision_id = record(db, facts, decision, reason)
        except Exception:
            try:
                with store.tx() as db:
                    record(db, facts, "DENY", "internal_error")
            except Exception:
                pass  # nothing was allowed, so the action still does not happen
            return None, JSONResponse(
                {"decision": "DENY", "reason": "internal_error"}, 503)
        if decision == "DENY":
            return None, JSONResponse(
                {"decision": decision, "reason": reason, "decision_id": decision_id}, 403)
        return (result, decision_id), None

    def active_agent(db, agent_id: str):
        agent = db.execute(
            "SELECT * FROM agents WHERE agent_id=?", (agent_id,)).fetchone()
        if agent is None:
            raise p.Rejected("unknown_agent")
        return agent

    def refuse_revoked(*agents) -> None:
        if any(agent["status"] != "active" for agent in agents):
            raise p.Rejected("agent_revoked")

    def use_once(db, agent_id: str, message) -> None:
        db.execute("DELETE FROM used_nonces WHERE expires_at <= ?", (now(),))
        try:
            db.execute("INSERT INTO used_nonces VALUES (?,?,?)",
                       (agent_id, message.nonce, message.expires_at))
        except sqlite3.IntegrityError:
            raise p.Rejected("replayed") from None

    def check_order(db, request) -> None:
        """Compare with what the company agreed to pay, never with what an invoice claims."""
        if db.execute("SELECT 1 FROM agreed_orders LIMIT 1").fetchone() is None:
            return  # this company keeps no order list, so only the limits apply
        order = db.execute("SELECT unpaid FROM agreed_orders WHERE order_ref=?",
                           (request.order_ref,)).fetchone()
        if order is None:
            raise p.Rejected("no_matching_order")
        if order["unpaid"] == 0:
            raise p.Rejected("order_already_paid")
        if request.amount > order["unpaid"]:
            raise p.Rejected("more_than_agreed")

    # --- agent-facing -----------------------------------------------------

    @app.get("/health")
    def health():
        return {"ok": True}

    @app.get("/agents/{agent_id}")
    def lookup(agent_id: str):
        found = store.rows(
            "SELECT agent_id, public_key, status FROM agents WHERE agent_id=?", (agent_id,))
        if not found:
            raise HTTPException(404, "unknown_agent")
        return found[0]

    @app.post("/sessions")
    def open_session(chain: Annotated[list[Any], Body()]):
        facts = {"target": "gateway", "action": "session:open"}

        def evaluate(db, facts):
            if len(chain) != len(p.STEPS):
                raise p.Rejected("malformed_request")
            hello = p.parse(p.HandshakeMessage, chain[0])
            facts["agent_id"] = hello.sender
            initiator = active_agent(db, hello.sender)
            responder = active_agent(db, hello.recipient)
            keys = {a["agent_id"]: a["public_key"] for a in (initiator, responder)}
            messages = p.verify_chain(chain, hello.sender, hello.recipient, keys, now())
            facts["identity_verified"] = True
            refuse_revoked(initiator, responder)
            for message in messages:
                use_once(db, message.sender, message)
            # Requested AND granted by the peer AND permitted by the administrator.
            scope = sorted(set(messages[0].capabilities)
                           & set(messages[3].capabilities)
                           & set(json.loads(initiator["capabilities"])))
            session = {"session_id": p.new_nonce(), "capabilities": scope,
                       "expires_at": now() + SESSION_TTL}
            facts.update(session_id=session["session_id"], scope=json.dumps(scope))
            db.execute("INSERT INTO sessions VALUES (?,?,?,?,?,?)",
                       (session["session_id"], hello.sender, hello.recipient,
                        json.dumps(scope), now(), session["expires_at"]))
            return session

        allowed, denial = decide(facts, evaluate)
        return denial or allowed[0]

    @app.post("/purchases")
    def purchase(envelope: Annotated[Any, Body()]):
        facts = {"target": "purchase-service", "action": p.PURCHASE}

        def evaluate(db, facts):
            request = p.parse(p.PurchaseRequest, envelope)
            facts.update(agent_id=request.agent_id, amount=request.amount,
                         session_id=request.session_id)
            agent = active_agent(db, request.agent_id)
            if not p.signature_ok(agent["public_key"], envelope):
                raise p.Rejected("invalid_signature")
            facts["identity_verified"] = True
            refuse_revoked(agent)
            p.check_window(request, now())
            use_once(db, request.agent_id, request)
            session = db.execute("SELECT * FROM sessions WHERE session_id=?",
                                 (request.session_id,)).fetchone()
            if session is None or session["initiator"] != request.agent_id:
                raise p.Rejected("invalid_session")
            facts["scope"] = session["capabilities"]
            if now() >= session["expires_at"]:
                raise p.Rejected("session_expired")
            refuse_revoked(active_agent(db, session["responder"]))
            if p.PURCHASE not in json.loads(session["capabilities"]):
                raise p.Rejected("missing_capability")
            # Administrators can narrow an agent's rights during a session.
            if p.PURCHASE not in json.loads(agent["capabilities"]):
                raise p.Rejected("missing_capability")
            policy = db.execute("SELECT * FROM policies WHERE capability=?",
                                (p.PURCHASE,)).fetchone()
            if policy is None:
                raise p.Rejected("no_policy")
            facts["policy_version"] = policy["version"]
            check_order(db, request)
            if request.amount > policy["max_amount"]:
                raise p.Rejected("amount_exceeds_limit")
            spent = db.execute(SPENT.format(agent="?"),
                               (request.agent_id, now() - SPEND_WINDOW)).fetchone()[0]
            if spent + request.amount > policy["daily_max"]:
                raise p.Rejected("daily_limit_exceeded")
            db.execute("UPDATE agreed_orders SET unpaid=unpaid-? WHERE order_ref=?",
                       (request.amount, request.order_ref))
            return {"agent_id": request.agent_id, "supplier_id": session["responder"],
                    "item": request.item, "amount": request.amount}

        allowed, denial = decide(facts, evaluate)
        if denial:
            return denial
        order, decision_id = allowed
        try:
            response = service.post("/purchases", headers=service_auth,
                                    json={"decision_id": decision_id, **order})
            # Only a 4xx proves nothing was bought; anything else stays counted.
            execution = ("executed" if response.status_code == 201
                         else "failed" if 400 <= response.status_code < 500
                         else "unknown")
        except httpx.HTTPError:
            execution = "unknown"  # it may have reached the service before failing
        with store.tx() as db:
            db.execute("UPDATE audit SET execution=? WHERE decision_id=?",
                       (execution, decision_id))
            store.seal(db, "audit", "decision_id", decision_id)
        body = {"decision": "ALLOW", "reason": "allowed",
                "decision_id": decision_id, "execution": execution}
        return JSONResponse(body, 201 if execution == "executed" else 502)

    # --- administrator ----------------------------------------------------

    def admin(x_admin_token: Annotated[str, Header()] = ""):
        if not hmac.compare_digest(x_admin_token.encode(), admin_token.encode()):
            raise HTTPException(401, "admin_token_required")

    guarded = [Depends(admin)]

    def record_admin(db, action: str, agent_id: str | None = None, version=None):
        record(db, {"target": "gateway", "action": action, "agent_id": agent_id,
                    "policy_version": version}, "ALLOW", "admin_action")

    @app.post("/admin/agents", status_code=201, dependencies=guarded)
    def register(body: NewAgent):
        try:
            claim = p.parse(p.Registration, body.registration)
        except p.Rejected as rejection:
            raise HTTPException(400, rejection.reason) from None
        if not p.signature_ok(claim.public_key, body.registration):
            raise HTTPException(400, "key_possession_not_proven")
        try:
            with store.tx() as db:
                db.execute("INSERT INTO agents VALUES (?,?,?,?,'active',?,NULL)",
                           (claim.agent_id, body.owner, claim.public_key,
                            json.dumps(sorted(set(body.capabilities))), now()))
                record_admin(db, "admin:register", claim.agent_id)
        except sqlite3.IntegrityError:
            raise HTTPException(409, "agent_or_key_already_registered") from None
        return {"agent_id": claim.agent_id, "status": "active"}

    @app.post("/admin/orders", status_code=201, dependencies=guarded)
    def agree(body: AgreedOrder):
        order_ref = p.new_nonce()
        with store.tx() as db:
            db.execute("INSERT INTO agreed_orders VALUES (?,?,?)",
                       (order_ref, body.amount, body.amount))
            record_admin(db, "admin:order")
        return {"order_ref": order_ref}

    @app.post("/admin/agents/{agent_id}/revoke", dependencies=guarded)
    def revoke(agent_id: str):
        with store.tx() as db:
            changed = db.execute(
                "UPDATE agents SET status='revoked', revoked_at=? "
                "WHERE agent_id=? AND status='active'", (now(), agent_id)).rowcount
            if changed:
                record_admin(db, "admin:revoke", agent_id)
        if not changed:
            raise HTTPException(404, "no_active_agent")
        return {"agent_id": agent_id, "status": "revoked"}

    @app.put("/admin/policy", dependencies=guarded)
    def set_policy(body: PolicyUpdate):
        with store.tx() as db:
            db.execute(
                "INSERT INTO policies VALUES (?,?,?,1) ON CONFLICT(capability) DO UPDATE "
                "SET max_amount=excluded.max_amount, daily_max=excluded.daily_max, "
                "version=version+1", (p.PURCHASE, body.max_amount, body.daily_max))
            policy = dict(db.execute("SELECT * FROM policies WHERE capability=?",
                                     (p.PURCHASE,)).fetchone())
            record_admin(db, "admin:policy", version=policy["version"])
        return policy

    @app.get("/admin/audit", dependencies=guarded)
    def audit(agent_id: str | None = None, decision: str | None = None,
              reason: str | None = None,
              limit: Annotated[int, Query(ge=1, le=1000)] = 200):
        return store.rows(
            "SELECT * FROM audit WHERE (?1 IS NULL OR agent_id=?1) "
            "AND (?2 IS NULL OR decision=?2) AND (?3 IS NULL OR reason=?3) "
            "ORDER BY rowid DESC LIMIT ?4", (agent_id, decision, reason, limit))

    @app.get("/admin/runs/{run_id}", dependencies=guarded)
    def one_run(run_id: str):
        """Only what the gateway and the purchase service recorded for one run."""
        try:
            response = service.get("/events", params={"run_id": run_id}, headers=service_auth)
            response.raise_for_status()
            calls = response.json()["calls"]
        except (httpx.HTTPError, ValueError, KeyError):
            calls = None  # shown as unavailable, never as "not executed"
        return {
            "audit": store.rows(
                "SELECT a.decision_id, r.at, a.agent_id, a.identity_verified, a.action, "
                "a.amount, a.scope, a.decision, a.reason, a.policy_version, a.execution "
                "FROM audit a JOIN audit_runs r ON r.decision_id=a.decision_id "
                "WHERE r.run_id=? ORDER BY a.rowid", (run_id,)),
            "service_calls": calls,
        }

    @app.get("/admin/overview", dependencies=guarded)
    def overview():
        try:
            response = service.get("/events", headers=service_auth)
            response.raise_for_status()
            events = response.json()
        except (httpx.HTTPError, ValueError):
            events = None  # shown as unavailable, never as zero
        return {
            "now": now(),
            "agents": store.rows(
                f"SELECT *, ({SPENT.format(agent='agents.agent_id')}) AS spent "
                "FROM agents ORDER BY created_at, agent_id", (now() - SPEND_WINDOW,)),
            "sessions": store.rows(
                "SELECT s.* FROM sessions s JOIN agents a ON a.agent_id=s.initiator "
                "JOIN agents b ON b.agent_id=s.responder WHERE s.expires_at > ? "
                "AND a.status='active' AND b.status='active' "
                "ORDER BY s.created_at DESC", (now(),)),
            "policies": store.rows("SELECT * FROM policies"),
            "counts": {row["decision"]: row["n"] for row in store.rows(
                "SELECT decision, COUNT(*) n FROM audit WHERE action=? GROUP BY decision",
                (p.PURCHASE,))},
            "attempted_blocked_value": store.rows(
                "SELECT COALESCE(SUM(amount), 0) AS n FROM audit "
                "WHERE action=? AND decision='DENY'", (p.PURCHASE,))[0]["n"],
            "service": events,
            "records": store.check_seals("audit", "decision_id"),
        }

    @app.get("/", response_class=HTMLResponse)
    def dashboard():
        return page("dashboard.html")

    return app
