"""Gateway for two companies whose agents trade with each other.

One order goes through up to three separately recorded steps: the agent submits it, a
person approves it, and the agent comes back to execute it. Everything is checked again
at execution, so an approval never outlives the trust it was based on.
"""
import hashlib
import hmac
import json
import sqlite3
import time
from typing import Annotated, Any, Literal

import httpx
from fastapi import Body, Depends, FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import Field

from ..core import passport as pp
from ..core import protocol as p
from ..core.store import SEALS, Database
from ..core.trace import RUN, tag_run
from ..invoice.gateway import require_secret

SESSION_TTL = 15 * 60
REVIEW_TTL = 10 * 60    # how long an order waits for a person
APPROVAL_TTL = 5 * 60   # how long an approval can be used
SPEND_WINDOW = 24 * 60 * 60
SCHEMA = """
CREATE TABLE IF NOT EXISTS orgs (org TEXT PRIMARY KEY, name TEXT NOT NULL, issuer_key TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS people (
    name TEXT PRIMARY KEY, org TEXT NOT NULL, role TEXT NOT NULL, code_hash TEXT NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS policies (
    org TEXT PRIMARY KEY, capabilities TEXT NOT NULL, review_above INTEGER NOT NULL,
    max_amount INTEGER NOT NULL, daily_max INTEGER NOT NULL, version INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS partners (
    org TEXT NOT NULL, partner TEXT NOT NULL, status TEXT NOT NULL, PRIMARY KEY (org, partner));
CREATE TABLE IF NOT EXISTS passports (
    passport_id TEXT PRIMARY KEY, org TEXT NOT NULL, agent_id TEXT NOT NULL, body TEXT NOT NULL,
    status TEXT NOT NULL, run_id TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS used_nonces (
    agent_id TEXT NOT NULL, nonce TEXT NOT NULL, expires_at INTEGER NOT NULL,
    PRIMARY KEY (agent_id, nonce));
CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY, buyer_org TEXT NOT NULL, supplier_org TEXT NOT NULL,
    buyer TEXT NOT NULL, supplier TEXT NOT NULL, buyer_key TEXT NOT NULL,
    buyer_passport TEXT NOT NULL, supplier_passport TEXT NOT NULL, capabilities TEXT NOT NULL,
    withheld TEXT NOT NULL, expires_at INTEGER NOT NULL, run_id TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS orders (
    order_id TEXT PRIMARY KEY, org TEXT NOT NULL, partner_org TEXT NOT NULL, buyer TEXT NOT NULL,
    supplier TEXT NOT NULL, session_id TEXT NOT NULL, action TEXT NOT NULL, item TEXT NOT NULL,
    amount INTEGER NOT NULL, currency TEXT NOT NULL, terms TEXT NOT NULL,
    policy_version TEXT NOT NULL, binding TEXT NOT NULL, status TEXT NOT NULL,
    policy_reason TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
    reviewer TEXT, run_id TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS events (
    event_id TEXT PRIMARY KEY, at REAL NOT NULL, run_id TEXT NOT NULL, action TEXT NOT NULL,
    decision TEXT NOT NULL, reason TEXT NOT NULL, org TEXT, partner_org TEXT, agent_id TEXT,
    claimed_agent TEXT, partner_agent TEXT, actor TEXT, order_id TEXT, session_ref TEXT,
    amount INTEGER, currency TEXT, policy_version TEXT, capabilities TEXT, execution TEXT NOT NULL)
""" + SEALS


class OrderRequest(p.Strict):
    type: Literal["order"]
    agent_id: p.AgentId
    supplier_id: p.AgentId
    session_id: p.Nonce
    order_id: p.Nonce  # stays the same when the agent retries; the nonce does not
    action: p.Capability
    item: Annotated[str, Field(pattern=r"^[\w .,-]{1,80}$")]
    amount: Annotated[int, Field(ge=0, le=10**12)]  # in paise
    currency: Literal["INR"]
    nonce: p.Nonce
    issued_at: int
    expires_at: int


class SessionRequest(p.Strict):
    buyer_passport: dict[str, Any]
    supplier_passport: dict[str, Any]
    chain: Annotated[list[Any], Field(max_length=4)]


class Review(p.Strict):
    decision: Literal["approve", "reject"]
    binding: str  # what the reviewer was shown


class Policy(p.Strict):
    capabilities: Annotated[list[p.Capability], Field(max_length=20)]
    review_above: Annotated[int, Field(ge=0, le=10**12)]
    max_amount: Annotated[int, Field(ge=0, le=10**12)]
    daily_max: Annotated[int, Field(ge=0, le=10**12)]


class Partner(p.Strict):
    status: Literal["active", "withdrawn"]


def hash_code(code: str) -> str:
    return hashlib.sha256(code.encode()).hexdigest()


def fingerprint_of(facts: dict) -> str:
    return hashlib.sha256(p.canonical(facts)).hexdigest()


class PartnerStore(Database):
    """`config` is the local trust setup. It holds public keys and code hashes only."""

    def __init__(self, path: str, config: dict):
        super().__init__(path, SCHEMA)
        with self.tx() as db:
            for org, about in config["orgs"].items():
                db.execute("INSERT OR IGNORE INTO orgs VALUES (?,?,?)",
                           (org, about["name"], about["issuer_key"]))
                rules = Policy.model_validate(about["policy"])
                db.execute("INSERT OR IGNORE INTO policies VALUES (?,?,?,?,?,1)", (
                    org, json.dumps(rules.capabilities), rules.review_above, rules.max_amount,
                    rules.daily_max))
                for partner in about["trusts"]:
                    db.execute("INSERT OR IGNORE INTO partners VALUES (?,?,'active')", (org, partner))
            for person in config["people"]:
                db.execute("INSERT OR IGNORE INTO people VALUES (?,?,?,?)", (
                    person["name"], person["org"], person["role"], person["code_hash"]))


def create_app(store: PartnerStore, service: httpx.Client, service_token: str,
               clock=time.time) -> FastAPI:
    require_secret(service_token)
    app = FastAPI(title="Bouncer partner gateway", dependencies=[Depends(tag_run)])
    service_auth = {"Authorization": f"Bearer {service_token}"}

    def now() -> int:
        return int(clock())

    def record(db, facts: dict, decision: str, reason: str) -> str:
        event_id, session = p.new_nonce(), facts.get("session_id")
        db.execute(f"INSERT INTO events VALUES ({','.join('?' * 19)})", (
            event_id, facts.get("at", clock()), RUN.get(), facts["action"], decision, reason,
            facts.get("org"), facts.get("partner_org"), facts.get("agent_id"),
            facts.get("claimed_agent"), facts.get("partner_agent"), facts.get("actor"),
            facts.get("order_id"), hash_code(session)[:12] if session else None,
            facts.get("amount"), facts.get("currency"), facts.get("policy_version"),
            json.dumps(facts["capabilities"]) if "capabilities" in facts else None,
            facts.get("execution", "not_executed")))
        store.seal(db, "events", "event_id", event_id)
        return event_id

    def decide(facts: dict, evaluate):
        """Evaluate and record in one transaction. Any error is a denial."""
        try:
            with store.tx() as db:
                result, decision, reason = {}, "DENY", ""
                try:
                    result = evaluate(db, facts)
                    decision, reason = result.pop("decision", "ALLOW"), result.pop("reason", "allowed")
                except p.Rejected as rejection:
                    reason = rejection.reason
                event_id = record(db, facts, decision, reason)
        except Exception:
            try:
                with store.tx() as db:
                    record(db, facts | {"execution": "unknown" if facts.get("sent")
                                        else "not_executed"}, "DENY", "internal_error")
            except Exception:
                pass  # nothing more was allowed, so it is still a denial
            return JSONResponse({"decision": "DENY", "reason": "internal_error"}, 503)
        code = {"ALLOW": 200, "REVIEW": 202, "DENY": 403}[decision]
        return JSONResponse({"decision": decision, "reason": reason, "event_id": event_id,
                             "execution": facts.get("execution", "not_executed"), **result}, code)

    def use_once(db, agent_id: str, message) -> None:
        db.execute("DELETE FROM used_nonces WHERE expires_at <= ?", (now(),))
        try:
            db.execute("INSERT INTO used_nonces VALUES (?,?,?)",
                       (agent_id, message.nonce, message.expires_at))
        except sqlite3.IntegrityError:
            raise p.Rejected("replayed") from None

    def one(db, sql: str, *args):
        return db.execute(sql, args).fetchone()

    def policy_of(db, org: str):
        policy = one(db, "SELECT * FROM policies WHERE org=?", org)
        if policy is None:
            raise p.Rejected("no_policy")
        return policy

    def version(db, org: str, partner: str) -> str:
        return f"{policy_of(db, org)['version']}.{policy_of(db, partner)['version']}"

    def check_partners(db, org: str, partner: str) -> None:
        """Each company decides for itself; both must currently say yes."""
        for a, b in ((org, partner), (partner, org)):
            row = one(db, "SELECT status FROM partners WHERE org=? AND partner=?", a, b)
            if row is None:
                raise p.Rejected("partner_not_trusted")
            if row["status"] != "active":
                raise p.Rejected("partner_access_withdrawn")

    def check_passport(db, passport_id: str) -> None:
        row = one(db, "SELECT status, body FROM passports WHERE passport_id=?", passport_id)
        if row is None:
            raise p.Rejected("status_unavailable")
        if row["status"] != "active":
            raise p.Rejected("passport_revoked")
        if now() >= json.loads(row["body"])["expires_at"]:
            raise p.Rejected("passport_expired")

    # --- agent-facing -----------------------------------------------------

    @app.get("/health")
    def health():
        return {"ok": True}

    @app.post("/sessions")
    def open_session(body: Annotated[Any, Body()]):
        def evaluate(db, facts):
            try:
                request = SessionRequest.model_validate(body)
            except ValueError:
                raise p.Rejected("malformed_request") from None
            issuers = {r["org"]: r["issuer_key"] for r in db.execute("SELECT * FROM orgs")}
            passports, problem = [], None
            for envelope, column in ((request.buyer_passport, "org"),
                                     (request.supplier_passport, "partner_org")):
                try:
                    passports.append(pp.verify(envelope, issuers, now()))
                    facts[column] = passports[-1].issuer
                except p.Rejected as rejection:
                    problem = problem or rejection
            if problem:
                raise problem
            buyer, supplier = passports
            facts["claimed_agent"] = buyer.agent_id
            if buyer.issuer == supplier.issuer:
                raise p.Rejected("identity_mismatch")
            if len(request.chain) != len(p.STEPS):
                raise p.Rejected("malformed_request")
            # The keys come from the passports, so the signatures prove possession.
            messages = p.verify_chain(request.chain, buyer.agent_id, supplier.agent_id, {
                buyer.agent_id: buyer.public_key, supplier.agent_id: supplier.public_key}, now())
            facts.update(agent_id=buyer.agent_id, claimed_agent=None,
                         partner_agent=supplier.agent_id)
            for passport in passports:
                check_passport(db, passport.passport_id)
            check_partners(db, buyer.issuer, supplier.issuer)
            for message in messages:
                use_once(db, message.sender, message)
            allowed_by = {
                "buyer_passport": buyer.capabilities, "supplier_passport": supplier.capabilities,
                "supplier_offer": messages[3].capabilities,
                "buyer_policy": json.loads(policy_of(db, buyer.issuer)["capabilities"]),
                "supplier_policy": json.loads(policy_of(db, supplier.issuer)["capabilities"])}
            withheld = {c: [who for who, has in allowed_by.items() if c not in has]
                        for c in sorted(set(messages[0].capabilities))}
            scope = [c for c, missing in withheld.items() if not missing]
            withheld = {c: missing for c, missing in withheld.items() if missing}
            session_id, expires = p.new_nonce(), now() + SESSION_TTL
            facts.update(session_id=session_id, capabilities=scope)
            db.execute(f"INSERT INTO sessions VALUES ({','.join('?' * 12)})", (
                session_id, buyer.issuer, supplier.issuer, buyer.agent_id, supplier.agent_id,
                buyer.public_key, buyer.passport_id, supplier.passport_id, json.dumps(scope),
                json.dumps(withheld), expires, RUN.get()))
            return {"session_id": session_id, "capabilities": scope, "withheld": withheld,
                    "expires_at": expires}

        return decide({"action": "session:open"}, evaluate)

    def check_order(db, request: OrderRequest, session) -> None:
        """Every condition that must hold right now, for a first try and at execution."""
        check_passport(db, session["buyer_passport"])
        check_passport(db, session["supplier_passport"])
        check_partners(db, session["buyer_org"], session["supplier_org"])
        if now() >= session["expires_at"]:
            raise p.Rejected("session_expired")
        ours, theirs = policy_of(db, session["buyer_org"]), policy_of(db, session["supplier_org"])
        if any(request.action not in json.loads(source["capabilities"])
               for source in (session, ours, theirs)):
            raise p.Rejected("missing_capability")
        if request.action != p.PURCHASE or request.amount == 0:
            raise p.Rejected("unsupported_action")
        if request.amount > min(ours["max_amount"], theirs["max_amount"]):
            raise p.Rejected("amount_exceeds_limit")
        spent = one(db, "SELECT COALESCE(SUM(amount), 0) AS n FROM orders WHERE org=? AND "
                    "created_at > ? AND status IN ('executed','unknown') AND order_id != ?",
                    session["buyer_org"], now() - SPEND_WINDOW, request.order_id)["n"]
        if spent + request.amount > ours["daily_max"]:
            raise p.Rejected("daily_limit_exceeded")

    def binding_of(session, terms: str, policy_version: str) -> str:
        return fingerprint_of({
            "terms": terms, "buyer_passport": session["buyer_passport"],
            "supplier_passport": session["supplier_passport"], "policy_version": policy_version})

    def review_again(db, order, session, current: str) -> None:
        db.execute("UPDATE orders SET status='pending', reviewer=NULL, policy_version=?, binding=?, "
                   "expires_at=? WHERE order_id=?", (
                       current, binding_of(session, order["terms"], current),
                       now() + REVIEW_TTL, order["order_id"]))

    def set_status(db, order_id: str, status: str) -> None:
        db.execute("UPDATE orders SET status=? WHERE order_id=?", (status, order_id))

    def send(db, facts: dict, request: OrderRequest) -> None:
        """Buy it. The transaction stays open, so a withdrawal lands before or after, never during.

        shortcut: a slow purchase service holds up every other request for up to its 3-second
        timeout; reserve the order and send outside the transaction before real traffic.
        """
        facts.update(at=clock(), sent=True)
        try:
            response = service.post("/purchases", headers=service_auth, json={
                "decision_id": request.order_id, "agent_id": request.agent_id,
                "supplier_id": request.supplier_id, "item": request.item,
                "amount": request.amount, "currency": request.currency})
            facts["execution"] = ("executed" if response.status_code == 201
                                  else "failed" if 400 <= response.status_code < 500 else "unknown")
        except httpx.HTTPError:
            facts["execution"] = "unknown"  # it may have arrived; retrying the same order is safe
        set_status(db, request.order_id, facts["execution"])

    @app.post("/orders")
    def order(envelope: Annotated[Any, Body()]):
        def evaluate(db, facts):
            request = p.parse(OrderRequest, envelope)
            facts.update(claimed_agent=request.agent_id, order_id=request.order_id,
                         amount=request.amount, currency=request.currency)
            session = one(db, "SELECT * FROM sessions WHERE session_id=?", request.session_id)
            if session is None:
                raise p.Rejected("invalid_session")
            facts.update(org=session["buyer_org"], partner_org=session["supplier_org"],
                         session_id=request.session_id)
            if (request.agent_id != session["buyer"]
                    or not p.signature_ok(session["buyer_key"], envelope)):
                raise p.Rejected("invalid_signature")
            facts.update(agent_id=request.agent_id, claimed_agent=None,
                         partner_agent=session["supplier"])
            if request.supplier_id != session["supplier"]:
                raise p.Rejected("identity_mismatch")
            p.check_window(request, now())
            use_once(db, request.agent_id, request)
            if request.action != p.PURCHASE:
                facts["action"] = request.action
            terms = fingerprint_of(request.model_dump(
                exclude={"type", "nonce", "issued_at", "expires_at"}))
            current = facts["policy_version"] = version(
                db, session["buyer_org"], session["supplier_org"])
            known = one(db, "SELECT * FROM orders WHERE order_id=?", request.order_id)
            status = known["status"] if known else None
            if known:
                if known["terms"] != terms:
                    raise p.Rejected("order_changed")
                if status == "executed":  # a retry is told the result; nothing is bought again
                    facts.update(action="order:retry", execution="already_executed")
                    return {"reason": "already_executed", "status": status}
                if status != "pending":
                    facts["action"] = "order:execute"
            try:
                check_order(db, request, session)
            except p.Rejected:
                if status == "approved":  # the approval is spent, even if trust is restored
                    set_status(db, request.order_id, "blocked")
                raise
            if known is None:
                review = request.amount > policy_of(db, session["buyer_org"])["review_above"]
                db.execute(f"INSERT INTO orders VALUES ({','.join('?' * 19)})", (
                    request.order_id, session["buyer_org"], session["supplier_org"],
                    session["buyer"], session["supplier"], request.session_id, request.action,
                    request.item, request.amount, request.currency, terms, current,
                    binding_of(session, terms, current), "pending" if review else "sending",
                    "above_review_limit" if review else "within_limits", now(),
                    now() + REVIEW_TTL, None, RUN.get()))
                if review:
                    return {"decision": "REVIEW", "reason": "above_review_limit",
                            "status": "pending"}
                facts["action"], reason = "order:execute", "within_limits"
            elif status in ("pending", "approved") and now() >= known["expires_at"]:
                set_status(db, request.order_id, "expired")
                raise p.Rejected("approval_expired")
            elif status in ("pending", "approved") and known["policy_version"] != current:
                review_again(db, known, session, current)
                raise p.Rejected("policy_changed")
            elif status == "pending":
                return {"decision": "REVIEW", "reason": "awaiting_approval", "status": status}
            elif status in ("approved", "unknown"):
                reason = "approved" if status == "approved" else "retry_after_unknown_result"
            else:
                raise p.Rejected({"rejected": "approval_rejected", "expired": "approval_expired"}
                                 .get(status, "approval_used"))
            send(db, facts, request)
            return {"reason": reason, "status": facts["execution"]}

        return decide({"action": "order:submit"}, evaluate)

    # --- people -----------------------------------------------------------

    def person(x_access_code: Annotated[str, Header()] = ""):
        """Who is asking comes from the code alone. No caller can state its own role."""
        wanted = hash_code(x_access_code)
        for row in store.rows("SELECT name, org, role, code_hash FROM people"):
            if hmac.compare_digest(row.pop("code_hash"), wanted):
                return row
        raise HTTPException(401, "access_code_required")

    def admin(who: Annotated[dict, Depends(person)]):
        if who["role"] != "admin":
            raise HTTPException(403, "administrator_required")
        return who

    Person, Admin = Annotated[dict, Depends(person)], Annotated[dict, Depends(admin)]

    @app.get("/me")
    def me(who: Person):
        return who

    @app.post("/orders/{order_id}/review")
    def review(order_id: str, body: Review, who: Person):
        def evaluate(db, facts):
            found = one(db, "SELECT * FROM orders WHERE order_id=?", order_id)
            if found is None:
                raise p.Rejected("unknown_order")
            facts.update(org=found["org"], partner_org=found["partner_org"], order_id=order_id,
                         amount=found["amount"], currency=found["currency"],
                         agent_id=found["buyer"], partner_agent=found["supplier"],
                         session_id=found["session_id"], policy_version=found["policy_version"])
            if who["role"] != "reviewer" or who["org"] != found["org"]:
                raise p.Rejected("reviewer_not_authorized")
            if found["status"] != "pending":
                raise p.Rejected("not_awaiting_review")
            if now() >= found["expires_at"]:
                set_status(db, order_id, "expired")
                raise p.Rejected("approval_expired")
            session = one(db, "SELECT * FROM sessions WHERE session_id=?", found["session_id"])
            current = version(db, found["org"], found["partner_org"])
            if current != found["policy_version"]:
                review_again(db, found, session, current)
                raise p.Rejected("policy_changed")
            if not hmac.compare_digest(body.binding.encode(), found["binding"].encode()):
                raise p.Rejected("details_changed")
            status = "approved" if body.decision == "approve" else "rejected"
            db.execute("UPDATE orders SET status=?, reviewer=?, expires_at=? WHERE order_id=?",
                       (status, who["name"], now() + APPROVAL_TTL, order_id))
            return {"reason": status, "status": status}

        return decide({"action": f"order:{body.decision}", "actor": who["name"]}, evaluate)

    def record_admin(db, who: dict, action: str, reason: str, **facts) -> None:
        record(db, {"action": action, "org": who["org"], "actor": who["name"], **facts},
               "ALLOW", reason)

    @app.post("/passports", status_code=201)
    def register(envelope: Annotated[dict, Body()], who: Admin):
        with store.tx() as db:
            key = one(db, "SELECT issuer_key FROM orgs WHERE org=?", who["org"])["issuer_key"]
            try:  # only this company's own key counts here
                passport = pp.verify(envelope, {who["org"]: key}, now())
                db.execute("INSERT INTO passports VALUES (?,?,?,?,'active',?)", (
                    passport.passport_id, who["org"], passport.agent_id,
                    json.dumps(envelope["payload"]), RUN.get()))
            except p.Rejected as rejection:
                raise HTTPException(400, rejection.reason) from None
            except sqlite3.IntegrityError:
                raise HTTPException(409, "passport_already_registered") from None
            record_admin(db, who, "admin:issue", "issued", agent_id=passport.agent_id)
        return {"passport_id": passport.passport_id, "status": "active"}

    @app.post("/passports/{passport_id}/revoke")
    def revoke(passport_id: str, who: Admin):
        with store.tx() as db:
            row = one(db, "SELECT agent_id FROM passports WHERE passport_id=? AND org=? "
                      "AND status='active'", passport_id, who["org"])
            if row is None:
                raise HTTPException(404, "no_active_passport")
            db.execute("UPDATE passports SET status='revoked' WHERE passport_id=?", (passport_id,))
            record_admin(db, who, "admin:revoke", "revoked", agent_id=row["agent_id"])
        return {"passport_id": passport_id, "status": "revoked"}

    @app.put("/partners/{partner}")
    def set_partner(partner: str, body: Partner, who: Admin):
        with store.tx() as db:
            if partner == who["org"] or not one(db, "SELECT 1 FROM orgs WHERE org=?", partner):
                raise HTTPException(404, "unknown_partner")
            db.execute("INSERT INTO partners VALUES (?,?,?) ON CONFLICT(org, partner) "
                       "DO UPDATE SET status=excluded.status", (who["org"], partner, body.status))
            record_admin(db, who, "admin:withdraw" if body.status == "withdrawn" else "admin:trust",
                         body.status, partner_org=partner)
        return {"org": who["org"], "partner": partner, "status": body.status}

    @app.put("/policy")
    def set_policy(body: Policy, who: Admin):
        with store.tx() as db:
            db.execute("UPDATE policies SET capabilities=?, review_above=?, max_amount=?, "
                       "daily_max=?, version=version+1 WHERE org=?", (
                           json.dumps(body.capabilities), body.review_above, body.max_amount,
                           body.daily_max, who["org"]))
            changed = dict(policy_of(db, who["org"]))
            record_admin(db, who, "admin:policy", "policy_updated",
                         policy_version=str(changed["version"]))
        return changed

    # --- reading, always limited to the reader's own company --------------

    @app.get("/events")
    def events(who: Person, run_id: str | None = None):
        rows = store.rows(
            "SELECT * FROM (SELECT rowid AS n, * FROM events WHERE (org=?1 OR partner_org=?1) "
            "AND (?2 IS NULL OR run_id=?2) ORDER BY rowid DESC LIMIT 500) ORDER BY n",
            (who["org"], run_id))
        for row in rows:
            row["capabilities"] = json.loads(row["capabilities"]) if row["capabilities"] else None
        return rows

    @app.get("/overview")
    def overview(who: Person, run_id: str):
        org = who["org"]
        orders = store.rows("SELECT * FROM orders WHERE (org=?1 OR partner_org=?1) AND run_id=?2 "
                            "ORDER BY rowid", (org, run_id))
        try:
            response = service.get("/events", headers=service_auth, params={"run_id": run_id})
            response.raise_for_status()
            mine = {row["order_id"] for row in store.rows(
                "SELECT order_id FROM orders WHERE org=?1 OR partner_org=?1", (org,))}
            answer = response.json()
            # shortcut: the service returns its last 100 purchases; look orders up by ID before
            # a company can make more than that in a day.
            purchases = [row for row in answer["purchases"] if row["decision_id"] in mine]
            # Callers without the password are unknown, so they belong to no company.
            calls = [row for row in answer["calls"]
                     if row["decision_id"] is None or row["decision_id"] in mine]
        except (httpx.HTTPError, ValueError, KeyError):
            purchases = calls = None  # shown as unavailable, never as "nothing bought"
        sessions = store.rows("SELECT * FROM sessions WHERE (buyer_org=?1 OR supplier_org=?1) "
                              "AND run_id=?2 ORDER BY rowid DESC LIMIT 1", (org, run_id))
        session = sessions[0] if sessions else None
        used = {session["buyer_passport"], session["supplier_passport"]} if session else set()
        # For each company in this session: does the other one currently trust it?
        pair = (session["buyer_org"], session["supplier_org"]) if session else ()
        trust = {row["partner"]: row["status"] for row in store.rows("SELECT * FROM partners")
                 if row["org"] in pair and row["partner"] in pair}
        passports = []
        for row in store.rows(
                "SELECT x.*, o.name FROM passports x JOIN orgs o ON o.org=x.org WHERE x.run_id=?2 "
                "AND (x.org=?1 OR EXISTS (SELECT 1 FROM partners t WHERE t.org=?1 "
                "AND t.partner=x.org)) ORDER BY x.rowid", (org, run_id)):
            body = json.loads(row["body"])
            passports.append({
                "passport_id": row["passport_id"], "org": row["org"], "org_name": row["name"],
                "agent_id": row["agent_id"], "key_fingerprint": pp.fingerprint(body["public_key"]),
                "declared": body["capabilities"], "expires_at": body["expires_at"],
                "issuer_verified": True,  # only verified passports are ever stored
                "possession_proven": row["passport_id"] in used,
                "status": "expired" if row["status"] == "active" and now() >= body["expires_at"]
                          else row["status"],
                "partner_trust": trust.get(row["org"], "none")})
        return {
            "org": org, "now": now(), "passports": passports, "orders": orders,
            "names": {r["org"]: r["name"] for r in store.rows("SELECT org, name FROM orgs")},
            "session": session and {
                "capabilities": json.loads(session["capabilities"]),
                "withheld": json.loads(session["withheld"]), "expires_at": session["expires_at"]},
            "policy": store.rows("SELECT * FROM policies WHERE org=?", (org,))[0],
            "purchases": purchases, "service_calls": calls,
            "records": store.check_seals("events", "event_id")}

    return app
