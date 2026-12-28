"""Hosted side: companies, logins, agents, rules and decision history.

Every query is limited to the company of the signed-in user or gateway key.
Customers' tool credentials and request contents are never sent here.
"""
import base64
import hashlib
import hmac
import json
import secrets
import sqlite3
import time
from typing import Annotated, Literal

from fastapi import Cookie, Depends, FastAPI, Header, HTTPException, Request, Response
from pydantic import Field

from ..core import protocol as p
from ..core.store import Database
from ..web import page

LOGIN_TTL = 12 * 60 * 60
MAX_FAILURES, FAILURE_WINDOW = 5, 15 * 60
COOKIE = "bouncer_login"
SCHEMA = """
CREATE TABLE IF NOT EXISTS orgs (
    org_id TEXT PRIMARY KEY, name TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1,
    gateway_key_hash TEXT UNIQUE, gateway_seen INTEGER);
CREATE TABLE IF NOT EXISTS users (
    email TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs, password TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS logins (
    token_hash TEXT PRIMARY KEY, email TEXT NOT NULL REFERENCES users, expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS agents (
    org_id TEXT NOT NULL REFERENCES orgs, agent_id TEXT NOT NULL, public_key TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active','revoked')),
    PRIMARY KEY (org_id, agent_id), UNIQUE (org_id, public_key));
CREATE TABLE IF NOT EXISTS rules (
    org_id TEXT NOT NULL, agent_id TEXT NOT NULL, action TEXT NOT NULL,
    max_amount INTEGER, daily_max INTEGER, PRIMARY KEY (org_id, agent_id, action));
CREATE TABLE IF NOT EXISTS decisions (
    org_id TEXT NOT NULL, decision_id TEXT NOT NULL, at INTEGER NOT NULL, agent_id TEXT,
    verified INTEGER NOT NULL, action TEXT, amount INTEGER, decision TEXT NOT NULL,
    reason TEXT NOT NULL, version INTEGER, result TEXT NOT NULL,
    PRIMARY KEY (org_id, decision_id));
CREATE INDEX IF NOT EXISTS decisions_recent ON decisions (org_id, at);
CREATE TABLE IF NOT EXISTS changes (
    org_id TEXT NOT NULL, at INTEGER NOT NULL, email TEXT NOT NULL, change TEXT NOT NULL)
"""

Email = Annotated[str, Field(pattern=r"^[^@\s]{1,64}@[^@\s]+\.[^@\s]+$", max_length=200)]
Limit = Annotated[int, Field(ge=0, le=10**12)] | None


class Login(p.Strict):
    email: Email
    password: Annotated[str, Field(max_length=200)]


class Signup(Login):
    company: Annotated[str, Field(min_length=1, max_length=80)]
    password: Annotated[str, Field(min_length=12, max_length=200)]


class AgentCode(p.Strict):
    code: Annotated[str, Field(max_length=2000)]


class Rule(p.Strict):
    agent_id: p.AgentId
    action: p.ActionName
    max_amount: Limit = None
    daily_max: Limit = None


class Decision(p.Strict):
    decision_id: p.Nonce
    at: int
    agent_id: p.AgentId | None
    verified: Annotated[int, Field(ge=0, le=1)]
    action: p.ActionName | None
    amount: Annotated[int, Field(ge=0, le=10**12)] | None
    decision: Literal["ALLOW", "DENY"]
    reason: Annotated[str, Field(pattern=r"^[a-z0-9_]{1,40}$")]
    version: int | None
    result: Literal["pending", "done", "refused", "unknown", "not_run"]


def sha256(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def scrypt(password: str, salt: bytes) -> str:
    return hashlib.scrypt(password.encode(), salt=salt, n=2**15, r=8, p=3,
                          maxmem=2**26).hex()


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    return f"{salt.hex()}${scrypt(password, salt)}"


def password_ok(password: str, stored: str) -> bool:
    salt, expected = stored.split("$")
    return hmac.compare_digest(scrypt(password, bytes.fromhex(salt)), expected)


def create_app(path: str, secure_cookies: bool = True, clock=time.time) -> FastAPI:
    store = Database(path, SCHEMA)
    app = FastAPI(title="Bouncer cloud", docs_url=None, redoc_url=None, openapi_url=None)
    nobody = hash_password(secrets.token_hex(16))  # same work when the email is unknown
    # shortcut: failures are counted in memory, move to the database with a second server
    failures: dict[str, list[int]] = {}

    def now() -> int:
        return int(clock())

    def from_our_page(request: Request) -> None:
        # Other sites cannot add this header, so they cannot act through a login cookie.
        if request.method != "GET" and request.headers.get("x-bouncer") != "1":
            raise HTTPException(403, "Request did not come from the dashboard")

    def signed_in(request: Request,
                  token: Annotated[str, Cookie(alias=COOKIE)] = "") -> dict:
        from_our_page(request)
        found = store.rows(
            "SELECT u.email, u.org_id, o.name AS company FROM logins l "
            "JOIN users u ON u.email=l.email JOIN orgs o ON o.org_id=u.org_id "
            "WHERE l.token_hash=? AND l.expires_at>?", (sha256(token), now()))
        if not found:
            raise HTTPException(401, "Please sign in")
        return found[0]

    def gateway_org(authorization: Annotated[str, Header()] = "") -> str:
        found = store.rows("SELECT org_id FROM orgs WHERE gateway_key_hash=?",
                           (sha256(authorization.removeprefix("Bearer ")),))
        if not found:
            raise HTTPException(401, "invalid_gateway_key")
        return found[0]["org_id"]

    User = Annotated[dict, Depends(signed_in)]
    Org = Annotated[str, Depends(gateway_org)]

    def changed(db, user: dict, change: str) -> None:
        """Record who changed what, and give the rules a new version."""
        db.execute("INSERT INTO changes VALUES (?,?,?,?)",
                   (user["org_id"], now(), user["email"], change))
        db.execute("UPDATE orgs SET version=version+1 WHERE org_id=?", (user["org_id"],))

    def start_login(response: Response, email: str) -> None:
        token = secrets.token_urlsafe(32)
        with store.tx() as db:
            db.execute("DELETE FROM logins WHERE expires_at<=?", (now(),))
            db.execute("INSERT INTO logins VALUES (?,?,?)",
                       (sha256(token), email, now() + LOGIN_TTL))
        response.set_cookie(COOKIE, token, max_age=LOGIN_TTL, httponly=True,
                            secure=secure_cookies, samesite="strict")

    # --- accounts ---------------------------------------------------------

    @app.post("/api/signup", status_code=201, dependencies=[Depends(from_our_page)])
    def signup(body: Signup, response: Response):
        email, org_id = body.email.lower(), secrets.token_hex(12)
        password = hash_password(body.password)
        try:
            with store.tx() as db:
                db.execute("INSERT INTO orgs (org_id, name) VALUES (?,?)", (org_id, body.company))
                db.execute("INSERT INTO users VALUES (?,?,?)", (email, org_id, password))
        except sqlite3.IntegrityError:
            raise HTTPException(409, "That email already has an account") from None
        start_login(response, email)
        return {"company": body.company}

    @app.post("/api/login", dependencies=[Depends(from_our_page)])
    def login(body: Login, response: Response):
        email = body.email.lower()
        for other in list(failures):
            recent = [t for t in failures.get(other, []) if t > now() - FAILURE_WINDOW]
            if recent:
                failures[other] = recent
            else:
                failures.pop(other, None)
        if len(failures.get(email, [])) >= MAX_FAILURES:
            raise HTTPException(429, "Too many attempts. Try again in 15 minutes")
        found = store.rows("SELECT password FROM users WHERE email=?", (email,))
        if not password_ok(body.password, found[0]["password"] if found else nobody) or not found:
            failures.setdefault(email, []).append(now())
            raise HTTPException(401, "Email or password is wrong")
        failures.pop(email, None)
        start_login(response, email)
        return {"ok": True}

    @app.post("/api/logout", dependencies=[Depends(from_our_page)])
    def logout(response: Response, token: Annotated[str, Cookie(alias=COOKIE)] = ""):
        with store.tx() as db:
            db.execute("DELETE FROM logins WHERE token_hash=?", (sha256(token),))
        response.delete_cookie(COOKIE)
        return {"ok": True}

    # --- dashboard --------------------------------------------------------

    @app.get("/api/overview")
    def overview(user: User, decision: Literal["ALLOW", "DENY"] | None = None):
        org = user["org_id"]
        gateway = store.rows("SELECT gateway_key_hash IS NOT NULL AS has_key, "
                             "gateway_seen AS seen, version FROM orgs WHERE org_id=?", (org,))[0]
        return {
            "now": now(), "email": user["email"], "company": user["company"],
            "gateway": gateway,
            "agents": store.rows(
                "SELECT agent_id, status FROM agents WHERE org_id=? ORDER BY agent_id", (org,)),
            "rules": store.rows(
                "SELECT agent_id, action, max_amount, daily_max FROM rules WHERE org_id=? "
                "ORDER BY action", (org,)),
            "counts": {r["decision"]: r["n"] for r in store.rows(
                "SELECT decision, COUNT(*) n FROM decisions WHERE org_id=? GROUP BY decision",
                (org,))},
            "decisions": store.rows(
                "SELECT decision_id, at, agent_id, verified, action, amount, decision, reason, "
                "version, result FROM decisions WHERE org_id=?1 AND (?2 IS NULL OR decision=?2) "
                "ORDER BY at DESC, rowid DESC LIMIT 200", (org, decision)),
            "changes": store.rows("SELECT at, email, change FROM changes WHERE org_id=? "
                                  "ORDER BY rowid DESC LIMIT 5", (org,)),
        }

    @app.post("/api/gateway-key", status_code=201)
    def new_gateway_key(user: User):
        """One gateway per company. A new key switches the old one off."""
        key = "asg_" + secrets.token_urlsafe(32)
        with store.tx() as db:
            db.execute("UPDATE orgs SET gateway_key_hash=?, gateway_seen=NULL WHERE org_id=?",
                       (sha256(key), user["org_id"]))
            changed(db, user, "Created a new gateway key")
        return {"key": key}

    @app.post("/api/agents", status_code=201)
    def add_agent(body: AgentCode, user: User):
        try:
            envelope = json.loads(base64.b64decode(body.code.strip(), validate=True))
            claim = p.parse(p.Registration, envelope)
            valid = p.signature_ok(claim.public_key, envelope)
        except (ValueError, RecursionError, p.Rejected):
            valid = False
        if not valid:
            raise HTTPException(400, "That is not a valid agent code. Copy the whole line")
        try:
            with store.tx() as db:
                db.execute("INSERT INTO agents VALUES (?,?,?,'active')",
                           (user["org_id"], claim.agent_id, claim.public_key))
                changed(db, user, f"Added {claim.agent_id}")
        except sqlite3.IntegrityError:
            raise HTTPException(409, "That agent name or key was already used") from None
        return {"agent_id": claim.agent_id}

    @app.post("/api/agents/{agent_id}/revoke")
    def revoke(agent_id: str, user: User):
        with store.tx() as db:
            done = db.execute("UPDATE agents SET status='revoked' WHERE org_id=? AND agent_id=? "
                              "AND status='active'", (user["org_id"], agent_id)).rowcount
            if done:
                changed(db, user, f"Revoked {agent_id}")
        if not done:
            raise HTTPException(404, "No active agent with that name")
        return {"ok": True}

    @app.put("/api/rules")
    def set_rule(rule: Rule, user: User):
        with store.tx() as db:
            known = db.execute("SELECT 1 FROM agents WHERE org_id=? AND agent_id=?",
                               (user["org_id"], rule.agent_id)).fetchone()
            if known:
                db.execute("INSERT OR REPLACE INTO rules VALUES (?,?,?,?,?)",
                           (user["org_id"], rule.agent_id, rule.action,
                            rule.max_amount, rule.daily_max))
                changed(db, user, f"Set {rule.action} for {rule.agent_id}")
        if not known:
            raise HTTPException(404, "No agent with that name")
        return {"ok": True}

    @app.delete("/api/rules")
    def remove_rule(agent_id: str, action: str, user: User):
        with store.tx() as db:
            done = db.execute("DELETE FROM rules WHERE org_id=? AND agent_id=? AND action=?",
                              (user["org_id"], agent_id, action)).rowcount
            if done:
                changed(db, user, f"Removed {action} from {agent_id}")
        if not done:
            raise HTTPException(404, "No such rule")
        return {"ok": True}

    # --- customer gateways ------------------------------------------------

    @app.get("/v1/gateway/config")
    def gateway_config(org: Org):
        with store.tx() as db:  # one transaction, so the version matches the content
            db.execute("UPDATE orgs SET gateway_seen=? WHERE org_id=?", (now(), org))
            return {
                "version": db.execute(
                    "SELECT version FROM orgs WHERE org_id=?", (org,)).fetchone()[0],
                "agents": [dict(r) for r in db.execute(
                    "SELECT agent_id, public_key, status FROM agents WHERE org_id=?", (org,))],
                "rules": [dict(r) for r in db.execute(
                    "SELECT agent_id, action, max_amount, daily_max FROM rules WHERE org_id=?",
                    (org,))]}

    @app.post("/v1/gateway/decisions")
    def gateway_decisions(rows: Annotated[list[Decision], Field(max_length=500)], org: Org):
        with store.tx() as db:
            for row in rows:
                # History is append-only; only an unfinished result may be completed.
                db.execute(
                    "INSERT INTO decisions VALUES (?,?,?,?,?,?,?,?,?,?,?) "
                    "ON CONFLICT (org_id, decision_id) DO UPDATE SET result=excluded.result "
                    "WHERE decisions.result='pending'",
                    (org, row.decision_id, row.at, row.agent_id, row.verified, row.action,
                     row.amount, row.decision, row.reason, row.version, row.result))
        return {"ok": True}

    @app.get("/health")
    def health():
        return {"ok": True}

    @app.get("/")
    def dashboard():
        return page("cloud.html")

    return app
