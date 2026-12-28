"""Mock protected service. Only the gateway holds its credential."""
import hmac
import sqlite3
import time
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from pydantic import Field

from ..core.protocol import AgentId, Nonce, Strict
from ..core.trace import RUN, tag_run
from .gateway import require_secret


class Order(Strict):
    decision_id: Nonce
    agent_id: AgentId
    supplier_id: AgentId
    item: str
    amount: Annotated[int, Field(gt=0)]
    currency: Literal["INR"] | None = None


def create_app(path: str, service_token: str) -> FastAPI:
    require_secret(service_token)
    app = FastAPI(title="Mock purchase service", dependencies=[Depends(tag_run)])

    def run(sql: str, args=()) -> list[dict]:
        db = sqlite3.connect(str(path), timeout=5)
        db.row_factory = sqlite3.Row
        try:
            with db:
                return [dict(row) for row in db.execute(sql, args).fetchall()]
        finally:
            db.close()

    run("CREATE TABLE IF NOT EXISTS purchases (decision_id TEXT PRIMARY KEY, "
        "at INTEGER, agent_id TEXT, supplier_id TEXT, item TEXT, amount INTEGER, currency TEXT)")
    run("CREATE TABLE IF NOT EXISTS rejected (at INTEGER, method TEXT, reason TEXT)")
    run("CREATE TABLE IF NOT EXISTS calls (at REAL, run_id TEXT, executed INTEGER, "
        "reason TEXT, amount INTEGER, decision_id TEXT)")

    def note(executed: bool, reason: str, amount=None, decision_id=None) -> None:
        if RUN.get():
            run("INSERT INTO calls VALUES (?,?,?,?,?,?)",
                (time.time(), RUN.get(), int(executed), reason, amount, decision_id))

    def from_gateway(request: Request, authorization: Annotated[str, Header()] = ""):
        expected = f"Bearer {service_token}"
        if not hmac.compare_digest(authorization.encode(), expected.encode()):
            run("INSERT INTO rejected VALUES (?,?,?)",
                (int(time.time()), request.method, "missing_or_invalid_service_credential"))
            note(False, "missing_or_invalid_service_credential")
            raise HTTPException(401, "gateway_credential_required")

    @app.get("/health")
    def health():
        return {"ok": True}

    @app.post("/purchases", status_code=201, dependencies=[Depends(from_gateway)])
    def create(order: Order):
        # Same decision twice is still one purchase, even when both arrive together.
        details = (order.agent_id, order.supplier_id, order.item, order.amount, order.currency)
        if run("INSERT OR IGNORE INTO purchases VALUES (?,?,?,?,?,?,?) RETURNING decision_id",
               (order.decision_id, int(time.time()), *details)):
            note(True, "executed", order.amount, order.decision_id)
        else:
            stored = run("SELECT agent_id, supplier_id, item, amount, currency FROM purchases "
                         "WHERE decision_id=?", (order.decision_id,))[0]
            same = tuple(stored.values()) == details
            note(False, "already_executed" if same else "conflicting_order",
                 order.amount, order.decision_id)
            if not same:
                raise HTTPException(409, "conflicting_order")
        return {"purchase_id": order.decision_id, "amount": order.amount}

    @app.get("/events", dependencies=[Depends(from_gateway)])
    def events(run_id: str = ""):
        return {"purchases": run("SELECT * FROM purchases ORDER BY rowid DESC LIMIT 100"),
                "rejected": run("SELECT * FROM rejected ORDER BY rowid DESC LIMIT 100"),
                "calls": run("SELECT * FROM calls WHERE run_id=? ORDER BY rowid", (run_id,))}

    return app
