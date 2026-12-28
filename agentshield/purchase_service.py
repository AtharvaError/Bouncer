"""Mock protected service. Only the gateway holds its credential."""
import hmac
import sqlite3
import time
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from pydantic import Field

from .gateway import require_secret
from .protocol import AgentId, Nonce, Strict


class Order(Strict):
    decision_id: Nonce
    agent_id: AgentId
    supplier_id: AgentId
    item: str
    amount: Annotated[int, Field(gt=0)]


def create_app(path: str, service_token: str) -> FastAPI:
    require_secret(service_token)
    app = FastAPI(title="Mock purchase service")

    def run(sql: str, args=()) -> list[dict]:
        db = sqlite3.connect(str(path), timeout=5)
        db.row_factory = sqlite3.Row
        try:
            with db:
                return [dict(row) for row in db.execute(sql, args).fetchall()]
        finally:
            db.close()

    run("CREATE TABLE IF NOT EXISTS purchases (decision_id TEXT PRIMARY KEY, "
        "at INTEGER, agent_id TEXT, supplier_id TEXT, item TEXT, amount INTEGER)")
    run("CREATE TABLE IF NOT EXISTS rejected (at INTEGER, method TEXT, reason TEXT)")

    def from_gateway(request: Request, authorization: Annotated[str, Header()] = ""):
        expected = f"Bearer {service_token}"
        if not hmac.compare_digest(authorization.encode(), expected.encode()):
            run("INSERT INTO rejected VALUES (?,?,?)",
                (int(time.time()), request.method, "missing_or_invalid_service_credential"))
            raise HTTPException(401, "gateway_credential_required")

    @app.get("/health")
    def health():
        return {"ok": True}

    @app.post("/purchases", status_code=201, dependencies=[Depends(from_gateway)])
    def create(order: Order):
        # Same decision twice is still one purchase.
        run("INSERT OR IGNORE INTO purchases VALUES (?,?,?,?,?,?)",
            (order.decision_id, int(time.time()), order.agent_id, order.supplier_id,
             order.item, order.amount))
        return {"purchase_id": order.decision_id, "amount": order.amount}

    @app.get("/events", dependencies=[Depends(from_gateway)])
    def events():
        return {"purchases": run("SELECT * FROM purchases ORDER BY rowid DESC LIMIT 100"),
                "rejected": run("SELECT * FROM rejected ORDER BY rowid DESC LIMIT 100")}

    return app
