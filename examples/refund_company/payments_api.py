"""Stands in for a tool the customer already has. It knows nothing about Aegis Agent."""
import hmac
import os
import sys
from typing import Annotated

import uvicorn
from fastapi import Body, FastAPI, Header, HTTPException

API_KEY = os.environ["PAYMENTS_API_KEY"]
app = FastAPI()
refunds: list[dict] = []


@app.get("/health")
def health():
    return {"ok": True}


@app.post("/refunds")
def refund(order_id: Annotated[str, Body()], amount: Annotated[int, Body()],
           authorization: Annotated[str, Header()] = ""):
    if not hmac.compare_digest(authorization.encode(), f"Bearer {API_KEY}".encode()):
        raise HTTPException(401, "wrong API key")
    refunds.append({"order_id": order_id, "amount": amount})
    return {"refunded": amount, "order_id": order_id, "total_refunds": len(refunds)}


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=int(sys.argv[1]), log_level="warning")
