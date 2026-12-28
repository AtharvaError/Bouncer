"""Run one component: python -m agentshield.serve gateway|service|supplier|procurement"""
import os
import sys

import httpx
import uvicorn

from . import agent, gateway, purchase_service
from .protocol import PURCHASE
from .store import Store
from .trace import send_run


def env(name: str) -> str:
    value = os.environ.get(f"AGENTSHIELD_{name}")
    if not value:
        sys.exit(f"AGENTSHIELD_{name} is not set; refusing to start")
    return value


def client(name: str) -> httpx.Client:
    # trust_env=False: never send local traffic through a configured proxy.
    return httpx.Client(base_url=env(name), timeout=10, trust_env=False,
                        event_hooks={"request": [send_run]})


def build(role: str):
    if role == "gateway":
        return gateway.create_app(Store(env("DB")), client("SERVICE_URL"),
                                  env("SERVICE_TOKEN"), env("ADMIN_TOKEN"))
    if role == "service":
        return purchase_service.create_app(env("DB"), env("SERVICE_TOKEN"))
    if role == "supplier":
        return agent.responder_app(agent.Agent(
            "supplier-agent", client("GATEWAY_URL"), offers=[PURCHASE]))
    if role == "procurement":
        return agent.initiator_app(
            agent.Agent("procurement-agent", client("GATEWAY_URL")),
            "supplier-agent", client("SUPPLIER_URL"), client("SERVICE_URL"))
    sys.exit(__doc__)


if __name__ == "__main__":
    app = build(sys.argv[1] if len(sys.argv) > 1 else "")
    uvicorn.run(app, host="127.0.0.1", port=int(env("PORT")), log_level="warning")
