"""Run one component: python -m bouncer.serve ROLE

ROLE: gateway, service, supplier, procurement, partner-gateway, partner-supplier, partner-buyer,
lab-tools, lab-gateway, lab-agent
"""
import json
import os
import sys

import httpx
import uvicorn

from .core.protocol import PURCHASE
from .core.store import Store
from .core.trace import send_run
from .invoice import agent, gateway, purchase_service
from .lab import agent as lab_agent
from .lab import engine as lab
from .lab import tools as lab_tools
from .partners import agent as partner_agent
from .partners import gateway as partner_gateway


def env(name: str) -> str:
    value = os.environ.get(f"BOUNCER_{name}")
    if not value:
        sys.exit(f"BOUNCER_{name} is not set; refusing to start")
    return value


def build(role: str, env=env):
    def client(name: str, timeout: int = 10) -> httpx.Client:
        # trust_env=False: never send local traffic through a configured proxy.
        return httpx.Client(base_url=env(name), timeout=timeout, trust_env=False,
                            event_hooks={"request": [send_run]})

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
    if role == "partner-gateway":
        # 3 seconds: shorter than the database's 5-second wait, so others queue instead of failing.
        return partner_gateway.create_app(
            partner_gateway.PartnerStore(env("DB"), json.loads(env("CONFIG"))),
            client("SERVICE_URL", 3), env("SERVICE_TOKEN"))
    if role in ("partner-supplier", "partner-buyer"):
        me = partner_agent.PartnerAgent(env("AGENT_ID"), client("GATEWAY_URL"),
                                        json.loads(env("ISSUERS")), offers=json.loads(env("OFFERS")))
        if role == "partner-supplier":
            return partner_agent.supplier_app(me)
        return partner_agent.buyer_app(
            me, env("PEER_ID"), client("SUPPLIER_URL"), client("SERVICE_URL"))
    if role == "lab-tools":
        return lab_tools.create_app(env("DB"), env("TOOL_TOKEN"))
    if role == "lab-gateway":
        return lab.create_app(lab.Engine(
            env("DB"), lab_tools.RemoteTools(client("TOOLS_URL", 5), env("TOOL_TOKEN")), "live",
            json.loads(env("PEOPLE")), env("ADDRESS")), env("CONSOLE_TOKEN"))
    if role == "lab-agent":
        return lab_agent.create_app(
            lab_agent.AgentBox(env("FOLDER"), env("GATEWAY_URL"), client("GATEWAY_URL", 30)),
            client("TOOLS_URL"))
    sys.exit(__doc__)


if __name__ == "__main__":
    app = build(sys.argv[1] if len(sys.argv) > 1 else "")
    uvicorn.run(app, host="127.0.0.1", port=int(env("PORT")), log_level="warning",
                headers=[("X-Start", os.environ.get("BOUNCER_START", ""))])
