"""The two companies' agents. They know each other only through signed passports."""
from typing import Annotated

import httpx
from fastapi import Body

from ..core import passport as pp
from ..core import protocol as p
from ..invoice.agent import Agent, _base_app, responder_app


class PartnerAgent(Agent):
    def __init__(self, agent_id: str, gateway: httpx.Client, issuers: dict[str, str], **options):
        super().__init__(agent_id, gateway, **options)
        self.issuers = issuers  # the partner issuer keys this company accepts
        self.passport: dict | None = None
        self._peers: dict[str, dict] = {}

    def carry(self, passport: dict) -> None:
        """Take the passport this agent's own company issued."""
        claim = p.parse(pp.Passport, passport)
        if (claim.agent_id, claim.public_key) != (self.agent_id, p.public_key_of(self._key)):
            raise p.Rejected("identity_mismatch")
        self.passport = passport

    def meet(self, passport: dict) -> dict:
        """Check the other agent's passport, then show ours."""
        if self.passport is None:
            raise p.Rejected("no_passport")
        claim = p.parse(pp.Passport, passport)
        with self.trace.check("passport", claim.agent_id):
            pp.verify(passport, self.issuers, self.now())
        self._peers[claim.agent_id] = passport
        return self.passport

    def _keys_with(self, peer: str) -> dict[str, str]:
        if peer not in self._peers:
            raise p.Rejected("unknown_agent")
        passport = pp.verify(self._peers[peer], self.issuers, self.now())
        return {peer: passport.public_key, self.agent_id: p.public_key_of(self._key)}

    def connect(self, peer_id: str, peer: httpx.Client, capabilities) -> dict:
        self.session = None
        response = peer.post("/passport", json=self.passport)
        if response.status_code != 200:
            raise p.Rejected("peer_refused")
        theirs = response.json()
        self.meet(theirs)
        chain = self.handshake(peer_id, peer, capabilities)
        answer = self.gateway.post("/sessions", json={
            "buyer_passport": self.passport, "supplier_passport": theirs, "chain": chain}).json()
        if answer["decision"] != "ALLOW":
            raise p.Rejected(answer["reason"])
        self.session = answer
        return answer

    def new_order(self, supplier_id: str, item: str, amount: int, action: str = p.PURCHASE) -> dict:
        if self.session is None:
            raise p.Rejected("no_session")
        return {"type": "order", "agent_id": self.agent_id, "supplier_id": supplier_id,
                "session_id": self.session["session_id"], "order_id": p.new_nonce(),
                "action": action, "item": item, "amount": amount, "currency": "INR"}

    def signed(self, order: dict) -> dict:
        """The same order can be signed again to retry it. Each signature works once."""
        return p.sign(self._key, order | {
            "nonce": p.new_nonce(), "issued_at": self.now(),
            "expires_at": self.now() + p.MAX_LIFETIME})

    def send(self, order: dict) -> dict:
        return self.gateway.post("/orders", json=self.signed(order)).json()


def _partner_app(agent: PartnerAgent, app):
    @app.post("/my-passport")
    def carry(passport: Annotated[dict, Body()]):
        agent.carry(passport)
        return {"ok": True}

    @app.post("/passport")
    def meet(passport: Annotated[dict, Body()]):
        return agent.meet(passport)

    return app


def supplier_app(agent: PartnerAgent):
    return _partner_app(agent, responder_app(agent))


def buyer_app(agent: PartnerAgent, peer_id: str, peer: httpx.Client, service: httpx.Client):
    """Lets the demo tell the agent what to attempt. Not authenticated: demo only."""
    app = _partner_app(agent, _base_app(agent))
    orders: dict[str, dict] = {}

    @app.post("/tasks/connect")
    def connect(capabilities: Annotated[list[str], Body()]):
        return agent.connect(peer_id, peer, capabilities)

    @app.post("/tasks/order")
    def order(item: Annotated[str, Body()], amount: Annotated[int, Body()],
              action: Annotated[str, Body()] = p.PURCHASE):
        new = agent.new_order(peer_id, item, amount, action)
        orders[new["order_id"]] = new
        return {"order_id": new["order_id"]} | agent.send(new)

    @app.post("/tasks/retry")
    def retry(order_id: Annotated[str, Body(embed=True)]):
        if order_id not in orders:
            raise p.Rejected("unknown_order")
        return {"order_id": order_id} | agent.send(orders[order_id])

    @app.post("/tasks/bypass")
    def bypass(amount: Annotated[int, Body(embed=True)]):
        response = service.post("/purchases", json={
            "decision_id": p.new_nonce(), "agent_id": agent.agent_id, "supplier_id": peer_id,
            "item": "direct order", "amount": amount, "currency": "INR"})
        return {"status": response.status_code}

    return app
