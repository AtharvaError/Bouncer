"""Simulated agent. Its private key exists only in this object's memory."""
import time
from typing import Annotated, Any

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import Body, Depends, FastAPI
from fastapi.responses import JSONResponse

from ..core import protocol as p
from ..core.trace import Trace, tag_run

MAX_PENDING = 1000


class Agent:
    def __init__(self, agent_id: str, gateway: httpx.Client, offers=(), clock=time.time):
        self.agent_id = agent_id
        self.gateway = gateway
        self.offers = set(offers)
        self.clock = clock
        self.session: dict | None = None
        self.last_request: dict | None = None
        self.trace = Trace(agent_id)
        self._key = Ed25519PrivateKey.generate()
        self._pending: dict[str, list[dict]] = {}

    def now(self) -> int:
        return int(self.clock())

    def registration(self) -> dict:
        return p.sign(self._key, {"type": "register", "agent_id": self.agent_id,
                                  "public_key": p.public_key_of(self._key)})

    def _keys_with(self, peer: str) -> dict[str, str]:
        response = self.gateway.get(f"/agents/{peer}")
        if response.status_code != 200:
            raise p.Rejected("unknown_agent")
        record = response.json()
        if record["status"] != "active":
            raise p.Rejected("agent_revoked")
        return {peer: record["public_key"], self.agent_id: p.public_key_of(self._key)}

    # --- initiator --------------------------------------------------------

    def handshake(self, peer_id: str, peer: httpx.Client, capabilities) -> list[dict]:
        """Mutually authenticate with `peer`; return the four signed messages."""
        keys = self._keys_with(peer_id)
        chain: list[dict] = []
        for path, asked in (("/handshake/hello", list(capabilities)),
                            ("/handshake/proof", [])):
            chain.append(p.handshake_message(
                self._key, chain, self.agent_id, peer_id, self.now(), asked))
            response = peer.post(path, json=chain[-1])
            if response.status_code != 200:
                raise p.Rejected("peer_refused")
            chain.append(response.json())
            with self.trace.check(p.STEPS[len(chain) - 1], peer_id):
                p.verify_chain(chain, self.agent_id, peer_id, keys, self.now())
        return chain

    def connect(self, peer_id: str, peer: httpx.Client, capabilities) -> dict:
        self.session = None
        response = self.gateway.post(
            "/sessions", json=self.handshake(peer_id, peer, capabilities))
        if response.status_code != 200:
            raise p.Rejected(response.json().get("reason", "session_refused"))
        self.session = response.json()
        return self.session

    def purchase_request(self, item: str, amount: int, order_ref: str | None = None) -> dict:
        if self.session is None:
            raise p.Rejected("no_session")
        return p.sign(self._key, {
            "type": "purchase", "agent_id": self.agent_id,
            "session_id": self.session["session_id"], "item": item, "amount": amount,
            "order_ref": order_ref, "nonce": p.new_nonce(), "issued_at": self.now(),
            "expires_at": self.now() + p.MAX_LIFETIME})

    def purchase(self, item: str, amount: int, order_ref: str | None = None) -> dict:
        self.last_request = self.purchase_request(item, amount, order_ref)
        return self.gateway.post("/purchases", json=self.last_request).json()

    # --- responder --------------------------------------------------------

    def answer_hello(self, hello: dict) -> dict:
        message = p.parse(p.HandshakeMessage, hello)
        with self.trace.check("hello", message.sender):
            return self._answer_hello(hello, message)

    def _answer_hello(self, hello: dict, message: p.HandshakeMessage) -> dict:
        keys = self._keys_with(message.sender)
        p.verify_chain([hello], message.sender, self.agent_id, keys, self.now())
        for old, chain in list(self._pending.items()):
            if chain[1]["payload"]["expires_at"] <= self.now():
                self._pending.pop(old, None)
        if message.handshake_id in self._pending:
            raise p.Rejected("replayed")
        if len(self._pending) >= MAX_PENDING:
            raise p.Rejected("busy")
        challenge = p.handshake_message(
            self._key, [hello], self.agent_id, message.sender, self.now())
        self._pending[message.handshake_id] = [hello, challenge]
        return challenge

    def answer_proof(self, proof: dict) -> dict:
        message = p.parse(p.HandshakeMessage, proof)
        with self.trace.check("proof", message.sender) as facts:
            grant = self._answer_proof(proof, message)
            facts["capabilities"] = grant["payload"]["capabilities"]
            return grant

    def _answer_proof(self, proof: dict, message: p.HandshakeMessage) -> dict:
        # Removed before checking: one challenge gets one attempt.
        chain = self._pending.pop(message.handshake_id, None)
        if chain is None:
            raise p.Rejected("unknown_or_used_challenge")
        initiator = chain[0]["payload"]["sender"]
        chain = [*chain, proof]
        p.verify_chain(
            chain, initiator, self.agent_id, self._keys_with(initiator), self.now())
        agreed = sorted(self.offers & set(chain[0]["payload"]["capabilities"]))
        return p.handshake_message(
            self._key, chain, self.agent_id, initiator, self.now(), agreed)


def _base_app(agent: Agent) -> FastAPI:
    app = FastAPI(title=agent.agent_id, dependencies=[Depends(tag_run)])

    @app.exception_handler(p.Rejected)
    def rejected(_request, error: p.Rejected):
        return JSONResponse({"decision": "DENY", "reason": error.reason}, 403)

    @app.get("/health")
    def health():
        return {"ok": True}

    @app.get("/registration")
    def registration():
        return agent.registration()

    @app.get("/events")
    def events(run_id: str):
        return agent.trace.of(run_id)

    return app


def responder_app(agent: Agent) -> FastAPI:
    app = _base_app(agent)

    @app.post("/handshake/hello")
    def hello(message: Annotated[Any, Body()]):
        return agent.answer_hello(message)

    @app.post("/handshake/proof")
    def proof(message: Annotated[Any, Body()]):
        return agent.answer_proof(message)

    return app


def initiator_app(agent: Agent, peer_id: str, peer: httpx.Client,
                  service: httpx.Client) -> FastAPI:
    """Lets the demo tell the agent what to attempt. Not authenticated: demo only."""
    app = _base_app(agent)

    @app.post("/tasks/connect")
    def connect(capabilities: Annotated[list[str], Body()]):
        return agent.connect(peer_id, peer, capabilities)

    @app.post("/tasks/purchase")
    def purchase(item: Annotated[str, Body()], amount: Annotated[int, Body()],
                 order_ref: Annotated[str | None, Body()] = None):
        return agent.purchase(item, amount, order_ref)

    @app.post("/tasks/replay")
    def replay():
        """Stands in for someone who copied the last signed request and sends it again."""
        if agent.last_request is None:
            raise p.Rejected("nothing_to_replay")
        return agent.gateway.post("/purchases", json=agent.last_request).json()

    @app.post("/tasks/bypass")
    def bypass(amount: Annotated[int, Body(embed=True)]):
        called = time.time()
        response = service.post("/purchases", json={
            "decision_id": p.new_nonce(), "agent_id": agent.agent_id,
            "supplier_id": peer_id, "item": "direct order", "amount": amount})
        agent.trace.note("direct_call", agent.agent_id, "purchase-service",
                         response.status_code == 201, f"http_{response.status_code}",
                         amount=amount, at=called)
        return {"status": response.status_code, "body": response.json()}

    return app
