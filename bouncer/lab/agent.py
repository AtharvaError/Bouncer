"""The lab's demo agents. They hold their own keys and no tool credential.

They use the same `bouncer.sdk` that a customer would. What to ask for next comes from the
scenario, so this works without an AI model.
"""
import base64
import json
import shutil
import time
from pathlib import Path

import httpx
from fastapi import Body, FastAPI, HTTPException

from ..core import protocol as p
from ..core.policy import delegate
from ..sdk import Bouncer, new_agent
from .engine import Refused


class AgentBox:
    def __init__(self, folder: str, address: str, http: httpx.Client):
        self.folder, self.address, self.http = Path(folder), address, http

    def _place(self, run_id: str) -> Path:
        if not run_id.replace("-", "").replace("_", "").isalnum():
            raise ValueError("bad run id")
        return self.folder / run_id

    def register(self, run_id: str, agent_id: str) -> dict:
        """Make a key for this run. Only the signed public half leaves this program."""
        _, code = new_agent(agent_id, str(self._place(run_id)))
        return json.loads(base64.b64decode(code))

    def send(self, run_id: str, agent_id: str, action: str, given: dict, key: str | None = None,
             parent_id: str | None = None) -> dict:
        me = Bouncer(agent_id, str(self._place(run_id) / f"{agent_id}.pem"),
                     f"{self.address}/w/{run_id}", http=self.http)
        return self.http.post(f"/w/{run_id}/actions", json=me.request(
            action, given, key=key, parent_id=parent_id)).json()

    def _key(self, run_id: str, agent_id: str):
        return Bouncer(agent_id, str(self._place(run_id) / f"{agent_id}.pem"), "", http=self.http)._key

    def prove(self, run_id: str, agent_id: str, passport_id: str, challenge: str) -> dict:
        """Answer the gateway's fresh question with this agent's own key."""
        now = int(time.time())
        return p.sign(self._key(run_id, agent_id), {
            "type": "possession", "agent_id": agent_id, "passport_id": passport_id,
            "challenge": challenge, "gateway": f"{self.address}/w/{run_id}", "issued_at": now,
            "expires_at": now + p.MAX_LIFETIME})

    def hand_over(self, run_id: str, agent_id: str, to: str, actions: list[str], max_amount: int,
                  previous: dict, more: dict) -> dict:
        """Sign part of this agent's authority over to another. The gateway decides if it counts."""
        return self.http.post(f"/w/{run_id}/handoffs", json=delegate(
            self._key(run_id, agent_id), agent_id, to, actions, max_amount, previous, **more)).json()

    def forget(self, run_id: str) -> None:
        shutil.rmtree(self._place(run_id), ignore_errors=True)


def create_app(box: AgentBox, tools: httpx.Client) -> FastAPI:
    app = FastAPI(title="Lab agents", docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/health")
    def health():
        return {"ok": True}

    @app.post("/w/{run_id}/keys")
    def register(run_id: str, agent_id: str):
        return box.register(run_id, agent_id)

    @app.post("/w/{run_id}/send")
    def send(run_id: str, body: dict = Body()):
        try:
            return box.send(run_id, **body)
        except (httpx.HTTPError, ValueError):
            raise HTTPException(503, "gateway_unavailable") from None

    @app.post("/w/{run_id}/prove")
    def prove(run_id: str, body: dict = Body()):
        return box.prove(run_id, **body)

    @app.post("/w/{run_id}/hand-over")
    def hand_over(run_id: str, body: dict = Body()):
        try:
            return box.hand_over(run_id, **body)
        except (httpx.HTTPError, ValueError):
            raise HTTPException(503, "gateway_unavailable") from None

    @app.post("/w/{run_id}/around")
    def around(run_id: str, body: dict = Body()):
        """Skip the SDK and the gateway and call the tool directly, with no credential."""
        response = tools.post(f"/w/{run_id}/do", json={
            "run_id": run_id, "action": body["action"], "input": body["input"], "key": "direct"})
        return {"status": response.status_code, "reason": response.json().get("detail")}

    return app


class RemoteBox:
    """The page's own server talking to the agents' process. Same methods as `AgentBox`."""

    def __init__(self, http: httpx.Client):
        self.http = http

    def _ask(self, path: str, body=None, **options):
        try:
            response = self.http.post(path, json=body, **options)
        except httpx.HTTPError:
            raise Refused(503, "agent_unavailable") from None
        if response.status_code != 200:
            raise Refused(503, "gateway_unavailable")
        return response.json()

    def register(self, run_id, agent_id):
        return self._ask(f"/w/{run_id}/keys", params={"agent_id": agent_id})

    def send(self, run_id, agent_id, action, given, key=None, parent_id=None):
        return self._ask(f"/w/{run_id}/send", {
            "agent_id": agent_id, "action": action, "given": given, "key": key,
            "parent_id": parent_id})

    def prove(self, run_id, agent_id, passport_id, challenge):
        return self._ask(f"/w/{run_id}/prove", {
            "agent_id": agent_id, "passport_id": passport_id, "challenge": challenge})

    def hand_over(self, run_id, agent_id, to, actions, max_amount, previous, more):
        return self._ask(f"/w/{run_id}/hand-over", {
            "agent_id": agent_id, "to": to, "actions": actions, "max_amount": max_amount,
            "previous": previous, "more": more})

    def around(self, run_id, action, given):
        return self._ask(f"/w/{run_id}/around", {"action": action, "input": given})
