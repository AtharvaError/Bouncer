"""What a customer adds to their agent.

    shield = Bouncer("support-agent", ".keys/support-agent.pem", "http://127.0.0.1:8500")
    shield.call("refund:create", order_id="A-1042", amount=2500)
"""
import base64
import json
import os
import time
from pathlib import Path
from typing import Any

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .core import protocol as p


class Denied(Exception):
    """Bouncer stopped the action. It did not run."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class NeedsApproval(Denied):
    """A person has to decide first. It has not run; ask for `request_id` later."""

    def __init__(self, reason: str, request_id: str | None):
        super().__init__(reason)
        self.request_id = request_id


class ToolFailed(Exception):
    """The action was allowed, but the tool refused it or the outcome is unknown."""

    def __init__(self, result: str, output: Any):
        super().__init__(result)
        self.result, self.output = result, output


class Bouncer:
    def __init__(self, agent_id: str, key_file: str, gateway_url: str,
                 http: httpx.Client | None = None, clock=time.time):
        key = serialization.load_pem_private_key(Path(key_file).read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError(f"{key_file} is not a Bouncer agent key")
        self._key, self._clock = key, clock
        self.agent_id, self.gateway_url = agent_id, gateway_url
        self._http = http or httpx.Client(base_url=gateway_url, timeout=60)

    def request(self, action: str, tool_input: dict, **more) -> dict:
        now = int(self._clock())
        return p.sign(self._key, {
            "type": "action", "agent_id": self.agent_id, "gateway": self.gateway_url,
            "action": action, "input": tool_input, "nonce": p.new_nonce(),
            "issued_at": now, "expires_at": now + p.MAX_LIFETIME, **more})

    def call(self, action: str, /, **tool_input) -> Any:
        """Run `action` through the gateway and return what the tool answered."""
        answer = self._http.post("/actions", json=self.request(action, tool_input)).json()
        if answer.get("decision") == "REVIEW":
            raise NeedsApproval(answer["reason"], answer.get("request_id"))
        if answer.get("decision") != "ALLOW":
            raise Denied(answer.get("reason", "unexpected_answer"))
        if answer["result"] != "done":
            raise ToolFailed(answer["result"], answer["output"])
        return answer["output"]


def new_agent(agent_id: str, folder: str = ".keys") -> tuple[Path, str]:
    """Create a key file and the code to paste into the dashboard (public key only)."""
    key = Ed25519PrivateKey.generate()
    claim = p.sign(key, {"type": "register", "agent_id": agent_id,
                         "public_key": p.public_key_of(key)})
    p.parse(p.Registration, claim)  # refuses a bad name before anything is written
    path = Path(folder, f"{agent_id}.pem")
    path.parent.mkdir(parents=True, exist_ok=True)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    # O_EXCL: never overwrite a key that is in use.
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as file:
        file.write(pem)
    return path, base64.b64encode(json.dumps(claim).encode()).decode()
