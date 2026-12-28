"""Signed messages shared by the agents and the gateway.

A handshake is a chain of four signed messages:

    hello      initiator -> responder   initiator's challenge + requested capabilities
    challenge  responder -> initiator   answers hello, adds the responder's challenge
    proof      initiator -> responder   answers the responder's challenge
    grant      responder -> initiator   capabilities the responder agrees to

`prev` is the SHA-256 of the previous payload, so each signature covers the
peer's fresh nonce and everything said before it.
"""
import base64
import hashlib
import json
import secrets
from typing import Annotated, Any, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pydantic import BaseModel, ConfigDict, Field, ValidationError

PURPOSE = "bouncer/session/v1"
PURCHASE = "purchase:create"
MAX_LIFETIME = 60  # seconds a signed message may live
CLOCK_SKEW = 5
STEPS = ("hello", "challenge", "proof", "grant")

AgentId = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]{0,62}$")]
Nonce = Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{22,64}$")]
Capability = Annotated[str, Field(pattern=r"^[a-z]+:[a-z]+$")]

ActionName = Annotated[
    str, Field(pattern=r"^[a-z][a-z0-9_]{0,39}:[a-z][a-z0-9_]{0,39}$")]


class Rejected(Exception):
    """A verification failure. `reason` is safe to log and return."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class Strict(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")


class Envelope(Strict):
    payload: dict[str, Any]
    signature: Annotated[str, Field(max_length=128)]


class HandshakeMessage(Strict):
    type: Literal["hello", "challenge", "proof", "grant"]
    purpose: str
    handshake_id: Nonce
    sender: AgentId
    recipient: AgentId
    nonce: Nonce
    prev: str
    capabilities: Annotated[list[Capability], Field(max_length=20)]
    issued_at: int
    expires_at: int


class PurchaseRequest(Strict):
    type: Literal["purchase"]
    agent_id: AgentId
    session_id: Nonce
    item: Annotated[str, Field(pattern=r"^[\w .,-]{1,80}$")]
    amount: Annotated[int, Field(gt=0, le=10**12)]
    order_ref: Nonce | None = None  # the company's own order this pays for
    nonce: Nonce
    issued_at: int
    expires_at: int


class ActionRequest(Strict):
    type: Literal["action"]
    agent_id: AgentId
    gateway: str  # the address the agent meant, so no other gateway accepts it
    action: ActionName
    input: Annotated[dict[str, Any], Field(max_length=50)]
    nonce: Nonce
    issued_at: int
    expires_at: int


class Registration(Strict):
    type: Literal["register"]
    agent_id: AgentId
    public_key: str


def new_nonce() -> str:
    return secrets.token_urlsafe(32)


def canonical(payload: dict) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def digest(envelope: dict) -> str:
    return hashlib.sha256(canonical(envelope["payload"])).hexdigest()


def public_key_of(key: Ed25519PrivateKey) -> str:
    return base64.b64encode(key.public_key().public_bytes_raw()).decode()


def sign(key: Ed25519PrivateKey, payload: dict) -> dict:
    signature = base64.b64encode(key.sign(canonical(payload))).decode()
    return {"payload": payload, "signature": signature}


def signature_ok(public_key: str, envelope: dict) -> bool:
    try:
        key = Ed25519PublicKey.from_public_bytes(
            base64.b64decode(public_key, validate=True)
        )
        key.verify(
            base64.b64decode(envelope["signature"], validate=True),
            canonical(envelope["payload"]),
        )
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def parse(model: type[Strict], envelope: Any):
    """Check the shape of an envelope and return its typed payload."""
    try:
        return model.model_validate(Envelope.model_validate(envelope).payload)
    except ValidationError:
        raise Rejected("malformed_request") from None


def check_window(message, now: int) -> None:
    lifetime = message.expires_at - message.issued_at
    if not 0 < lifetime <= MAX_LIFETIME:
        raise Rejected("invalid_lifetime")
    if message.issued_at > now + CLOCK_SKEW:
        raise Rejected("not_yet_valid")
    if now >= message.expires_at:
        raise Rejected("expired")


def handshake_message(
    key: Ed25519PrivateKey,
    chain: list[dict],
    sender: str,
    recipient: str,
    now: int,
    capabilities: list[str] | None = None,
) -> dict:
    """Sign the next message of `chain`."""
    return sign(key, {
        "type": STEPS[len(chain)],
        "purpose": PURPOSE,
        "handshake_id": chain[0]["payload"]["handshake_id"] if chain else new_nonce(),
        "sender": sender,
        "recipient": recipient,
        "nonce": new_nonce(),
        "prev": digest(chain[-1]) if chain else "",
        "capabilities": capabilities or [],
        "issued_at": now,
        "expires_at": now + MAX_LIFETIME,
    })


def verify_chain(
    chain: list[dict],
    initiator: str,
    responder: str,
    keys: dict[str, str],
    now: int,
) -> list[HandshakeMessage]:
    """Verify a whole handshake, or the part received so far."""
    if not 1 <= len(chain) <= len(STEPS):
        raise Rejected("malformed_request")
    if initiator == responder:
        raise Rejected("identity_mismatch")
    messages = [parse(HandshakeMessage, envelope) for envelope in chain]
    for i, (envelope, message) in enumerate(zip(chain, messages)):
        sender, recipient = (
            (initiator, responder) if i % 2 == 0 else (responder, initiator)
        )
        if message.type != STEPS[i]:
            raise Rejected("wrong_message_type")
        if (message.sender, message.recipient) != (sender, recipient):
            raise Rejected("identity_mismatch")
        if message.purpose != PURPOSE:
            raise Rejected("wrong_purpose")
        if not signature_ok(keys[sender], envelope):
            raise Rejected("invalid_signature")
        if message.handshake_id != messages[0].handshake_id:
            raise Rejected("challenge_mismatch")
        if message.prev != (digest(chain[i - 1]) if i else ""):
            raise Rejected("challenge_mismatch")
        check_window(message, now)
    return messages
