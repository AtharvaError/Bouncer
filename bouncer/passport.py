"""Agent passports: a company signs a statement about one of its agents.

Trust is configured locally: each side lists the issuer keys it accepts. A valid
passport shows which configured key signed it. It is not proof that a company is
legally who it says it is.
"""
import hashlib
from typing import Annotated, Literal

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import Field

from . import protocol as p

LIFETIME = 60 * 60
MAX_LIFETIME = 24 * 60 * 60


class Passport(p.Strict):
    type: Literal["passport"]
    passport_id: p.Nonce
    issuer: p.AgentId
    agent_id: p.AgentId
    public_key: Annotated[str, Field(max_length=64)]
    capabilities: Annotated[list[p.Capability], Field(max_length=20)]
    issued_at: int
    expires_at: int


def issue(issuer_key: Ed25519PrivateKey, issuer: str, registration: dict,
          capabilities: list[str], now: int, lifetime: int = LIFETIME) -> dict:
    """Sign a passport, but only for an agent that proved it holds its key."""
    claim = p.parse(p.Registration, registration)
    if not p.signature_ok(claim.public_key, registration):
        raise p.Rejected("key_possession_not_proven")
    return p.sign(issuer_key, {
        "type": "passport", "passport_id": p.new_nonce(), "issuer": issuer,
        "agent_id": claim.agent_id, "public_key": claim.public_key,
        "capabilities": sorted(set(capabilities)), "issued_at": now,
        "expires_at": now + lifetime})


def verify(envelope: dict, issuers: dict[str, str], now: int) -> Passport:
    passport = p.parse(Passport, envelope)
    if passport.issuer not in issuers:
        raise p.Rejected("unknown_issuer")
    if not p.signature_ok(issuers[passport.issuer], envelope):
        raise p.Rejected("passport_altered")
    if not 0 < passport.expires_at - passport.issued_at <= MAX_LIFETIME:
        raise p.Rejected("invalid_lifetime")
    if passport.issued_at > now + p.CLOCK_SKEW:
        raise p.Rejected("not_yet_valid")
    if now >= passport.expires_at:
        raise p.Rejected("passport_expired")
    return passport


def fingerprint(public_key: str) -> str:
    return hashlib.sha256(public_key.encode()).hexdigest()[:16]
