"""Gateway storage. Holds public keys only; no private key or credential."""
import sqlite3
from contextlib import contextmanager

SCHEMA = """
CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY, owner TEXT NOT NULL, public_key TEXT NOT NULL UNIQUE,
    capabilities TEXT NOT NULL, status TEXT NOT NULL CHECK (status IN ('active','revoked')),
    created_at INTEGER NOT NULL, revoked_at INTEGER);
CREATE TABLE IF NOT EXISTS used_nonces (
    agent_id TEXT NOT NULL, nonce TEXT NOT NULL, expires_at INTEGER NOT NULL,
    PRIMARY KEY (agent_id, nonce));
CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY, initiator TEXT NOT NULL, responder TEXT NOT NULL,
    capabilities TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS policies (
    capability TEXT PRIMARY KEY, max_amount INTEGER NOT NULL,
    daily_max INTEGER NOT NULL, version INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit (
    decision_id TEXT PRIMARY KEY, at INTEGER NOT NULL, agent_id TEXT,
    identity_verified INTEGER NOT NULL, target TEXT NOT NULL, action TEXT NOT NULL,
    amount INTEGER, session_id TEXT, scope TEXT, decision TEXT NOT NULL,
    reason TEXT NOT NULL, policy_version INTEGER, execution TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS agreed_orders (
    order_ref TEXT PRIMARY KEY, amount INTEGER NOT NULL, unpaid INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit_runs (
    decision_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, at REAL NOT NULL);
CREATE INDEX IF NOT EXISTS audit_spend ON audit (agent_id, at);
"""


class Database:
    def __init__(self, path: str, schema: str):
        self.path = str(path)
        with self.tx() as db:
            for statement in schema.split(";"):
                db.execute(statement)

    @contextmanager
    def tx(self):
        """One serialized transaction: revocations and decisions never interleave."""
        db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.execute("COMMIT")
        finally:
            db.close()  # closing without COMMIT rolls back

    def rows(self, sql: str, args=()) -> list[dict]:
        with self.tx() as db:
            return [dict(row) for row in db.execute(sql, args)]


class Store(Database):
    def __init__(self, path: str):
        super().__init__(path, SCHEMA)
        with self.tx() as db:
            db.execute("INSERT OR IGNORE INTO policies "
                       "VALUES ('purchase:create', 10000, 20000, 1)")
