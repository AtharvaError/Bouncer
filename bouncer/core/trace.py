"""Run IDs, so the demo page can show only the events of one run.

A run ID is a label sent in the X-Run-ID header. Anyone can send one, so nothing
may ever use it to make a security decision.
"""
import re
import time
from collections import deque
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Annotated

import httpx
from fastapi import Header

from .protocol import Rejected

RUN: ContextVar[str] = ContextVar("run_id", default="")


async def tag_run(x_run_id: Annotated[str, Header()] = "") -> None:
    """Dependency. Async on purpose: a value set in a worker thread would be lost."""
    RUN.set(x_run_id if re.fullmatch(r"[A-Za-z0-9_-]{1,64}", x_run_id) else "")


def send_run(request: httpx.Request) -> None:
    """httpx hook: pass the current run ID on to the next service."""
    if RUN.get():
        request.headers["X-Run-ID"] = RUN.get()


class Trace:
    """What one agent checked, in memory. Never holds signatures, keys or session IDs."""

    def __init__(self, recorder: str):
        self.recorder = recorder
        self._events: deque[dict] = deque(maxlen=500)

    def note(self, event: str, sender: str, receiver: str, ok: bool, reason: str, **facts):
        if RUN.get():
            self._events.append({
                "run_id": RUN.get(), "at": time.time(), "recorded_by": self.recorder,
                "event": event, "sender": sender, "receiver": receiver,
                "ok": ok, "reason": reason, **facts})

    @contextmanager
    def check(self, event: str, sender: str):
        """Record whether the checks inside the block passed. Add facts to the yielded dict."""
        facts: dict = {}
        try:
            yield facts
        except Rejected as rejection:
            self.note(event, sender, self.recorder, False, rejection.reason, **facts)
            raise
        self.note(event, sender, self.recorder, True, "verified", **facts)

    def of(self, run_id: str) -> list[dict]:
        return [event for event in list(self._events) if event["run_id"] == run_id]
