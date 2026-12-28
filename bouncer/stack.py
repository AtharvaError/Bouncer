"""Starts the local programs of a demo, each with only the settings it needs."""
import os
import random
import secrets
import socket
import subprocess
import sys
import time
from pathlib import Path

import httpx

from .core.trace import send_run

ROOT = Path(__file__).resolve().parent.parent


GIVEN: set[int] = set()


def free_port() -> int:
    """Below the range computers use for outgoing connections, so none can take it first."""
    while True:
        port = random.randrange(20_000, 32_000)
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                continue
        if port not in GIVEN:
            GIVEN.add(port)
            return port


class Stack:
    """Each child receives only the settings it needs."""

    def __init__(self):
        self.children: list[subprocess.Popen] = []

    def start(self, role: str, port: int, **settings) -> httpx.Client:
        environment = {k: v for k, v in os.environ.items()
                       if not k.upper().startswith("BOUNCER_")}
        environment |= {f"BOUNCER_{k}": str(v) for k, v in settings.items()}
        environment["BOUNCER_PORT"] = str(port)
        return self.run(["-m", "bouncer.serve", role], port, environment)

    def run(self, command: list[str], port: int, environment: dict) -> httpx.Client:
        start = secrets.token_hex(8)  # so another program on this port is not mistaken for ours
        child = subprocess.Popen([sys.executable, *command], cwd=ROOT,
                                 env=environment | {"BOUNCER_START": start})
        self.children.append(child)
        client = httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=15, trust_env=False,
                              event_hooks={"request": [send_run]})
        for _ in range(150):
            if child.poll() is not None:
                break
            try:
                answer = client.get("/health")
                if (answer.status_code == 200 and child.poll() is None
                        and answer.headers.get("X-Start", start) == start):
                    return client
            except httpx.TransportError:
                pass
            time.sleep(0.1)
        raise SystemExit(f"{command[-1]} did not start on port {port} (is the port in use?)")

    def stop(self):
        for child in self.children:
            child.terminate()
        for child in self.children:
            child.wait(10)
