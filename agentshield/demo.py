"""Repeatable demo: starts four local processes and runs the whole scenario.

    python -m agentshield.demo            run once and exit (non-zero on a surprise)
    python -m agentshield.demo --pause    wait for Enter before each step
    python -m agentshield.demo --serve    keep the dashboard open afterwards
"""
import argparse
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

from .trace import send_run

ROOT = Path(__file__).resolve().parent.parent


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Stack:
    """Each child receives only the settings it needs."""

    def __init__(self):
        self.children: list[subprocess.Popen] = []

    def start(self, role: str, port: int, **settings) -> httpx.Client:
        environment = {k: v for k, v in os.environ.items()
                       if not k.upper().startswith("AGENTSHIELD_")}
        environment |= {f"AGENTSHIELD_{k}": str(v) for k, v in settings.items()}
        environment["AGENTSHIELD_PORT"] = str(port)
        return self.run(["-m", "agentshield.serve", role], port, environment)

    def run(self, command: list[str], port: int, environment: dict) -> httpx.Client:
        child = subprocess.Popen([sys.executable, *command], cwd=ROOT, env=environment)
        self.children.append(child)
        client = httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=15, trust_env=False,
                              event_hooks={"request": [send_run]})
        for _ in range(150):
            if child.poll() is not None:
                break
            try:
                if client.get("/health").status_code == 200 and child.poll() is None:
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


def main() -> int:
    options = argparse.ArgumentParser(description="Aegis Agent demo")
    options.add_argument("--pause", action="store_true", help="wait for Enter before each step")
    options.add_argument("--serve", action="store_true", help="keep the dashboard running")
    options.add_argument("--port", type=int, default=8400, help="gateway port (0 = any free port)")
    args = options.parse_args()

    failures = 0

    def step(title: str):
        print(f"\n== {title}")
        if args.pause:
            input("   [Enter] ")

    def expect(label: str, actual, wanted):
        nonlocal failures
        good = actual == wanted
        failures += not good
        print(f"   {'ok  ' if good else 'FAIL'} {label}: {actual}"
              + ("" if good else f" (expected {wanted})"))

    def outcome(result: dict) -> str:
        return f"{result['decision']} ({result['reason']})"

    gateway_port, service_port, supplier_port, procurement_port = (
        args.port or free_port(), free_port(), free_port(), free_port())
    url = "http://127.0.0.1:{}".format
    service_token, admin_token = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    stack = Stack()

    with tempfile.TemporaryDirectory(prefix="agentshield-", ignore_cleanup_errors=True) as data:
        try:
            stack.start("service", service_port, DB=Path(data, "service.db"),
                        SERVICE_TOKEN=service_token)
            gateway = stack.start(
                "gateway", gateway_port, DB=Path(data, "gateway.db"),
                SERVICE_URL=url(service_port), SERVICE_TOKEN=service_token,
                ADMIN_TOKEN=admin_token)
            supplier = stack.start("supplier", supplier_port, GATEWAY_URL=url(gateway_port))
            procurement = stack.start(
                "procurement", procurement_port, GATEWAY_URL=url(gateway_port),
                SUPPLIER_URL=url(supplier_port), SERVICE_URL=url(service_port))
            gateway.headers["X-Admin-Token"] = admin_token
            if args.serve:
                print(f"Dashboard: {url(gateway_port)}/")
                print(f"Admin token for this run only: {admin_token}")

            def buy(amount: int) -> str:
                return outcome(procurement.post(
                    "/tasks/purchase", json={"item": "Laptops", "amount": amount}).json())

            step("1. Register both agents (public keys only)")
            for client in (procurement, supplier):
                response = gateway.post("/admin/agents", json={
                    "owner": "Demo Startup", "capabilities": ["purchase:create"],
                    "registration": client.get("/registration").json()})
                expect(response.json().get("agent_id", "registration"),
                       response.json().get("status"), "active")

            step("2. Authenticate, but agree no capability")
            session = procurement.post("/tasks/connect", json=[]).json()
            expect("session capabilities", session.get("capabilities"), [])
            expect("purchase of 100", buy(100), "DENY (missing_capability)")

            step("3. Authenticate again and agree purchase:create")
            session = procurement.post("/tasks/connect", json=["purchase:create"]).json()
            expect("session capabilities", session.get("capabilities"), ["purchase:create"])

            step("4. Purchase within the 10,000 limit")
            expect("purchase of 7,000", buy(7000), "ALLOW (allowed)")

            step("5. Same agent, same session, larger purchase")
            expect("purchase of 70,000", buy(70000), "DENY (amount_exceeds_limit)")

            step("6. Skip the gateway and call the purchase service directly")
            direct = procurement.post("/tasks/bypass", json={"amount": 7000}).json()
            expect("direct request", direct["status"], 401)

            step("7. Repeat a permitted purchase until the 20,000 daily limit stops it")
            expect("second purchase of 7,000", buy(7000), "ALLOW (allowed)")
            expect("third purchase of 7,000", buy(7000), "DENY (daily_limit_exceeded)")

            step("8. Revoke the procurement agent, then try a small purchase")
            expect("status", gateway.post(
                "/admin/agents/procurement-agent/revoke").json().get("status"), "revoked")
            expect("purchase of 1,000", buy(1000), "DENY (agent_revoked)")

            step("9. Audit log")
            for row in reversed(gateway.get("/admin/audit").json()):
                amount = "" if row["amount"] is None else f"{row['amount']:,}"
                print(f"   {row['decision']:<5} {row['action']:<16} {amount:>7}  "
                      f"{row['agent_id'] or '-':<18} {row['reason']}")
            purchases = gateway.get("/admin/overview").json()["service"]["purchases"]
            expect("purchases actually executed", [r["amount"] for r in purchases], [7000, 7000])

            print(f"\n{'Demo passed.' if not failures else f'{failures} check(s) FAILED.'}")
            if args.serve:
                print("Dashboard is still running. Press Ctrl+C to stop.")
                while True:
                    time.sleep(1)
        except KeyboardInterrupt:
            print("\nStopping.")
        finally:
            stack.stop()
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
