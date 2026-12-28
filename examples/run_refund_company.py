"""One customer, end to end: cloud dashboard, their tool, their gateway, their agent.

    python examples/run_refund_company.py            run once
    python examples/run_refund_company.py --serve    keep the dashboard open
"""
import argparse
import os
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

from agentshield.demo import Stack, free_port
from agentshield.sdk import new_agent

HERE = Path(__file__).parent / "refund_company"


def main() -> int:
    options = argparse.ArgumentParser()
    options.add_argument("--serve", action="store_true")
    options.add_argument("--port", type=int, default=0, help="dashboard port")
    args = options.parse_args()
    cloud_port = args.port or (8600 if args.serve else free_port())
    gateway_port, tool_port = free_port(), free_port()
    gateway_url = f"http://127.0.0.1:{gateway_port}"
    clean = {k: v for k, v in os.environ.items() if not k.upper().startswith("AGENTSHIELD_")}
    payments_key, password = secrets.token_urlsafe(32), secrets.token_urlsafe(12)
    failures, stack = 0, Stack()

    def expect(label: str, actual: str, wanted: str):
        nonlocal failures
        good = wanted in actual
        failures += not good
        print(f"   {'ok  ' if good else 'FAIL'} {label}: {actual}" + ("" if good else f" (expected {wanted})"))

    with tempfile.TemporaryDirectory(prefix="agentshield-", ignore_cleanup_errors=True) as data:
        try:
            print("\n== AgentShield (you host this)")
            cloud = stack.run(["-m", "agentshield.cli", "cloud", "--local", "--port", str(cloud_port),
                               "--database", str(Path(data, "cloud.db"))], cloud_port, clean)
            cloud.headers["X-AgentShield"] = "1"
            cloud.post("/api/signup", json={"company": "Refund Co", "email": "owner@refund.example",
                                            "password": password}).raise_for_status()
            print("   Refund Co created an account")

            print("\n== Refund Co's computers (the customer runs these)")
            stack.run([str(HERE / "payments_api.py"), str(tool_port)], tool_port,
                      clean | {"PAYMENTS_API_KEY": payments_key})
            config = (HERE / "gateway.toml").read_text("utf-8")
            for old, new in ((8600, cloud_port), (8500, gateway_port), (9000, tool_port)):
                config = config.replace(str(old), str(new))
            config = config.replace('"gateway.db"', f"'{Path(data, 'gateway.db')}'")
            config_file = Path(data, "gateway.toml")
            config_file.write_text(config, "utf-8")
            gateway_key = cloud.post("/api/gateway-key").json()["key"]
            stack.run(["-m", "agentshield.cli", "gateway", str(config_file)], gateway_port,
                      clean | {"PAYMENTS_API_KEY": payments_key,
                               "AGENTSHIELD_GATEWAY_KEY": gateway_key})
            print("   Payments tool and AgentShield gateway are running")
            key_file, code = new_agent("support-agent", str(Path(data, "keys")))
            cloud.post("/api/agents", json={"code": code}).raise_for_status()
            cloud.put("/api/rules", json={"agent_id": "support-agent", "action": "refund:create",
                                          "max_amount": 5000, "daily_max": 8000}).raise_for_status()
            print("   Support agent added: refunds up to 5,000 each, 8,000 in 24 hours")
            time.sleep(3)  # the gateway fetches rules every 2 seconds

            def ask(tool: str, arguments: str) -> str:
                done = subprocess.run(
                    [sys.executable, str(HERE / "support_agent.py"), str(key_file), gateway_url,
                     f'["{tool}", {arguments}]'], env=clean, capture_output=True, text=True, timeout=60)
                return done.stdout.strip() or done.stderr.strip()[-300:]

            print("\n== The support agent works through its day")
            expect("refund 2,500", ask("refund", '{"order_id": "A-1042", "amount": 2500}'), "done")
            expect("refund 50,000", ask("refund", '{"order_id": "A-1043", "amount": 50000}'),
                   "stopped: amount_exceeds_limit")
            expect("refund 4,000", ask("refund", '{"order_id": "A-1044", "amount": 4000}'), "done")
            expect("refund 3,000", ask("refund", '{"order_id": "A-1045", "amount": 3000}'),
                   "stopped: daily_limit_exceeded")
            expect("delete a customer", ask("delete_customer", '{"customer_id": "C-7"}'),
                   "stopped: no_permission")
            direct = httpx.post(f"http://127.0.0.1:{tool_port}/refunds", trust_env=False,
                                json={"order_id": "A-1", "amount": 1})
            expect("call the payments tool without the gateway", str(direct.status_code), "401")

            print("\n== The owner revokes the agent from the dashboard")
            cloud.post("/api/agents/support-agent/revoke").raise_for_status()
            time.sleep(3)
            expect("refund 100", ask("refund", '{"order_id": "A-1046", "amount": 100}'),
                   "stopped: agent_revoked")
            time.sleep(3)
            counts = cloud.get("/api/overview").json()["counts"]
            expect("dashboard history", str(counts), "{'ALLOW': 2, 'DENY': 4}")
            print(f"\n{'Example passed.' if not failures else f'{failures} check(s) FAILED.'}")
            if args.serve:
                print(f"\nDashboard: http://127.0.0.1:{cloud_port}/\nEmail:     owner@refund.example\n"
                      f"Password:  {password}\nPress Ctrl+C to stop.")
                while True:
                    time.sleep(1)
        except KeyboardInterrupt:
            print("\nStopping.")
        finally:
            stack.stop()
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
