"""The customer's agent. Before Aegis Agent it held the payments API key itself.

`refund` is an ordinary function, so it can be given to any agent framework as a tool.
"""
import json
import sys

from agentshield.sdk import AgentShield, Denied

key_file, gateway_url, wanted = sys.argv[1:4]
shield = AgentShield("support-agent", key_file, gateway_url)


def refund(order_id: str, amount: int) -> str:
    """Refund an order. This is what the AI model gets to call."""
    try:
        return f"done: {shield.call('refund:create', order_id=order_id, amount=amount)}"
    except Denied as denied:
        return f"stopped: {denied.reason}"


def delete_customer(customer_id: str) -> str:
    try:
        return f"done: {shield.call('customer:delete', customer_id=customer_id)}"
    except Denied as denied:
        return f"stopped: {denied.reason}"


# A real agent's model picks the tool and arguments. Here they are given, so runs repeat.
tool, arguments = json.loads(wanted)
print({"refund": refund, "delete_customer": delete_customer}[tool](**arguments))
