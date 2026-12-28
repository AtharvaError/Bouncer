# How a customer uses Aegis Agent

Example: Refund Co has an AI support agent that can issue refunds. Today the agent holds the payments password, so nothing but its prompt stops a 50,000 refund.

```text
        REFUND CO'S COMPUTERS                        YOUR WEBSITE
 support agent --signed request--> Aegis Agent --rules, history--> Aegis Agent
 (no password)                     gateway                         dashboard
                                     |
                                     | payments password
                                     v
                                payments tool
```

The password moves out of the agent and into the gateway, which runs on Refund Co's side. The hosted dashboard receives the agent name, action, amount and decision. It never receives the password or the contents of the request.

## What the customer does

**1. Create a company account** on the dashboard.

**2. Start the gateway** beside their tools. They list their tools in `gateway.toml` ([example](../examples/refund_company/gateway.toml)):

```toml
[actions."refund:create"]
url = "http://127.0.0.1:9000/refunds"
credential_env = "PAYMENTS_API_KEY"
fields = ["order_id", "amount"]
amount_field = "amount"
```

Then they set two environment variables, the payments password (`PAYMENTS_API_KEY`) and the gateway key from the dashboard (`AGENTSHIELD_GATEWAY_KEY`), and run:

```powershell
agentshield gateway gateway.toml
```

**3. Add the agent.** This creates its private key locally and prints a code to paste into the dashboard:

```powershell
agentshield new-agent support-agent
```

**4. Choose what it may do** in the dashboard, for example `refund:create`, up to 5,000 each and 8,000 in 24 hours. Anything not listed is stopped.

**5. Change the agent's code.** Before:

```python
requests.post(PAYMENTS_URL, headers={"Authorization": PAYMENTS_KEY}, json={...})
```

After:

```python
from agentshield.sdk import AgentShield

shield = AgentShield("support-agent", ".keys/support-agent.pem", "http://127.0.0.1:8500")
shield.call("refund:create", order_id="A-1042", amount=2500)
```

`Denied` is raised when Aegis Agent stops an action, and `ToolFailed` when the tool refuses it or its outcome is unknown. An ordinary Python function can wrap the call and be given to an agent framework as a tool ([example](../examples/refund_company/support_agent.py)).

**6. Take the old password away from the agent**, ideally by changing it. Aegis Agent protects nothing if the agent can still call the tool directly.

## What to expect

- A change or revocation normally reaches the gateway within about 2 seconds.
- If the gateway loses contact with the dashboard, it keeps the last rules for 30 seconds, then stops everything.
- Tools must accept a JSON POST with a Bearer password. Other kinds need a connector, which does not exist yet.
- The SDK is Python only.

## See it work

```powershell
.\.venv\Scripts\python.exe examples\run_refund_company.py --serve
```

It prints a dashboard address, email and password for that run.
