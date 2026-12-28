# Add Bouncer to your platform

This guide puts Bouncer between your AI agent and a tool it uses, such as payments. Steps 1 to 6 run everything on one computer, with a pretend payments tool, so you can try it safely. After that comes how to connect your own tool.

> **Bouncer is a prototype.** It has had no independent security review and is not hosted anywhere. Use it to test with pretend data, not with real money or customers.

## How it fits together

```text
Your AI agent  --signed request-->  Bouncer gateway  --your password-->  Your tool
(no password)                             |
                                          | rules in, decisions out
                                          v
                                   Bouncer dashboard
```

| Part | What it does | Who runs it |
|---|---|---|
| **SDK** | A few lines in your agent. Signs each request | You |
| **Gateway** | Holds your tool's password and decides yes or no | You, beside your tools |
| **Dashboard** | Where you add agents, set limits and see history | You, for now |

The dashboard sees the agent's name, the action, the amount and the decision. It never gets your tool's password or the rest of the request.

The [Interactive Lab](lab.md) lets you see this working first. It also has tested examples for plain Python, LangGraph, CrewAI and the OpenAI Agents SDK in [examples/lab](../examples/lab).

## What you need

- Python 3.11 or newer, and Git
- A tool that accepts a JSON `POST` request with a Bearer password
- An agent written in Python

The commands are for Windows PowerShell. On Mac or Linux, write `.venv/bin/` instead of `.\.venv\Scripts\`, and `export NAME="value"` instead of `$env:NAME = "value"`.

## Try it in six steps

### 1. Install

In a new, empty folder:

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install git+https://github.com/Sanket-builds/Bouncer.git
```

Use the full address. `pip install bouncer` would install a different project with the same name.

### 2. Start the dashboard

```powershell
.\.venv\Scripts\bouncer cloud --local
```

Leave it running and open http://127.0.0.1:8600. Choose **Create a company account**, then **Create gateway key**. Copy the key; it is shown only once.

### 3. Start a pretend payments tool

Save this as `payments.py`:

```python
# payments.py
import os
import uvicorn
from fastapi import Body, FastAPI, Header, HTTPException

app = FastAPI()

@app.post("/refunds")
def refund(order_id: str = Body(), amount: int = Body(), authorization: str = Header("")):
    if authorization != "Bearer " + os.environ["PAYMENTS_API_KEY"]:
        raise HTTPException(401, "wrong password")
    return {"refunded": amount, "order_id": order_id}

uvicorn.run(app, host="127.0.0.1", port=9000)
```

In a second window, in the same folder:

```powershell
$env:PAYMENTS_API_KEY = "pretend-password"
.\.venv\Scripts\python payments.py
```

### 4. Start the gateway

Save this as `gateway.toml`:

```toml
# gateway.toml
cloud_url = "http://127.0.0.1:8600"   # the dashboard
url = "http://127.0.0.1:8500"         # the address your agents use for this gateway
port = 8500
database = "gateway.db"

[actions."refund:create"]
url = "http://127.0.0.1:9000/refunds"
credential_env = "PAYMENTS_API_KEY"   # the variable that holds the password, not the password
fields = ["order_id", "amount"]       # a request with anything else is refused
amount_field = "amount"               # the number your limits apply to
```

In a third window, with your key from step 2:

```powershell
$env:PAYMENTS_API_KEY = "pretend-password"
$env:BOUNCER_GATEWAY_KEY = "paste-your-gateway-key"
.\.venv\Scripts\bouncer gateway gateway.toml
```

### 5. Add your agent

In a fourth window:

```powershell
.\.venv\Scripts\bouncer new-agent support-agent
```

This saves a private key in `.keys` and prints a code. In the dashboard:

1. Under **Add an agent**, paste the code and choose **Add agent**.
2. Under **Allow an action**, choose `support-agent`, type `refund:create`, and set 5000 each time and 8000 in 24 hours. Choose **Save permission**.

Anything you don't allow is stopped. Keep `.keys` out of Git.

### 6. Call the tool from your agent

Save this as `agent.py`:

```python
# agent.py
from bouncer.sdk import Bouncer, Denied, ToolFailed

shield = Bouncer("support-agent", ".keys/support-agent.pem", "http://127.0.0.1:8500")

def refund(order_id: str, amount: int) -> str:
    """Refund an order. Give this function to your AI as a tool."""
    try:
        return f"Done: {shield.call('refund:create', order_id=order_id, amount=amount)}"
    except Denied as error:
        return f"Stopped by Bouncer: {error.reason}. Do not try again."
    except ToolFailed as error:
        return f"Not confirmed: {error.result}. Ask a person to check."

print(refund("A-1042", 2500))
print(refund("A-1043", 50000))
```

Wait two seconds for the gateway to fetch your new rule, then run it in the same window:

```powershell
.\.venv\Scripts\python agent.py
```

You should see:

```text
Done: {'refunded': 2500, 'order_id': 'A-1042'}
Stopped by Bouncer: amount_exceeds_limit. Do not try again.
```

Both decisions appear in the dashboard. Choose **Revoke** beside the agent, wait two seconds and run it again: both refunds are stopped.

## Connect your own tool

1. **Describe it.** Add a section like `[actions."refund:create"]` to `gateway.toml` for each thing an agent may do. Restart the gateway.
2. **Move the password.** Put it in the gateway's environment and delete it from the agent.
3. **Change the password.** The agent may have kept a copy. Bouncer protects nothing if the agent can still reach the tool directly.
4. **Replace the direct call** in your agent with `shield.call(...)`, as in `agent.py`.
5. **Allow the action** in the dashboard, starting with low limits.
6. **Try to break it.** Ask for too much, use an action you didn't allow, and revoke the agent. Each should be stopped.

Your tool receives the listed fields as JSON, the password as `Authorization: Bearer ...`, and an `Idempotency-Key` that is different for every approved request.

**Agent frameworks:** `refund` is an ordinary Python function, which is what many frameworks accept as a tool. We tested it with LangGraph, CrewAI and the OpenAI Agents SDK, using a fixed plan in place of a real AI model. See [examples/lab](../examples/lab).

## When something is stopped

`shield.call` raises `Denied` when Bouncer says no, and nothing has run. The usual reasons:

| Reason | What to do |
|---|---|
| `no_permission` | Allow the action for this agent in the dashboard |
| `amount_exceeds_limit` | Over the limit for one request |
| `daily_limit_exceeded` | Over the limit for 24 hours |
| `agent_revoked` | Someone switched this agent off. This is permanent; add a new agent |
| `unknown_agent` | Add the agent's code in the dashboard |
| `invalid_signature` | The key file does not belong to this agent |
| `action_not_configured` | Add the action to `gateway.toml` and restart the gateway |
| `unexpected_field` | The request has a field missing from `fields` |
| `invalid_amount` | The amount must be a whole number above zero |
| `wrong_gateway` | The address in your agent must match `url` in `gateway.toml` |
| `rules_out_of_date` | The gateway has not reached the dashboard for 30 seconds |

`ToolFailed` means Bouncer said yes but the tool did not confirm. If its result is `refused`, the tool said no. If it is `unknown`, the action **may have happened**, so check before trying again. The same goes for a connection error from `shield.call`.

## Before real use

This version checks who the agent is, what it may do, and how much. It does **not** yet include two things shown in our demos: comparing a payment with an agreed order, and asking a person to approve.

It would also need HTTPS, hosting, backups, encrypted keys and an independent security review. The full list is in [security.md](security.md).
