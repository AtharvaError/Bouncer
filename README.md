<div align="center">

<img src="docs/images/logo.svg" alt="" width="84">

# Bouncer

**Your AI agent can be tricked. Your money doesn't have to leave.**

A checkpoint between AI agents and the tools they use.

[![Tests](https://github.com/Sanket-builds/Bouncer/actions/workflows/tests.yml/badge.svg)](https://github.com/Sanket-builds/Bouncer/actions/workflows/tests.yml)
![Python 3.11 or newer](https://img.shields.io/badge/python-3.11%2B-2f62c9)
![Status: prototype](https://img.shields.io/badge/status-prototype-8a5a00)

[Try it](#try-it) · [How it works](#how-it-works) · [Add it to your agent](#add-it-to-your-agent) · [Guides](docs/README.md)

</div>

![The Overview. A real local AI believed a tricked invoice. The unprotected account paid 70,000 and the protected one paid nothing](docs/images/overview.png)

Companies are giving AI agents real tools: paying invoices, issuing refunds, reading customer records. Usually the agent also holds the password. One sentence hidden in an invoice can then be enough to move the money.

Bouncer keeps the password. The agent has to ask, and ordinary code, not AI, decides.

> **This is a hackathon prototype.** All companies, people and money in it are made up. It has had no independent security review, so please don't use it with real money or customers.

## Try it

You need [Python 3.11 or newer](https://www.python.org/downloads/), and internet for the first run.

```powershell
git clone https://github.com/Sanket-builds/Bouncer.git
cd Bouncer
py -3 start.py
```

On Mac or Linux, the last line is `python3 start.py`. On Windows you can also double-click `start.bat`.

The first run sets itself up, then your browser opens the Overview. Press Ctrl+C to stop.

| Page | What you can do there |
|---|---|
| **Overview**, http://127.0.0.1:8700/ | Trick a real AI with a fake invoice. The same decision goes to two accounts, with and without Bouncer |
| **Guided Tour**, http://127.0.0.1:8700/tour | Ten illustrated steps, then "When agents work together": can one agent spend another agent's whole limit? |
| **Playground**, http://127.0.0.1:8700/playground | Change any of 20 scenarios and run it, simulated or through the real local gateway |
| **Control Center**, http://127.0.0.1:8700/control | Approve waiting requests, revoke an agent, add one, change a rule |
| **Investigations**, http://127.0.0.1:8700/investigations | See why a past decision happened, and what another rule would have done |
| **Developers**, http://127.0.0.1:8700/developers | The code change, four examples, and what the gateway recorded |
| **Two companies**, http://127.0.0.1:8700/partners | Watch an approved payment stop because the other company ended its trust |

Short of time? Follow the [90-second walkthrough](docs/lab.md#90-second-walkthrough-for-judges). Old `/lab` links still work.

**For a real AI in the invoice demo**, install [Ollama](https://ollama.com) and run `ollama pull qwen3:4b` first (2.5 GB, free, no account). Without it, a scripted agent answers and the page says so.

## What it looks like

| Learn it | Try it |
|---|---|
| ![The Guided Tour. A note asked for every customer and the gate stayed shut](docs/images/tour.png) | ![The Playground with a shipment, its route and the message the customer received](docs/images/playground.png) |
| **Run it** | **Question it** |
| ![The Control Center with recent requests and a ₹75,000 refund waiting for approval](docs/images/control-center.png) | ![Investigations. The same refund under a higher limit, compared without running it](docs/images/investigations.png) |

In the picture at the top, a real local AI (qwen3:4b) believed the trick. Without Bouncer, 70,000 left. With Bouncer, nothing did, because the company's own records say 7,000.

In our own small test of 12 invoices, the tricks fooled that AI 7 times out of 8. Without Bouncer, 270,400 was paid beyond what was owed. With Bouncer, 0. [How we measured it](docs/submission.md#what-we-measured)

## How it works

```mermaid
flowchart LR
    A["AI agent<br/>has its own signing key"] -->|signed request| G{"Bouncer<br/>keeps the password"}
    G -->|allowed| T["Your tool"]
    G -->|too large| P["A person decides"]
    P -->|yes, once| G
    G -->|not allowed| X["Stopped,<br/>with a reason"]
    G -.-> R[("Record of<br/>every decision")]
```

1. **Who is asking?** Every request is signed and works only once. A copied name or a repeated request is refused.
2. **Is it allowed?** Permission and limits are checked every time, and an agent can be switched off at once.
3. **Is it still true?** After a person approves, everything is checked again just before the tool runs.
4. **Going around it fails.** The tool wants a password that the agent never had.

More in [How Bouncer is built](docs/architecture.md).

## Add it to your agent

```python
from bouncer.sdk import Bouncer, Denied

shield = Bouncer("support-agent", ".keys/support-agent.pem", "http://127.0.0.1:8500")

try:
    shield.call("refund:create", order_id="A-1042", amount=2500)
except Denied as error:
    print("Stopped by Bouncer:", error.reason)
```

The [integration guide](docs/integration.md) sets up the gateway and dashboard in six steps. The gateway you can install today checks identity, permission, amount and a 24-hour total. Human approval and comparing with an agreed order are only in the demos so far.

Tested examples: [plain Python](examples/lab/custom_python.py), [LangGraph](examples/lab/langgraph_agent.py), [CrewAI](examples/lab/crewai_agent.py) and [OpenAI Agents SDK](examples/lab/openai_agent.py). They use a fixed plan where your AI model would go.

## What's in this repository

```text
bouncer/
  core/       signed messages, passports, rules and records
  product/    the gateway and dashboard a company would install
  lab/        the tour, scenarios, shared workspace and their gateway
  invoice/    the invoice demo
  partners/   the two-company demo
  web/        all the pages
  sdk.py      what your agent imports
docs/         guides and images
examples/     agents and a complete example customer
tests/        automated tests
```

## Run the tests

After the first start, on Windows:

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m pytest -q
```

On Mac or Linux, use `.venv/bin/python`. GitHub is set up to run the same tests on Windows, Mac and Linux after every change, and runs the three framework examples against a live gateway.

## Good to know

- Bouncer checks the action, not the story. In the invoice demo, a trick that keeps the agreed amount but changes the bank account would still go through.
- Everything talks over plain HTTP on one computer. Real use would need HTTPS, hosting, backups and an independent review.
- The full list is in [Security and known limits](docs/security.md).

Built with [FastAPI](https://fastapi.tiangolo.com), [Pydantic](https://docs.pydantic.dev), [HTTPX](https://www.python-httpx.org), [Uvicorn](https://uvicorn.dev), [cryptography](https://cryptography.io) and SQLite. The optional local AI runs through [Ollama](https://ollama.com).
