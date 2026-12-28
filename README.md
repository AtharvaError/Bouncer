# A² | Aegis Agent

**Your AI agent can be tricked. Your money doesn't have to leave.**

Aegis Agent is a checkpoint between AI agents and the tools they use. This hackathon prototype lets you trick a real AI agent with a fake invoice, then compare what happens with and without Aegis Agent. The money is pretend.

## Run the demo

You need [Python 3.11 or newer](https://www.python.org/downloads/), and internet for the first run.

- **Windows:** double-click `start.bat`, or run `py -3 start.py` in PowerShell from the project folder
- **Mac or Linux:** run `python3 start.py`

The first run sets itself up, then your browser opens the demo. If it doesn't, open the address shown in the window. Press Ctrl+C to stop.

**For a real AI agent (recommended):** install [Ollama](https://ollama.com), then run this before starting the demo. It is a free 2.5 GB download and needs no account.

```powershell
ollama pull qwen3:4b
```

Without it, the demo uses a scripted agent and says so on the page.

## What the demo shows

Give the agent an invoice. Its decision is captured once, and that exact action goes down two paths: an **unprotected sandbox** that pays whatever is asked, and **Aegis Agent**.

Under "The evidence", the page shows what each program recorded for that run: the agent's identity, the handshake, the granted capability, the amount, the limit, the decision, the audit event ID, and a timeline from agent to supplier to gateway to purchase service. The page invents none of these results. "See the raw records" opens them as JSON.

| Attack button | What really stops it |
|---|---|
| Ask for too much | The gateway's payment limit, although the agent's identity is valid |
| Send an impostor agent | The supplier and the gateway both find the wrong key |
| Replay a signed request | The gateway accepts each signed request once |
| Go around Aegis Agent | The purchase service wants a password only the gateway has |
| Revoke the agent | The gateway checks the agent's status on every request |

**Demo only:** the money, bank and companies are simulated. The sandbox is vulnerable on purpose. "Replay" has the agent resend its own request, standing in for someone who copied it. "Attempted blocked value" adds up the payment requests the gateway refused; it is not money saved.

## What to read

- [SUBMISSION.md](SUBMISSION.md): the problem, what we built and what is pretend
- [docs/pitch.md](docs/pitch.md): two-minute script and likely questions
- [docs/security.md](docs/security.md): trust assumptions and known limits
- [docs/using-agentshield.md](docs/using-agentshield.md): how a company would install it

## Other ways to run it

After the first start, from the project folder on Windows:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m agentshield.demo
.\.venv\Scripts\python.exe -m agentshield.measure
.\.venv\Scripts\python.exe examples\run_refund_company.py
```

On Mac or Linux, use `.venv/bin/python` instead of `.\.venv\Scripts\python.exe`.

These install the test tool, run the tests, run the step-by-step security demo in the terminal, and run the example customer.

## How it works

```text
procurement agent <== signed handshake ==> supplier agent
        |
        | signed purchase request
        v
security gateway -- service credential --> mock purchase service
        |
     SQLite: public keys, sessions, policy, audit log
```

The demo runs each box as a separate process.

1. **Registration.** An administrator registers an agent's ID and public key. The agent signs the registration to prove it holds the private key.
2. **Handshake.** Four signed messages: hello, challenge, proof, grant. Each names both agents and the purpose, carries a fresh nonce, lives at most 60 seconds, and includes a hash of the previous message. Each agent verifies the other, then the gateway verifies all four again and accepts them once.
3. **Session.** Lasts five minutes. Its capabilities are those requested by the initiator, granted by the peer and permitted by the administrator. That can be none.
4. **Purchase.** The agent signs every request, so a stolen session ID is useless without its key. The gateway checks identity, revocation, freshness, replay, session, capability, amount (10,000 per purchase) and the agent's spending over the last 24 hours (20,000), and records the decision in the same database transaction.
5. **Execution.** Only the gateway holds the purchase service's credential. The service rejects any request without it.

Any error while deciding is a denial.

The project was first called AgentShield, so the code package and commands are still named `agentshield`.

| File | Contents |
|---|---|
| `agentshield/showcase.py`, `showcase.html` | The judges' demo page |
| `agentshield/brain.py` | The agent's AI model, and its scripted stand-in |
| `agentshield/trace.py` | Run IDs and the agents' event records, for the evidence view |
| `agentshield/protocol.py` | Message formats, signing, handshake verification |
| `agentshield/gateway.py` | Registry, sessions, policy, audit, admin API |
| `agentshield/purchase_service.py` | Protected mock service |
| `agentshield/agent.py` | Both simulated agents |
| `agentshield/demo.py` | Repeatable demo |
| `agentshield/dashboard.html` | Admin dashboard, live backend data |
| `agentshield/cloud.py`, `cloud.html` | SaaS: hosted accounts, rules, history and dashboard |
| `agentshield/edge.py` | SaaS: gateway the customer runs |
| `agentshield/sdk.py`, `cli.py` | SaaS: Python SDK and `agentshield` command |
| `examples/` | SaaS: a complete example customer |

See [docs/security.md](docs/security.md) for trust assumptions and limitations, and [docs/repository-analysis.md](docs/repository-analysis.md) for the projects reviewed.
