# How Bouncer is built

Python, FastAPI, SQLite and the `cryptography` library. The pages are plain HTML, CSS and JavaScript, with no build step.

## One request

```mermaid
sequenceDiagram
    participant A as AI agent
    participant G as Bouncer gateway
    participant P as Person
    participant T as Your tool
    A->>G: Signed request
    Note over G: Who is it? Is it new?<br/>Is it allowed? How much?
    alt Not allowed
        G-->>A: Stopped, with the reason
    else Too large to be automatic
        G->>P: Please decide
        P-->>G: Yes, for this exact request
        Note over G: Check everything again
        G->>T: The request, with the tool's password
        T-->>G: Done
        G-->>A: Done
    else Allowed
        G->>T: The request, with the tool's password
        T-->>G: Done
        G-->>A: Done
    end
    Note over G: Every decision is recorded
```

The approval step works in the demo site and the two-company demo. The gateway companies can install today does not have it yet. See [security.md](security.md).

## The invoice demo, step by step

```mermaid
flowchart LR
    B[Procurement agent] <-->|signed handshake| S[Supplier agent]
    B -->|signed purchase request| G{{Security gateway}}
    G -->|service password| M[Mock purchase service]
    G --- D[(SQLite: public keys, sessions, policy, audit log)]
```

Each box runs as a separate program.

1. **Registration.** An administrator registers an agent's ID and public key. The agent signs the registration to prove it holds the private key.
2. **Handshake.** Four signed messages: hello, challenge, proof, grant. Each names both agents and the purpose, carries a fresh nonce, lives at most 60 seconds, and includes a hash of the previous message. Each agent verifies the other, then the gateway verifies all four again and accepts them once.
3. **Session.** Lasts five minutes. Its capabilities are those requested by the initiator, granted by the peer and permitted by the administrator. That can be none.
4. **Purchase.** The agent signs every request, so a stolen session ID is useless without its key. The gateway checks identity, revocation, freshness, replay, session, capability, amount (10,000 per purchase) and the agent's spending over the last 24 hours (20,000), and records the decision in the same database transaction.
5. **Execution.** Only the gateway holds the purchase service's credential. The service rejects any request without it.

Any error while deciding is a denial.

## Where the code is

| Folder | What it holds |
|---|---|
| [`bouncer/core`](../bouncer/core) | Shared by everything: signed messages, passports, rules, records |
| [`bouncer/product`](../bouncer/product) | What a company would install: the dashboard (`cloud.py`) and the gateway (`edge.py`) |
| [`bouncer/sdk.py`](../bouncer/sdk.py), [`cli.py`](../bouncer/cli.py) | The Python SDK for agents, and the `bouncer` command |
| [`bouncer/lab`](../bouncer/lab) | The tour, Playground and Control Center: rules engine, 18 pretend tools, 20 scenarios, shared workspace |
| [`bouncer/invoice`](../bouncer/invoice) | The invoice demo: AI agent, first gateway, mock purchase service, measurement |
| [`bouncer/partners`](../bouncer/partners) | The two-company demo: passports, approval, final check, analyst |
| [`bouncer/web`](../bouncer/web) | All pages. Shared CSS and JavaScript are placed inside each page |
| [`bouncer/showcase.py`](../bouncer/showcase.py) | Starts all the demos on your computer |
| [`bouncer/hosted.py`](../bouncer/hosted.py) | Runs the demos on a public address, with a private copy for each visitor |
| [`bouncer/serve.py`](../bouncer/serve.py), [`stack.py`](../bouncer/stack.py) | Start one program, or a group of them |
