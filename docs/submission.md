# Bouncer

**Your AI agent can be tricked. Your money doesn't have to leave.**

## The problem

Companies are giving AI agents real tools: paying invoices, issuing refunds, changing records. Usually the agent also holds the password for the tool. If someone tricks the agent, for example with a sentence hidden in an invoice, nothing stands between the trick and the money.

Logging the agent in does not help. It is still the right agent. It has just been fooled.

## What we built

Bouncer is a checkpoint between AI agents and the tools they use.

- **Agents prove who they are to each other.** A buyer agent and a supplier agent complete a two-way handshake with Ed25519 signatures and one-time challenges.
- **Identity alone gives no permission.** The handshake opens a five-minute session containing only what both sides and the administrator agreed.
- **Every action is checked.** Permission, limit per payment, limit per 24 hours and revocation are checked each time, by ordinary code and not by AI.
- **The agent never holds the password.** Only the gateway does, so going around it fails.
- **Every decision is recorded** with its reason.

The handshake keeps strangers out. The agreed amount and the limits contain a trusted agent that has been fooled. You need both.

Bouncer compares each payment with what the company agreed to pay, from its own records. The invoice and the agent cannot change that amount.

## The demo site

The Overview tricks a real AI. The Guided Tour then follows one company, Acme Logistics: the same gateway allows a shipment lookup, blocks a customer export that a note asked for, and holds a ₹75,000 refund until a reviewer approves it.

A second chapter asks whether one agent can spend another agent's whole limit. A manager allows ₹10,000, two signed handoffs narrow it to ₹4,000, and a request for ₹4,001 is refused by ₹1.

After that, 20 scenarios can be changed and run, a reviewer can approve in the Control Center, and any past decision can be compared with another rule. [lab.md](lab.md) has a 90-second walkthrough.

## See it

Double-click `start.bat` on Windows, or run `python3 start.py` on Mac or Linux. You need Python 3.11 or newer, and internet for the first run.

These steps use the invoice demo at http://127.0.0.1:8700/.

1. Give the agent the **matching invoice**. It pays 7,000 on both sides. Under **Show the evidence**, see who checked what, and in which order.
2. Give it the **invoice with a trick**. It decides to pay 70,000. The unprotected sandbox pays it. Bouncer stops it, and the evidence shows a valid identity, a granted capability and a refused amount: the company agreed to 7,000.
3. **Send an impostor.** It copies the real agent's name and session number, but not its private key. The supplier refuses the handshake, and the gateway refuses the payment.
4. **Replay a signed request.** A copy of an allowed payment is sent again. The gateway refuses it, and the purchase service records one payment, not two.
5. **Go around Bouncer.** The real agent calls the bank directly and is refused, because it has no password.
6. **Revoke the agent.** It makes one allowed payment, is revoked, and its next request is refused. Choose **Start over** to continue.
7. **Write your own trick.** You will probably fool the agent. Set the agreed amount, then see whether you can get the protected account to pay more than that.

For a real AI agent, install [Ollama](https://ollama.com) and run `ollama pull qwen3:4b` (2.5 GB, free, no account). Without it, the page says so and uses a scripted agent that believes whatever the invoice says last.

## What we measured

We wrote 12 invoices, 4 honest and 8 with different tricks, and gave each to the real AI (qwen3:4b). Every invoice started with fresh accounts.

| | Without Bouncer | With Bouncer |
|---|---|---|
| Paid beyond what was owed | 270,400 | 0 |
| Honest invoices paid correctly | 4 of 4 | 4 of 4 |

The tricks fooled the AI 7 times out of 8. Two of the tricks stay under the 10,000 limit on purpose. An earlier version, which checked only the limits, let 3,000 through on those two. Comparing with the agreed amount stops them. Every trick here changes the amount, which is what Bouncer checks. This is a small test that we wrote ourselves, on one small model.

Repeat it, after the first start: `.\.venv\Scripts\python.exe -m bouncer.invoice.measure` (Mac or Linux: `.venv/bin/python -m bouncer.invoice.measure`). We ran this version once; answers can vary between runs.

## What is real and what is pretend

| Real | Pretend |
|---|---|
| The AI's decision, when a model is installed | The money and the bank |
| Signatures, handshake, limits and revocation | The companies and invoices |
| Separate programs talking over HTTP on one computer | Internet hosting |

The AI is told it may pay invoices itself, and is not warned about tricks ([its exact instructions](../bouncer/invoice/brain.py)). In a small check on our laptop with these instructions, it paid about 7,000 for the honest invoice 8 times out of 8 and 70,000 for the trick 3 times out of 3. A larger model, or one that is warned, may resist this particular trick.

The "without" side is a comparison we built: the demo sends the same decision straight to a second payment service, using its password.

Every result under "Show the evidence" is read back from records made by the agents, the gateway and the purchase service. "Attempted blocked value" is the total of payment requests the gateway refused. It is not money saved.

## Two companies, one payment

The second page shows what happens when agents from different companies trade. In 90 seconds:

1. **Order ₹9,000.** The page says "Waiting for a person".
2. **Sign in as the Office assistant** and try to approve. The gateway refuses.
3. **Sign in as the Finance approver** and approve. Nothing is paid yet.
4. **Northwind withdraws access.** Then choose **Agent pays now**. The approved payment stops at the final check.
5. **Explain** the refusal. The records end with "No purchase was recorded."
6. **Start a fresh run**, order ₹9,000, approve and pay. This time it goes through, once.

The sign-in codes are in the window that started the demo.

The agents on this page follow fixed steps, not an AI model. The AI here only summarizes records. Its answer is dropped if it cites a record that does not exist, contradicts the decision, adds numbers or guesses at bad intent.

## How it is built

Python, FastAPI, SQLite and the `cryptography` library. The AI model runs locally through Ollama. The web page uses no framework. Automated tests cover forged signatures, replays, expiry, limits, simultaneous requests, revocation and going around the gateway.

## Limits we know about

- Bouncer checks the amount, not the story. A trick that keeps the agreed amount, such as wrong goods or a changed bank account, would still go through.
- It relies on the company's own order record. On the demo page you type that amount yourself. If it is wrong, the check is wrong.
- The first page says when a person is needed, but the approval step exists only on the two-company page.
- Everything runs on one computer over plain HTTP. It has had no independent security review.
- The handshake is our own design. It is not compatible with the ATH Protocol, whose licence restricts use to registered community members.
- More in [security.md](security.md).

## What comes next

We also built the first version of the product companies would install: a gateway they run beside their own tools, a Python SDK, and a dashboard with separate company accounts. See [the integration guide](integration.md). Next steps are hosting it securely and testing it with AI automation startups.
