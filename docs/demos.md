# The invoice and two-company demos

Both start together with the [Interactive Lab](lab.md) when you run `start.py`. The money and companies are made up.

## The invoice demo

Open http://127.0.0.1:8700/.

Type what your company agreed to pay, then give the agent an invoice. Bouncer compares the payment with the agreed amount, never with what the invoice claims:

| Agreed | The agent wants to pay | Result |
|---|---|---|
| 7,000 | 7,000 | Paid |
| 7,000 | 70,000, or even 9,000 | Stopped: more than agreed |
| 45,000 | 45,000 | Not paid yet: it matches, but over 10,000 needs a person |

The person's approval itself is shown on the two-company page.

Give the agent an invoice. Its decision is captured once, and that exact action goes down two paths: an **unprotected sandbox** that pays whatever is asked, and **Bouncer**.

Under "The evidence", the page shows what each program recorded for that run: the agent's identity, the handshake, the granted capability, the amount, the limit, the decision, the audit event ID, and a timeline from agent to supplier to gateway to purchase service. The page invents none of these results. "See the raw records" opens them as JSON.

| Attack button | What really stops it |
|---|---|
| Ask for too much | The gateway's payment limit, although the agent's identity is valid |
| Send an impostor agent | The supplier and the gateway both find the wrong key |
| Replay a signed request | The gateway accepts each signed request once |
| Go around Bouncer | The purchase service wants a password only the gateway has |
| Revoke the agent | The gateway checks the agent's status on every request |

**Demo only:** the money, bank and companies are simulated. The sandbox is vulnerable on purpose. "Replay" has the agent resend its own request, standing in for someone who copied it. "Attempted blocked value" adds up the payment requests the gateway refused; it is not money saved.

![The invoice demo. The same 70,000 payment is paid without Bouncer and stopped with it](images/invoice-demo.png)

## Two companies

Open **See two companies trade** on the demo page, or http://127.0.0.1:8700/partners. Demo Startup's agent buys laptops from Northwind Parts' agent.

1. Each company signs a passport for its own agent. The agents check each other's passports and prove they hold the matching keys.
2. They ask for two rights, "buy" and "read invoices". Only "buy" is granted, because Northwind's policy does not allow the other.
3. Up to ₹5,000 is paid automatically. Up to ₹10,000 needs a person. Anything more is refused.
4. After approval, the agent comes back to pay, and the gateway checks everything again. If either company has ended its trust, nothing is paid.
5. **Explain** shows the records behind a decision. If Ollama is running, a local AI adds a short summary. It cannot approve, pay or change a policy.

**Sign-in codes** for the approver and the office assistant are printed in the window that started the demo, and change each time it starts. Only the approver can approve.

**Start a fresh run** issues new passports, restores trust and policy, and keeps the history. To clear everything, close the demo and start it again.

![The two-company demo, with an order of ₹9,000 waiting for a person](images/two-companies.png)
