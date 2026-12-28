# Trust assumptions and limitations

This is a prototype. It has had no independent security review and is not production-ready.

The first two sections cover the hackathon demo. The SaaS foundation is covered at the end.

## What we trust

- **The gateway and its database.** Agents get each other's public keys from the gateway. A compromised gateway could swap keys or approve anything.
- **The administrator** who registers agents, sets the policy and holds the admin token.
- **The computer.** All processes run under one Windows user. Another program running as that user could read process memory or environment variables.
- **The system clock**, for expiry.

## Known limitations

0. **Only the amount is compared.** When a company keeps an order list, each payment must name an order and stay within its agreed amount. Goods, supplier and bank details are not compared, so a trick that keeps the amount still goes through. Without an order list, only the limits apply. The amount counts as used once the gateway allows it, even if the purchase then fails.
1. **No encryption in transit.** Traffic is plain HTTP on 127.0.0.1. Signatures stop tampering with agent requests, but they do not hide data. The service credential, admin token and gateway responses have no such protection. A real deployment needs TLS, preferably mutual TLS.
2. **The daily limit is per agent.** Each agent may spend 20,000 in any 24 hours, so several agents can together spend more. There is no company-wide total and no limit on the number of requests. The total is calculated from the audit log, so editing that log would also change it. Orders with an unknown outcome count as spent.
3. **An agent can misuse what it is allowed to do.** Bouncer limits a hijacked or manipulated agent; it does not detect one.
4. **Revocation affects the next action.** A purchase already approved and sent to the service is not recalled.
5. **Uncertain outcomes.** If the purchase service stops responding, the audit log says `unknown`. Nothing retries or reconciles it.
6. **Changed records are noticed, not prevented.** In both demos, each gateway record is sealed with a SHA-256 hash that also covers the seal before it. Both pages recheck every seal and warn if a record was changed, added or removed. Someone with write access to the database who knows the method could still rebuild the whole chain, or cut off the newest records along with their seals. Catching that needs the latest seal kept somewhere they cannot reach. A warning does not stop payments. The SaaS version's records are not sealed. Malformed JSON, and direct requests to the purchase service, are not in it. The service keeps its own list of rejected direct requests.
7. **No protection from flooding.** Unauthenticated requests can fill the audit log.
8. **Keys last for one run.** Agents create keys in memory at startup. There is no key storage, rotation or recovery, and revocation is permanent.
9. **One shared admin token.** There are no user accounts or roles.
10. **The procurement agent's `/tasks/*` endpoints are unauthenticated**, so the demo can drive it. Any local program can too. The policy still applies.
11. **The database schema allows one gateway and one policy**, shared by all agents.

12. **Run IDs are labels.** Any caller can send any `X-Run-ID`, so a run view could be filled with unrelated events. No decision uses them.
13. **The agents' event records are self-reported.** They are kept in memory, unsigned, and readable by any local program. They contain no keys, signatures or session IDs. The gateway's audit log is the record of the decision.
14. **The demo program is trusted.** It starts every other program and creates their passwords, so it could reach all of them. The sandbox gets only its own database and password.

## The two-company demo

**Trust setup.** At startup the demo creates one signing key per company and gives each side the other's public key. This is trust set up locally. It does not verify that a company legally exists, and it follows no passport or identity standard.

**What is checked at payment.** Both passports (signature when registered, then status and expiry), both companies' trust in each other, the session, the granted right, both current policies, the amount, the 24-hour total, and an unused approval for exactly this order. Any error denies.

15. **The demo program holds both companies' keys** and all access codes, so it could act as anyone. Real companies would each keep their own.
16. **Access codes are simple.** They are sent over plain HTTP on this computer, with no lockout, expiry or second factor. The demo page keeps the code in memory until you sign out or reload.
17. **The company buttons need no sign-in.** Anyone who can open the demo page can press "withdraw", "revoke" or "change policy". The gateway itself does require each company's administrator code.
18. **A slow purchase service blocks the gateway** for up to 3 seconds per order. It is a deliberate trade: a withdrawal lands before or after a payment, never during one.
19. **Money already sent is not recalled.** Withdrawal stops the next payment.
20. **The analyst's two rules are simple.** They find attempts after withdrawal, and three different over-limit orders in five minutes. They miss everything else and say nothing about intent.
21. **The AI summary can be wrong** in ways the checks do not catch. It receives only fixed terms: no names, items, amounts, codes or real IDs.

## The tour, Playground and Control Center

See [lab.md](lab.md#known-limits) for its limits. Its gateway, tools and agent are three separate programs. Each run has its own records, rules, agent keys and clock. The controls that change rules, trust or time need a password that only the page's own program has.

## The online demo

`bouncer/hosted.py` puts the demos on a public address for people who do not want to install anything. It is a showcase, not a service for real data.

22. **All parts share one program online.** They keep their own keys and passwords and still talk over HTTP, but nothing isolates them from each other. The downloaded demo runs them as separate processes.
23. **Each browser gets a private copy**, chosen by a random cookie. At most 15 are open at once. A copy closes after 15 quiet minutes, or after 3 if someone is waiting. One person using many browsers could still fill every place.
24. **The approver's codes are shown on the page** online, because nobody can see the start window.
25. **Invoice text goes to Groq** when its key is set, and the page says so. The key is read from the server's settings and is never sent to the page, the records or the agents. Each copy may ask the model 6 times; then, or if Groq refuses, the scripted agent answers and the page says which one did.
26. **Nothing is kept.** Closing a copy or restarting the server deletes its records.

## SaaS foundation

Built in: each query is limited to one company; passwords are hashed with scrypt; login and gateway keys are stored only as hashes; gateways send their key over HTTPS only, except to the same computer; anything without a rule is stopped.

Not ready for real customers. Known gaps:

1. **Not hosted.** The server listens on this computer only. It needs HTTPS, hosting, backups and monitoring.
2. **Whoever controls the cloud controls the rules.** A compromised cloud could add an agent or raise limits on every customer's gateway. Rules are not signed by the customer.
3. **Revocation takes about 2 seconds** to reach the installable gateway, longer on an overloaded computer, or up to 30 if the gateway has lost contact. After that it stops everything.
4. **One gateway per company.** Replay protection and 24-hour totals live in its local database. Deleting that file resets both.
5. **Accounts are basic.** No email verification, password reset, two-factor login, team invitations or roles. Sign-up has no abuse protection, and it reveals whether an email is registered. Failed logins can lock an email out for 15 minutes.
6. **Agent keys are unencrypted files.** On Windows they rely on the folder's permissions.
7. **Limits check one number.** They ignore currency and any other field. The gateway passes other listed fields on without checking them.
8. **SQLite.** Fine for a pilot on one server; more needs PostgreSQL.
9. **A customer controls their own gateway**, so history is only as honest as the gateway that reports it.
