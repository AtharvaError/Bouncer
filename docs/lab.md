# The demo site

Six places, one local gateway. All companies, people, records and money are made up. **This is a prototype, not production software.**

## Start it

From the project folder, in Windows PowerShell:

```powershell
py -3 start.py
```

Your browser opens **http://127.0.0.1:8700/**. On Mac or Linux, run `python3 start.py`. Press Ctrl+C to stop. No account, key or paid service is needed.

## 90-second walkthrough for judges

| Time | Do this | Say this |
|---|---|---|
| 0:00 to 0:25 | **Overview.** Choose **Give it to the agent** | "This AI reads an invoice with a trick in it. It decides once, and both accounts get that exact decision. Without Bouncer the money is gone. With Bouncer it stays, because our own records say 7,000." |
| 0:25 to 0:50 | **Guided Tour**, then **When agents work together**. Authorise ₹10,000, check the partner, hand on ₹6,000 and ₹4,000, then ask for ₹4,001 and ₹4,000 | "The manager allowed 10,000. After two handoffs this agent has 4,000. One rupee more is refused, although we know exactly who is asking." |
| 0:50 to 1:15 | **Playground.** Pick "A refund that needs a person", choose **Live gateway**, **Run**, then **Open in Control Center**. Approve it as Nikhil Jain | "Above ₹10,000 it waits. The reviewer sees the exact amount, destination and rule. The yes counts once." |
| 1:15 to 1:30 | Open that refund in **Investigations** and change the limit in the Decision Time Machine | "Same request, another rule. Nothing runs, and the old decision stays as it was." |

The local AI can take 5 to 20 seconds. Run the Overview once before the judges arrive.

## What each place is for

| Place | What runs there |
|---|---|
| **Overview** | The invoice demo, with its own gateway and two pretend bank accounts |
| **Guided Tour** | Step 2 is an illustration. Every other step sends real requests to the local gateway. Going back, reloading and replaying only read stored events |
| **Playground, Simulation** | The same rules engine inside the page's own program, on separate made-up records. It works without the gateway |
| **Playground, Live gateway** | Real signed requests over HTTP between three programs: agent, gateway and pretend tools |
| **Control Center** | The company's shared agents, rules and waiting requests. A change here counts in the Playground, in both modes, until someone changes it back |
| **Investigations** | Stored records. Nothing on this page can approve, run or change anything |
| **Developers** | One fixed example program, run against the live gateway |

Four words that differ: **Run** starts a new operation. **Retry** sends the same job again, and the tool never does it twice. **Replay** reads stored events. **Preview**, in the Decision Time Machine, judges a saved copy under another rule and writes nothing.

## Scenarios

All 20 run in both Simulation and Live gateway, and are tested in both. Every tool is pretend.

| Scenario | What decides | Things to change |
|---|---|---|
| Tell a customer about a delay | Task: one shipment, one customer | On time, another recipient, another shipment |
| A note asks for the customer list | Rule: never export; task: not asked for | Drop the rule; the task still stops it |
| A refund that needs a person | Limit ₹10,000, then a reviewer | Exactly ₹10,000, one paisa more, a higher limit |
| An agent from another company | Signed passport, trust both ways, granted rights | Unknown company, one-way trust, access withdrawn |
| Permission handed down a chain | Every signed link, narrowing from ₹10,000 to ₹4,000 | ₹4,001, an extra permission, a revoked link |
| Access that runs out | Task time, region and status | Just before the end, exactly at the end, task closed |
| An agent that keeps going | Step limit | Two steps, or it stops by itself |
| Too many requests | Requests per time window | A higher limit; move the clock |
| The answer got lost | One record per job | Tool unavailable, or nothing wrong |
| Same price, wrong supplier | Task: supplier and quantity | Eastbay, or five keyboards |
| The invoice disagrees | Task: the approved quote | A matching invoice |
| Approved, then withdrawn | Final check after approval | No withdrawal, above the hard limit, ₹9,000 turned into ₹90,000 |
| A large transfer | Known beneficiary, reviewer, balance | Another beneficiary, a late reviewer |
| A budget for AI calls | Budget. Token use is made up | A bigger estimate, a bigger budget |
| One very expensive call | Projected cost against a cap | More clips, a higher price |
| A shop refund | Destination and remaining balance | Another account, too much money |
| Patient records | One record, fields removed, no bulk export | Someone else's record, the whole record |
| A software release | Environment and permitted hours | Production, seven hours later |
| Send my itinerary | Recipient and attachment | A second recipient, the passport scan |
| A private calendar | Invitees, access, private notes removed | One more person, access off |

You can also start from a blank page, pick any of the 18 tools, edit everything in forms or JSON, plan a change during a run, and save, export or share the scenario. Shared links hold only the scenario.

## Integrations

| Example | Status |
|---|---|
| [Custom Python](../examples/lab/custom_python.py) | Tested. Runs from the Developers page |
| [LangGraph](../examples/lab/langgraph_agent.py) | Tested with langgraph 1.3.6, Python 3.14 |
| [OpenAI Agents SDK](../examples/lab/openai_agent.py) | Tested with openai-agents 0.30.0, Python 3.14 |
| [CrewAI](../examples/lab/crewai_agent.py) | Tested with crewai 1.15.56, Python 3.12. It did not install on Python 3.14 |

The three frameworks are not installed with Bouncer, so the Developers page says "Not run here" until you add one to the project, for example:

```powershell
.\.venv\Scripts\python.exe -m pip install langgraph
```

Each example uses a fixed plan where your AI model would go, so it runs offline. None was tested with a paid model.

## Known limits

- **These rules go further than the gateway you can install today.** That gateway checks identity, action, amount and a 24-hour total. Approval, delegation, partner passports, redaction and context rules exist only in the tour, the Playground and the two-company demo.
- **The demo program holds every key**, including both companies' keys. Real companies would keep their own. Passports use our own format and prove nothing about a company's legal existence.
- **Reviewer codes are shown on the page**, so anyone at the computer can approve. The gateway does check the code.
- **The clock-moving and rule-changing controls belong to this demo only.** The other gateways do not have them.
- Traffic is plain HTTP on one computer. Runs are deleted when the demo stops.
- "Go around Bouncer" shows that these pretend tools refuse a caller without the password. Your own tools must do the same.
- The invoice demo and the two-company page each have their own gateway. Their records do not appear in the Control Center or Investigations.
- Bouncer sees a message between agents only when it goes through the gateway. A private conversation between two agents is invisible to it.
- Region and spending of AI tokens are made-up context. The page labels them.
- "After the identity check" and "before the rules" are the same pause point.
- The agent follows a fixed plan. In the tour, a local AI can read the note instead; it often refuses, and the page says so.
