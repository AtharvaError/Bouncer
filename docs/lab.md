# The Interactive Lab

See where Bouncer sits, change one condition, and watch what happens. All companies, people, records and money are made up. **This is a prototype, not production software.**

## Start it

From the project folder, in Windows PowerShell:

```powershell
py -3 start.py
```

Your browser opens **http://127.0.0.1:8700/lab**. On Mac or Linux, run `python3 start.py`. Press Ctrl+C to stop. No account, key or paid service is needed.

## 90-second script for judges

| Time | Do this | Say this |
|---|---|---|
| 0:00 to 0:20 | **Next: connect Bouncer**, **Connect Bouncer**, **Next: test the connection**, **Try a preconfigured agent** | "The tool's password moves from the agent to the gate. The agent only has its own signing key." |
| 0:20 to 0:45 | Click the black button through steps 4 to 7: save the rules, run the task, notify, add the note | "It may look up one shipment and tell one customer. A note in the record asks for the whole customer list. That stops at the gate, and the export tool got zero calls." |
| 0:45 to 1:10 | **Next: open a refund**, **Authorise and request ₹75,000**, **Next: decide as the reviewer**. Pick Dev Patel and try to approve, then Nikhil Jain | "Over ₹10,000 a person decides. The viewer is refused by the gateway. The reviewer's yes counts once, for this exact request." |
| 1:10 to 1:30 | **Next: change one rule**. Let the judge type a limit and choose **Compare on paper** | "Same request, one different rule. Nothing runs, and the refund ledger does not change." |

Set the speed to 2× beside the timeline if you are short of time.

## Three modes

| Mode | What runs |
|---|---|
| **Guided Tour** | Step 2 is an illustration. Every other step sends real requests to the local gateway. Going back plays stored events and is labelled "Recorded" |
| **Simulator** | The same rules engine, inside the page's own program, on separate made-up records. It works without the gateway |
| **Live Playground** | Real signed requests over HTTP between three programs: agent, gateway and pretend tools |

Four buttons look alike but differ. **Replay** only reads stored events. **Compare on paper** checks an old request against a new limit and runs nothing. **Run again** starts a new, separate run. **Retry the same job** sends the same job again, and the tool never does it twice.

## Scenarios

All 20 run in both the Simulator and the Live Playground, and are tested in both. Every tool is pretend.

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
| [Custom Python](../examples/lab/custom_python.py) | Tested. Runs from the **Code** button |
| [LangGraph](../examples/lab/langgraph_agent.py) | Tested with langgraph 1.3.6, Python 3.14 |
| [OpenAI Agents SDK](../examples/lab/openai_agent.py) | Tested with openai-agents 0.30.0, Python 3.14 |
| [CrewAI](../examples/lab/crewai_agent.py) | Tested with crewai 1.15.56, Python 3.12. It did not install on Python 3.14 |

The three frameworks are not installed with Bouncer, so the Lab shows them as "Reference only" until you add one to the project, for example:

```powershell
.\.venv\Scripts\python.exe -m pip install langgraph
```

Each example uses a fixed plan where your AI model would go, so it runs offline. None was tested with a paid model.

## Known limits

- **The Lab's rules go further than the gateway you can install today.** That gateway checks identity, action, amount and a 24-hour total. Approval, delegation, partner passports, redaction and context rules exist only in the Lab and the two-company demo.
- **The demo program holds every key**, including both companies' keys. Real companies would keep their own. Passports use our own format and prove nothing about a company's legal existence.
- **Reviewer codes are shown on the page**, so anyone at the computer can approve. The gateway does check the code.
- **The clock-moving and rule-changing controls belong to the Lab only.** The other gateways do not have them.
- Traffic is plain HTTP on one computer. Runs are deleted when the demo stops.
- "Go around Bouncer" shows that these pretend tools refuse a caller without the password. Your own tools must do the same.
- With and without Bouncer compares the same requests. It does not measure money saved.
- "After the identity check" and "before the rules" are the same pause point.
- The agent follows a fixed plan. In the tour, a local AI can read the note instead; it often refuses, and the page says so.
