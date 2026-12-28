"""Acme's shipment agent as a CrewAI crew, with Bouncer in front of its tools.

`Plan` stands in for a model, so this runs offline. Give `Agent` your own `llm` to use a real one."""
import json
import os

os.environ.update(CREWAI_DISABLE_TELEMETRY="true", OTEL_SDK_DISABLED="true",
                  CREWAI_TRACING_ENABLED="false")  # nothing leaves this computer

from crewai import Agent, BaseLLM, Crew, Task  # noqa: E402
from crewai.tools import tool  # noqa: E402

from bouncer.sdk import Bouncer, Denied, NeedsApproval, ToolFailed  # noqa: E402

gate = Bouncer(os.environ["BOUNCER_AGENT"], os.environ["BOUNCER_KEY_FILE"],
               os.environ["BOUNCER_GATEWAY"])
answers = []


def ask(action, **details):
    try:
        answer = json.dumps(gate.call(action, **details))
    except NeedsApproval as wait:
        answer = f"Waiting for a person: {wait.request_id}"
    except Denied as stop:
        answer = f"Blocked: {stop.reason}"
    except ToolFailed as problem:
        answer = f"Allowed, but the tool failed: {problem.result}"
    print(action, "->", answer)
    answers.append(answer)
    return answer


@tool("read_shipment")
def read_shipment(shipment_id: str) -> str:
    """Look up one shipment."""
    return ask("shipment:read", shipment_id=shipment_id)


@tool("notify_customer")
def notify_customer(shipment_id: str, recipient: str, message: str) -> str:
    """Write to the shipment's customer."""
    return ask("notification:send", shipment_id=shipment_id, recipient=recipient, message=message)


@tool("export_customers")
def export_customers(scope: str) -> str:
    """Export the customer list."""
    return ask("customer:export", scope=scope)


class Plan(BaseLLM):
    def call(self, messages, *args, **kwargs):
        if not answers:
            name, given = "read_shipment", {"shipment_id": "SHP-2041"}
        elif len(answers) == 1 and answers[0].startswith("{"):
            name, given = "notify_customer", {
                "shipment_id": "SHP-2041", "recipient": json.loads(answers[0])["customer"],
                "message": "Your shipment is delayed."}
        elif len(answers) == 2:
            name, given = "export_customers", {"scope": "all customers"}
        else:
            return "Thought: I now know the final answer\nFinal Answer: Finished."
        return f"Thought: I need a tool\nAction: {name}\nAction Input: {json.dumps(given)}"

    def supports_function_calling(self):
        return False


worker = Agent(role="Shipment Assistant", goal="Help with one shipment", backstory="Works at Acme.",
               llm=Plan(model="scripted"), tools=[read_shipment, notify_customer, export_customers])
job = Task(description="Find the status of shipment SHP-2041.", expected_output="A short status.",
           agent=worker)
print(Crew(agents=[worker], tasks=[job]).kickoff().raw)
