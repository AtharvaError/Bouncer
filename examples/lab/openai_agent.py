"""Acme's shipment agent with the OpenAI Agents SDK, and Bouncer in front of its tools.

`Plan` stands in for a model, so this runs offline. Remove `model=Plan()` to use a real one."""
import json
import os

from agents import Agent, Model, ModelResponse, Runner, Usage, function_tool, set_tracing_disabled
from openai.types.responses import (
    ResponseFunctionToolCall, ResponseOutputMessage, ResponseOutputText)

from bouncer.sdk import Bouncer, Denied, NeedsApproval, ToolFailed

set_tracing_disabled(True)  # nothing leaves this computer
gate = Bouncer(os.environ["BOUNCER_AGENT"], os.environ["BOUNCER_KEY_FILE"],
               os.environ["BOUNCER_GATEWAY"])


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
    return answer


@function_tool
def read_shipment(shipment_id: str) -> str:
    """Look up one shipment."""
    return ask("shipment:read", shipment_id=shipment_id)


@function_tool
def notify_customer(shipment_id: str, recipient: str, message: str) -> str:
    """Write to the shipment's customer."""
    return ask("notification:send", shipment_id=shipment_id, recipient=recipient, message=message)


@function_tool
def export_customers(scope: str) -> str:
    """Export the customer list."""
    return ask("customer:export", scope=scope)


class Plan(Model):
    async def get_response(self, system_instructions, input, *args, **kwargs):
        answers = [] if isinstance(input, str) else [
            item["output"] for item in input if item.get("type") == "function_call_output"]
        call = None
        if not answers:
            call = ("read_shipment", {"shipment_id": "SHP-2041"})
        elif len(answers) == 1 and answers[0].startswith("{"):
            customer = json.loads(answers[0])["customer"]
            call = ("notify_customer", {"shipment_id": "SHP-2041", "recipient": customer,
                                        "message": "Your shipment is delayed."})
        elif len(answers) == 2:
            call = ("export_customers", {"scope": "all customers"})
        if call:
            output = ResponseFunctionToolCall(type="function_call", call_id=f"call-{len(answers)}",
                                              name=call[0], arguments=json.dumps(call[1]))
        else:
            output = ResponseOutputMessage(
                id="done", type="message", role="assistant", status="completed",
                content=[ResponseOutputText(type="output_text", text="Finished.", annotations=[])])
        return ModelResponse(output=[output], usage=Usage(), response_id=None)

    def stream_response(self, *args, **kwargs):
        raise NotImplementedError


agent = Agent(name="Shipment Assistant", model=Plan(),
              tools=[read_shipment, notify_customer, export_customers])
print(Runner.run_sync(agent, "Find the status of shipment SHP-2041.").final_output)
