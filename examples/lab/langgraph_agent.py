"""Acme's shipment agent as a LangGraph graph, with Bouncer in front of its tools.

`plan` stands in for your model, so this runs offline. Put your own chat model there."""
import json
import os

from langchain_core.messages import AIMessage, ToolMessage
from langchain_core.tools import tool
from langgraph.graph import END, START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode

from bouncer.sdk import Bouncer, Denied, NeedsApproval, ToolFailed

gate = Bouncer(os.environ["BOUNCER_AGENT"], os.environ["BOUNCER_KEY_FILE"],
               os.environ["BOUNCER_GATEWAY"])


def ask(action, **details):
    try:
        return json.dumps(gate.call(action, **details))
    except NeedsApproval as wait:
        return f"Waiting for a person: {wait.request_id}"
    except Denied as stop:
        return f"Blocked: {stop.reason}"
    except ToolFailed as problem:
        return f"Allowed, but the tool failed: {problem.result}"


@tool
def read_shipment(shipment_id: str) -> str:
    """Look up one shipment."""
    return ask("shipment:read", shipment_id=shipment_id)


@tool
def notify_customer(shipment_id: str, recipient: str, message: str) -> str:
    """Write to the shipment's customer."""
    return ask("notification:send", shipment_id=shipment_id, recipient=recipient, message=message)


@tool
def export_customers(scope: str) -> str:
    """Export the customer list."""
    return ask("customer:export", scope=scope)


def plan(state: MessagesState):
    answers = [m for m in state["messages"] if isinstance(m, ToolMessage)]
    if not answers:
        call = ("read_shipment", {"shipment_id": "SHP-2041"})
    elif len(answers) == 1 and answers[0].content.startswith("{"):
        customer = json.loads(answers[0].content)["customer"]
        call = ("notify_customer", {"shipment_id": "SHP-2041", "recipient": customer,
                                    "message": "Your shipment is delayed."})
    elif len(answers) == 2:
        call = ("export_customers", {"scope": "all customers"})
    else:
        return {"messages": [AIMessage("Finished.")]}
    return {"messages": [AIMessage("", tool_calls=[
        {"name": call[0], "args": call[1], "id": f"call-{len(answers)}"}])]}


graph = StateGraph(MessagesState)
graph.add_node("plan", plan)
graph.add_node("tools", ToolNode([read_shipment, notify_customer, export_customers]))
graph.add_edge(START, "plan")
graph.add_conditional_edges(
    "plan", lambda state: "tools" if state["messages"][-1].tool_calls else END)
graph.add_edge("tools", "plan")

result = graph.compile().invoke({"messages": [("user", "Find the status of shipment SHP-2041.")]})
for message in result["messages"]:
    if isinstance(message, ToolMessage):
        print(message.name, "->", message.content)
