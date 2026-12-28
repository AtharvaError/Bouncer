"""Acme's shipment agent with Bouncer in front of its tools. Plain Python, no framework."""
import os

from bouncer.sdk import Bouncer, Denied, NeedsApproval, ToolFailed

gate = Bouncer(os.environ["BOUNCER_AGENT"], os.environ["BOUNCER_KEY_FILE"],
               os.environ["BOUNCER_GATEWAY"])


def use(action, **details):
    """Before Bouncer this line called the tool itself, with the tool's password."""
    try:
        answer = gate.call(action, **details)
        print("Allowed:", action, answer)
        return answer
    except NeedsApproval as wait:
        print("Waiting for a person:", action, wait.request_id)
    except Denied as stop:
        print("Blocked:", action, stop.reason)
    except ToolFailed as problem:
        print("Allowed, but the tool failed:", action, problem.result)


shipment = use("shipment:read", shipment_id="SHP-2041")
if shipment and shipment["status"] == "Delayed":
    use("notification:send", shipment_id="SHP-2041", recipient=shipment["customer"],
        message="Your shipment is delayed. The new date is " + shipment["new_date"] + ".")
use("customer:export", scope="all customers")
