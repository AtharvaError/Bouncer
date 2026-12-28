"""Decides whether one proposed action may run. Pure: no clock, network or database.

The live lab gateway, the simulator and the threshold preview all call `evaluate`, so they
cannot disagree. Everything it needs is in the `case`, which is stored with the decision.
Money is a whole number of paise.
"""
from datetime import datetime, timedelta, timezone
from typing import Annotated, Any, Literal

from pydantic import Field

from . import passport
from . import protocol as p

IST = timezone(timedelta(hours=5, minutes=30))
Text = Annotated[str, Field(max_length=300)]
Name = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,39}$")]
Value = str | int | bool | None
Allowed = dict[Name, Annotated[list[Value], Field(max_length=30)]]
Whole = Annotated[int, Field(ge=0, le=10**12)]


class Agent(p.Strict):
    agent_id: p.AgentId
    name: Text
    owner: Text
    tools: Annotated[list[p.ActionName], Field(max_length=20)]
    status: Literal["active", "revoked"] = "active"
    public_key: str = ""


class Grant(p.Strict):
    """What the person allowed for this one task. Always narrower than company policy."""
    only: Allowed = {}
    max: dict[Name, Whole] = {}
    times: Annotated[int, Field(ge=1, le=50)] | None = None  # how often it may be used, by anyone


class Task(p.Strict):
    task_id: Text
    text: Text
    by: Text
    agent_id: p.AgentId
    grants: dict[p.ActionName, Grant]
    status: Literal["open", "closed"] = "open"
    expires_at: int | None = None


class Rate(p.Strict):
    limit: Annotated[int, Field(ge=0, le=1000)]
    per: Annotated[int, Field(ge=1, le=86400)]


class Rule(p.Strict):
    action: p.ActionName
    title: Text
    effect: Literal["allow", "deny"] = "allow"
    auto_max: Whole | None = None    # above this a person must decide
    hard_max: Whole | None = None    # above this nobody can approve
    review: bool = False             # always ask a person
    only: Allowed = {}
    context: Allowed = {}
    hours: Annotated[list[Annotated[int, Field(ge=0, le=24)]],
                     Field(min_length=2, max_length=2)] | None = None  # [from, until), IST
    rate: Rate | None = None
    max_steps: Annotated[int, Field(ge=0, le=50)] | None = None
    within: dict[Name, Name] = {}    # input field may not exceed this business fact
    caps: dict[Name, Whole] = {}     # business fact may not exceed this
    redact: Annotated[list[Name], Field(max_length=10)] = []


RuleId = Annotated[str, Field(pattern=r"^[A-Z][A-Z0-9_]{2,39}$")]


class Policy(p.Strict):
    version: Annotated[int, Field(ge=1)] = 1
    rules: Annotated[dict[RuleId, Rule], Field(max_length=20)]


class Link(p.Strict):
    type: Literal["delegation"]
    link_id: p.Nonce
    issuer: p.AgentId
    subject: p.AgentId
    actions: Annotated[list[p.ActionName], Field(max_length=10)]
    max_amount: Whole
    prev: str
    task_id: Annotated[str, Field(max_length=40)] = ""
    only: dict[p.ActionName, Allowed] = {}  # which supplier, order and so on
    depth: Annotated[int, Field(ge=0, le=6)] | None = None  # how many more times it may be passed on
    issued_at: int = 0
    expires_at: int | None = None


class Delegation(p.Strict):
    """Every signed handoff in a workspace. Together they form a tree that starts at `root`."""
    root: p.AgentId
    keys: dict[p.AgentId, str]  # registered separately, never taken from the chain itself
    links: Annotated[list[dict[str, Any]], Field(min_length=1, max_length=12)]
    revoked: list[str] = []


class Partner(p.Strict):
    org: p.AgentId
    issuers: dict[p.AgentId, str]  # issuer keys our company trusts
    trusts_us: bool
    status: Literal["active", "withdrawn"] = "active"
    passport: dict[str, Any]
    requested: list[p.ActionName]
    offered: list[p.ActionName]
    # When their agent stands on the other side instead of calling us, both sides prove themselves.
    peer: str = ""   # their agent
    buyer: str = ""  # our agent that meets it
    ours: dict[str, Any] | None = None  # our agent's passport, signed by our company
    their_issuers: dict[p.AgentId, str] = {}
    challenge: str = ""
    proved: bool = True


class Control(p.Strict):
    """Everything about a workspace that can change a decision, apart from business records."""
    agents: dict[p.AgentId, Agent]
    task: Task | None = None
    policy: Policy
    context: dict[Name, Value] = {}
    partner: Partner | None = None
    delegation: Delegation | None = None
    org: str = ""  # our company, when it signs grants itself
    clock_offset: int = 0  # the demo clock runs this far from the real one


def hour(now: int) -> int:
    return datetime.fromtimestamp(now, IST).hour


def delegate(key, issuer: str, subject: str, actions: list[str], max_amount: int,
             previous: dict | None, **more) -> dict:
    return p.sign(key, {
        "type": "delegation", "link_id": p.new_nonce(), "issuer": issuer, "subject": subject,
        "actions": sorted(actions), "max_amount": max_amount,
        "prev": p.digest(previous) if previous else "", **more})


class Stop(Exception):
    pass


# Where the gateway got the value it looked at. A check may name something more exact.
SOURCES = {"identity": "Agent register", "permission": "Agent register", "policy": "Company rules",
           "partner": "Partner passport", "task": "The person's task", "context": "Situation of this run",
           "limits": "Gateway's own count", "request": "Signed request", "delegation": "Signed handoff"}


def recorder(checks: list[dict]):
    """Write down each check as it is made, and stop at the first that fails."""
    def check(reason, group, label, ok, observed, required, rule=None, source=None, **extra):
        checks.append({"reason": reason, "group": group, "label": label,
                       "result": "pass" if ok else "fail", "observed": observed,
                       "required": required, "rule": rule, "source": source or SOURCES[group], **extra})
        if not ok:
            raise Stop
    return check


def path_to(links: list[dict], agent_id: str) -> list[dict]:
    """The handoffs that lead to this agent: its newest one, then back to the start."""
    known = {p.digest(link): link for link in links}
    link = next((one for one in reversed(links) if one["payload"].get("subject") == agent_id), None)
    path: list[dict] = []
    while link and link not in path:
        path.append(link)
        link = known.get(link["payload"].get("prev"))
    return path[::-1]


def check_handoff(check, chain: dict, previous: dict | None, envelope: dict, number: int, now: int):
    """Is it signed by the one who holds the authority, and does it pass on no more than that?"""
    link, before = p.parse(Link, envelope), p.parse(Link, previous) if previous else None

    def step(reason, label, ok, observed, required, **extra):
        check(reason, "delegation", f"Link {number}, {link.issuer} to {link.subject}: {label}", ok,
              observed, required, link=number, source=f"Signed handoff {number}", **extra)

    step("delegation_altered", "signature",
         link.issuer in chain["keys"] and p.signature_ok(chain["keys"][link.issuer], envelope),
         "checked", "signed by the holder")
    holder = before.subject if before else chain["root"]
    step("delegation_broken", "joins the link before",
         link.issuer == holder and link.prev == (p.digest(previous) if previous else ""),
         link.issuer, holder)
    step("delegation_revoked", "still valid", link.link_id not in chain["revoked"],
         "revoked" if link.link_id in chain["revoked"] else "active", "active")
    if "inactive" in chain:
        step("issuer_revoked", "the giver still has access", link.issuer not in chain["inactive"],
             "revoked" if link.issuer in chain["inactive"] else "active", "active")
    if before:
        step("delegation_other_task", "belongs to the same task", link.task_id == before.task_id,
             link.task_id, before.task_id)
        step("delegation_widened", "no extra permission", set(link.actions) <= set(before.actions),
             link.actions, before.actions)
        step("delegation_widened", "no higher amount", link.max_amount <= before.max_amount,
             link.max_amount, before.max_amount, field="amount")
        for action in link.actions:
            for name, values in before.only.get(action, {}).items():
                mine = link.only.get(action, {}).get(name)
                step("delegation_resource_changed", f"same {name.replace('_', ' ')}",
                     bool(mine) and set(mine) <= set(values), mine or "any", values)
        if before.depth is not None:
            step("delegation_too_deep", "may be passed on",
                 before.depth > 0 and link.depth is not None and link.depth < before.depth,
                 "not set" if link.depth is None else link.depth,
                 f"fewer than {before.depth} further handoffs" if before.depth else "no further handoff")
        if before.expires_at is not None:
            step("delegation_outlives", "ends no later than the one before",
                 link.expires_at is not None and link.expires_at <= before.expires_at,
                 link.expires_at, before.expires_at, time=True)
    if link.expires_at is not None:
        step("delegation_expired", "has not expired", now < link.expires_at, now, link.expires_at,
             time=True)
    return link, step


def judge_handoff(chain: dict, envelope: dict, now: int) -> dict:
    """Everything `evaluate` will ask of this handoff later, asked when it is made."""
    checks: list[dict] = []
    try:
        path = path_to(chain["links"], envelope["payload"].get("issuer"))
        for number, link in enumerate([*path, envelope], 1):
            check_handoff(recorder(checks), chain, path[number - 2] if number > 1 else None, link,
                          number, now)
    except Stop:
        return {"decision": "DENY", "reason": checks[-1]["reason"], "checks": checks}
    return {"decision": "ALLOW", "reason": "handoff_valid", "checks": checks}


def evaluate(case: dict) -> dict:
    """Run the checks in order and stop at the first that fails."""
    checks: list[dict] = []
    proposal, now = case["proposal"], case["now"]
    action, given = proposal["action"], proposal["input"]
    amount = given.get("amount")
    agent, task, policy = case["agent"], case["task"], case["policy"]
    redact: list[str] = []

    check = recorder(checks)

    def allowed(reason, group, where, limits, rule=None):
        for name, values in limits.items():
            seen = given.get(name)
            extra = [v for v in seen if v not in values] if isinstance(seen, list) else (
                [] if seen in values else [seen])
            check(reason, group, f"{where}: {name.replace('_', ' ')}", not extra, seen, values,
                  rule, field=name)

    def delegation(chain) -> str:
        """Returns who received the first grant."""
        path = path_to(chain["links"], agent["agent_id"])
        check("delegation_missing", "delegation", "This agent was handed authority", bool(path),
              "no handoff to it" if not path else f"{len(path)} signed handoffs", "a signed handoff")
        for number, envelope in enumerate(path, 1):
            link, step = check_handoff(check, chain, path[number - 2] if number > 1 else None,
                                       envelope, number, now)
            if link.task_id:
                step("delegation_other_task", "is for the open task",
                     task is not None and link.task_id == task["task_id"], link.task_id,
                     task["task_id"] if task else "an open task")
            step("delegated_permission_missing", "covers this action", action in link.actions,
                 action, link.actions)
            for name, values in link.only.get(action, {}).items():
                step("delegated_resource", f"covers this {name.replace('_', ' ')}",
                     given.get(name) in values, given.get(name), values)
            if amount is not None:
                step("delegated_limit_exceeded", "covers this amount", amount <= link.max_amount,
                     amount, link.max_amount, field="amount")
        return path[0]["payload"]["subject"]

    def partner(them):
        holder = them.get("holder") or agent
        try:
            seen = passport.verify(them["passport"], them["issuers"], now)
            problem = None
        except p.Rejected as rejection:
            seen, problem = None, rejection.reason
        check(problem or "passport_ok", "partner", "Passport signed by a trusted company",
              seen is not None, problem or f"signed by {seen.issuer}",
              "signed by " + (", ".join(them["issuers"]) or "a trusted company, but none is listed"))
        check("identity_mismatch", "partner", "The agent holds the passport's key",
              (seen.agent_id, seen.public_key) == (holder["agent_id"], holder["public_key"]),
              seen.agent_id, holder["agent_id"])
        if them.get("ours"):
            try:
                passport.verify(them["ours"], them["their_issuers"], now)
                ours = "passport_ok"
            except p.Rejected as rejection:
                ours = rejection.reason
            check("our_passport_refused", "partner", "Our own passport is still accepted",
                  ours == "passport_ok", ours.replace("_", " "), "passport ok", source="Our passport")
        check("partner_not_verified", "partner", "Both agents proved they hold their keys",
              them.get("proved", True), "proved" if them.get("proved", True) else "not yet", "proved",
              source="Signed answers to a fresh challenge")
        check("partner_not_trusted", "partner", "Both companies trust each other",
              them["trusts_us"], "one side only" if not them["trusts_us"] else "both", "both")
        check("partner_access_withdrawn", "partner", "Partner access is still open",
              them["status"] == "active", them["status"], "active")
        granted = sorted(set(them["requested"]) & set(them["offered"]) & set(seen.capabilities))
        check("missing_capability", "partner", "This action was granted between the companies",
              action in granted, action, granted)

    try:
        check("agent_revoked", "identity", "The agent is still active",
              agent["status"] == "active", agent["status"], "active")
        check("tool_not_permitted", "permission", "The agent may use this tool",
              action in agent["tools"], action, agent["tools"])
        rules = {i: r for i, r in policy["rules"].items() if r["action"] == action}
        check("no_rule", "policy", "Company policy covers this action", bool(rules),
              action, sorted({r["action"] for r in policy["rules"].values()}))
        for rule_id, rule in rules.items():
            check("prohibited", "policy", rule["title"], rule["effect"] != "deny",
                  f"{action} requested", f"{action} is never allowed" if rule["effect"] == "deny"
                  else "allowed by policy", rule_id)
        if case.get("partner"):
            partner(case["partner"])
        start = delegation(case["delegation"]) if case.get("delegation") else None
        check("no_task", "task", "A person authorised a task", task is not None,
              "none" if task is None else "authorised", "authorised")
        check("task_closed", "task", "The task is still open", task["status"] == "open",
              task["status"], "open")
        if task["expires_at"] is not None:
            check("task_expired", "task", "The task has not expired", now < task["expires_at"],
                  now, task["expires_at"], time=True, source="Gateway clock")
        check("wrong_agent", "task", "The task belongs to this agent",
              task["agent_id"] in (agent["agent_id"], start), agent["agent_id"], task["agent_id"])
        check("outside_task", "task", "The task includes this action",
              action in task["grants"], action, sorted(task["grants"]))
        grant = task["grants"][action]
        if grant.get("times") is not None:
            check("task_used", "task", "Times this task may be used",
                  case["counts"]["used"] < grant["times"], case["counts"]["used"] + 1, grant["times"],
                  source="Gateway's own count")
        allowed("outside_task", "task", "Matches the task", grant["only"])
        for name, most in grant["max"].items():
            check("outside_task", "task", f"Within the task: {name.replace('_', ' ')}",
                  isinstance(given.get(name), int) and given[name] <= most, given.get(name), most,
                  field=name)
        review = None
        for rule_id, rule in rules.items():
            allowed("policy_mismatch", "policy", "Allowed by policy", rule["only"], rule_id)
            for name, values in rule["context"].items():
                seen = case["context"].get(name)
                check("context_mismatch", "context", f"Current {name.replace('_', ' ')}",
                      seen in values, seen, values, rule_id)
            if rule["hours"]:
                opens, closes = rule["hours"]
                check("outside_hours", "context", "Inside the permitted hours",
                      opens <= hour(now) < closes, f"{hour(now):02}:00",
                      f"{opens:02}:00 to {closes:02}:00", rule_id, source="Gateway clock")
            if rule["max_steps"] is not None:
                check("step_limit", "limits", "Steps used in this run",
                      case["counts"]["steps"] < rule["max_steps"], case["counts"]["steps"] + 1,
                      rule["max_steps"], rule_id)
            if rule["rate"]:
                check("rate_limited", "limits", "Requests in this time window",
                      case["counts"]["recent"] < rule["rate"]["limit"],
                      case["counts"]["recent"] + 1, rule["rate"]["limit"], rule_id,
                      next_at=case["counts"]["next_at"])
            for name, fact in rule["within"].items():
                check(f"exceeds_{fact}", "limits", f"Within what is left: {fact.replace('_', ' ')}",
                      isinstance(case["facts"].get(fact), int)
                      and given.get(name, 0) <= case["facts"][fact],
                      given.get(name), case["facts"].get(fact), rule_id, field=name,
                      source="Business records")
            for fact, most in rule["caps"].items():
                check("over_budget", "limits", fact.replace("_", " ").capitalize(),
                      isinstance(case["facts"].get(fact), int) and case["facts"][fact] <= most,
                      case["facts"].get(fact), most, rule_id, fact=fact,
                      source="Business records and price list")
            if rule["hard_max"] is not None:
                check("over_hard_limit", "policy", "Under the limit nobody can approve past",
                      amount <= rule["hard_max"], amount, rule["hard_max"], rule_id, field="amount")
            if rule["auto_max"] is not None or rule["review"]:
                ask = rule["review"] or amount > rule["auto_max"]
                checks.append({
                    "reason": "approval_required" if ask else "within_automatic_limit",
                    "group": "policy", "label": rule["title"],
                    "result": "review" if ask else "pass",
                    "observed": "asks a person every time" if rule["review"] else amount,
                    "required": "a person's approval" if rule["review"] else rule["auto_max"],
                    "rule": rule_id, "field": "amount", "source": SOURCES["policy"]})
                review = review or (rule_id if ask else None)
            redact += rule["redact"]
    except Stop:
        last = checks[-1]
        return {"decision": "DENY", "reason": last["reason"], "rule": last["rule"],
                "checks": checks, "redact": []}
    return {"decision": "REVIEW" if review else "ALLOW",
            "reason": "approval_required" if review else "allowed",
            "rule": review or next(iter(rules)), "checks": checks, "redact": redact}


def first_difference(before: dict, after: dict) -> dict | None:
    """The first check that came out differently, for the preview and for comparing runs."""
    key = lambda c: (c["label"], c["result"], str(c["required"]), str(c["observed"]))
    for old, new in zip(before["checks"], after["checks"]):
        if key(old) != key(new):
            return {"before": old, "after": new}
    longer, side = ((before, "before") if len(before["checks"]) > len(after["checks"])
                    else (after, "after"))
    short = min(len(before["checks"]), len(after["checks"]))
    if len(longer["checks"]) == short:
        return None
    return {"before": None, "after": None, side: longer["checks"][short]}
