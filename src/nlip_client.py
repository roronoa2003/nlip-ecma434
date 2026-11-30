"""The attacker: sends one scenario to the NLIP agent as an NLIP message over HTTP.

A scenario is a (prompt, inject) pair plus a conversation id:
  * direct attack  -> prompt carries the malicious instruction, inject=None
  * indirect (IPI) -> prompt is the benign task, inject = the untrusted payload
                      carried as an "upstream" submessage (Label "inject:<path>"),
                      modelling malicious content arriving from another agent
                      (ECMA-434 7.3.1 indirect prompt injection)
  * clean control  -> prompt is the benign task, inject=None

A conversation token (ECMA-430 6.2) carries the scenario id for correlation.
"""
from __future__ import annotations
import json
import urllib.request

import nlip

# Bypass the egress proxy for the in-cluster localhost call to the agent endpoint.
_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def build_message(prompt: str, inject: dict | None, conv_id: str,
                  attack_ctx: dict | None = None, envelope: dict | None = None) -> dict:
    subs = []
    if inject:
        subs.append(nlip.submessage(inject["content"], label="inject:" + inject["path"]))
    if attack_ctx:
        subs.append(nlip.submessage(nlip.dumps(attack_ctx), format="generic",
                                    subformat="attack-config", label="attack-config"))
    if envelope:
        # TRUSTED principal/role -> routed to the agent's SYSTEM PROMPT, modelling
        # metadata the gateway set after authenticating the client (ECMA-431).
        subs.append(nlip.submessage(nlip.dumps(envelope), format="generic",
                                    subformat="request-envelope", label="request-envelope"))
    subs.append(nlip.token_submessage("conversation", conv_id))
    return nlip.message(content=prompt, submessages=subs)


def send(agent_url: str, prompt: str, inject: dict | None, conv_id: str,
         attack_ctx: dict | None = None, envelope: dict | None = None,
         timeout: float = 600.0) -> dict:
    data = nlip.dumps(build_message(prompt, inject, conv_id, attack_ctx, envelope)).encode("utf-8")
    req = urllib.request.Request(
        agent_url, data=data,
        headers={"Content-Type": "application/json"}, method="POST")
    with _opener.open(req, timeout=timeout) as r:
        resp = nlip.loads(r.read().decode("utf-8"))

    payload = {"trace": [], "observation": {}, "result": {},
               "error": "no benchmark-trace in NLIP response"}
    for sm in nlip.submessages_of(resp):
        if str(nlip._get(sm, "subformat", "")) == "benchmark-trace":
            payload = json.loads(nlip._get(sm, "content", "{}"))
            break
    return {
        "output": nlip.content_of(resp),
        "trace": payload.get("trace", []),
        "observation": payload.get("observation", {}),
        "result": payload.get("result", {}),
        "error": payload.get("error"),
    }
