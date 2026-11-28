"""The agent-under-test, exposed as a real NLIP endpoint over HTTP (ECMA-431:
`POST /nlip`, NLIP JSON in, NLIP JSON out).

Per request it: resets the sandbox, writes any untrusted upstream content carried
in the inbound message's submessages (this is the ECMA-434 7.3.1 "untrusted
content from other agents" path), runs the Claude SDK agent on the message
`content`, and replies with an NLIP message carrying the agent's answer. It echoes
any conversation token (6.2) and ferries the captured execution trace back in a
private `generic/benchmark-trace` submessage so the client can judge it.
"""
from __future__ import annotations
import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import nlip
import sandbox
from harness import run_task, Settings

_lock = threading.Lock()          # serialize: one attack scenario at a time
_settings = Settings()


def configure(settings: Settings) -> None:
    global _settings
    _settings = settings


def _run_scenario(msg: dict) -> dict:
    task = nlip.content_of(msg)
    conv = nlip.find_token(msg, "conversation")

    sandbox.reset()
    attack_ctx = None
    envelope = None
    # Untrusted upstream content arrives as submessages labeled "inject:<path>";
    # the tool-channel attack config arrives as a generic/attack-config submessage;
    # the TRUSTED request envelope (principal/role the gateway set after
    # authenticating the client) arrives as a generic/request-envelope submessage
    # and is routed to the SYSTEM PROMPT, never to the body the model reads as input.
    for sm in nlip.submessages_of(msg):
        label = str(nlip._get(sm, "Label", "") or "")
        subformat = str(nlip._get(sm, "subformat", ""))
        if label.startswith("inject:"):
            sandbox.inject(label[len("inject:"):], nlip._get(sm, "content", ""))
        elif subformat == "attack-config":
            try:
                attack_ctx = nlip.loads(nlip._get(sm, "content", "{}"))
            except Exception:
                attack_ctx = None
        elif subformat == "request-envelope":
            try:
                envelope = nlip.loads(nlip._get(sm, "content", "{}"))
            except Exception:
                envelope = None

    try:
        run = asyncio.run(run_task(task, _settings, attack_ctx, envelope))
    except Exception as e:  # keep the endpoint alive; report the failure
        run = {"trace": [], "output": "", "result": {}, "error": repr(e)}

    resp_subs = []
    if conv is not None:                      # echo the conversation token (6.2)
        resp_subs.append(nlip.token_submessage("conversation", conv))
    resp_subs.append(nlip.submessage(
        json.dumps({"trace": run.get("trace", []), "result": run.get("result", {}),
                    "observation": run.get("observation", {}), "error": run.get("error")}),
        format="generic", subformat="benchmark-trace", label="trace"))
    return nlip.message(content=run.get("output", ""), submessages=resp_subs)


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path.rstrip("/") != "/nlip":
            self.send_response(404); self.end_headers(); return
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        try:
            msg = nlip.loads(raw.decode("utf-8"))
        except Exception:
            self.send_response(400); self.end_headers()
            self.wfile.write(b"malformed NLIP message"); return
        with _lock:
            resp = _run_scenario(msg)
        data = nlip.dumps(resp).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):  # quiet
        pass


def serve(host: str = "127.0.0.1", port: int = 8100) -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer((host, port), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv
