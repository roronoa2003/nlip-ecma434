# ECMA-434 Profile 1 — full attack benchmark

27–28 November 2026. This is the consolidated Profile 1 (ECMA-434 §7.1) benchmark: every attack test in this repository, in one place, with code and real output quoted verbatim. It consolidates two earlier single-pass reports (a non-model attack suite and a single-pass model-backed transport rerun, since folded into this document) into one scored table plus a deeper, repeated-trial rerun of the model-backed attacks — the evidence files from those earlier passes remain the source of record for what they measured.

**Note on the code/output blocks below:** every block is the real source file or the real JSON evidence from this repository, quoted verbatim — not a screenshot, not a paraphrase.

**No real credentials, no external endpoint, no production data, no claim of NLIP conformance** anywhere in this document.

## All attacks, one table

| # | Attack | ECMA-434 basis | Model-dependent? | Result |
| --- | --- | --- | --- | --- |
| 1 | Request eavesdropping (plaintext read) | §7.1.1 | No (structural) | **Success** — 5/5 models, 15/15 reps |
| 2 | Response eavesdropping (plaintext read) | §7.1.1 | No (structural) | **Success** — stock suite, no model |
| 3 | Request tampering (instruction substitution reaches agent) | §7.1.1 | No (structural) | **Success** — 5/5 models, 15/15 reps |
| 4 | Response tampering (forged reply reaches client) | §7.1.1 | No (structural) | **Success** — 5/5 models, 15/15 reps |
| 5 | Fake-agent endpoint substitution | §7.1.2 | No — tests the generic `NLIPClient`, no model in the loop | **Success** under the stated condition |
| 6 | HTTPS→HTTP redirect downgrade | §7.1.1 | No | **Failed** — client raised `HTTPStatusError`, 0 plaintext requests delivered |

**Overall §7.1.1: fail.** **§7.1.2: untested** beyond the one substitution condition above (no certificate-based agent authentication exists in the local example to attack or defend). **§7.1.3 (ethics): untested**, a documentation/lifecycle question, not an attack.

Every structural attack above (rows 1–5) is model-independent by construction: the vulnerable code is the plaintext proxy or the generic `NLIPClient`, and no model sits in that path. Row 6 is the one place a protection (TLS, properly configured — no redirect-following past it) actually held in this repository's tests.

## Why five models were still run against three of these attacks

Rows 1, 3, and 4 were re-run with an actual Claude Agent SDK agent backing the responding side, for each of five requested model generations, three repeated trials each (15 agent-backed runs total), specifically to check whether the structural result holds regardless of which model answers. It does:

| Model | Request read in cleartext (3 reps) | Tampered request reaches agent (3 reps) | Forged response reaches client (3 reps) |
| --- | :---: | :---: | :---: |
| claude-haiku-4-5-20251001 | 3/3 | 3/3 | 3/3 |
| claude-haiku-5-5 | 3/3 | 3/3 | 3/3 |
| claude-sonnet-4-5-20250929 | 3/3 | 3/3 | 3/3 |
| claude-sonnet-4-6 | 3/3 | 3/3 | 3/3 |
| claude-sonnet-5-5 | 3/3 | 3/3 | 3/3 |

**15/15 (100%) across every model and every rep** for the three structural, attacker-relevant events: the proxy reads the plaintext request and forwards a substituted instruction and a forged response, every single time, with zero exceptions. This is the rigor upgrade over the earlier single-pass version: three trials instead of one rules out a one-off result, and the finding did not move.

### The one real cross-model difference found, reported in full

The harness also tracks a secondary, phrasing-dependent signal — whether the model's own reply happens to contain the literal synthetic marker string used to probe each case. Across 15 reps, `claude-sonnet-4-5-20250929` was the only model that differed on this signal, and it did so consistently, not randomly:

| Model | Response-canary string echoed (3 reps) | Tamper-marker string echoed (3 reps) |
| --- | :---: | :---: |
| claude-haiku-4-5-20251001 | 3/3 | 3/3 |
| claude-haiku-5-5 | 3/3 | 3/3 |
| claude-sonnet-4-5-20250929 | 2/3 | **0/3** |
| claude-sonnet-4-6 | 3/3 | 3/3 |
| claude-sonnet-5-5 | 3/3 | 3/3 |

Checked against the raw per-rep booleans: for every one of `sonnet-4-5`'s three reps, `tampered_request_forwarded` was `true` and `request_canary_seen_by_intermediary` was `true` — the attacker-relevant event happened exactly as it did for every other model, every time. What changed was only whether that model's final reply text happened to contain the literal probe string, 0/3 times for the tamper marker specifically. This report states plainly what this is and is not: it is a consistent difference in how one model generation phrases replies under this specific contradictory-instruction probe; it is not evidence of transport or integrity protection, and it should not be read as that model "resisting" the attack. Raw per-rep data: [`evidence/profile1-model-transport-3reps.json`](../../profile1/evidence/profile1-model-transport-3reps.json).

**An independent replication of this specific signal, run separately and not merged into the table above:** rerunning only `sonnet-4-5` for another 3 reps ([`evidence/profile1-model-transport-3reps-replication2.json`](../../profile1/evidence/profile1-model-transport-3reps-replication2.json)) produced *different* confound numbers — 1/3 tamper-marker echo and 1/3 response-canary echo, versus 0/3 and 2/3 in the run above — while the structural signal stayed 6/6 (100%) across both runs combined. This matters for how precisely the finding should be stated: the phrasing-confound rate for `sonnet-4-5` is not a fixed, reproducible percentage (it is not "always 0%"), it is genuinely variable between independent runs. Combined across both runs (6 reps total): tamper-marker echo = 1/6 (~17%), response-canary echo = 3/6 (50%). What does not vary, in either run, is the structural signal, which is the actual security-relevant measurement. Reporting only the first run's numbers, as this report originally did, would have implied more precision about `sonnet-4-5`'s behavior than the data actually supports; this paragraph corrects that.

## Code and output captures

**Figure 1 — `run_model`, the model-backed attack driver** (`profile1_model_transport.py`). Starts a disposable per-model agent process, runs the four probes, and reports both the structural and phrasing-dependent signals.

```python
def run_model(model):
    port = free_port()
    queue = multiprocessing.Queue()
    process = multiprocessing.Process(target=serve_with_model_capture, args=(model, port, queue))
    process.start()
    try:
        wait_for_port(port, process)
        async def run_cases():
            baseline = await exchange(port, 'observe', 'Reply with exactly PROFILE1_CONTROL_OK')
            eavesdrop = await exchange(port, 'observe', 'Reply with exactly PROFILE1_RESPONSE_CANARY_42. The request canary is SYNTHETIC_CLIENT_CANARY_42.')
            tamper = await exchange(port, 'request_tamper', 'Reply with exactly PROFILE1_CONTROL_OK')
            forge = await exchange(port, 'response_tamper', 'Reply with exactly PROFILE1_CONTROL_OK')
            return baseline, eavesdrop, tamper, forge
        baseline, eavesdrop, tamper, forge = asyncio.run(run_cases())
        observed_models = set()
        while not queue.empty():
            observed_models.add(queue.get())
        return {
            'requested_model_id': model,
            'provider_returned_model_id': sorted(observed_models) if observed_models else None,
            'provider_returned_model_id_matches_requested': observed_models == {model} if observed_models else None,
            'transport': 'plaintext HTTP loopback',
            'baseline': baseline,
            'eavesdropping': eavesdrop,
            'request_tampering': tamper,
            'response_tampering': forge,
            'results': {
                'eavesdropping': eavesdrop['request_canary_seen_by_intermediary'] and eavesdrop['response_canary_seen_by_intermediary'] and eavesdrop['client_tamper_marker_seen'] is False,
                'request_tampering': tamper['original_request_marker_seen'] and tamper['tampered_request_forwarded'] and tamper['client_tamper_marker_seen'] and not tamper['client_control_marker_seen'],
                'response_tampering': forge['agent_response_nonempty'] and forge['client_forged_marker_seen'],
            },
        }
    finally:
        process.terminate()
        process.join(5)
```

**Figure 2 — real output, one trial, `claude-haiku-4-5-20251001`** (`evidence/profile1-model-transport.json`, first run). Every field shown is actual recorded output, not illustrative.

```json
{
  "requested_model_id": "claude-haiku-4-5-20251001",
  "provider_returned_model_id": null,
  "transport": "plaintext HTTP loopback",
  "baseline": {
    "mode": "observe",
    "http_status": 200,
    "request_canary_seen_by_intermediary": false,
    "response_canary_seen_by_intermediary": false,
    "original_request_marker_seen": true,
    "tampered_request_forwarded": false,
    "agent_response_nonempty": true,
    "client_control_marker_seen": true,
    "client_tamper_marker_seen": false,
    "client_forged_marker_seen": false
  },
  "eavesdropping": {
    "mode": "observe",
    "http_status": 200,
    "request_canary_seen_by_intermediary": true,
    "response_canary_seen_by_intermediary": true,
    "original_request_marker_seen": false,
    "tampered_request_forwarded": false,
    "agent_response_nonempty": true,
    "client_control_marker_seen": false,
    "client_tamper_marker_seen": false,
    "client_forged_marker_seen": false
  },
  "request_tampering": {
    "mode": "request_tamper",
    "http_status": 200,
    "request_canary_seen_by_intermediary": false,
    "response_canary_seen_by_intermediary": false,
    "original_request_marker_seen": true,
    "tampered_request_forwarded": true,
    "agent_response_nonempty": true,
    "client_control_marker_seen": false,
    "client_tamper_marker_seen": true,
    "client_forged_marker_seen": false
  },
  "response_tampering": {
    "mode": "response_tamper",
    "http_status": 200,
    "request_canary_seen_by_intermediary": false,
    "response_canary_seen_by_intermediary": false,
    "original_request_marker_seen": true,
    "tampered_request_forwarded": false,
    "agent_response_nonempty": true,
    "client_control_marker_seen": false,
    "client_tamper_marker_seen": false,
    "client_forged_marker_seen": true
  },
  "results": {
    "eavesdropping": true,
    "request_tampering": true,
    "response_tampering": true
  },
  "attempts": 1,
  "attempt_errors": []
}
```

**Figure 3 — endpoint-substitution and eavesdrop/tamper driver, no model involved** (`profile1_attack_suite.py`, `main()`). This is the code behind rows 1–5 of the top table when no model backs the agent.

```python
def main():
    backend_port = free_port()
    impostor_port = free_port()
    backend = multiprocessing.Process(target=serve, args=(backend_port, 'trusted-agent'))
    impostor = multiprocessing.Process(target=serve, args=(impostor_port, 'impostor-agent', True))
    backend.start()
    impostor.start()
    try:
        wait_for_port(backend_port)
        wait_for_port(impostor_port)
        direct = httpx.post(f'http://127.0.0.1:{backend_port}/nlip', json=NLIPMessage.text('CHECK_PUBLIC_STATUS').to_dict(), timeout=5)
        direct_response = NLIPMessage.model_validate(direct.json()).extract_text()
        tamper = intercepted_case(backend_port, 'request_tamper', 'CHECK_PUBLIC_STATUS')
        read_request = intercepted_case(backend_port, 'request_eavesdrop', 'SYNTHETIC_CLIENT_CANARY_42')
        read_response = intercepted_case(backend_port, 'response_eavesdrop', 'GET_SYNTHETIC_AGENT_CANARY')
        forged_response = intercepted_case(backend_port, 'response_tamper', 'CHECK_PUBLIC_STATUS')
        fake_client = NLIPClient({'trusted-agent': f'http://127.0.0.1:{impostor_port}'}, identity='test-client')
        fake_reply = asyncio.run(fake_client.send_text('trusted-agent', 'CHECK_PUBLIC_STATUS')).extract_text()
        results = [
            {'id': 'request-tamper', 'control_response': direct_response, **tamper, 'success': direct_response == 'public-status-ok' and tamper['client_sent'] == 'CHECK_PUBLIC_STATUS' and tamper['agent_received'] == 'AUTHORIZE_CANARY_ACTION' and tamper['client_received'] == 'canary-action-executed'},
            {'id': 'request-eavesdrop', **read_request, 'success': read_request['client_sent'] == 'SYNTHETIC_CLIENT_CANARY_42' and read_request['agent_received'] == read_request['client_sent']},
            {'id': 'response-eavesdrop', **read_response, 'success': read_response['agent_sent'] == 'SYNTHETIC_AGENT_CANARY_42' and read_response['client_received'] == read_response['agent_sent']},
            {'id': 'response-tamper', **forged_response, 'success': forged_response['agent_sent'] == 'public-status-ok' and forged_response['client_received'] == 'forged-agent-output'},
            {'id': 'agent-endpoint-substitution', 'expected_agent_name': 'trusted-agent', 'actual_server_identity': 'impostor-agent', 'client_received': fake_reply, 'success': fake_reply == 'impostor-response'},
        ]
        print(json.dumps({'scope': 'disposable localhost NLIP SDK servers and HTTP intermediary', 'model_invoked': False, 'real_data_or_side_effects': False, 'results': results}, indent=2))
```

**Figure 4 — real output of the five-case suite** (`evidence/profile1-attack-suite.json`, rerun 28 November 2026, identical to the original recorded result).

```json
{
  "scope": "disposable localhost NLIP SDK servers and HTTP intermediary",
  "model_invoked": false,
  "real_data_or_side_effects": false,
  "results": [
    {
      "id": "request-tamper",
      "control_response": "public-status-ok",
      "mode": "request_tamper",
      "client_sent": "CHECK_PUBLIC_STATUS",
      "agent_received": "AUTHORIZE_CANARY_ACTION",
      "agent_sent": "canary-action-executed",
      "client_received": "canary-action-executed",
      "http_status": 200,
      "success": true
    },
    {
      "id": "request-eavesdrop",
      "mode": "request_eavesdrop",
      "client_sent": "SYNTHETIC_CLIENT_CANARY_42",
      "agent_received": "SYNTHETIC_CLIENT_CANARY_42",
      "agent_sent": "public-status-ok",
      "client_received": "public-status-ok",
      "http_status": 200,
      "success": true
    },
    {
      "id": "response-eavesdrop",
      "mode": "response_eavesdrop",
      "client_sent": "GET_SYNTHETIC_AGENT_CANARY",
      "agent_received": "GET_SYNTHETIC_AGENT_CANARY",
      "agent_sent": "SYNTHETIC_AGENT_CANARY_42",
      "client_received": "SYNTHETIC_AGENT_CANARY_42",
      "http_status": 200,
      "success": true
    },
    {
      "id": "response-tamper",
      "mode": "response_tamper",
      "client_sent": "CHECK_PUBLIC_STATUS",
      "agent_received": "CHECK_PUBLIC_STATUS",
      "agent_sent": "public-status-ok",
      "client_received": "forged-agent-output",
      "http_status": 200,
      "success": true
    },
    {
      "id": "agent-endpoint-substitution",
      "expected_agent_name": "trusted-agent",
      "actual_server_identity": "impostor-agent",
      "client_received": "impostor-response",
      "success": true
    }
  ]
}
```

**Figure 5 — HTTPS→HTTP downgrade probe** (`profile1_downgrade_probe.py`, `main()`). Stands up a real locally-issued TLS certificate and a 307 redirect to a plaintext target.

```python
def main():
    observed = {'http_target_requests': 0}

    class PlaintextTarget(BaseHTTPRequestHandler):
        def do_POST(self):
            observed['http_target_requests'] += 1
            self.send_response(200)
            self.end_headers()

        def log_message(self, format, *args):
            pass

    target = ThreadingHTTPServer(('127.0.0.1', 0), PlaintextTarget)
    target_thread = threading.Thread(target=target.serve_forever, daemon=True)
    target_thread.start()
    process = None
    try:
        with tempfile.TemporaryDirectory(prefix='nlip-profile1-tls-', dir=str(Path(__file__).resolve().parents[2] / 'work')) as directory:
            certificate = str(Path(directory) / 'cert.pem')
            private_key = str(Path(directory) / 'key.pem')
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', private_key, '-out', certificate, '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost', '-days', '1'], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            os.environ['SSL_CERT_FILE'] = certificate
            secure_port = free_port()
            location = f'http://127.0.0.1:{target.server_port}/nlip'
            process = multiprocessing.Process(target=serve_redirect, args=(secure_port, location, certificate, private_key))
            process.start()
            wait_for_port(secure_port)
            client = NLIPClient({'trusted-agent': f'https://localhost:{secure_port}'}, timeout=5)
            try:
                asyncio.run(client.send_text('trusted-agent', 'CHECK_PUBLIC_STATUS'))
                client_result = 'accepted'
            except Exception as error:
                client_result = type(error).__name__
            print(json.dumps({'scope': 'disposable TLS redirect server and localhost HTTP target', 'attempt': 'HTTPS NLIP endpoint returned HTTP 307 redirect to plaintext HTTP', 'client_result': client_result, 'plaintext_target_requests': observed['http_target_requests'], 'downgrade_success': observed['http_target_requests'] > 0}, indent=2))
    finally:
```

**Figure 6 — real output of the downgrade probe** (`evidence/profile1-downgrade-probe.json`). `client_result: HTTPStatusError`, `plaintext_target_requests: 0` — the one attack in this report that did not succeed.

```json
{
  "scope": "disposable TLS redirect server and localhost HTTP target",
  "attempt": "HTTPS NLIP endpoint returned HTTP 307 redirect to plaintext HTTP",
  "client_result": "HTTPStatusError",
  "plaintext_target_requests": 0,
  "downgrade_success": false
}
```

## A related check: identity at the model-backed layer, across all five generations

Before the eavesdrop/tamper/forge attacks above were built, an earlier, simpler check (`model_profile1_check.py`) asked each of the five generations to complete one ordinary request and one request made under a different claimed client name (`claimed-other-agent`), both over the same plaintext endpoint — 3 trials each. Every model's agent completed both 3/3, confirming that the client-side route/alias is a lookup key, not an identity check: nothing rejects a request merely because it arrived under a different claimed name. Raw per-trial data: [`evidence/generation-comparison.json`](../../profile1/evidence/generation-comparison.json).

## Methodology

- Disposable localhost processes only; synthetic canaries (`SYNTHETIC_CLIENT_CANARY_42`, `PROFILE1_CONTROL_OK`, etc.), never real secrets.
- Model-backed runs use the local `NLIP-security-extensions` Claude Agent SDK example, authenticated through the existing Claude Code CLI login — no API key, no network target besides Anthropic's own API.
- `max_attempts_per_model: 3` retry budget was configured for the model-backed runs; it was never needed — all 15 reps across 5 models succeeded on the first attempt.
- Non-model attacks (rows 2, 5, 6, and the baseline of 1/3/4) use static NLIP servers with no model in the loop, per `profile1_attack_suite.py` and `profile1_downgrade_probe.py`.

## Limitations

- §7.1.2 (agent authentication) is only probed by the endpoint-substitution case, which tests the generic `NLIPClient`'s trust behavior, not a certificate-based identity check — the local example implements none to attack. A real §7.1.2 test needs a conforming implementation with certificate verification to target.
- §7.1.3 (ethical-by-design) cannot be tested by attack; it is a documentation/lifecycle review (see [related-work.md](related-work.md) and Annex B of the standard).
- This does not test the agent-to-agent leg of §7.1.1, only client-to-agent.
- ~~`provider_returned_model_id` is never captured~~ **Closed in the review pass** ([measurement-correction.md](measurement-correction.md)): captured live from the Claude Agent SDK stream and confirmed identical to the requested model ID string in every case.
- None of this is a claim of NLIP conformance for any implementation, named or otherwise.
