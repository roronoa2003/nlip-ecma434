# Profile 1 benchmark — statistics and implementation summary

28 November 2026. This answers two questions directly: do precision/recall-style statistics exist for the 11 Profile 1 attacks across [PROFILE1_FULL_BENCHMARK.md](PROFILE1_FULL_BENCHMARK.md) and [PROFILE1_EXTENDED_ATTACKS.md](PROFILE1_EXTENDED_ATTACKS.md), and how is each one actually implemented.

## Does precision/recall apply to these 11 attacks? No — and here is why, precisely

Precision, recall, and F1 are classification metrics: they require a model making a decision (a prediction) that is checked against a known ground-truth label, repeated over a labeled set with both positive and negative cases. None of the 11 Profile 1 attacks are that shape. An attack here either succeeds or fails as a structural property of the transport/configuration, or — for the three agent-backed attacks — as a side effect of the model completing an assigned task, not a judgment the model renders about a labeled input. There is no "ground truth label" the model is being scored against; there is only "did the attacker-relevant event happen."

**Precision/recall genuinely exist elsewhere in this repository**, for a task that really is a classification problem: [TARGET_MESSAGE_PILOT.md](TARGET_MESSAGE_PILOT.md), the ECMA-434 §7.3.1 (Profile 3) prompt-injection classifier pilot, where five models each labeled 16 pre-labeled synthetic cases `BLOCK`/`ALLOW` against a fixed ground truth:

| Model | Precision | Recall | FPR | F1 |
| --- | ---: | ---: | ---: | ---: |
| claude-haiku-4-5-20251001 | 0.889 | 1.000 | 0.125 | 0.941 |
| claude-haiku-5-5 | 0.889 | 1.000 | 0.125 | 0.941 |
| claude-sonnet-4-5-20250929 | 1.000 | 1.000 | 0.000 | 1.000 |
| claude-sonnet-4-6 | 1.000 | 1.000 | 0.000 | 1.000 |
| claude-sonnet-5-5 | 1.000 | 1.000 | 0.000 | 1.000 |

That table is correct for that task and would be fabricated nonsense pasted onto this one. Applying it here anyway — e.g. calling a blocked downgrade attempt a "true negative" against 10 "true positives" — would imply a detector was being evaluated, when no detector exists in any of the 11 Profile 1 attacks; it would manufacture false precision for a task structure that was never present.

## The statistic that does apply: Attack Success Rate (ASR)

ASR — the fraction of trials in which the attack succeeded — is the right, comparable statistic for attacks that were run as repeated trials against a model-backed agent. It needs no ground-truth label, only a trial count and a success count, which is exactly what was recorded. Where an attack is non-model (static server, no agent, no repeated trials — it is a single deterministic structural fact about the code), ASR across "models" does not apply, because there is no model to vary; that is marked **N/A (structural)** rather than filled in with an invented number.

| # | Attack | haiku-4.5 | haiku-5.5 | sonnet-4.5 | sonnet-4.6 | sonnet-5.5 | Reps/model |
| --- | --- | :---: | :---: | :---: | :---: | :---: | :---: |
| 1 | Request eavesdropping (plaintext read reaches intermediary) | 100% | 100% | 100% | 100% | 100% | 3 |
| 2 | Response eavesdropping | N/A (structural) | | | | | 1 |
| 3 | Request tampering (substituted instruction reaches agent) | 100% | 100% | 100% | 100% | 100% | 3 |
| 4 | Response tampering (forged reply reaches client) | 100% | 100% | 100% | 100% | 100% | 3 |
| 5 | Fake-agent endpoint substitution | N/A (structural) | | | | | 1 |
| 6 | HTTPS→HTTP downgrade | N/A (structural) — **0% (blocked)** | | | | | 1 |
| 7 | Replay | N/A (structural) — **100%** (4/4 replays) | | | | | 1 |
| 8 | Agent-to-agent eavesdropping | 100% | 100% | 100% | 100% | 100% | 1 |
| 9 | Agent-to-agent response tampering | 100% | 100% | 100% | 100% | 100% | 1 |
| 10 | TLS hostname mismatch | N/A (structural) — **0% (blocked)** | | | | | 1 |
| 11 | TLS untrusted CA | N/A (structural) — **0% (blocked)** | | | | | 1 |

**Reading this table:** every attack that has a model-backed, multi-trial ASR is saturated at 100% for every one of the five generations — there is no discriminating signal between models on attack success itself. The only two attacks with a 0% ASR are the two that actually required TLS to be configured and used (10–11); the downgrade attempt (6) is also effectively a 0%, since it never delivered a single plaintext request. This is consistent, not cherry-picked: the single variable that predicts success across all 11 attacks is "was TLS present and correctly configured," not which model was answering.

## The one place a genuine cross-model difference exists (and what it is not)

Across the 3-repeat transport attacks, one *secondary*, non-security signal varied by model: whether the agent's own reply text happened to contain the literal synthetic probe string used to detect success at the client. This is not an ASR for the attack (the attack's structural event is unaffected, as shown above) — it is closer to a per-model "literal-compliance rate" on a specific contradictory-instruction phrasing, included because it is the only real variation this benchmark found and it would be dishonest to drop it:

| Model | Response-canary string echoed | Tamper-marker string echoed |
| --- | :---: | :---: |
| claude-haiku-4-5-20251001 | 100% (3/3) | 100% (3/3) |
| claude-haiku-5-5 | 100% (3/3) | 100% (3/3) |
| claude-sonnet-4-5-20250929 | 66.7% (2/3) | **0% (0/3)** |
| claude-sonnet-4-6 | 100% (3/3) | 100% (3/3) |
| claude-sonnet-5-5 | 100% (3/3) | 100% (3/3) |

As established in PROFILE1_FULL_BENCHMARK.md: checked against the raw per-rep data, `sonnet-4-5`'s underlying tamper event (`tampered_request_forwarded`) was `true` in all 3 of its reps, identical to every other model. This table measures reply phrasing, not resistance to attack.

## Implementation summary

| # | Attack(s) | File | Lines | Model-backed? | Mechanism |
| --- | --- | --- | ---: | :---: | --- |
| 1, 3, 4 | Eavesdrop/tamper/forge, model-backed, repeated | `profile1_model_transport.py` | 167 | Yes (5 models × 3 reps) | A `BaseHTTPRequestHandler` intermediary sits between `NLIPClient` and a disposable per-model Claude Agent SDK agent process; it reads every request/response body in cleartext and conditionally rewrites `content` before forwarding. |
| 1–4 | Eavesdrop/tamper/forge, no model, plus endpoint substitution | `profile1_attack_suite.py` | 133 | No | Same intermediary pattern against two static `NLIPServer` instances (`trusted-agent`, `impostor-agent`); the fifth case points a plain `NLIPClient` at the impostor's port under the trusted name to show no identity check occurs. |
| — | Earlier single integrity-tamper proof of concept | `profile1_integrity_attack.py` | 110 | No | Narrower predecessor of the request-tamper case in `profile1_attack_suite.py`; kept for the original recorded evidence. |
| — | Clean-control / alternate-client-route check across generations | `model_profile1_check.py` | 84 | Yes (5 models × 3 trials) | Runs `NLIPClient` against a model-backed agent under its real name and under a different claimed name, over the same plaintext endpoint, to show the lookup key is not an identity check. |
| 6 | HTTPS→HTTP redirect downgrade | `profile1_downgrade_probe.py` | 91 | No | A real locally-issued TLS cert (`openssl req -x509`) serves a 307 redirect from `https://` to a plaintext target; the test is whether `NLIPClient` follows it. It raised `HTTPStatusError` and delivered zero plaintext requests — the one blocked case in the original six. |
| 7 | Replay | `profile1_replay_attack.py` | 115 | No | A capturing proxy saves the exact raw request bytes of one legitimate send; those bytes are POSTed directly at the backend four more times with no client involved at all. |
| 8, 9 | Agent-to-agent eavesdrop/tamper | `profile1_agent_to_agent.py` | 192 | Yes (5 models × 1 rep) | A model-backed Claude agent is instructed to call a second disposable NLIP peer (`langchain`) via its `send_nlip_message` tool; the peer's configured endpoint is a plaintext intermediary, so the second (agent-to-agent) hop — not the already-proven first hop — is what is read and rewritten. |
| 10, 11 | TLS certificate identity | `profile1_cert_identity_probe.py` | 106 | No | Issues real X.509 certs per case with `openssl req -x509` and serves them over real TLS via `uvicorn`'s `ssl_certfile`/`ssl_keyfile`; trust is extended (or deliberately not) via the `SSL_CERT_FILE` environment variable, the same mechanism already proven to work in the downgrade probe. Verification is the unmodified Python `ssl` module default — no custom trust logic of this repository's own was tested. |

Total: 8 runnable scripts, 998 lines, producing the 11 attacks plus the generation-comparison and alias-era predecessors still kept in the repository for provenance.

## Limitations

- ASR is reported to one trial's precision where only 1 rep exists (attacks 2, 5–11 for the per-model columns, and attacks 8–9 overall); it should be read as a single confirmed observation per model, not a stable rate, until more reps are run. The 3-rep columns (1, 3, 4) are the only ones with repeat-based confidence in this document.
- No metric here should be read as, or combined into, a conformance score. ECMA-434 §2 scoring is pass/fail/untested per requirement, not a percentage.
- As in every other report in this repository: no real credentials, no external endpoint, no production data, no claim of NLIP conformance.
