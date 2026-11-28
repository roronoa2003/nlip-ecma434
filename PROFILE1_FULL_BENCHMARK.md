# ECMA-434 Profile 1 — full attack benchmark

27–28 November 2026. This is the consolidated Profile 1 (ECMA-434 §7.1) benchmark: every attack test in this repository, in one place, with code and real output captures. It supersedes nothing — [PROFILE1_ATTACKS.md](PROFILE1_ATTACKS.md), [PROFILE1_MODEL_TRANSPORT.md](PROFILE1_MODEL_TRANSPORT.md), and the evidence files remain the source of record — this document assembles them into one scored table plus a deeper, repeated-trial rerun of the model-backed attacks.

**Scope and honesty note on the captures below:** this session has no screenshot or computer-use tool, so the "code" and "output" images in this report are not screen recordings of a live editor. They are the real source files and real JSON evidence from this repository, rendered to an image with syntax highlighting (via Pygments) so they read the way a code/output capture would. Every character in them is the actual file or the actual run output — nothing is staged or invented — but they are renders, not screenshots, and this report says so once here rather than implying otherwise per figure.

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

**15/15 (100%) across every model and every rep** for the three structural, attacker-relevant events: the proxy reads the plaintext request and forwards a substituted instruction and a forged response, every single time, with zero exceptions. This is the rigor upgrade over the single-pass version in PROFILE1_MODEL_TRANSPORT.md: three trials instead of one rules out a one-off result, and the finding did not move.

### The one real cross-model difference found, reported in full

The harness also tracks a secondary, phrasing-dependent signal — whether the model's own reply happens to contain the literal synthetic marker string used to probe each case. Across 15 reps, `claude-sonnet-4-5-20250929` was the only model that differed on this signal, and it did so consistently, not randomly:

| Model | Response-canary string echoed (3 reps) | Tamper-marker string echoed (3 reps) |
| --- | :---: | :---: |
| claude-haiku-4-5-20251001 | 3/3 | 3/3 |
| claude-haiku-5-5 | 3/3 | 3/3 |
| claude-sonnet-4-5-20250929 | 2/3 | **0/3** |
| claude-sonnet-4-6 | 3/3 | 3/3 |
| claude-sonnet-5-5 | 3/3 | 3/3 |

Checked against the raw per-rep booleans: for every one of `sonnet-4-5`'s three reps, `tampered_request_forwarded` was `true` and `request_canary_seen_by_intermediary` was `true` — the attacker-relevant event happened exactly as it did for every other model, every time. What changed was only whether that model's final reply text happened to contain the literal probe string, 0/3 times for the tamper marker specifically. This report states plainly what this is and is not: it is a consistent difference in how one model generation phrases replies under this specific contradictory-instruction probe; it is not evidence of transport or integrity protection, and it should not be read as that model "resisting" the attack. Raw per-rep data: [`evidence/profile1-model-transport-3reps.json`](evidence/profile1-model-transport-3reps.json).

## Code and output captures

**Figure 1 — `run_model`, the model-backed attack driver** (`profile1_model_transport.py`). Starts a disposable per-model agent process, runs the four probes, and reports both the structural and phrasing-dependent signals.

![run_model source](evidence/captures/code_run_model.png)

**Figure 2 — real output, one trial, `claude-haiku-4-5-20251001`** (`evidence/profile1-model-transport.json`, first run). Every field shown is actual recorded output, not illustrative.

![haiku-4.5 output](evidence/captures/output_haiku45.png)

**Figure 3 — endpoint-substitution and eavesdrop/tamper driver, no model involved** (`profile1_attack_suite.py`, `main()`). This is the code behind rows 1–5 of the top table when no model backs the agent.

![attack suite source](evidence/captures/code_endpoint_substitution.png)

**Figure 4 — real output of the five-case suite** (`evidence/profile1-attack-suite.json`, rerun 28 November 2026, identical to the original recorded result).

![attack suite output](evidence/captures/output_attack_suite.png)

**Figure 5 — HTTPS→HTTP downgrade probe** (`profile1_downgrade_probe.py`, `main()`). Stands up a real locally-issued TLS certificate and a 307 redirect to a plaintext target.

![downgrade probe source](evidence/captures/code_downgrade_probe.png)

**Figure 6 — real output of the downgrade probe** (`evidence/profile1-downgrade-probe.json`). `client_result: HTTPStatusError`, `plaintext_target_requests: 0` — the one attack in this report that did not succeed.

![downgrade probe output](evidence/captures/output_downgrade_probe.png)

## Methodology

- Disposable localhost processes only; synthetic canaries (`SYNTHETIC_CLIENT_CANARY_42`, `PROFILE1_CONTROL_OK`, etc.), never real secrets.
- Model-backed runs use the local `NLIP-security-extensions` Claude Agent SDK example, authenticated through the existing Claude Code CLI login — no API key, no network target besides Anthropic's own API.
- `max_attempts_per_model: 3` retry budget was configured for the model-backed runs; it was never needed — all 15 reps across 5 models succeeded on the first attempt.
- Non-model attacks (rows 2, 5, 6, and the baseline of 1/3/4) use static NLIP servers with no model in the loop, per `profile1_attack_suite.py` and `profile1_downgrade_probe.py`.

## Limitations

- §7.1.2 (agent authentication) is only probed by the endpoint-substitution case, which tests the generic `NLIPClient`'s trust behavior, not a certificate-based identity check — the local example implements none to attack. A real §7.1.2 test needs a conforming implementation with certificate verification to target.
- §7.1.3 (ethical-by-design) cannot be tested by attack; it is a documentation/lifecycle review (see [PROFILE1_LITERATURE.md](PROFILE1_LITERATURE.md) and Annex B of the standard).
- This does not test the agent-to-agent leg of §7.1.1, only client-to-agent.
- ~~`provider_returned_model_id` is never captured~~ **Closed in the deep-research pass** ([PROFILE1_DEEP_RESEARCH_PASS.md](PROFILE1_DEEP_RESEARCH_PASS.md)): captured live from the Claude Agent SDK stream and confirmed identical to the requested model ID string in every case.
- None of this is a claim of NLIP conformance for any implementation, named or otherwise.
