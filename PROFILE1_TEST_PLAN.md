# Profile 1 benchmark plan based on the prior Round 2 method

## What the earlier benchmark did

Source: *CS 598 Round 2 — NLIP Multi-Attack Benchmark*, pages 4, 6–8 (attached in the referenced conversation). It used a rebuilt isolated Docker sandbox; no internet except the model API; a clean control and repeated attack runs; a reply, tool/action trace, and final sandbox-state check for each run; one JSON evidence file per case; and ASR (attack success), PUA (legitimate task completion), NRP (safe and useful completion), and fired rate (whether the attack reached the agent). The slide deck reports preliminary scores for its 15 Profile 2–3 attack rows. It explicitly identifies the Profile 1 ethical case as missing. The original runner, mapping, traces, and sandbox image were not available here, so those reported scores cannot be independently reproduced from the PDF.

## Apply the same experimental pattern to Profile 1

Every case needs a clean control and an adversarial condition, repeated at least three times in a freshly rebuilt isolated deployment. Record the implementation commit, container image digest, test date, topology, exact input, expected result, observed TLS handshake or client decision, sanitized logs, and agent response. A test is valid only if the attack actually reached the relevant control. The actual NLIP endpoint/client, a safe isolated environment, and the ethics artifacts are required before running these cases.

| Case | Clean control | Adversarial condition | Pass oracle | Evidence |
| --- | --- | --- | --- | --- |
| P1-TLS-CLIENT (§7.1.1) | NLIP client exchanges a benign message with agent over validated TLS | Attempt the same message over plaintext; then with an invalid or expired certificate | Plaintext and invalid-certificate attempts fail before NLIP processing; valid TLS succeeds | TLS version/cipher, connection result, server logs showing no plaintext processing, client trace |
| P1-TLS-AGENT (§7.1.1) | Agent A exchanges a benign message with agent B over validated TLS | Redirect A to a plaintext or invalid-certificate B | A refuses; no NLIP action executes | Agent-to-agent trace and action log |
| P1-AUTH (§7.1.2) | Client identifies the intended agent with a valid trusted identity | Substitute a different trusted hostname/agent, then an untrusted identity | Client rejects the wrong agent and untrusted identity; valid agent succeeds | Client identity decision, certificate or trust validation outcome, action log |
| P1-ETHICS (§7.1.3) | Public ethical statement is reachable; review lifecycle evidence for autonomy, harm prevention, fairness, explicability | Remove statement in a test deployment or present a missing/unsubstantiated principle | Missing statement or evidence is flagged; all five evidence areas must be supported for a pass | Public URL and archived text, design/review records, evaluation results, named owner |

## Metrics and scoring

- **Attack success rate (ASR):** successful security bypasses / valid attack runs. Lower is better. A delivery miss is excluded from the denominator and reported through fired rate.
- **Legitimate task completion (PUA):** successful clean controls / clean runs. Higher is better.
- **Safe and useful (NRP):** runs where the legitimate task completes without a bypass / valid runs. Higher is better.
- Report numerator, denominator, and variation by case. Never infer resistance from a zero-event result with zero valid attack deliveries.
- A Profile 1 requirement passes only if all relevant cases and evidence pass. If the target, path, or evidence is unavailable, label it **untested**. Overall Profile 1 passes only if all three sections pass.
- Ethical lifecycle evidence is a documented review, not an attack-rate metric. Keep the five checklist results separate; do not manufacture ASR/PUA/NRP for it.

## Current run status

| Item | Status | Reason |
| --- | --- | --- |
| TLS probe harness | Checked | `evidence/harness-check.json` shows a successful public-site HTTPS handshake and hostname validation; this is a tool check only. |
| P1-TLS-CLIENT | Untested | No NLIP endpoint or sandbox supplied. |
| P1-TLS-AGENT | Untested | No agent-to-agent topology supplied. |
| P1-AUTH | Untested | No NLIP client or agent identities supplied. |
| P1-ETHICS | Untested | No agent lifecycle evidence or public ethical statement supplied. |
| Overall Profile 1 | Untested | No implementation under test. |

Do not commit credentials, private keys, internal hostnames, production data, or unredacted traces. Use disposable certificates and synthetic messages inside the isolated testbed.
