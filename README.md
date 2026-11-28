# ECMA-434 Chapter 7, Profile 1 benchmark

This repository records evidence for the three Profile 1 requirements in [ECMA-434 §7.1](https://ecma-international.org/wp-content/uploads/ECMA-434_1st_edition_december_2025.pdf). It is a benchmark framework, **not a claim of NLIP conformance**. Every attack targets a local, disposable `NLIP-security-extensions` Claude Agent SDK example, not a production agent, and uses only synthetic data.

## Start here: the five reports

| Report | What it covers |
| --- | --- |
| [PROFILE1_FULL_BENCHMARK.md](PROFILE1_FULL_BENCHMARK.md) | The original six attacks (eavesdropping, request/response tampering, endpoint substitution, HTTPS→HTTP downgrade) in one scored table, plus a 3-repeat rerun across all five Claude generations. |
| [PROFILE1_EXTENDED_ATTACKS.md](PROFILE1_EXTENDED_ATTACKS.md) | Six more attacks: replay, the agent-to-agent transport leg, a TLS certificate-identity probe, and conversation-token hijacking (ECMA-430). Includes a visible correction notice (see the deep research pass, below). |
| [PROFILE1_STATS_AND_IMPLEMENTATION.md](PROFILE1_STATS_AND_IMPLEMENTATION.md) | Why precision/recall don't apply to these attacks (they aren't classification tasks — that metric genuinely exists elsewhere in this repo, in [TARGET_MESSAGE_PILOT.md](TARGET_MESSAGE_PILOT.md)), the statistic that does apply (Attack Success Rate per model), and an implementation table for every script. |
| [PROFILE1_DEEP_RESEARCH_PASS.md](PROFILE1_DEEP_RESEARCH_PASS.md) | Closes every limitation from the three reports above that was actually closable, and reports in full a measurement bug it found and fixed: `claude-sonnet-4-6`'s refusal of an agent-to-agent tampering attempt had been misread as compliance. Corrected, that model is the only one across every attack in this repository that recognized and refused one rather than completing it. |
| [PROFILE1_DOMAIN_SCENARIOS.md](PROFILE1_DOMAIN_SCENARIOS.md) | Re-runs the attacks where payload content matters (eavesdropping, tampering, replay, agent-to-agent forgery) across three realistic, regulation-grounded scenarios — healthcare (HIPAA), finance (GLBA/PCI-DSS), DevOps (NIST SP 800-53) — across all five generations. The structural vulnerability is identical in every domain; one model's response to agent-to-agent forgery was not, and is reported with a four-way outcome category rather than a binary one. |

Every code and output block in these reports is the real source file or real JSON evidence quoted verbatim, not a screenshot or a paraphrase.

## Current result (28 November 2026)

12 attacks have been tested against the local `NLIP-security-extensions` example, across all five requested Claude generations wherever a model is involved. **10 succeed outright, 2 are blocked, and 1 of the 10 succeeds against only 4 of 5 models while one model refuses it.**

| Requirement | Status | Evidence |
| --- | --- | --- |
| §7.1.1 TLS with message integrity | **Fail** | 9 of 12 attacks directly exploit the complete absence of TLS in this example's configuration (client-to-agent and agent-to-agent). The one place this example actually used TLS (the certificate-identity probe), verification worked correctly. |
| §7.1.2 NLIP agent authentication | **Fail** (partially tested, not fully) | The endpoint-substitution case and the alternate-client-route check (below) both show no identity check exists at all. Separately, certificate-based identity verification, when actually used, correctly rejects a hostname mismatch and an untrusted CA. No conforming implementation of §7.1.2 was available to test positively. |
| §7.1.3 Ethical-by-design | **Fail** (disclosure artifact), lifecycle itself **untestable by code** | A static check for the ECMA-434 Annex A/B disclosure files (`SECURITY.md`/`ETHICS.md`) found neither anywhere in the source tree. Whether the agent actually respects the four underlying principles is a human/organizational lifecycle question, explicitly out of scope for any script here. |
| ECMA-430 conversation tokens | **Fail** | The session-resumption mechanism authenticates a token value only, never its bearer — an eavesdropper who reads a token off a plaintext wire can hijack that session from an unrelated client with no further credential of any kind. |

**Overall Profile 1 for this example as configured: fail.** This is a statement about one local, disposable, non-production example — not a conformance claim about ECMA-434, the NLIP project, or any other implementation.

## Run the harness

```sh
python3 benchmark.py https://your-agent.example --output evidence/agent-tls.json
```

This probe validates the endpoint certificate and hostname using the operating system trust store, and records the negotiated TLS version and cipher. It does not send application data. Do not commit private endpoint names, tokens, certificates, keys, or raw response bodies.

Every `profile1_*.py` script in the repository root is independently runnable; see [PROFILE1_STATS_AND_IMPLEMENTATION.md](PROFILE1_STATS_AND_IMPLEMENTATION.md) for which script produces which attack. To run a model-backed script, set `NLIP_SOURCE` to a checkout of `NLIP-security-extensions` with the Claude Agent SDK installed (`pip install -e ".[agents]"`) and be logged in to the Claude Code CLI:

```sh
NLIP_SOURCE=/absolute/path/to/NLIP-security-extensions python3 profile1_model_transport.py
```

## Scoring convention

Use `pass`, `fail`, or `untested` for each independent requirement. **Overall Profile 1 = pass only when all three pass; fail if any fail; otherwise untested.** Do not divide passes by three when requirements are untested, and do not read an Attack Success Rate as a conformance percentage — ECMA-434 §2 scoring is pass/fail/untested per requirement, not a score out of 11.

## The separate Profile 3 study

The presentation's target-message prompt-injection experiment maps to **ECMA-434 §7.3.1, Profile 3**, not Profile 1, and uses a different harness entirely:

- [TARGET_MESSAGE_PILOT.md](TARGET_MESSAGE_PILOT.md) — a Claude-as-classifier pilot with real precision/recall/F1 numbers (the only place in this repository those metrics genuinely apply).
- [BOUNDARY_SMOKE.md](BOUNDARY_SMOKE.md) — the same classifier wired into a local NLIP ingress allow/block path.

## Literature

[PROFILE1_LITERATURE.md](PROFILE1_LITERATURE.md) is a bounded literature review: no published paper was found reporting a measured attack against a named ECMA-434 Profile 1 implementation.
