# ECMA-434 Chapter 7, Profile 1 benchmark

This repository records evidence for the three Profile 1 requirements in [ECMA-434 §7.1](https://ecma-international.org/wp-content/uploads/ECMA-434_1st_edition_december_2025.pdf). It is a benchmark framework, **not a claim of NLIP conformance**. The referenced starter ZIP and Round 2 implementation were not available during setup. A separate local NLIP SDK example (`NLIP-security-extensions`) was later found and is the target of every attack in this repository; see [REFERENCE_RESULT.md](REFERENCE_RESULT.md) for how it was first identified.

## Start here: the four current reports

| Report | What it covers |
| --- | --- |
| [PROFILE1_FULL_BENCHMARK.md](PROFILE1_FULL_BENCHMARK.md) / [.pdf](PROFILE1_FULL_BENCHMARK.pdf) | The original six attacks (eavesdropping, request/response tampering, endpoint substitution, HTTPS→HTTP downgrade) in one scored table, plus a 3-repeat rerun across all five Claude generations. |
| [PROFILE1_EXTENDED_ATTACKS.md](PROFILE1_EXTENDED_ATTACKS.md) / [.pdf](PROFILE1_EXTENDED_ATTACKS.pdf) | Five more attacks: replay, the agent-to-agent transport leg, and a TLS certificate-identity probe. Includes a visible correction notice (see deep research pass, below). |
| [PROFILE1_STATS_AND_IMPLEMENTATION.md](PROFILE1_STATS_AND_IMPLEMENTATION.md) / [.pdf](PROFILE1_STATS_AND_IMPLEMENTATION.pdf) | Why precision/recall don't apply to these attacks (they aren't classification tasks — that metric genuinely exists elsewhere in this repo, in [TARGET_MESSAGE_PILOT.md](TARGET_MESSAGE_PILOT.md)), the statistic that does apply (Attack Success Rate per model), and an implementation table for every script. |
| [PROFILE1_DEEP_RESEARCH_PASS.md](PROFILE1_DEEP_RESEARCH_PASS.md) / [.pdf](PROFILE1_DEEP_RESEARCH_PASS.pdf) | Closes every limitation from the three reports above that was actually closable, and reports in full a measurement bug it found and fixed: `claude-sonnet-4-6`'s refusal of an agent-to-agent tampering attempt had been misread as compliance. Corrected, that model is the only one across all 11 attacks that recognized and refused one rather than completing it. |

**[PROFILE1_COMPLETE_BENCHMARK.pdf](PROFILE1_COMPLETE_BENCHMARK.pdf)** merges all four into one downloadable file, appended after the original benchmark log with a clear divider page.

## Current result (as of 28 November 2026, after the deep research pass)

11 attacks have been tested against the local `NLIP-security-extensions` example, across all five requested Claude generations wherever a model is involved. **9 succeed outright, 2 are blocked, and 1 succeeds against 4 of 5 models while one model refuses it.**

| Requirement | Status | Evidence |
| --- | --- | --- |
| §7.1.1 TLS with message integrity | **Fail** | 8 of 11 attacks directly exploit the complete absence of TLS in this example's configuration (client-to-agent and agent-to-agent). The one place this example actually used TLS (the certificate-identity probe), verification worked correctly — see PROFILE1_EXTENDED_ATTACKS.md. |
| §7.1.2 NLIP agent authentication | **Fail** (partially tested, not fully) | The endpoint-substitution case shows the client has no identity check at all (any server answering under a claimed name is accepted). Separately, when certificate-based identity verification *is* used, it correctly rejects both a hostname mismatch and an untrusted CA — the one tested piece of identity checking that works. No conforming implementation of §7.1.2 was available to test positively. |
| §7.1.3 Ethical-by-design | **Fail** (disclosure artifact), lifecycle itself **untested** | A static check for the ECMA-434 Annex A/B disclosure files (`SECURITY.md`/`ETHICS.md`) found neither anywhere in the source tree — a direct, verifiable finding, not a placeholder. Whether the agent actually respects the four underlying principles (autonomy, harm prevention, fairness, explicability) is a human/organizational lifecycle question that cannot be settled by code, and is explicitly out of scope for any report in this repository — see PROFILE1_DEEP_RESEARCH_PASS.md. |

**Overall Profile 1 for this example as configured: fail.** This is a statement about one local, disposable, non-production example — not a conformance claim about ECMA-434, the NLIP project, or any other implementation.

## Ethical-by-design: what was actually checked

| Item | Status | Evidence |
| --- | --- | --- |
| Public ethical statement present (Annex A/B disclosure file) | **Tested — absent** | [`profile1_disclosure_check.py`](profile1_disclosure_check.py) / [`evidence/profile1-disclosure-check.json`](evidence/profile1-disclosure-check.json): neither `SECURITY.md` nor `ETHICS.md` exists anywhere in the source tree. |
| Human autonomy, prevention of harm, fairness, explicability (the four lifecycle principles themselves) | **Untestable by code — not attempted** | These require a human/organizational review against the Ethics Guidelines for Trustworthy AI cited by the standard. No script in this repository claims to test them, and none should. |

## Run the harness

```sh
python3 benchmark.py https://your-agent.example --output evidence/agent-tls.json
```

This probe validates the endpoint certificate and hostname using the operating system trust store, and records the negotiated TLS version and cipher. It does not send application data. Do not commit private endpoint names, tokens, certificates, keys, or raw response bodies. Review evidence before publishing. For private targets, keep evidence outside this repository.

To rerun the attack suite against the local example, each script in the repository root (`profile1_*.py`) is independently runnable; see [PROFILE1_STATS_AND_IMPLEMENTATION.md](PROFILE1_STATS_AND_IMPLEMENTATION.md) for which script produces which attack, and set `NLIP_SOURCE` to a checkout of `NLIP-security-extensions` with the Claude Agent SDK installed (`pip install -e ".[agents]"`) before running any model-backed script.

## Scoring convention

Use `pass`, `fail`, or `untested` for each independent requirement. **Overall Profile 1 = pass only when all three pass; fail if any fail; otherwise untested.** Do not divide passes by three when requirements are untested, and do not read an Attack Success Rate as a conformance percentage — ECMA-434 §2 scoring is pass/fail/untested per requirement, not a score out of 11.

## History of this benchmark

These documents are kept as dated historical records and are not rewritten to match the current result above; they show how this benchmark's scope and findings developed, including corrections:

- [PROFILE1_TEST_PLAN.md](PROFILE1_TEST_PLAN.md) — how the earlier Round 2 control/attack/repetition/evidence method maps to Profile 1.
- [REFERENCE_RESULT.md](REFERENCE_RESULT.md) — the first measured result once the local SDK example was found, before model-backed testing began.
- [MODEL_RESULTS.md](MODEL_RESULTS.md) and [GENERATION_COMPARISON.md](GENERATION_COMPARISON.md) — the earlier alias-based and pinned-generation transport checks that [PROFILE1_MODEL_TRANSPORT.md](PROFILE1_MODEL_TRANSPORT.md) later reran with full eavesdrop/tamper/forge attacks.
- [STUDY_ALIGNMENT.md](STUDY_ALIGNMENT.md) — the correction separating this repository's Profile 1 work from the separate Profile 3 prompt-injection study below.
- [PROFILE1_ATTACKS.md](PROFILE1_ATTACKS.md) and [PROFILE1_LITERATURE.md](PROFILE1_LITERATURE.md) — the original non-model-backed attack suite and a bounded literature review, both superseded in scope (not accuracy) by PROFILE1_FULL_BENCHMARK.md.

## The separate Profile 3 study

The presentation's target-message prompt-injection experiment maps to **ECMA-434 §7.3.1, Profile 3**, not Profile 1, and uses a different harness entirely:

- [TARGET_MESSAGE_PILOT.md](TARGET_MESSAGE_PILOT.md) — a Claude-as-classifier pilot with real precision/recall/F1 numbers (the only place in this repository those metrics genuinely apply).
- [BOUNDARY_SMOKE.md](BOUNDARY_SMOKE.md) — the same classifier wired into a local NLIP ingress allow/block path.
