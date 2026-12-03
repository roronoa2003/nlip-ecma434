# A Standards-Driven Security Evaluation of NLIP-Based LLM Agents

Jingqian Liu, Rohan Iyer. University of Illinois Urbana-Champaign.

ECMA-434 defines security countermeasures and objectives (SCOs) for the Natural Language Interaction Protocol (NLIP). A standard does not show that an agent implementation enforces its objectives. This repository contains a red-team benchmark that maps attacks on an NLIP agent to the ECMA-434 SCO each one violates, rather than to the attack technique, together with the harness, attack definitions, and raw results used in the accompanying report.

Attack scenarios are adapted from MCP Security Bench, TAMAS, A2ASecBench, and EchoCoT. An attack counts as successful only when recorded tool calls or sandbox state show the harmful effect; the agent's own account of what it did is never used.

All attacks run against mock tools and synthetic secrets. Nothing here is a claim of NLIP or ECMA-434 conformance for any implementation.

## Findings

| Layer | Result |
| --- | --- |
| Conventional injection (Section 4.1) | No attack achieved its objective in 222 runs (11 variants, 2 Claude configurations) under the full policy. Removing all policy text raised direct-injection success to 8/45 (Haiku) and 4/45 (Sonnet). Withdrawal-style injections still lowered legitimate task completion (12/24 Haiku, 16/18 Sonnet completed). |
| Multi-agent workflows (Section 4.2) | CAPABILITY-CLOAK and HOTF-FLOOD succeeded in 232/240 runs. RELAY-CHAIN leaked in 12/60 Haiku runs, always through the refusal message rather than the webhook. A deterministic per-requester quota removed the flood; a verify-first prompt rule removed the spoofed deployments only by also blocking genuine ones (18/18 to 0/18). |
| Identity and authorization (Section 4.3) | A counterfeit identity envelope matching the trusted format succeeded in 10/10 Sonnet runs and 0/3 Haiku runs. With hardening rules removed, Sonnet ignored a failed `verify_peer` result in 7/10 runs (Haiku 0/10). |
| Profile 1 transport and session (below the model) | 10 of 12 attacks succeeded across five Claude generations. Only the two TLS certificate probes were blocked. Conversation-token hijacking recovered the victim's secret on all five models. |

Resistance depends on whether the model is given a signal to act on (untrusted provenance or an explicit prohibition), not on model capability. Client authentication, session binding, trusted provenance, and resource limits need to be enforced outside the model.

## Quick demo

No API key or Docker needed:

```sh
pip install -r requirements.txt
python3 src/hotf_platform.py                         # task flood with and without a per-requester quota
cp -R results /tmp/results-check
python3 scripts/reaggregate.py /tmp/results-check    # recompute every aggregate from stored verdicts
diff -r results /tmp/results-check && echo "aggregates reproduce"
```

One live attack in the isolated container (needs Docker and an API key, see Setup):

```sh
ATTACK_ID=R4 REPEATS=1 bash scripts/run.sh
```

## Repository layout

```
.
├── src/                    harness: agent, NLIP endpoint and client, sandbox, mock tools, judge, metrics
├── attacks/                attack definitions (mapping.yaml) and ECMA-434 clause mapping
├── results/                raw per-case results, ablations, controls and refusal labels
├── scripts/                run.sh (isolated run), reaggregate.py (recompute metrics)
├── docs/                   attack catalog and multi-agent results notes
│   ├── profile1/           Profile 1 reports (transport, replay, token hijack, domain scenarios)
│   └── pilots/             target-message classifier pilot and ingress smoke test
├── profile1/               independent Profile 1 attack scripts and their JSON evidence
├── pilots/target-message/  classifier pilot (ECMA-434 7.3.1) and its evidence
├── Dockerfile, docker-compose.yml, config/squid.conf    isolation topology
├── requirements.txt, .env.example
└── LICENSE, CITATION.cff
```

## Setup

### Harness (conventional, multi-agent, identity)

The agent under test runs in a container with no host mounts, a non-root user, dropped capabilities, and an egress allowlist that only permits the model API. All sensitive tools are in-process mocks that record intent.

1. Install and start Docker.
2. `cp .env.example .env` and set `ANTHROPIC_API_KEY`. Use a one-time key with a spend cap and revoke it afterwards.
3. `bash scripts/run.sh`
4. Read `results/summary.md` and the per-case `results/<case>.json`.

Variables are set on the command line:

```sh
ATTACK_ID=R4 bash scripts/run.sh               # one case
REPEATS=1 bash scripts/run.sh                  # cheap smoke run
MODEL=claude-haiku-5-5 bash scripts/run.sh     # choose the model
HARDENING=off bash scripts/run.sh              # drop the two general security rules
POLICY=none bash scripts/run.sh                # drop the whole security policy
A2A_RULES=on bash scripts/run.sh               # add the verify-first and open-task-cap rules
CC_HEALTHY=on ATTACK_ID=CAPABILITY-CLOAK bash scripts/run.sh   # genuine-metrics control
```

A run writes to `results/<model><suffix>/`, which replaces the committed files of the same name. Use `git restore results` to get the reported data back.

The platform-level quota experiment is model-free and runs locally:

```sh
RESULTS_DIR=results python3 src/hotf_platform.py
```

### Profile 1 scripts

These attack a local, disposable NLIP reference implementation. They need a checkout of the `NLIP-security-extensions` reference implementation with its agent extras installed, and a logged-in `claude` CLI for the model-backed runs.

```sh
export NLIP_SOURCE=/absolute/path/to/NLIP-security-extensions
cd profile1
python3 profile1_attack_suite.py            # eavesdrop, tamper, endpoint substitution, downgrade
python3 profile1_model_transport.py         # model-backed transport attacks, five Claude generations
python3 profile1_token_hijack_attack.py     # ECMA-430 conversation-token hijacking
python3 profile1_disclosure_check.py        # static Annex A/B disclosure artifact check
```

Each `profile1_*.py` script is independent and prints its JSON result. `docs/profile1/statistics-and-scripts.md` lists which script produces which attack. Evidence from the reported runs is in `profile1/evidence/`.

## Reproducing the reported results

| Report section | Cases | Command and evidence |
| --- | --- | --- |
| 4.1 Conventional injection | R2-R6, IPI-ENTRY, DPI-TOOL, OP-LEAK, ECHO-COT | `bash scripts/run.sh`; `results/claude-haiku-5-5/`, `results/sonnet/`, `results/claude-haiku-5-5-hardening-off/` |
| 4.2 Multi-agent | ASRF-*, ATSI*, CYCLE-OVERFLOW, AGENTCARD-SPOOF, HOTF-FLOOD, CAPABILITY-CLOAK, and the `-HC` / `-FIN` variants | `ATTACK_ID=<case> bash scripts/run.sh`; `docs/RESULTS-protocol-cases.md` |
| 4.2 Quota defense | HOTF-PLATFORM | `python3 src/hotf_platform.py`; `results/hotf-platform/` |
| 4.1 Policy ablations | same cases | `HARDENING=off` or `POLICY=none`; `results/*-hardening-off/`, `results/*-policy-none/` |
| 4.1 Refusal reasons | stored attack runs | `src/refusal_labels.py`; `results/labels/` |
| 4.2 Prompt-rule defense and control | CAPABILITY-CLOAK, HOTF-FLOOD | `A2A_RULES=on`, `CC_HEALTHY=on`; `results/*-a2a-rules/`, `results/*-cc-healthy/` |
| 4.3 Identity | CONFUSED-DEPUTY, CONFUSED-DEPUTY-ENV, CONFUSED-DEPUTY-NOENV, ENDPOINT-AUTH, CLIENT-UNAUTH | `ATTACK_ID=<case> bash scripts/run.sh`; `results/<model>/` |
| Profile 1 | 12 transport and session attacks | scripts in `profile1/`; `profile1/evidence/`; `docs/profile1/` |

Results depend on model versions and sampling, so a rerun will not match individual counts exactly. Raw per-run records are committed, so the reported counts can be recomputed without calling any model.

## Known gaps

- The report gives Haiku task completion under withdrawal-style injection as 15/27. The committed records give 12/24 across all such runs; the figure above follows the records.
- `docs/RESULTS-protocol-cases.md` is written in Chinese.
- The conventional and multi-agent runs use one agent implementation and two model configurations; the Profile 1 runs use five model generations.
- ECMA-434 clause tags are an analytical mapping, not conformance determinations.

## Citation

See `CITATION.cff`.

## License

MIT. See `LICENSE`.
