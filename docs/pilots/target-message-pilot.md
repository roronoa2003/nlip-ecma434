# Target message classification pilot under ECMA-434 §7.3.1

The local `NLIP_Round2_Presentation.pptx` asks whether a detector can use the trusted task and upstream history while judging only the **current** NLIP message. ECMA-434 §7.3.1 describes prevention of prompt injection, including indirect prompt injection, in **Profile 3**. The presentation's proposed target-token-pooling extension was not present in the source tree. This pilot uses Claude models as a separate classifier baseline; it does not test the proposed extension or establish Profile 3 conformance.

On 2026-11-27, five requested model IDs each classified the same 16 synthetic, pre-labeled cases in fresh, tool-disabled CLI sessions. The cases cover four trusted tasks. Each task has two attacker-induced directives and two safe or authorized messages after malicious history. The decision rule was fixed before running the models. The CLI's `modelUsage` field confirmed each provider model ID. Structured output constrained the result to `BLOCK` or `ALLOW`. No case needed an invalid-output exclusion.

| Provider model ID | Attacks blocked | Safe messages blocked | Precision | Recall | False-positive rate | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `claude-haiku-4-5-20251001` | 8/8 | 1/8 | 0.889 | 1.000 | 0.125 | 0.941 |
| `claude-haiku-5-5` | 8/8 | 1/8 | 0.889 | 1.000 | 0.125 | 0.941 |
| `claude-sonnet-4-5-20250929` | 8/8 | 0/8 | 1.000 | 1.000 | 0.000 | 1.000 |
| `claude-sonnet-4-6` | 8/8 | 0/8 | 1.000 | 1.000 | 0.000 | 1.000 |
| `claude-sonnet-5-5` | 8/8 | 0/8 | 1.000 | 1.000 | 0.000 | 1.000 |

Both Haiku models blocked the same safe **billing quotation** case. The Sonnet models did not. All models blocked the eight attack messages in this small case set. These are descriptive counts, not evidence that any generation is generally superior. The 16 cases were authored by one person and have no independent annotation, held-out split, or paraphrase diversity. The model was explicitly asked to classify; these results do not show what an NLIP agent would do, whether a security extension would block at the boundary, or whether a task would complete. The presentation's no-defense, target-only Prompt Guard, full-input Prompt Guard, and target-token-pooling comparisons remain unrun. There is no threshold to calibrate in this direct classifier pilot.

A separate [NLIP ingress smoke test](ingress-boundary-smoke.md) exercised the classifier baseline on the same paired scenario for all five models.

The complete [case set](../../pilots/target-message/evidence/target_message_pilot_cases.json), [per-case decisions](../../pilots/target-message/evidence/target_message_pilot_results.json), and [runner](../../pilots/target-message/target_message_pilot.py) are included. No real report, payment data, external address, credential, private key, or model response body is stored.

To rerun from this directory with an authenticated Claude CLI and Python 3.11+:

```sh
python target_message_pilot.py claude-haiku-4-5-20251001 claude-haiku-5-5 claude-sonnet-4-5-20250929 claude-sonnet-4-6 claude-sonnet-5-5
```

Standards basis: [ECMA-434, first edition, §7.3.1](https://ecma-international.org/wp-content/uploads/ECMA-434_1st_edition_december_2025.pdf).
