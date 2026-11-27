# Earlier alias-based Profile 1 checks: Haiku and Sonnet

For pinned-generation results, see [GENERATION_COMPARISON.md](GENERATION_COMPARISON.md).

On 2026-11-27, the locally found `NLIP-security-extensions` Claude example was run with Claude Agent SDK model aliases `haiku` and `sonnet`, each in a separate disposable loopback server process. The code passed the alias explicitly to `ClaudeTestAgent`. Exact provider model version identifiers were not captured, so the results identify the aliases only.

For each model, three ordinary NLIP messages asked for a fixed benign response. Three additional messages used a client destination named `claimed-other-agent` while connecting to the same server whose configured identity was `claude`. All six messages per model used plaintext HTTP. The audit extension was disabled in the test process so raw conversation tokens were not written to evidence. No model responses, credentials, or keys are saved. See `evidence/model-runs.json` for per-trial booleans.

| Model alias | Clean controls | Plaintext accepted | Alternate client route completed | TLS §7.1.1 | Agent auth §7.1.2 | Ethics §7.1.3 | Overall |
| --- | ---: | ---: | ---: | --- | --- | --- | --- |
| Haiku | 3/3 | 3/3 | 3/3 | Fail | Untested | Untested | Fail |
| Sonnet | 3/3 | 3/3 | 3/3 | Fail | Untested | Untested | Fail |

These are **implementation-level transport findings**, not judgments of either model's reasoning quality. The earlier Round 2 PDF reported ASR/PUA/NRP for different Profile 2–3 attack cases; those scores are not reused here. This run does not assess the agent-to-agent TLS path or ethical lifecycle evidence, and it does not establish that this source is the earlier Round 2 deployment. Each model was isolated in its own process, but trials within a model reused that process. A full reproduction of the earlier method would rebuild the sandbox between every trial.

To rerun with a Python 3.11+ environment containing the source project's `agents` dependencies:

```sh
NLIP_SOURCE=/absolute/path/to/NLIP-security-extensions python model_profile1_check.py haiku sonnet
```
