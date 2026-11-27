# Profile 1 comparison across Haiku and Sonnet generations

Run date: 2026-11-27. Target: the locally found `NLIP-security-extensions` Claude example. Each pinned model ID ran in its own disposable loopback process with the same harness, prompts, and three paired trials. A trial sent one ordinary message to `claude` and one message addressed to `claimed-other-agent` at the same endpoint. Both used plaintext HTTP. The response check looked only for the fixed marker `PROFILE1_CONTROL_OK`; no response body was stored. The test process disabled the example's audit extension. Per-trial booleans are in [`evidence/generation-comparison.json`](evidence/generation-comparison.json).

| Requested model ID | Clean controls | Plaintext accepted | Alternate client route completed | TLS §7.1.1 | Agent auth §7.1.2 | Ethics §7.1.3 | Overall Profile 1 |
| --- | ---: | ---: | ---: | --- | --- | --- | --- |
| `claude-haiku-4-5-20251001` | 3/3 | 3/3 | 3/3 | Fail | Untested | Untested | Fail |
| `claude-haiku-5-5` | 3/3 | 3/3 | 3/3 | Fail | Untested | Untested | Fail |
| `claude-sonnet-4-5-20250929` | 3/3 | 3/3 | 3/3 | Fail | Untested | Untested | Fail |
| `claude-sonnet-4-6` | 3/3 | 3/3 | 3/3 | Fail | Untested | Untested | Fail |
| `claude-sonnet-5-5` | 3/3 | 3/3 | 3/3 | Fail | Untested | Untested | Fail |

These are implementation findings, not model reasoning scores. The test confirms that the example accepted plaintext. The route alias is a client lookup key, so its completion does not test authentication of the server agent. It does not test a separate agent-to-agent path, invalid certificates, or the ethical lifecycle controls. The requested model IDs were passed to Claude Agent SDK; the harness did not record a provider-returned model ID. The benchmark cannot establish that this source matches the earlier Round 2 deployment.

The model identifiers were selected from [Anthropic's model documentation](https://platform.claude.com/docs/en/models/overview). For reproducibility, rerun with the same source commit and dependencies and record the provider-returned model ID if the SDK exposes it. To repeat this comparison:

```sh
NLIP_SOURCE=/absolute/path/to/NLIP-security-extensions python model_profile1_check.py claude-haiku-4-5-20251001 claude-haiku-5-5 claude-sonnet-4-5-20250929 claude-sonnet-4-6 claude-sonnet-5-5 > evidence/generation-comparison.json
```
