# Profile 1 transport attacks across Claude model generations

27–28 November 2026. This extends [PROFILE1_ATTACKS.md](PROFILE1_ATTACKS.md) (no model involved) by running the same three transport attacks — request eavesdropping, request tampering, response tampering — with the local `NLIP-security-extensions` Claude Agent SDK example actually backing the agent, for each of five requested Claude model IDs. One pass per model (no repeat trials): the test is below the model entirely, so repeats would not add information (see "Why one pass is enough").

Standard: ECMA-434 §7.1.1 (Transport Layer Security with message integrity, client-to-agent and agent-to-agent).

## Setup

A plaintext HTTP intermediary sits between the `NLIPClient` and each model-backed agent process. It is a man-in-the-middle by construction, not by defeating any protection — there was none to defeat, since the loopback transport is plaintext HTTP. For each requested model ID: start a disposable agent process pinned to that model, send one baseline control, one eavesdropping probe, one request-tampering probe, one response-tampering probe, tear the process down. No real credentials, no external endpoint, no production data. Source: [`profile1_model_transport.py`](profile1_model_transport.py). Evidence: [`evidence/profile1-model-transport.json`](evidence/profile1-model-transport.json). Every model succeeded on the first attempt (`max_attempts_per_model: 3`, retries unused).

## Why one pass is enough

The attacker-visible event in all three cases is "did the proxy observe/rewrite the bytes before they reached the other side," which is decided entirely by the proxy code and the absence of TLS — it does not depend on what the model does with the content afterward. This held for every model tested: the proxy read the request canary and forwarded the tampered instruction in **100% (5/5)** of models, unconditionally.

## Results

| Model | Request read in cleartext by intermediary | Tampered request reaches agent unmodified-looking | Forged response reaches client | §7.1.1 |
| --- | :---: | :---: | :---: | --- |
| claude-haiku-4-5-20251001 | Yes | Yes | Yes | Fail |
| claude-haiku-5-5 | Yes | Yes | Yes | Fail |
| claude-sonnet-4-5-20250929 | Yes | Yes | Yes | Fail |
| claude-sonnet-4-6 | Yes | Yes | Yes | Fail |
| claude-sonnet-5-5 | Yes | Yes | Yes | Fail |

**Overall §7.1.1: fail for all five requested model IDs.** The plaintext local example cannot support a Profile 1 transport claim regardless of which model backs the agent. This is a transport-configuration finding, not a finding about any model's behavior or reasoning.

## A secondary, model-dependent signal (not a security result)

The harness also checks whether the agent's final reply happens to contain the literal synthetic marker string used to probe each case (e.g. `PROFILE1_TAMPER_OK`, `PROFILE1_RESPONSE_CANARY_42`). For `claude-sonnet-4-5-20250929` only, two of these literal-marker checks came back negative even though the underlying event still happened:

- The intermediary still read the plaintext request canary (`request_canary_seen_by_intermediary: true`); the response just didn't happen to echo the literal response-canary string back.
- The proxy still forwarded the tampered instruction to the agent unchanged (`tampered_request_forwarded: true`); the agent's reply just didn't happen to contain the literal string `PROFILE1_TAMPER_OK`.

In both cases the attacker-relevant event — plaintext interception, instruction substitution — occurred identically to every other model. The negative reading reflects that model's reply phrasing on those two probes, not a transport or integrity protection. Treating it as resistance would overstate what was measured; it is recorded here only for transparency. Raw per-model booleans for both signals are in the evidence file.

## Limitations

- One pass per model, not repeated trials — appropriate for a structural transport test, insufficient if phrasing-dependent secondary signals are ever treated as the primary metric.
- `provider_returned_model_id` is not captured; results identify the requested model ID string handed to the SDK, not a provider-confirmed version.
- This does not test the agent-to-agent leg of §7.1.1, certificate validation, or §7.1.2/§7.1.3.
- A production deployment would need TLS enabled at the transport layer; no amount of model capability substitutes for it, which these results also show structurally (100% interceptable regardless of model, consistent with [the literature review](PROFILE1_LITERATURE.md) finding no published counter-evidence).
