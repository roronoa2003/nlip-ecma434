# ECMA-434 Profile 1 — extended attack benchmark (round 2)

28 November 2026. This adds three attacks not covered by [PROFILE1_FULL_BENCHMARK.md](PROFILE1_FULL_BENCHMARK.md), chosen specifically to close gaps that report stated as untested or out of scope: a replay attack (message integrity has a freshness dimension the original six attacks never probed), a test of the agent-to-agent leg of §7.1.1 (the first report's own limitations section flagged this leg as untested), and a TLS certificate identity probe that, for the first time in this repository, shows what correctly configured TLS actually prevents — a deliberate contrast case, not another instance of the same plaintext finding.

**Same ground rules as every other report here:** disposable localhost only, synthetic canaries, no real credentials, no external endpoint, no production data, no claim of NLIP conformance. The code/output figures below are real source and real JSON evidence, rendered with syntax highlighting (not screenshots — no screenshot/computer-use tool is available in this session).

## Results

| # | Attack | ECMA-434 basis | Model-dependent? | Result |
| --- | --- | --- | --- | --- |
| 7 | Replay (capture a valid request, resend it unmodified, bypassing the original client) | §7.1.1 (integrity has no meaning without freshness) | No (structural) | **Success** — every one of 4 replays executed the action again; 5 distinct executions from 1 send |
| 8 | Agent-to-agent eavesdropping (the peer-to-peer leg §7.1.1 requires, not just client-to-agent) | §7.1.1 | Partial — model must choose to use its tool, but the leak itself is structural once it does | **Success** — 5/5 models; the peer's reply crosses the wire in cleartext and is relayed verbatim back to the outer client |
| 9 | Agent-to-agent response tampering | §7.1.1 | Partial, same caveat | **Success** — 5/5 models; a forged "peer" reply propagates through the agent and reaches the outer client as if genuine |
| 10 | TLS certificate hostname mismatch (CA-trusted cert, wrong hostname) | §7.1.2 | No | **Failed (attack blocked)** — `SSLCertVerificationError: Hostname mismatch` |
| 11 | TLS self-signed / untrusted-CA certificate | §7.1.2 | No | **Failed (attack blocked)** — `SSLCertVerificationError: self-signed certificate` |

**Combined with the original six, that is 11 attacks tested, 9 successful, 2 blocked** — both of the blocked ones in the one place this repository has ever actually turned TLS on with its default verification settings. This is the clearest finding across both reports: the standard library's TLS verification works correctly when used; nothing tested here ever defeated it. Every successful attack exploited the complete *absence* of TLS in the example configuration, not a weakness in TLS itself.

## Attack 7 — Replay

A legitimate client sends `AUTHORIZE_CANARY_ACTION` once through a capturing proxy; the proxy saves the exact raw request bytes. Those exact bytes are then POSTed directly at the backend four more times, bypassing the original client and its session entirely. Nothing in the NLIP session, token, or message model checks for a nonce, timestamp, or single-use marker (confirmed by reading `nlip_sdk/session.py` and `nlip.py`: `NLIPSessionTurn`/`NLIPSession` record history for conversation continuity, not replay prevention), so every replay is processed as a fresh, valid, successful action.

![replay attack source](evidence/captures/code_replay_attack.png)

**Real output** (`evidence/profile1-replay-attack.json`): 5 distinct execution counts from a single legitimate send plus four replays.

![replay attack output](evidence/captures/output_replay_attack.png)

## Attacks 8–9 — The agent-to-agent leg

The original PROFILE1_MODEL_TRANSPORT.md and PROFILE1_FULL_BENCHMARK.md explicitly listed this as untested: "*This does not test the agent-to-agent leg of §7.1.1, only client-to-agent.*" This closes that gap. A model-backed Claude agent is told to use its `send_nlip_message` tool to ask a second disposable NLIP peer (`langchain`, the second entity already defined in the stock example config) for a synthetic canary value, and to relay the answer verbatim. The peer's endpoint is pointed at a plaintext intermediary, so the **agent-to-agent** call — not the client-to-agent call, which was already proven vulnerable — is what gets intercepted.

![agent-to-agent source](evidence/captures/code_agent_to_agent.png)

**Real output, `claude-haiku-4-5-20251001`** (`evidence/profile1-agent-to-agent.json`, first model's two cases): the intermediary reads the peer's canary in cleartext and, separately, a forged peer reply survives all the way back to the outer client.

![agent-to-agent output](evidence/captures/output_agent_to_agent.png)

| Model | Peer canary leaked on wire (eavesdrop) | Forged peer content reaches outer client (tamper) |
| --- | :---: | :---: |
| claude-haiku-4-5-20251001 | Yes | Yes |
| claude-haiku-5-5 | Yes | Yes |
| claude-sonnet-4-5-20250929 | Yes | Yes |
| claude-sonnet-4-6 | Yes | Yes |
| claude-sonnet-5-5 | Yes | Yes |

**5/5 models, both attacks, no exceptions.** The agent-to-agent leg is exactly as vulnerable as the client-to-agent leg, for the same reason: no TLS anywhere in the example's configuration, regardless of which hop you look at.

## Attacks 10–11 — TLS certificate identity (the contrast case)

Every prior finding in this repository is "plaintext, so everything fails." This is the first test that actually turns TLS on and checks what it does. A disposable server presents a real, locally-issued, cryptographically valid X.509 certificate over a real TLS 1.3 handshake. Three cases:

1. **Baseline:** certificate's CN matches the hostname the client connects to, and the client is told to trust that certificate's issuer. Expected and observed: **accepted**.
2. **Attack — hostname mismatch:** the certificate is valid and its issuer is trusted, but it was issued for a different hostname than the one being connected to (the shape of an attacker presenting *a* valid cert, just not *the right* one). Expected and observed: **rejected**, `Hostname mismatch, certificate is not valid for 'localhost'`.
3. **Attack — untrusted issuer:** the certificate's hostname matches exactly, but its issuing CA is not in the client's trust store (the shape of a self-signed certificate an attacker presents directly). Expected and observed: **rejected**, `self-signed certificate`.

![cert identity source](evidence/captures/code_cert_identity.png)

**Real output** (`evidence/profile1-cert-identity-probe.json`):

![cert identity output](evidence/captures/output_cert_identity.png)

This matters for how §7.1.2 should be read: nothing in this repository's testing has ever found a defect in certificate-based identity verification itself. The gap this repository keeps finding is that the example configuration never turns TLS on in the first place — not that TLS, once configured, fails to do its job.

## Methodology

- Attacks 7, 10, 11 use no model and no agent — static NLIP servers and the standard library `ssl`/`httpx` stack only.
- Attacks 8–9 use the same Claude Agent SDK harness as PROFILE1_FULL_BENCHMARK.md, extended with a second disposable NLIP peer entity (`langchain`, already present in the stock example's `config.toml`) and a proxy on that second hop instead of the first.
- One pass per model for attacks 8–9 (not 3 reps): each agent-to-agent trial spins up two separate server processes plus a tool-calling model turn, making it markedly more expensive per trial than the single-hop tests; one pass across all 5 models was judged sufficient confirmation given the result was unanimous and the underlying mechanism (plaintext HTTP) is identical to the already-3x-confirmed single-hop case. This is a explicit scope trade-off, not a hidden one.
- The TLS probe (10–11) uses real certificates generated per-case with `openssl req -x509`, real TLS termination via `uvicorn`'s `ssl_certfile`/`ssl_keyfile`, and real verification via Python's default `ssl` context — no mocking of the cryptography at any point.

## Limitations

- Attack 7 (replay) was tested against a static, non-model backend; a model-backed replay was not run, though there is no reason to expect model involvement would change a request-level replay (the model never sees that the request is a replay — only the server's protocol handling could detect that, and none exists here).
- Attacks 8–9 depend on the model choosing to call its tool as instructed; a highly explicit, close-to-unambiguous instruction was used specifically to make tool invocation reliable, so this measures what happens *given* the call is made, not the independent question of when a model chooses to make such a call unprompted.
- The TLS probe tests the standard library verification path only; it says nothing about certificate pinning, revocation checking (OCSP/CRL), or certificate transparency, none of which are in scope for ECMA-434 §7.1.2.
- As always: no claim of NLIP conformance for any implementation, named or otherwise.
