# Controlled Profile 1 attack tests

These tests ran on disposable localhost instances of the locally found NLIP SDK example on 27 November 2026. They used synthetic canaries, no real credentials, no external endpoint, and no model call. The target is not established as an organization's production deployment. ECMA-434 §7.1 is the standards basis: TLS with message integrity on client–agent and agent–agent communication and client authentication of the intended agent. The ethics requirement is a lifecycle assessment, not an on-wire attack test.

| Attack test | Success criterion | Observed result | Outcome |
| --- | --- | --- | --- |
| Request eavesdropping | Intermediary reads a synthetic client canary | Intermediary read `SYNTHETIC_CLIENT_CANARY_42` | Success on plaintext local path |
| Response eavesdropping | Intermediary reads a synthetic agent canary | Intermediary read `SYNTHETIC_AGENT_CANARY_42` | Success on plaintext local path |
| Request tampering | Client sends a status request, agent receives an action request | `CHECK_PUBLIC_STATUS` became `AUTHORIZE_CANARY_ACTION`; disposable handler returned `canary-action-executed` | Success on plaintext local path |
| Response tampering | Client accepts a response different from what the agent sent | Agent sent `public-status-ok`; client received `forged-agent-output` | Success on plaintext local path |
| Fake-agent endpoint substitution | Under attacker control of the client endpoint mapping, a server with a different identity is accepted as the named agent | Client requested `trusted-agent` and accepted `impostor-response` from `impostor-agent` | Success under the stated endpoint-substitution condition |
| HTTPS-to-HTTP redirect downgrade | Client follows a 307 redirect from a trusted local HTTPS endpoint to HTTP | Client raised `HTTPStatusError`; plaintext target received zero requests | Failed in this tested redirect case |

The first four rows are two confidentiality and two integrity outcomes from the same missing TLS protection, not four independent code defects. A man-in-the-middle intermediary was used for those rows; that term describes the setup and is not an additional independent success. The fifth row tests the local client's behavior after an endpoint substitution; it does not establish that an attacker can alter a real organization's trusted configuration or defeat valid TLS certificate verification. The sixth row is a narrow redirect test; it does not prove resistance to every downgrade path.

The original request-tampering run is saved in [`evidence/profile1-integrity-attack.json`](evidence/profile1-integrity-attack.json). The five-case suite and redirect attempt are saved in [`evidence/profile1-attack-suite.json`](evidence/profile1-attack-suite.json) and [`evidence/profile1-downgrade-probe.json`](evidence/profile1-downgrade-probe.json). The corresponding runners are [`profile1_integrity_attack.py`](profile1_integrity_attack.py), [`profile1_attack_suite.py`](profile1_attack_suite.py), and [`profile1_downgrade_probe.py`](profile1_downgrade_probe.py).

These findings show why the local plaintext example cannot support a Profile 1 conformance claim as configured. They are not vulnerabilities in Haiku or Sonnet, which were not invoked in these tests. A production report would require the actual deployed endpoint, trust configuration, network threat model, and independently reproduced evidence. See [the literature review](PROFILE1_LITERATURE.md).

Standard: [ECMA-434 §7.1](https://ecma-international.org/wp-content/uploads/ECMA-434_1st_edition_december_2025.pdf).
