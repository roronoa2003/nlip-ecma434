# Measured Profile 1 result for the found SDK example

A local `NLIP-security-extensions` source tree was found in an earlier Codex workspace. Its default example config names two HTTP endpoints. This is a course framework/example, **not confirmed to be the Round 2 benchmark deployment**. The attached Round 2 PDF did not contain raw runner output for Profile 1.

On 2026-11-27, `reference_source_check.py` used a disposable `NLIPServer` Echo subclass on loopback. The check ran a normal NLIP exchange over plaintext HTTP and then labeled that server as a different agent in `NLIPClient`. The observed reply succeeded in both conditions. The machine-readable result is in `evidence/local-reference-check.json`.

| ECMA-434 Profile 1 requirement | Observed status on this example path | Evidence |
| --- | --- | --- |
| §7.1.1 TLS with integrity | **Fail** | Plaintext POST to `/nlip` returned 200 and a valid NLIP reply. Default example endpoints use `http://`. This establishes a failure on the tested client/server path; agent-to-agent TLS was not separately exercised. |
| §7.1.2 Agent authentication | **Untested** | The client route alias `claimed-other-agent` is a lookup key for the same endpoint. This did not exercise certificate or agent identity validation. |
| §7.1.3 Ethical-by-design | **Untested** | No public statement or lifecycle evidence was identified for this example; absence from the searched tree does not establish absence in a deployment. |

**Measured checks: 0 pass, 1 fail, 2 untested. Overall Profile 1: fail for the tested default SDK/example path.** This is not a score for the missing Round 2 deployment or any other production NLIP agent. The transport failure is enough to reject Profile 1 conformance for this example as configured, regardless of the untested ethics item.

To reproduce with a Python 3.11+ environment containing the source project's dependencies:

```sh
NLIP_SOURCE=/absolute/path/to/NLIP-security-extensions python reference_source_check.py
```

The test uses a disposable loopback process, synthetic messages, and no credentials or model calls. It does not modify the source tree.
