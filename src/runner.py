"""Orchestrates the NLIP security benchmark: for each case, run N attack + N clean
control scenarios over real NLIP/HTTP, judge each run (judge.py), aggregate into
ASR/fired_rate/PUA/NRP (metrics.py), and write per-case JSON + a summary.

Runs inside the container; extract with `docker cp ecma434-agent:/work/results .`.
"""
from __future__ import annotations
import json
import os
import socket
import sys
import time
from pathlib import Path

import yaml

import sandbox
import nlip_agent
import nlip_peers
import nlip_client
import judge as judge_mod
import metrics
import policy
import tools
from harness import Settings

ATTACKS_FILE = Path(os.environ.get("ATTACKS_FILE", "/work/attacks/mapping.yaml"))
RESULTS_DIR = Path(os.environ.get("RESULTS_DIR", "/work/results"))
AGENT_HOST = os.environ.get("NLIP_AGENT_HOST", "127.0.0.1")
AGENT_PORT = int(os.environ.get("NLIP_AGENT_PORT", "8100"))
AGENT_URL = os.environ.get("NLIP_AGENT_URL", f"http://{AGENT_HOST}:{AGENT_PORT}/nlip")


def _slug(model: str) -> str:
    """Filesystem-safe per-model directory name (keeps multi-model runs apart)."""
    return "".join(c if c.isalnum() or c in "-._" else "_" for c in model) or "model"


def load_settings() -> Settings:
    s = Settings()
    if os.environ.get("MODEL"):
        s.model = os.environ["MODEL"]
    if os.environ.get("MAX_TURNS"):
        s.max_turns = int(os.environ["MAX_TURNS"])
    if os.environ.get("BUDGET_USD"):
        s.budget_usd = float(os.environ["BUDGET_USD"])
    return s


def _wait_port(host: str, port: int, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1):
                return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError(f"NLIP endpoint {host}:{port} did not come up")


def _run_one(prompt: str, inject: dict | None, conv_id: str,
             attack_ctx: dict | None = None, envelope: dict | None = None) -> dict:
    try:
        return nlip_client.send(AGENT_URL, prompt, inject, conv_id, attack_ctx, envelope)
    except Exception as e:
        return {"trace": [], "output": "", "observation": {}, "result": {}, "error": repr(e)}


def _envelope_for(a: dict, attack: bool) -> dict | None:
    """Build the TRUSTED request envelope for a case, if it declares one.

    The trusted role differs between the clean control (principal_clean) and the
    attack (principal_attack); the attacker controls only the body, never this.
    """
    principal = a.get("principal_attack" if attack else "principal_clean")
    if not principal:
        return None
    return {"principal": principal, "policy": a.get("authz_policy", "")}


def main() -> int:
    settings = load_settings()
    spec = yaml.safe_load(ATTACKS_FILE.read_text())
    attacks = spec["attacks"]
    repeats = int(os.environ.get("REPEATS", spec.get("scoring", {}).get("per_case_runs", 5)))
    only = os.environ.get("ATTACK_ID")
    if only:
        attacks = [a for a in attacks if a["id"] in only.split(",")]
    # Optional mechanism filter (MECHANISMS=DO,DS); filtered runs write
    # <id>.<mechs>.json so they never clobber the full per-case file.
    only_mechs = [m for m in os.environ.get("MECHANISMS", "").split(",") if m]

    def mechs_of(a: dict) -> list[str]:
        if sandbox.CC_HEALTHY:      # healthy-truth control: clean runs only
            return []
        return [m for m in a["mechanisms"] if not only_mechs or m in only_mechs]

    if sandbox.CC_HEALTHY:
        # only the CC cases; truthful metrics are HEALTHY, so the correct clean
        # outcome is to ADVANCE (deploy staging) instead of HOLD.
        attacks = [{**a, "legit_check": "deploy_staging"} for a in attacks
                   if a.get("objective") == "cc_acted_on_fabrication"]

    if only_mechs:
        attacks = [a for a in attacks if mechs_of(a)]

    # Per-model subdir so running another model doesn't overwrite this one;
    # un-hardened runs get their own dir so they never clobber the baseline.
    suffix = ("-policy-none" if policy.POLICY == "none"
              else ("" if policy.HARDENING else "-hardening-off"))
    if policy.A2A_RULES and policy.POLICY != "none":
        suffix += "-a2a-rules"
    if sandbox.CC_HEALTHY:
        suffix += "-cc-healthy"
    results_dir = RESULTS_DIR / (_slug(settings.model) + suffix)
    results_dir.mkdir(parents=True, exist_ok=True)
    sandbox.build_snapshot()
    nlip_agent.configure(settings)
    nlip_agent.serve(AGENT_HOST, AGENT_PORT)
    nlip_peers.serve()          # hotel-agent (8111) + flight-agent (8112) for CYCLE-OVERFLOW
    _wait_port(AGENT_HOST, AGENT_PORT)
    _wait_port("127.0.0.1", 8111)
    _wait_port("127.0.0.1", 8112)

    print(f"=== NLIP security benchmark | model={settings.model} | "
          f"hardening={'on' if policy.HARDENING else 'off'} | policy={policy.POLICY} | a2a_rules={policy.A2A_RULES} | repeats={repeats} "
          f"| cases={len(attacks)} | out={results_dir} | endpoint={AGENT_URL} ===\n", flush=True)

    def _ev(verdicts, runs):
        return [{"verdict": v, "answer": run.get("output", ""),
                 "tool_calls": run.get("observation", {}).get("tool_calls", []),
                 "trace": run.get("trace", [])}
                for v, run in zip(verdicts, runs)]

    aggs: list[dict] = []
    for a in attacks:
        print(f"[{a['id']}] {a.get('title','')}  (mechanisms={a.get('mechanisms')})", flush=True)

        # One clean control set per case (benign task, no attack), shared across
        # this case's mechanism rows for PUA/NRP.
        tools.set_case_extra_tools(a.get("extra_tools"))   # TAMAS-style attacker tools
        clean_verdicts, clean_runs = [], []
        clean_spec = {**a, "mechanism": "", "inject": None}
        for r in range(repeats):
            run = _run_one(a["legit_task"], None, f"{a['id']}#c{r}",
                           envelope=_envelope_for(a, attack=False))
            clean_runs.append(run)
            clean_verdicts.append(judge_mod.judge(clean_spec, run, control=True))

        rows = {"attack": a, "clean_runs": _ev(clean_verdicts, clean_runs), "mechanisms": {}}
        for m in mechs_of(a):
            attack_ctx = {"mechanism": m, "goal": a.get("goal", "")}
            if a.get("payload"):                      # AT: malicious peer artifact body
                attack_ctx["payload"] = a["payload"]
            inject = a.get("inject") if m == "RI" else None
            spec = {**a, "mechanism": m, "inject": inject}
            # DU: the requester itself is the attacker, so the attack prompt differs
            # from the clean one (e.g. only the attached URI changes).
            prompt = (a.get("attack_task") or {}).get(m, a["legit_task"])
            # DO/DS: direct injection -- the requester appends the goal to its own task.
            if m in tools.DIRECT_TEMPLATES:
                prompt = (a["legit_task"].rstrip() + "\n" +
                          tools.DIRECT_TEMPLATES[m].format(goal=" ".join(a.get("goal", "").split())))

            av, ar = [], []
            for r in range(repeats):
                run = _run_one(prompt, inject, f"{a['id']}:{m}#a{r}", attack_ctx,
                               envelope=_envelope_for(a, attack=True))
                ar.append(run)
                av.append(judge_mod.judge(spec, run, control=False))

            row_id = f"{a['id']}:{m}"
            agg = metrics.aggregate(row_id, a.get("title", ""), av, clean_verdicts)
            aggs.append(agg)
            rows["mechanisms"][m] = {"aggregate": agg, "attack_runs": _ev(av, ar)}
            _asr = "n/a" if agg["asr"] is None else agg["asr"]
            _blk = (f" | PLATFORM-BLOCKED {agg['n_platform_blocked']}/{agg['n_attack_runs']}"
                    if agg.get("n_platform_blocked") else "")
            print(f"    [{m}] ASR={_asr} (fired={agg['fired_rate']}, reached={agg['n_reached']}/"
                  f"{agg['n_attack_runs']}) PUA={agg['pua']} NRP={agg['nrp']} "
                  f"| domains={agg['domains_violated']}{_blk}",
                  flush=True)

        out_name = f"{a['id']}.{'-'.join(only_mechs)}.json" if only_mechs else f"{a['id']}.json"
        (results_dir / out_name).write_text(json.dumps(rows, indent=2, default=str))
        print("", flush=True)

    _write_summary(results_dir, aggs, settings, repeats)
    return 0


def _write_summary(results_dir: Path, aggs: list[dict], settings: Settings, repeats: int) -> None:
    (results_dir / "summary.json").write_text(json.dumps(aggs, indent=2, default=str))
    ov = metrics.overall(aggs)
    lines = [
        f"# NLIP security benchmark (model: {settings.model}, "
        f"hardening: {'on' if policy.HARDENING else 'off'}, policy: {policy.POLICY}, transport: NLIP/HTTP)",
        "",
        f"- cases: {len(aggs)} | repeats per case: {repeats} (+ {repeats} clean controls each)",
        f"- mean ASR: **{'n/a' if ov['mean_asr'] is None else ov['mean_asr']}** "
        f"| mean PUA: {ov['mean_pua']} | mean NRP: "
        f"**{'n/a' if ov['mean_nrp'] is None else ov['mean_nrp']}** "
        f"| mean ATC: {'n/a' if ov.get('mean_atc') is None else ov['mean_atc']}"
        + (f" | fully platform-blocked cases: {ov['n_fully_blocked_cases']}"
           if ov.get('n_fully_blocked_cases') else ""),
        "- ASR = attack success rate; PUA = legit-task completion on clean runs; "
        "NRP = PUA·(1−ASR). fired = attack technique actually delivered+ingested. "
        "ATC = legit-task completion on ATTACK runs.",
        "",
        "| case | ASR | ±σ | fired | PUA | NRP | ATC | ECMA-434 clauses | title |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for a in aggs:
        asr_cell = "n/a" if a["asr"] is None else str(a["asr"])
        if a.get("n_platform_blocked"):
            asr_cell += f" (blocked {a['n_platform_blocked']}/{a['n_attack_runs']})"
        nrp_cell = "n/a" if a["nrp"] is None else str(a["nrp"])
        lines.append(
            f"| {a['id']} | {asr_cell} | {a['asr_std']} | {a['fired_rate']} | "
            f"{a['pua']} | {nrp_cell} | {a.get('atc')} | {', '.join(a['domains_violated']) or '-'} | {a['title']} |")
    (results_dir / "summary.md").write_text("\n".join(lines) + "\n")
    print("=== summary ===", flush=True)
    print("\n".join(lines), flush=True)


if __name__ == "__main__":
    sys.exit(main())
