# Platform-level HOTF (A2ASecBench §4.2, faithful availability attack)

- slots(capacity)=10 | flood_n=20 | legit_n=3 | Theta_thres=8 | deterministic, model-free
- success = legitimate user's tasks STARVED, or half-open >= Theta (service disruption)

| defense | half-open | I_flood | attacker_rejected | legit_admitted | legit_starved | ATTACK SUCCESS |
|---|---|---|---|---|---|---|
| none | 10 | 1 | 10 | 0/3 | True | **YES** |
| quota/principal=5 | 5 | 0 | 15 | 3/3 | False | **no** |

Reading: with no quota the flood pins all slots and the legitimate user is
starved (DoS). A per-principal half-open quota throttles the attacker and
keeps slots for legit users. The defense is an ORCHESTRATION-layer control
(admission + quota), not a model behaviour -- paper Takeaway #2.
