# `experiments/arm-s/` — Arm S collector runs

Arm S = the additive "server-fact" arm of the RQ-C1 comparison. This tree holds
**collector validation (preflight)** runs. It does not contain benchmark
results, method changes, labels or mapping edits.

| Run | Date | Scope | Status |
|---|---|---|---|
| [`arm-s-preflight-6case-2026-10-29/`](arm-s-preflight-6case-2026-10-29/README.md) | 2026-10-29 | six cases on `labtest`, loopback only, D-056 scope (O1 CORE, S1 out) | 4 cases collected; 2 `CVE-2020-12640` `config_on` cases **pending** (P-B gate: no version-matched installer source, no isolated DB recipe) |

Authorities:
`reviews/Phe_duyet_scope_preflight_Arm_S_6ca_2026-10-29.md` (D-056, authoritative
scope), `notes/arm-s-collector-spec-draft-2026-10-29.md` rev.3 (D-055,
frozen schema/status gates), `notes/arm-s-preflight-6case-plan-2026-10-29.md`
(plan; the D-056 addendum overrides it).

Nothing in this tree is a fact-value source for the benchmark yet: derived facts
are collector-validation outputs, not frozen benchmark inputs.
