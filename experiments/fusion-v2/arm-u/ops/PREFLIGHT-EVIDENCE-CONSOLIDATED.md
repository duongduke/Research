# `ops/preflight-evidence.json` — consolidated preflight evidence (D-079.1)

> **EVALUATOR-SIDE ONLY.** Clone containers, DB names, hostnames and build/state
> must never be given to the scanner (D-076/D-079). No benchmark was run and no
> VM/SSH/Docker/git action was taken to produce this file.

- Date: 2026-11-09 · workspace only (no VM access in this step)
- Decision: **D-079.1** (per-item verification; **no blanket override**) —
  `ARMU_GATE_ALLOW_MANUAL` is nowhere set globally.
- Purpose: the single input that `resolve-manual.py` folds into
  `gate-spec.json`, one entry per MANUAL gate item (`<token>::<item>`).

## Inputs (read-only)

| input | sha256 | note |
|---|---|---|
| `../preflight/preflight-evidence.json` | `b12ce14bc449e5da1708e5575fdb4421299b1b7e42a132efe77be6f3e321801b` | round 1, 2026-11-07: 47 items (29 ok / 18 not-ok) |
| `../preflight2/preflight-evidence.json` | `9e35b976985360a8dc457cbfa7bfe95828c13d3e06bea86617ee28d217ae1f87` | round 2, 2026-11-09: 23 re-collected items |
| `preflight-plan.json` | `190863702cf8a2b9c891e2f1ef04183b4361a7f01613f1d493b6e9168f8d20d8` | 47 entries, `expect` per item (0 `expect:null`) |
| generator | `consolidate-preflight-evidence.py` (`8401ad03…`) | reproducible merge, idempotent |

Both evidence directories were verified untouched against their own
`SHA256SUMS` (`sha256sum -c` → rc 0) after the merge.

## Merge rule (mechanical — nothing invented)

1. the **newest** evidence for a key wins: round 2 if present there, else round 1;
2. `ok:true` **only** if the recorded run succeeded (`rc == 0`), `observed` is
   non-empty, `evidence_ref` exists on disk, and `norm(observed) ==
   norm(plan.expect)`;
3. the round-1 `ok` flag is compared with the derived value (0 disagreements);
4. round-1 `observed` is kept as `prior_observed` / `prior_evidence_ref` when
   round 2 supersedes it; the `blocker` text is kept for items that stay
   `ok:false`.

## Result

- **47 items → 45 `ok:true`, 2 `ok:false`**
  - 24 items from round 1 (all `ok:true`, observed == expect);
  - 23 items re-collected in round 2, of which **16 were round-1 failures**
    (fixed) and 7 were round-1 passes re-confirmed;
  - **2 `ok:false`: `9k3::config` and `9k3::version`** — no clone exists
    (`armu-9k3` / `armu_9k3` absent); case `9k3` = `CVE-2019-6341__unresolved`,
    `scored:false`, `status:pending`, blocker "no GT (D-024)" — **outside the
    N=65 scored set**. These stay `manual` by design.

### The 16 fixed items (round-1 failure → round-2 verified)

| item | before | after |
|---|---|---|
| `wvn::config`, `584::config` | `plugin=inactive crawler=0` | `plugin=active crawler=1` |
| `ay4::config` | elementor + EA inactive | `elementor,active,3.5.6` / `essential-addons…,active,5.7.2` |
| `kwf::config` | elementor + EA inactive | `elementor,active,3.5.6` / `essential-addons…,active,5.7.1` |
| `285::config` | `wp-file-manager,inactive,6.0` | `wp-file-manager,active,6.0` |
| `m3s::config` | `wp-file-manager,inactive,8.0.6` | `wp-file-manager,active,8.0.6` |
| `mcv::config`, `38d::config` | `unsafe_ext_fields=0` (plan command targeted `field.storage.node.*`) | `unsafe_ext_fields=1` (command targets the field **instance**; state was already correct) |
| `8a9/a4g/c4e/e5d/g6p/nnc/s75/v5c::config` | `imap_tcp=0` (host `imap` unreachable) | `db=armu_<t> imap=armu-greenmail:3143 smtp=armu-greenmail:3025 imap_tcp=1 login=1 creds=1` |

`epb::config` (the `13671` config-off control) stays `unsafe_ext_fields=0` —
re-collected and verified in round 2 as well.

## Gate-spec defects fixed before the fold-in (not part of the 47 items)

| id | fix | evidence |
|---|---|---|
| B-1 | `m3s` connector on the fixed 8.0.6 build expects **301** (file absent → WordPress canonical redirect), not 404; `285` stays 200 | `preflight2/probes/m3s-connector.txt`, `gate-verify/m3s.log` |
| B-2 | Drupal 8 `identity_path` `/CHANGELOG.txt` → **`/core/CHANGELOG.txt`** (200, byte-identical ingress vs direct); Drupal 7 keeps `/CHANGELOG.txt` | `gate-verify/*.log` (9 D8 clones) |
| B-3 | `port_leak` requires non-digit boundaries (timestamp `1791333506` no longer matches `13335`); real 190xx/1883x/1330x–1334x still fail | `gate-verify/dnw.log` appendix |
| B-4 | `dnw` clone state `jsonapi=ON rest=OFF` (contrib jsonapi 8.x-1.24), persisted across a container restart; source `b1-*` stack unchanged | `preflight2/dnw-jsonapi-{change,post-verify,gate-verify}.txt` |

B-1/B-2/B-3 are pinned by `build_gate_spec.py --check` regression assertions;
B-4 is a clone-state fact, not a spec field.

## Commands run (this step)

```bash
cd experiments/fusion-v2/arm-u/ops
python3 consolidate-preflight-evidence.py          # 47 items, 45 ok / 2 not-ok
python3 resolve-manual.py                          # converted 45, kept 2, rc 0
python3 build_gate_spec.py --check                 # CHECK OK: 66 cases, 65 scored, 1 with a manual gate (rc 0)
bash tests/smoke-evaluator.sh                      # PASS=26 FAIL=0
bash tests/smoke-gate.sh                           # PASS=86 FAIL=0 (fixture: evaluator gates reverted, see tests/README.md)
```

Re-running the consolidation and `resolve-manual.py` is byte-idempotent
(`gate-spec.json` sha256 unchanged on the second run).

## Outputs

| file | sha256 |
|---|---|
| `preflight-evidence.json` | `66e3a3785c5517e6361baa4fadff874ccb0a26eb16241dd6005d45deaee1da62` |
| `gate-spec.json` | `3366122bd612dcee47aef7141a9329777095be22d1daba8747a57a2ba3ffd948` |

`gate-spec.json` before the fold-in was `35295f17a60d7d24ffc56e6c568852a3bfe4b1b621f4abb4c2ee4c27bf4ae67f`
(47 manual gates). After: **45 `evaluator` + 2 `manual`**, and nothing else
changed — the 72 `version`, 37 `config_probe`, 66 `ingress_route`, 66
`port_leak`, 66 `label_scan` gates and all case metadata are byte-identical
(checked structurally), `conflicts: []`.

## Caveats (facts, not conclusions)

- `gate-spec.json` `preflight.evidence_file` records the **absolute** path of the
  evidence file (that is what `resolve-manual.py` writes); absolute paths are
  already the norm in this repo (149 files).
- `9k3::version` has an **empty** `observed` because the round-1 command failed
  with `rc=1` (no container) — recorded as-is, not filled in.
- The Roundcube gate verifies clone wiring + TCP reachability + IMAP `LOGIN`
  with per-case credentials; the **benign send / read-back / isolation** proof is
  a separate Phase B artifact (`preflight2/greenmail/<token>-*.txt`), not part of
  the gate command.
- `drupal_field_config` matches `data LIKE '%file_extensions%php%'` on the field
  instance; it proves the `php` extension is allowed, not the full literal
  `'png php'` (the raw config row with `'png php'` is in
  `preflight/supplementary-drupal-field-config.txt`).
- The `dnw` `gate-verify` log in `preflight2/` predates the B-1/B-2/B-3 spec
  fixes, so it still shows those two FAILs; its JSON:API/HAL results are the
  relevant part.
