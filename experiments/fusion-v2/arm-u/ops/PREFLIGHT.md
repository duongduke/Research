# Arm U — D-079.1 preflight runbook (resolve every `manual` gate)

> **EVALUATOR-SIDE ONLY.** Every command here runs on **labtest** over SSH /
> `docker exec` / a DB read on the clone. Its output is ground truth for the
> gate and **must never be given to the scanner** (D-076/D-079).
>
> **No blanket override.** `ARMU_GATE_ALLOW_MANUAL=1` must not be set globally.
> A `manual` item passes only after it has been individually verified and
> folded in as an `evaluator` gate. Unverified items stay `manual`, and
> `case-gate.sh <token> gate` keeps exiting 3 on them.

## Why

D-079.1 requires the 65 scored cases to be cross-checked against
`gate-spec.json` **before** the N=65 run, with every `manual` gate — version and
config — resolved by evaluator-side evidence. The two CVE-2024-28000 cases
(`wvn`, `584`) are **priority**: `verify-phase2` recorded the LiteSpeed plugin
as `inactive` while the case requires `crawler_on`.

## Files

| File | Role |
|---|---|
| `ops/preflight-plan.json` / `.md` | 47 manual items → `check_type` + exact command + expected value (all concrete; the 8 Roundcube items target the dedicated `armu-greenmail`) |
| `ops/build_preflight_plan.py` | reproducible generator; `--check` validates |
| `ops/preflight-run.sh` | batch runner: executes the commands, writes evidence files + draft evidence JSON (`ok:false`) |
| `ops/resolve-manual.py` | folds `ok:true` evidence into `gate-spec.json` (verified items only) |
| `ops/case-gate.sh` | `evaluator` check-kind: runs the command, PASS only on exact `expect` |
| `arm-u/preflight/` | per-item evidence files (evaluator-side) |
| `ops/preflight-evidence.json` | the machine-readable evidence map |

Evidence key = `<token>::<item>`, with `item` ∈ {`version`, `config`}.

## 0. Prepare labtest

```bash
cd <workspace>/experiments/fusion-v2/arm-u/ops
set -a; . ~/armu-phase2/lab.env; set +a     # ARMU_CLONE_DB_PASS / ARMU_DB_ROOT_PASS
set -a; . ~/armu-phase2/armu-greenmail.env; set +a   # ARMU_GREENMAIL_USER_<token> / ARMU_GREENMAIL_PASS_<token>
export ARMU_CLONE_ROOT=~/armu-phase2        # MUST be exported (evaluator checks run via `bash -c`)
export ARMU_INGRESS_CONF=~/armu-phase2/nginx-ingress-all.conf
# Without armu-greenmail.env the 8 Roundcube evaluator gates report creds=0/login=0;
# without the export of ARMU_CLONE_ROOT the evaluator commands see an empty mount path
# ("This does not seem to be a WordPress installation") -> 27 spurious FAILs.
# Never set ARMU_GATE_ALLOW_MANUAL. See
# arm-u/benchmark-n63/preflight-2026-11-12/PREFLIGHT-N63-2026-11-12.md §0 (2026-11-12).

# the preflight reads the clones: start every case (idempotent) + db + ingress
docker start armu-db armu-ingress
python3 - <<'PY' | while read -r tok; do ./case-gate.sh "$tok" start; done
import json
for r in json.load(open("../phase2/plan-phase2.json"))["rows"]:
    if r.get("status") == "ready":
        print(r["token"])
PY
```

Sanity: the plan and the spec are current.

```bash
python3 build_gate_spec.py --check            # 66 cases, 65 scored
python3 build_preflight_plan.py --check       # 47 items, 0 expect:null
```

If `gate-spec.json` already has `evaluator` gates, **do not** re-run
`build_gate_spec.py` without `--force` (the generator refuses by default); a
forced rebuild discards the resolved gates, so re-run `resolve-manual.py`
afterwards.

## 1. Priority — CVE-2024-28000 (`wvn`, `584`)

```bash
./preflight-run.sh --priority
```

Review `../preflight/wvn-config.txt` and `../preflight/584-config.txt`. The
expected line is:

```
plugin=active crawler=1
```

`plugin` is the LiteSpeed active-plugin list entry; `crawler` is
`get_option("litespeed.conf.crawler")`. If the option key differs, the check
fails loudly — inspect `wp option list --search='litespeed.%'` and record the
real key/value; do not edit the plan by hand without noting it for the
researcher.

If the plugin is inactive, restore the state (`wp plugin activate
litespeed-cache`, plus the crawler option from the case dossier), re-run the
priority batch, and only then mark both entries `ok:true`. A failure here is a
**blocker** for the run (D-079.4), not something to override.

## 2. Batch the remaining checks by `check_type`

`preflight-run.sh` executes the plan's commands and writes one evidence file per
item. Run it per group (so a docker/DB problem in one group does not hide
another):

```bash
./preflight-run.sh --only docker_exec_version      # 10 Drupal 8 core builds
./preflight-run.sh --only wpcli_plugin_list        # 9 plugin status/version
./preflight-run.sh --only wpcli_plugin_header      # 3 plugin header versions
./preflight-run.sh --only wpcli_option             # 2 (28000, same as priority)
./preflight-run.sh --only wpcli_user_role          # 6 author/editor roles
./preflight-run.sh --only dpkg_version             # 1 nginx package revision
./preflight-run.sh --only file_sha                 # 2 planted rq-c1.mo
./preflight-run.sh --only db_query                 # 2 comment_content column type
./preflight-run.sh --only drupal_field_config      # 4 field/registration config
./preflight-run.sh --only roundcube_config         # 8 dedicated-GreenMail DB/IMAP/login checks
```

Useful filters: `--token wvn,584`, `--limit N`, `--dry-run`.

The runner writes:

* `../preflight/<token>-<item>.txt` — command, rc, stdout, stderr;
* `preflight-evidence.json` — `{observed, evidence_ref, ok:false, ...}` per item.

It **never** writes `ok:true`. Re-running keeps `ok:true` only when the new
`observed` is byte-identical to the previously confirmed value; otherwise it
resets to `false` so a human re-confirms.

### Roundcube items (8) — dedicated Arm U GreenMail

D-079's execution plan replaces the shared pilot/batch4 `imap` alias with a
dedicated GreenMail container for Arm U:

* container **`armu-greenmail`** on **`armu-phase2-net`** (IMAP `3143`, SMTP `3025`);
* per-case mailbox, isolated by case; the clone DB stays `armu_<token>`;
* the clone's `default_host`/`default_port` and `smtp_server`/`smtp_port` must
  point at `armu-greenmail` (`3143`/`3025`).

The plan's `expect` is concrete:

```
db=armu_<token> imap=armu-greenmail:3143 smtp=armu-greenmail:3025 imap_tcp=1 login=1 creds=1
```

The command reports the effective config and performs a **read-only IMAP
LOGIN** (`a1 LOGIN` + `a2 LOGOUT`; no fetch/append/mutation). Credentials are
never embedded in the command:

* per-case: `ARMU_GREENMAIL_USER_<token>` / `ARMU_GREENMAIL_PASS_<token>`;
* fallback: `ARMU_GREENMAIL_USER` / `ARMU_GREENMAIL_PASS`.

They are passed into the clone with `docker exec -e NAME` (value taken from the
evaluator environment, never printed). `imap_tcp=0`, `login=0` or `creds=0` is
a blocker — report it; do not mark the item `ok`.

## 3. Review and confirm the evidence

For each item:

1. open `arm-u/preflight/<token>-<item>.txt` and read the command + output;
2. compare with `preflight-plan.json` (`expect`); the 8 Roundcube entries
   include the dedicated GreenMail host and the IMAP login result;
3. set `"ok": true` only for a match. Leave `ok:false` for anything else.

Keep the evidence file **cumulative** — do not truncate it between batches.
`resolve-manual.py` reverts an already-resolved item to `manual` if its
evidence is no longer `ok`.

## 4. Fold in — only the verified items

```bash
python3 resolve-manual.py --dry-run     # report, write nothing
python3 resolve-manual.py               # in place (atomic)
```

Behaviour:

* `ok:true` + `observed` matches the plan's `expect` → the manual gate becomes
  `{"check":"evaluator", "command": ..., "expect": <confirmed value>,
  "evidence_ref": ..., "manual_item": "<token>::<item>"}`;
* `ok:true` but `observed` differs from a concrete plan `expect` → **CONFLICT**:
  the item stays `manual`, the tool exits 2;
* missing / `ok:false` → the item stays `manual`;
* an already-resolved item is re-emitted canonically (idempotent) and reverts to
  `manual` if its evidence is no longer `ok`.

No blanket override is generated. After the fold-in, inspect:

```bash
python3 - <<'PY'
import json
d=json.load(open("gate-spec.json"))
man=[(c["token"],g["note"]) for c in d["cases"] for g in c["gates"] if g["check"]=="manual"]
ev =[(c["token"],g.get("manual_item")) for c in d["cases"] for g in c["gates"] if g["check"]=="evaluator"]
print("remaining manual:", len(man)); print("resolved evaluator:", len(ev))
for x in man: print("  MANUAL", x)
PY
```

## 5. Re-gate every scored case

```bash
# workspace-only checks (no lab needed)
python3 build_gate_spec.py --check
bash -n case-gate.sh && shellcheck -S warning case-gate.sh
bash tests/smoke-evaluator.sh

# on labtest: strict gate per scored case, no ARMU_GATE_ALLOW_MANUAL
python3 - <<'PY' | while read -r tok; do ./case-gate.sh "$tok" gate; echo "rc=$? $tok"; done
import json
for r in json.load(open("../phase2/plan-phase2.json"))["rows"]:
    if r.get("status") == "ready":
        print(r["token"])
PY
```

Expected: **rc 0 for every scored case, 0 MANUAL items**. An `evaluator` FAIL
means the clone is not in the expected state — fix the state and re-run the
item (the command compares exact stdout, so a wrong version/role/plugin/DB value
is caught). A remaining `manual` (rc 3) means that item was never verified:
report it as a blocker (D-079.4) and do not run the benchmark for that case
with an override.

## 6. Hand-off to the researcher

Record:

* resolved / remaining manual counts and the `resolve-manual.py` summary;
* `preflight-evidence.json` + the `arm-u/preflight/` files (evaluator-side);
* the 28000 result (`plugin=active crawler=1` on both cases);
* any CONFLICT, command error, or blocker, with the exact item key;
* confirmation that the strict `gate` passes for all 65 scored cases without
  `ARMU_GATE_ALLOW_MANUAL`.

Only then does D-079.3 (freeze + run) start. The benchmark itself is out of
scope for this runbook.

## What not to do

* Do not set `ARMU_GATE_ALLOW_MANUAL=1` globally or in `lab.env`.
* Do not edit `gate-spec.json` by hand to turn a `manual` into a pass.
* Do not feed evidence, hostnames, DB names or build/state to the scanner.
* Do not mark `ok:true` from a command's exit code alone — read the output.
* Do not re-run `build_gate_spec.py` without `--force` after the fold-in.
