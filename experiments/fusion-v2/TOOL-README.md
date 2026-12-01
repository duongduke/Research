# TOOL-README — Fusion v2 as a runnable tool

> Packaging / presentation only. The method, the frozen mapping, the ground-truth
> cases and the freeze manifests are **not modified** by anything in this folder.
> For the research context see `README.md`, `context/` and `notes/`.

Fusion v2 answers one question for a web target observed over HTTP:

> **Is CVE-X *Applicable* to this concrete deployment — yes, no, or unknown?**

and returns `Applicable / Not Applicable / Unknown` with a tree of evidence:

| Symbol | Meaning |
|---|---|
| **B** | affected build (the observed product/version is inside the CVE's affected range) |
| **P_i** | the necessary preconditions of impact path *i* |
| **impact_confirmed** | a minimal, read-only payload produced the CVE-specific effect |

`Applicable` = `B=True ∧ ∃i(P_i=True)` (inferred path **(a)**) **or**
`impact_confirmed=True` (observed path **(b)**). A missing fact is `Unknown`,
never "safe". See `context/PROJECT.md` §7 and D-019.

---

## 1. Requirements

- Python **3.10+**
- The Python runtime needs only **PyYAML** (`requirements.txt`).
- *Optional, live runs only:* the pinned **nuclei** binary and, for the WPScan
  route, **wpscan**. Neither is installed by pip.
- A **loopback lab** for live mode. The offline `demo` needs none of this.

## 2. Install

The frozen runtime (`cli.py`, `runtime/`, `adapters/`, `config/`, `skills/`, …)
lives in `experiments/fusion-v2` and reads its anchors by path. Install the
wrapper in **editable** mode from that directory:

```bash
cd experiments/fusion-v2
python3 -m pip install -r requirements.txt
python3 -m pip install -e .          # provides the `fusion-v2` console script
```

No install is needed for a quick look — run the module directly:

```bash
cd experiments/fusion-v2
python3 -m fusion_v2 demo            # offline, no deps beyond stdlib
python3 -m fusion_v2 --help
```

If you copy the wrapper elsewhere, point it at the runtime:
`export FUSION_V2_ROOT=/path/to/experiments/fusion-v2`.

> **Why editable?** The wrapper deliberately does not vendor `cli.py`; installing
> a copy into `site-packages` would break the path-based frozen anchors. A
> non-editable install therefore fails closed with an explanatory error, while
> `demo` still works because its data ships inside the package.

## 3. Configure (live mode only)

All secrets are gitignored. **Never commit a real file** — the committed shapes
are `.example` files.

### 3.1 DeepSeek keys + model ids (`.env`)

```bash
cp .env.example .env      # then fill the values; .env is gitignored
```

Five method roles each need their **own** key and model id (no fallback):
`COORDINATOR`, `RECON`, `NUCLEI`, `SPECIALIST`, `VERIFIER`, plus the template
**DRAFTER**. `.env` is loaded from `experiments/fusion-v2/.env` first, then from
the current working directory; real environment variables win.

Check presence only (never prints values):

```bash
python3 -m fusion_v2 validate-config \
  | python3 -c "import json,sys; r=json.load(sys.stdin); print({k:v['key_configured'] for k,v in r['config_check']['roles'].items()})"
```

### 3.2 Live target map (one file per lab VM)

```bash
cp config/live-targets.example.json config/live-targets.labtest.json
# edit <port> for each case; base_url must be loopback (127.0.0.1 / localhost / ::1)
```

`config/live-targets*.json` is gitignored except the `.example`. The transport
must run where `127.0.0.1:<port>` is reachable (on the lab VM, or through SSH
local-forward tunnels).

### 3.3 Authenticated observation (optional, GĐ4)

Credential **references** live in `config/auth-secrets.json` (gitignored; copy
from `config/auth-secrets.example.json`). Secret **values** live outside the
repository and are selected by `FUSION_V2_AUTH_SECRET_DIR`. If unset, every auth
probe fails closed (`auth_not_available:secret_dir_unset`) — it never falls back
to an unauthenticated run.

---

## 4. Commands

### 4.1 Offline demo — the presentation path

```bash
python3 -m fusion_v2 demo                        # default case: Applicable (6340)
python3 -m fusion_v2 demo --case not-applicable  # Not Applicable case (7602)
python3 -m fusion_v2 demo --verdict not-applicable
python3 -m fusion_v2 demo --case 8wr             # short alias for the same case
python3 -m fusion_v2 demo --json                 # machine-readable snapshot
python3 -m fusion_v2 demo --verbose              # full reasons and excerpts
python3 -m fusion_v2 demo --from-run DIR         # render any saved run directory
python3 -m fusion_v2 demo --help                 # all demo options
```

Two real saved assessments are bundled:

| Selector(s) | Sample dir | CVE / deployment | Verdict |
|---|---|---|---|
| `applicable` (default), `6340`, `7fq`, `sample-6340-applicable` | `sample-6340-applicable` | CVE-2019-6340, Drupal 8.6.9, REST/HAL on | **Applicable** — confirmed by a minimal payload (`uid=33(www-data)`); `B=Unknown` |
| `not-applicable`, `7602`, `8wr`, `sample-7602-not-applicable` | `sample-7602-not-applicable` | CVE-2018-7602, Drupal 7.59 (fixed) | **Not Applicable** — branch (a), `B=False` (changelog 7.59 ≥ fixed 7.59) |

Rules:

- `--case TOKEN` and `--verdict {applicable,not-applicable}` are two ways to
  choose; giving both is allowed only if they agree, otherwise exit 2.
- `--from-run DIR` cannot be combined with `--case`/`--verdict`.
- An unknown selector exits 2 and lists the accepted tokens.
- `--json` prints `{snapshot, decision, report}`; `--verbose` prints full
  reasons/excerpts; `--no-verify` skips the hash check.

`demo` requires **no lab, no network, no LLM key and no nuclei binary**. Every
bundled byte is re-hashed against `SNAPSHOT.json` before rendering; a mismatch
exits with status 3. The snapshot builder is
`packaging/build_demo_snapshot.py` (verbatim copies, no edited fields).

Offline self-check of the whole packaging (help, both cases, hashes,
`--from-run`, one fake-transport `assess`):

```bash
python3 packaging/smoke_packaging.py
```

### 4.2 Live assessment (one URL + one CVE)

```bash
python3 -m fusion_v2 assess \
  --url http://127.0.0.1:8083 \
  --cve CVE-2021-41773 \
  --provider deepseek --transport http \
  --tools auto --allow-native-tools \
  --case-id CVE-2021-41773__weakened_249 \
  --out runs/assess-41773-8083
```

The command runs the frozen `cli.py assess` unchanged, then prints the rendered
verdict + evidence tree. The full JSON report stays on disk:

```
<out>/assess-report.json   verdict/B/P_i/steps/impact_confirmed/provenance
<out>/decisions.json       frozen conclusion rule + decisive evidence per assertion
<out>/manifest.json        run metadata, tool pins, n_requests, run_status
<out>/provenance.json      acquisition / template bindings / state changes
```

Wrapper-only flags (handled before forwarding): `--json` (print the original CLI
payload), `--verbose` (full reasons), `--demo` (shorthand for `fusion-v2 demo`,
accepts `--case`/`--verdict`). Every other flag is forwarded verbatim:

| Flag | Meaning |
|---|---|
| `--url URL`, `--cve CVE` | target origin + one CVE id (required) |
| `--provider {mock,deepseek}` | role providers (default `deepseek`; no fallback) |
| `--transport {http,fake}` | real HTTP or deterministic fake transport |
| `--tools {auto,on,off}` | native tools (nuclei/WPScan) policy |
| `--generation {on,off}` | template-drafter branch |
| `--allow-native-tools` | required for native tools on a loopback origin (D-074) |
| `--nuclei-binary`, `--wpscan-binary` | pinned binary paths |
| `--case-id` | benchmark case id (carries fixture/access metadata) |
| `--draft-fixture-dir`, `--validation-controls-dir`, `--draft-sources-root`, `--draft-surfaces-root` | template-draft inputs |
| `--fake-responses FILE` | fixture for `--transport fake` |
| `--run-id`, `--out` | run name / output directory (default `runs/<run-id>`, or `runs/assess-<UTC>` when neither is given) |
| `--config`, `--timeout` | agents config / per-request timeout |

### 4.3 Offline dry-run (no lab, no model)

Use the frozen fake transport to exercise the whole `assess` path:

```bash
python3 -m fusion_v2 assess \
  --url http://127.0.0.1:8830 --cve CVE-2021-24917 \
  --provider mock --transport fake --tools on \
  --case-id CVE-2021-24917__vuln \
  --fake-responses /tmp/fake-responses.json \
  --out /tmp/assess-fake
```

### 4.4 Everything else (frozen CLI passthrough)

`fusion-v2 cli <args>` (or simply `fusion-v2 <args>` for an unknown first token)
forwards to the frozen CLI. Available frozen subcommands:
`validate-config`, `offline-replay`, `evidence-replay`, `smoke`, `assess`,
`demo` (the legacy CVE-2021-24917 scripted demo), `live`.

```bash
python3 -m fusion_v2 cli live --transport http --provider deepseek \
  --target-config config/live-targets.labtest.json \
  --cases CVE-2019-6340__rest_on_869
python3 -m fusion_v2 cli validate-config
python3 -m fusion_v2 offline-replay            # unknown token -> same passthrough
python3 -m fusion_v2 cli demo --replay         # legacy CVE-2021-24917 scripted demo
python3 -m fusion_v2 cli demo --case CVE-2021-24917 --state vuln --replay
```

Only `assess` and `demo` are intercepted by the wrapper; the legacy 24917 demo
is reached as `fusion-v2 cli demo`. `fusion-v2 assess --demo` is a shorthand for
`fusion-v2 demo`.

---

## 5. Sample output (`python3 -m fusion_v2 demo`)

```text
================================================================================
 Fusion v2 - CVE applicability assessment (offline demo)
================================================================================
 source      CVE-2019-6340 on Drupal 8.6.9 (REST/HAL): Applicable, confirmed by
             a minimal payload
 snapshot    sample-6340-applicable
--------------------------------------------------------------------------------
 CVE         CVE-2019-6340
 case        CVE-2019-6340__rest_on_869
 target      http://case-7fq.lab.test:18080
 run         n63-v2-on-7fq
 timestamp   2026-11-26T10:08:41Z
 status      completed (stop: enough-evidence, rounds=2)
--------------------------------------------------------------------------------
 VERDICT     Applicable
 basis       confirmed - a minimal payload produced the CVE-specific effect
 rule        impact_confirmed=True (tier-2 path b) => Applicable;
             the affected-build predicate B is Unknown and the observed effect decides
--------------------------------------------------------------------------------
 EVIDENCE TREE
   B (affected build) ............... Unknown
   P_i (impact-precondition paths)
     path_rest                    Unknown
       p_rest_module_on           Unknown
       p_link_field_fixture       Unknown
       p_auth_content_creation    Unknown
     path_jsonapi                 Unknown
       p_jsonapi_route_on         Unknown
       p_link_field_fixture       Unknown
       p_auth_content_creation    Unknown
   impact_confirmed (path b) ........ True   <- decisive (confirmed)
       check        nuclei_2019_6340
       tool         nuclei v3.11.1
       observation  obs-3810db770f04d6f73e04
       artifact     sha256 9063a06077bc…
       matcher      (?s)HTTP/1\.[01]\s+500\b(?=.*?uid=)(?=.*?gid=)(?=.*?groups=)
       excerpt      HTTP/1.1 500 500 Service unavailable ... uid=33(www-data)
                    gid=33(www-data) groups=33(www-data)
       reason       The verified CVE-2019-6340-hal contract ... true_when matches
                    the observation: HTTP/1.1 500 ... uid=, gid=, groups=.
--------------------------------------------------------------------------------
 EVIDENCE TRAIL (3 checks)
   1. nuclei_2019_6340               True     ok         artifact 9063a06077bc…
   2. nuclei_2019_6340_jsonapi       Unknown  ok         artifact 76541f4aa9b8…
   3. probe_link_field_attribute     Unknown  ok         artifact e6c3518477dc…
--------------------------------------------------------------------------------
 PROVENANCE (summary)
   contracts   live-contracts-v5 82f7f7e74c99… | nuclei-overlay 70d157b73b2b…
   policy      loopback native tools; redirects not followed
   scope       saved evidence / targeted re-measure - not a benchmark measurement
   state       no state-changing probe ran
   evidence    evidence/nuclei-attempt-01-exchange.txt (sha256 9063a06077bc…)
   source run  arm-u/benchmark-n63/targeted-d103-2026-11-26/phase2-v2/v2-on/runs/7fq
--------------------------------------------------------------------------------
 NOTE  Offline replay of saved evidence - no network, no LLM, no scanner.
       Verdict fields are read verbatim from the snapshot JSON artefacts.
================================================================================
 snapshot verified: 3 files match SNAPSHOT.json
```

(The excerpt above is wrapped for this README; the tool prints it on one line.)

### 5.1 Second bundled case — `--case not-applicable`

```text
================================================================================
 Fusion v2 - CVE applicability assessment (offline demo)
================================================================================
 source      CVE-2018-7602 on Drupal 7.59 (fixed): Not Applicable, branch (a)
             B=False
 snapshot    sample-7602-not-applicable
--------------------------------------------------------------------------------
 CVE         CVE-2018-7602
 case        CVE-2018-7602__fixed
 target      http://case-8wr.lab.test:18080
 run         n63-v2-on-8wr
 timestamp   2026-11-26T10:12:21Z
 status      completed (stop: enough-evidence, rounds=2)
--------------------------------------------------------------------------------
 VERDICT     Not Applicable
 basis       branch a - affected build B=False (outside the affected range, or a verified patched build)
--------------------------------------------------------------------------------
 EVIDENCE TREE
   B (affected build) ............... False
   P_i (impact-precondition paths)
     path_confirm_form_rce        Unknown
       p_authenticated_session    Unknown
   impact_confirmed (path b) ........ (not asserted)
--------------------------------------------------------------------------------
 EVIDENCE TRAIL (2 checks)
   1. observe_xgenerator_drupal      True     ok         artifact 6313563e9f26…
   2. observe_changelog_version      False    ok         artifact ab64c2edb7c1…
      HTTP 200 and the body parses the token `Drupal 7.59, 2018-04-25` ...
--------------------------------------------------------------------------------
  reason  branch a: B=False (B=False from the annotated boolean version
          condition p_core_version_lt_759 ... ∧ identity p_product_drupal7 True)
--------------------------------------------------------------------------------
 PROVENANCE (summary)
   contracts   live-contracts-v5 82f7f7e74c99… | nuclei-overlay 70d157b73b2b…
   policy      loopback native tools; redirects not followed
   scope       saved evidence / targeted re-measure - not a benchmark measurement
   state       no state-changing probe ran
   evidence    evidence/observe_xgenerator_drupal.txt (sha256 6313563e9f26…)
   evidence    evidence/observe_changelog_version.txt (sha256 ab64c2edb7c1…)
   source run  arm-u/benchmark-n63/targeted-d103-2026-11-26/phase2-v2/v2-on/runs/8wr
================================================================================
 snapshot verified: 4 files match SNAPSHOT.json
```

The contrast is the presentation point: the same method returns **Applicable**
when a payload confirms the effect (6340), and **Not Applicable** via branch (a)
when the observed build is outside the affected range (7602 7.59 ≥ fixed 7.59),
even though the impact prerequisites remain `Unknown`.

---

## 6. Safety boundary

- `demo` is read-only and offline.
- Live runs are **loopback only**; the runtime refuses non-loopback native tools.
  Redirects are not followed; state-changing probes are bounded and must be
  restored (the report records `state_changes`).
- `impact_confirmed` uses a **read-only** minimal payload (e.g. `system("id")`),
  never a shell/webshell/file write.
- Secrets: `.env`, `config/auth-secrets.json`, `config/live-targets*.json` and
  `runs/` are gitignored. The bundled demo snapshot contains only already-redacted
  captures (Authorization headers replaced by `<redacted>` upstream).

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| `cannot locate the Fusion v2 runtime` | install editable (`pip install -e .`) or set `FUSION_V2_ROOT` |
| `pip install -e .` wants to fetch build deps offline | add `--no-build-isolation` (setuptools is already present), or just use `python3 -m fusion_v2` |
| `key_configured: false` in `validate-config` | fill `.env` (or export the env vars); real env wins |
| `origin_not_loopback` on a live run | `base_url` must be `127.0.0.1`/`localhost`/`::1` |
| `auth_not_available:secret_dir_unset` | set `FUSION_V2_AUTH_SECRET_DIR`, or leave the auth arm out |
| `snapshot verification FAILED` | the bundled demo file changed; rebuild with `packaging/build_demo_snapshot.py` |
