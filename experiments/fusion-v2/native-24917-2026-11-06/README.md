# Native demo run — CVE-2021-24917 (real WPScan + real Nuclei)

> **Status: first gate of D-074 executed (2026-11-06).** Two live demo runs, one per
> build, one explicit `--state` and one verified loopback origin per run. Raw tool
> output and the full run bundles (report/trace/ledger) are stored here and under
> `experiments/fusion-v2/runs/demo-24917-live-*/`.
>
> This is a **seminar rehearsal**, not a measurement (`not_a_measurement=true` in the
> report). `--provider mock` was used: the contract interpretation is deterministic,
> no DeepSeek key/API call was involved.
>
> The runs were made **on the lab VM** (`labtest@<lab-ip>`), not through an SSH
> forward. Targets `127.0.0.1:8830` / `127.0.0.1:8831` are VM loopback only.

## 1. Environment surveyed before running

| Item | Value |
|---|---|
| Lab VM | `labtest@192.168.153.141` (Ubuntu 24.04.5, kernel 6.8.0-146) |
| Python | 3.12.3 |
| fusion-v2 on VM | **not present**; synced from workspace to `~/fusion-v2-demo-repo/` (2026-11-06) |
| Code anchors | `cli.py` sha256 `687f4ea2…`, `adapters/demo.py` `83299d64…`, `runtime/demo.py` `b7945823…` — **identical** to the workspace files |
| Mapping | `notes/collector-mapping-30cve.md` sha256 `02eede519ef1d3e00d9d8cda90ad58eb9042294c526f9c1518f5f6dbfeadf3a3` (matches `MAPPING_SHA256`) |
| Snapshot | `data/public-snapshot/` + `data/public-snapshot-2026-10-17/` verified on load (92 + 7 artifacts, 0 mismatches) |
| nuclei binary | `~/nuclei-pinned/nuclei`, `v3.11.1`, sha256 `c49588140f357cbdddd5436dec11201953a4c5390faeec90777f9ee2cfd70251` = pin |
| nuclei template | `experiments/methods/nuclei/templates/CVE-2021-24917.yaml`, sha256 `284256028761e20c97bad3ab670e6f1bd3d9e2a66cc4f897f2114fa467b6cd21` = pin |
| WPScan | **was not installed**; installed 2026-11-06 as the `wpscan` gem **3.8.28** (`/usr/local/bin/wpscan`, ruby 3.2.3 / gem 3.4.20). Local DB prepared once with `wpscan --update` (network setup only; scans use `--no-update`). |
| Containers | `b2-wp-v` (WP 6.1.1, `127.0.0.1:8830`), `b2-wp-f` (WP 6.1.1, `127.0.0.1:8831`), both `Up`, loopback-only (`ss -tlnp` = `127.0.0.1` only) |

Sync note: only the subset the demo needs was copied
(`experiments/fusion-v2/` excluding `runs/`, `campaign-*/`, `.env`,
`config/live-targets*.json`; `experiments/methods/` (code + data + pinned template);
`experiments/public-snapshot/verify_snapshot.py`; both snapshot cohorts; the frozen
mapping). Nothing was written back to the VM copy of the repo.

## 2. Preflight results

| Check | Result |
|---|---|
| Scope approval | **pass** — D-074 ACCEPTED (native WPScan + Nuclei, existing cohort, loopback, unauth) |
| `ss -tlnp` 8830/8831 | **pass** — only `127.0.0.1` |
| Plugin installed + version | **pass** — `wps-hide-login` 1.9 (`b2-wp-v`) / 1.9.1 (`b2-wp-f`), readme `Stable tag` matches |
| Plugin **active** | **FAIL at start** — both containers had `active_plugins = [ultimate-member, woocommerce-payments, woocommerce]`, `wps-hide-login` *inactive* (the 2026-11-03 benchmark-ready state; `readiness/readiness-table-2026-11-03.md` row 286/287 documents this as `needs-toggle`). The documented toggle was applied for the run and reverted after (§3). |
| `wp-cli` in container | **FAIL** — the image has no `wp` binary. Ground-truth reads were done with read-only `php -r 'require wp-load.php'` equivalents. |
| `whl_page` (secret login) | **pass** — `rqsecret` on both builds (pre-run snapshot) |
| WPScan version | **pass** — `Current Version: 3.8.28` = `WPSCAN_VERSION_PIN` |
| nuclei version + binary sha | **pass** — v3.11.1, sha = pin |
| template sha | **pass** — = pin |
| WPScan local DB | **needed setup** — a fresh install aborts every scan (`scan_aborted: Update required…`). `wpscan --update` was run once; scans keep `--no-update`. |
| no egress from the scanners | **pass** — binaries run on the VM; runner strips proxy env vars; targets are loopback |

## 3. State prep / restore (exact)

`active_plugins` values and sha256 (sha of PHP `json_encode` of the option):

| Container | Pre-run (and restored) | During run |
|---|---|---|
| `b2-wp-v` | `["ultimate-member/ultimate-member.php","woocommerce-payments/woocommerce-payments.php","woocommerce/woocommerce.php"]` — sha `fd4b53899f8f208839fc44f0133270e11118c3a59a385276598b397d7c9dd50e` | + `wps-hide-login/wps-hide-login.php` — sha `457a5b9d7195574bd76495b99136148faedc01d61ce3ff98fc971ece8bebf300` |
| `b2-wp-f` | same as above | same as above |

`whl_page` = `rqsecret` on both, before, during and after (unchanged — only read).

State-change evidence during the run (both builds, plugin active):
`GET /wp-login.php` → `301` to `/-/-/-/-/-/-/-/-/-/-/`;
`GET /wp-admin/options.php` with `Referer` → 8830: `302` `Location: http://127.0.0.1:8830/?rqsecret&redirect_to=%2Fwp-admin%2Fsomething&reauth=1`;
8831: `302` `Location: http://127.0.0.1:8831/?404`.

**Restore was exact**: both containers are back to the pre-run `active_plugins`
(sha `fd4b5389…`), `whl_page=rqsecret`, plugin files still installed at 1.9 / 1.9.1
(`Stable tag`), `/wp-login.php` back to `200` (the pre-run, plugin-inactive
behaviour). No other container/option/volume was changed. Note this differs from
`DEMO-24917.md` §5 wording ("plugin vẫn active"), which assumed the pre-prepped
state; the restored state is the actual pre-run state.

## 4. The two runs

Command (identical except state/target/run-id; `--provider mock`):

```bash
cd ~/fusion-v2-demo-repo/experiments/fusion-v2
python3 cli.py demo --case CVE-2021-24917 --state vuln \
  --target http://127.0.0.1:8830 --allow-native-tools --provider mock \
  --nuclei-binary ~/nuclei-pinned/nuclei \
  --wpscan-binary ~/demo-24917/bin/wpscan-dbhome \
  --run-id demo-24917-live-vuln
# fixed: --state fixed --target http://127.0.0.1:8831 --run-id demo-24917-live-fixed
```

`--wpscan-binary` points at a **thin wrapper** (`~/demo-24917/bin/wpscan-dbhome`,
not in this repo) that links the prepared `~/.wpscan` DB into the runner's isolated
per-attempt `HOME` and then `exec`s `/usr/local/bin/wpscan`. The runner isolates
`HOME`, and WPScan resolves its DB from `Dir.home`; without the link the scan
aborts. The wrapper changes no argument and the runner still verifies
`wpscan --version = 3.8.28`.

| Run | Verdict | B | P_i | run_status | any_partial | n_tool_errors | tool_failures |
|---|---|---|---|---|---|---|---|
| `demo-24917-live-vuln` | **Applicable** | True | True (`p_secret_login_configured=True`) | `completed` | `false` | 0 | `[]` |
| `demo-24917-live-fixed` | **Not Applicable** | False (branch a from version 1.9.1) | Unknown (nuclei no-match = abstention) | `completed` | `false` | 0 | `[]` |

Both runs: `tools.wpscan.fixture=false`, `tools.wpscan.is_live=true`,
`tools.nuclei.is_live=true`; `scripted_sequence.not_a_free_planner=true`;
`--provider mock`, `deepseek_calls=false`; rc=0.

## 5. Real tool output (this is the evidence to replace the WPScan fixture with)

### 5.1 WPScan 3.8.28 (standalone, passive; `standalone-wpscan/`)

| Build | WPScan file | WP core | `wps-hide-login` |
|---|---|---|---|
| 1.9 (8830) | `wpscan-19.json` | `6.1.1`, `found_by: Rss Generator (Passive Detection)` | **absent** (`plugin_present=false`) |
| 1.9.1 (8831) | `wpscan-191.json` | `6.1.1`, `found_by: Rss Generator (Passive Detection)` | **absent** (`plugin_present=false`) |

WPScan *did* detect `ultimate-member`, `woocommerce`, `woocommerce-payments`
(front-end assets). It did **not** detect `wps-hide-login`: in passive mode WPScan
only reads the homepage/404 page/headers/comments/body patterns; the
`KnownLocations` finder (which would probe `/wp-content/plugins/<slug>/readme.txt`)
is `aggressive`-only and the pinned policy forbids it. **So WPScan emitted no plugin
version — reported as Unknown, never as "safe" and never back-filled from the
recon readme.** The version in the demo verdict comes from the recon step
(`observe_plugin_readme_version`), which is the *same readme source*
(`same-readme:plugin_readme`), so the two are one source and are not counted as
independent.

> Consequence for the fixture plan: the simulated WPScan fixture (1.9 / 1.9.1) is not
> what a pinned passive WPScan run produces on these builds. Before swapping the
> fixture, the researcher must decide whether (a) the demo keeps `WPScan=Unknown`
> and the `validation_basis` notes "passive WPScan cannot witness this plugin", or
> (b) the pin/validation is widened (new decision) — not done here.

### 5.2 nuclei v3.11.1 (pinned template; `standalone-nuclei/`)

| Build | `nuclei.jsonl` | `rr/http` Location |
|---|---|---|
| 1.9 (8830) | 1 match | `HTTP/1.1 302 Found` … `Location: http://127.0.0.1:8830/?rqsecret&redirect_to=%2Fwp-admin%2Fsomething&reauth=1` |
| 1.9.1 (8831) | empty (0 bytes) | `HTTP/1.1 302 Found` … `Location: http://127.0.0.1:8831/?404` |

`redirect_followed=false` (no `-follow-redirects`); the no-match on 1.9.1 is an
**Unknown** (abstention), not `False`. Note the CLI's printed/trace excerpt redacts
the secret slug to `?[REDACTED]`; the raw `rr/http` capture keeps `rqsecret`.

## 6. Trace (3 steps + verifier) — summary

| Step | check_id | Tool | Raw ref | Claim | Verifier |
|---|---|---|---|---|---|
| 1 recon | `observe_plugin_readme_version` | `live-http-1`, live | `raw/<asm>/observe_plugin_readme_version-0.txt` | `p_version_observed=True`, version `1.9` (vuln) / `1.9.1` (fixed), accepted | contract `true_when` matched; hash/scope/G7 ok; independent **true**; group `same-readme:plugin_readme` |
| 2 specialist | `wpscan_24917_version` | `wpscan 3.8.28`, live, passive | `tools/…/wpscan.json` | `Unknown` (abstention, `plugin_presence: absent`), accepted | `ambiguity_when` matched; independent **false** (same readme source) |
| 3 nuclei | `nuclei_24917` | `nuclei v3.11.1`, live, pinned template/binary sha | `tools/…/rr/http/*.txt` | vuln: `True` (`dsl:pass,word:pass`); fixed: `Unknown` (`word:fail`, no match), accepted | contract `true_when` matched (vuln) / abstention (fixed); hash/scope/G7 ok; independent true |

Verdict rule: vuln → `B=True ∧ P_i(path_referer_disclosure)=True` ⇒ **Applicable**;
fixed → `B=False` (version 1.9.1, branch a) ⇒ **Not Applicable**, P_i left Unknown.

**Trace-integrity finding (not a verdict error).** Because step 1 and step 2 map to
the same assertion and the same source group, the merged assertion record
`rec-000013` keeps the recon value `True` (it `supersedes rec-000008`) but its
`evidence[]`/`reason` describe only the WPScan **Unknown** claim. In
`decisions.json` the fixed decision's `decisive_evidence` for `p_version_observed`
therefore shows `value: True` next to the WPScan abstention reason ("no decisive
evidence"), while the actual B=False derivation used version `1.9.1` from the recon
claim. The step-level `demo-trace.json` is correct; only the merged ledger record /
`decisive_evidence` view is misleading. Flagged for the researcher — no code, rule
or contract was changed.

## 7. Deviations from `DEMO-24917.md`

1. **WPScan was not installed** on the VM; installed as gem 3.8.28 (see §1).
   `WPSCAN_BINARY` defaults to `/usr/bin/wpscan`, so `--wpscan-binary` was used.
2. **WPScan DB was absent**; one `wpscan --update` setup call (not a target action).
3. **Runner `HOME` isolation vs WPScan DB path**; thin wrapper used to link the DB
   into the attempt home. No argv change.
4. **`wp-cli` is not in the WordPress image**; read-only `php -r` equivalents were
   used for plugin list / `whl_page` (the preflight commands in the doc assume `wp`).
5. **Plugin was inactive at start** (benchmark-ready state). The documented
   readiness toggle (`activate wps-hide-login → run → restore active_plugins exact`)
   was applied and reverted.
6. **WPScan passive cannot witness the plugin** → WPScan version = Unknown
   (§5.1). This is the first measured consequence of the pinned passive argv.
7. `demo-report.json` `evidence_labels.recon` is the hard-coded string "saved HTTP
   capture (D-042 captures-v4 readme)" even in live mode; the trace shows the real
   `live-http` acquisition. Cosmetic mislabel, flagged.

## 8. File inventory

```
standalone-wpscan/wpscan-19.json          real WPScan 3.8.28 output, 1.9 build (8830)
standalone-wpscan/wpscan-191.json         real WPScan 3.8.28 output, 1.9.1 build (8831)
standalone-nuclei/nuclei-19.jsonl         1 match (8830)
standalone-nuclei/rr-19/rr/http/*.txt     raw request/response, 8830
standalone-nuclei/nuclei-191.jsonl        empty (8831)
standalone-nuclei/rr-191/rr/http/*.txt    raw request/response, 8831
cli-logs/{vuln,fixed}.stdout.json         CLI stdout (JSON report) per run
cli-logs/{vuln,fixed}.stderr.txt          CLI stderr per run (empty)
../runs/demo-24917-live-vuln/             full run bundle (report/trace/ledger/provenance/raw/tools)
../runs/demo-24917-live-fixed/            full run bundle
```

Per-file sha256: `SHA256SUMS` in this directory — paths are relative to
`experiments/fusion-v2/` and include the two run bundles; verify with
`cd experiments/fusion-v2 && sha256sum -c native-24917-2026-11-06/SHA256SUMS`.

Note: `experiments/fusion-v2/runs/*` is git-ignored by design (`runs/.gitignore`),
so the two run bundles are stored there (canonical demo paths) but will not be
committed unless the researcher copies them into a tracked directory.

Three artifacts are intentionally **empty/absent**: `nuclei-191.jsonl` is a 0-byte
file (a valid no-match, not a missing capture), and both `stderr` logs are empty.
