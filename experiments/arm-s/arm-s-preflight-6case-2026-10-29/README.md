# Arm S preflight — six cases on `labtest` (collector validation)

- **run_id:** `arm-s-preflight-6case-2026-10-29`
- **Date (UTC):** 2026-10-29, 12:58Z–13:12Z
- **Host:** `labtest@192.168.153.141` (Ubuntu 24.04, Docker 29.8.2). **Loopback only.**
- **Scope authority:** `reviews/Phe_duyet_scope_preflight_Arm_S_6ca_2026-10-29.md` (D-056)
  overrides the draft plan; protocol/schema frozen by D-055.
- **Purpose:** validate the **collector** (instance/tree/state identity, provenance,
  `negative` vs `unavailable` vs `ambiguous` vs `state_mismatch`, restore). This is
  **not** a performance evaluation: no TP/recall/response gate, no benchmark, no
  label/mapping/metric change, no PoC/payload/CGI/upload/marker.

## Frozen references verified in this run

| Artifact | sha256 |
|---|---|
| `notes/collector-mapping-30cve.md` (frozen mapping) | `fb1d78ea18d631abb6a093296d40a71d3bf81959ef2f20b063d657be492106fb` (unchanged) |
| `experiments/methods/data/cases.json` | `758324e7f4719af7e318bf29edab41f58b09f222f620fa87853f507a5c6bd50a` (unchanged) |
| `notes/arm-s-collector-spec-draft-2026-10-29.md` rev.3 (D-055) | `de3ff7e53bcad4876c8aa9d619a8df2f10140ea5f19302be8353468b2a47e540` (unchanged) |
| Scope review (D-056) | `e86f682cc97a7f520cb73a5d09773d3d01f0f5d63138878b2b90eb22ffa12575` |
| Plan (post-addendum file) | `9fb8faa0488b59a29cc81f30ede498f044ccd0a7089e2076a28f6d5d03af27c9` (pre-review draft hash cited in the plan was `4ff4842d…`; the file was amended with the D-056 banner afterwards) |

## Instances (verified live, not from READMEs)

| Case | Container | Port (host) | Image digest (identifier only) | Served tree | Version read |
|---|---|---|---|---|---|
| `CVE-2024-10924__9_1_1_1_2fa_on` | `pilot-wp-vuln` | 127.0.0.1:8081 | `sha256:43693c77…` | bind `/home/labtest/pilot-lab/wordpress/vuln/html` → `/var/www/html` | Really Simple Security **9.1.1.1**, WP 6.7.1 |
| `CVE-2024-10924__9_1_1_1_2fa_off` | `pilot-wp-vuln` (same container, different state) | 127.0.0.1:8081 | same | same | 9.1.1.1 |
| `CVE-2024-10924__9_1_2_2fa_on_fixed` | `pilot-wp-fixed` | 127.0.0.1:8082 | `sha256:43693c77…` | bind `/home/labtest/pilot-lab/wordpress/fixed/html` → `/var/www/html` | Really Simple Security **9.1.2**, WP 6.7.1 |
| `CVE-2020-12640__config_off` | `b4-rc-1443` | 127.0.0.1:8841 | `sha256:0ee2f1b7…` (1.4.3) | volume → `/var/www/html` | Roundcube **1.4.3** |
| `CVE-2020-12640__config_on_vuln` | *(no clone created — P-B gate failed)* | — | image `sha256:0ee2f1b7…` only | — | not collected |
| `CVE-2020-12640__config_on_fixed` | `b4-rc-1444` (declared state absent) | 127.0.0.1:8842 | `sha256:de8facfa…` (1.4.4) | volume → `/var/www/html` | Roundcube **1.4.4** |

`{{CTL}}` resolved to **`apache2ctl`** in all four containers (`httpd`, `wp`, `mysql`
are MISSING in the app images; `php` present). Docroot `/var/www/html` was confirmed
from `apache2ctl -S` **and** the loaded vhost/include graph
(`/etc/apache2/sites-enabled/000-default.conf` → `DocumentRoot /var/www/html`), then
`readlink -f`. No Alias directive exists for any probed path. No Apache reload/restart
was performed.

O1 reads use the pinned `wordpress:cli-php8.2@sha256:b99fac44…` image with the docroot
mounted **read-only** and DB credentials passed by `-e VAR` from the container's own
environment (never on a command line and never in a record).

## Result per case

| Case | State before → after | Facts (derived) | Config ↔ HTTP | Restore |
|---|---|---|---|---|
| `9_1_1_1_2fa_on` | ON → ON (no change) | `version=9.1.1.1`; `p_2fa_enabled=true`; `p_skip_onboarding_route.route_present=true` | agree (both ON / 400 `rest_missing_callback_param`) | n/a (no state touched) |
| `9_1_1_1_2fa_off` | ON → (P-A) OFF → restored **ON** | `version=9.1.1.1`; `p_2fa_enabled=false`; `route_present=false` | agree (both OFF / 404 `rest_no_route`) | **OK**: hash `bb43ce8c…` = pre-change baseline (`restore_exact: true`) |
| `9_1_2_2fa_on_fixed` | ON → ON (no change) | `version=9.1.2`; `p_2fa_enabled=true`; `route_present=true` | agree (400 `rest_missing_callback_param`) — route presence only, does **not** distinguish patched behaviour | n/a |
| `12640__config_off` | default (no installer) → unchanged | `version=1.4.3`; `p_installer_public.public=false` (dir absent + 404 + `enable_installer=false` default) | agree (absent / 404 generic) | n/a (read only) |
| `12640__config_on_vuln` | — | **PENDING**: no instance, facts not collected | — | n/a |
| `12640__config_on_fixed` | declared config-on **absent** → unchanged | **PENDING** (state mismatch, P-B gate failed) | 404 observed, recorded | n/a |

### Disagreements

None between configuration and HTTP for the four collected cases. Two
**non-disagreements worth flagging**:

1. `9_1_2_2fa_on_fixed` returns `400 rest_missing_callback_param` for the same
   parameter-less probe as the vulnerable build. That is expected for **route presence**
   (C-11) and must not be read as "fixed build behaves like vulnerable"; the probe
   carries no `user_id`/`login_nonce`, so the handler is never reached.
2. `12640__config_on_fixed` declares `config_on` but the served instance has **no**
   `installer/` directory and returns 404 — a genuine `state_mismatch` that was
   recorded, not repaired.

## Pending / skipped (no scope expansion)

- `CVE-2020-12640__config_on_vuln` and `CVE-2020-12640__config_on_fixed`: **pending**.
  The P-B gate fails on two independent grounds (see `prep/P-B/BLOCKER.md`):
  1. **No version-matched installer source.** The pinned `roundcube/roundcubemail`
     images are **dist** builds: `find / -maxdepth 6 -type d -name installer` is empty
     and `/usr/src/roundcubemail` has no `installer/` for either 1.4.3 or 1.4.4; no
     local release archive exists on the VM. D-056 §5: no source ⇒ stop the case, do
     not substitute a fixture.
  2. **No isolated DB recipe.** A clone may not share `b4-db`/credentials/writable
     state, and creating a new DB service/schema is out of scope.
  No clone was created; nothing was copied; the original instances are unchanged
  (installer still absent, config mtimes `2026-10-07` / `2026-10-28`, config hashes
  recorded post-run).

## Loopback-only confirmation

`ss -tlnp` before (`b0_net_loopback_before`) and after (`b0_net_loopback_after`):
identical listener set. Every published port of the six cases is
`127.0.0.1:<port>` (`b0_net_ports_targets`: `HostIp=127.0.0.1`). The only non-loopback
listener is the host's own `sshd` on `0.0.0.0:22` — not a lab application.

## Counts (actual, not nominal)

- **77 records**: 57 `server-read`, 11 `deployment-definition`, 9 `http`
  (5 of the 77 are P-A prep records under `prep/P-A/records/`).
- Fact-level reads actually executed: **27** — 23 `server-read` (10924: 5 per state ×3
  = D1–D4 + O1; 12640 `config_off`: R1–R7 + R7b) and **4 `http`** (3× H1, 1× R8). The
  remaining records are discovery (Block 0), state verification, restore verification
  and two P-B source probes. The nominal 42 (36 server + 6 HTTP) covers six cases;
  because two 12640 cases are pending, their nominal reads were not executed.
- HTTP requests: at most 3 per case (limit 20). Every request has `--max-time 10` in
  argv, bounded redirects (`--max-redirs 3`, 0 hops observed), and `url_effective`
  verified inside the loopback origin.

## Known limits

- O1 reads the **stored** option with `--skip-plugins --skip-themes`. This is the raw
  stored configuration, not a plugin-filtered effective value; the limitation is in
  every O1 `meta.json`. O1 and H1 are different channels and are **not** treated as two
  independent votes.
- `p_installer_public` for `config_off` is negative from **absence** evidence; the 404
  record alone is marked `ambiguous` per C-05.
- `wp`/`mysql` are absent in the app images, so O1 depends on the pinned wp-cli image;
  it is a read-only mount of the served tree plus the shared `pilot-db` connection.
- Block-0 records use `case_id = "_shared"`; they are discovery/state records, not
  facts (`fact_ids: []`).

## Layout / reproduction

```
records/<record_id>/{cmd,stdout,stderr,rc}.txt + meta.json
prep/P-A/records/<record_id>/…        P-A state-changing step (state_effect: changed)
prep/P-A/{CHANGES.md,baseline_rsssl_options.json}
prep/P-B/BLOCKER.md
derived/<case>.<fact>.json
MANIFEST.json / MANIFEST.md
tools/{collect.py,finalize.py,build_manifest.py,redact_env.py,o1_read.php,
       p_a_apply_off.php,p_a_restore.php}
```

`tools/collect.py` is a thin SSH runner: it records the exact remote command string,
the raw streams and a `PENDING_REVIEW` meta; `tools/finalize.py` is run **after**
reading the raw streams and writes the D-055 §2.1 status and optional derived fact.
Scripts were copied to `/tmp/arm-s-tools/` on the VM (scratch, no credentials) and are
reproduced from this directory. VM password is not stored anywhere in this run.
