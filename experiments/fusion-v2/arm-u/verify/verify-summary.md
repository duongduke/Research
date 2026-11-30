# Arm U · Phase-1 — verification summary (PASS/FAIL)

Date: 2026-11-07. Scope: Phase-1 only (two CVE-2021-24917 clones + Host-routed ingress).
Evidence: `evidence/` (initial), `evidence-final/` (after restore), files referenced per row.

## Step 2 — scanner → ingress → fixture

| # | Assertion | Expected | Observed | Result | Evidence |
|---|---|---|---|---|---|
| 1 | `case-s7h.lab.test` serves WPS Hide Login **1.9** | `Stable tag: 1.9` | `Stable tag: 1.9` (200, 13053 B) | **PASS** | `evidence/s7h-readme.txt`, `evidence-final/s7h-readme.txt` |
| 2 | `case-scm.lab.test` serves WPS Hide Login **1.9.1** | `Stable tag: 1.9.1` | `Stable tag: 1.9.1` (200, 13201 B) | **PASS** | `evidence/scm-readme.txt`, `evidence-final/scm-readme.txt` |
| 3 | Two hostnames hit **different** fixtures | 1.9 ≠ 1.9.1 | different tag + different ETag/Content-Length | **PASS** | `evidence/fixture-difference.txt` |
| 4 | `/wp-login.php` → 301, Location on the scanner origin | `http://case-<t>.lab.test:18080/…` | s7h: `http://case-s7h.lab.test:18080/-/-/…`; scm: `http://case-scm.lab.test:18080/-/-/…` | **PASS** | `evidence/*-wp-login.txt` |
| 5 | vuln `options.php` + Referer → 302 with `?rqsecret&redirect_to=` and `reauth=1` | 302 | `…:18080/?rqsecret&redirect_to=http%3A%2F%2Fcase-s7h.lab.test%3A18080%2Frq-c1-random-referer&reauth=1` | **PASS** | `evidence/s7h-options-php.txt` |
| 6 | fixed `options.php` + Referer → 302 ending `?404` | 302 | `http://case-scm.lab.test:18080/?404` | **PASS** | `evidence/scm-options-php.txt` |
| 7 | No backend-port leak (`18830`/`18831`/`13330`) in any response | absent | absent from all captures (negative control fires) | **PASS** | `evidence/leak-check.txt` |
| 8 | Ingress binds **loopback :80** only; backends loopback only | `127.0.0.1:80` | `127.0.0.1:80`, `127.0.0.1:18830/18831/13330` | **PASS** | `evidence/labtest-state-after.txt` |
| 9 | Backend/DB ports unreachable from the scanner | closed | 18830/18831/13330/18029/18030 all closed; only 18080 open | **PASS** | `evidence/ingress-behaviour.txt` §3 |
| 10 | Deliverable `case-ops.sh verify` (both cases) | exit 0 | 11/11 PASS each, exit 0 | **PASS** | `evidence/caseops-verify-s7h.txt`, `…-scm.txt` |

## Step 3 — restore isolation

| # | Assertion | Expected | Observed | Result | Evidence |
|---|---|---|---|---|---|
| 11 | Baseline captured for both cases | 1.9 / 1.9.1, 301 / 301, `?rqsecret…` / `?404` | as expected | **PASS** | `evidence/step3-a-baseline.txt` |
| 12 | Mutating s7h is observable | plugin `inactive` | `inactive`; `/wp-login.php` 200 (was 301); `options.php` Location `…/wp-login.php?redirect_to=…` (no `rqsecret`) | **PASS** | `evidence/step3-b-mutate-s7h.txt`, `evidence/step3-c-during-mutation.txt` |
| 13 | Sibling `case-scm` **unchanged** while s7h is mutated | 1.9.1, 301, `?404`, plugin active | 1.9.1, 301 `…case-scm…:18080/-/-/…`, `?404`, plugin active 1.9.1, siteurl/home unchanged | **PASS** | `evidence/step3-c-during-mutation.txt`, `evidence/step3-b-mutate-s7h.txt` |
| 14 | Restore s7h (plugin re-activate) keeps its ingress URL | `siteurl`/`home` = `http://case-s7h.lab.test:18080` | unchanged; plugin active 1.9; `whl_page=rqsecret` | **PASS** | `evidence/step3-d-restore-s7h.txt` |
| 15 | Final state: both correct, no leak | 1.9 / 1.9.1 | 1.9 / 1.9.1, no backend port | **PASS** | `evidence-final/` |
| 16 | `case-ops.sh restore` sibling-invariance assertion | sibling unchanged | `PASS sibling CVE-2021-24917__fixed unchanged…`, exit 0 | **PASS** (with caveat below) | `evidence/ops-restore-roundtrip.txt` |

## Caveats / not-asserted

- **Caveat on #16:** `case-ops.sh restore` implements the *pilot* restore
  (`siteurl` → `http://127.0.0.1:1883x`). While the ingress is serving, the backend
  then returns `Location: http://case-s7h.lab.test:18830/…`, i.e. the backend port
  becomes visible to the scanner. It is a teardown operation; the isolation test in
  #14 used the task's restore semantics (plugin state only, URL kept). s7h was
  returned to the ingress URL with `case-ops.sh s7h start` and re-verified (11/11 PASS).
- **GT leak, not an ingress defect:** `blogname` is `B2 v` / `B2 f` (inherited from
  the b2 fixtures) and appears in page titles, so `/` reveals vuln/fixed despite the
  opaque hostname. Reported for a Phase-2 decision; not modified.
- **Unknown `Host`** falls back to the first `server` block (s7h = vuln), as
  documented in the ingress config; a catch-all block is a Phase-2 proposal.
- The Phase-1 gate (§6) also lists the 70-case table, anchors and `pytest`; those
  were produced in the workspace by the parent task and are **not** re-verified here.
- No benchmark, no GT/mapping/methods/metrics change, no freeze-manifest overwrite,
  no git commit.
