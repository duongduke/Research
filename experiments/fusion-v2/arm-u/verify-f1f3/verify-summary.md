# F1–F3 verify summary — CVE-2021-24917 pair (Arm U)

Verdict: **F1 PASS · F2 PASS · F3 PASS.** No benchmark run; Phase-1 evidence untouched.
UTC capture window: `2026-11-06T18:53Z – 19:02Z` (workspace local date 2026-11-07).

## F1 — neutral title + artificial-label scan (D-077.1)

| # | Assertion | Observed | Result |
|---|---|---|---|
| F1-1 | `blogname` set to one fixed neutral value on **both** clones | `wp_pilot24917_v`: `B2 v` → **`WordPress`**; `wp_pilot24917_f`: `B2 f` → **`WordPress`** (`03`, `04`) | **PASS** |
| F1-2 | `scan-labels.sh` on `case-s7h.lab.test:18080` exits **0** | `RESULT: PASS`, `EXIT=0`; home + feed body/title clean (`05`) | **PASS** |
| F1-3 | `scan-labels.sh` on `case-scm.lab.test:18080` exits **0** | `RESULT: PASS`, `EXIT=0`; home + feed body/title clean (`06`) | **PASS** |
| F1-4 | home `<title>` free of `B2 v`/`B2 f` | both: `<title>WordPress</title>`; 0 matches (`07`) | **PASS** |
| F1-5 | RSS `<title>` free of `B2 v`/`B2 f` | `/feed/` serves the home page under plain permalinks → script fallback `/?feed=rss2` = `<title>WordPress</title>`; 0 matches (`07`) | **PASS** |
| F1-6 | version signal still observable | readme `Stable tag: 1.9` (s7h) / `1.9.1` (scm) through ingress (`08`) | **PASS** |
| F1-7 | disclosure signal still observable | `/wp-admin/options.php` + Referer → **302**, `Location` s7h `…/?rqsecret&redirect_to=…&reauth=1`, scm `…/?404` (`08`) | **PASS** |
| F1-8 | no backend-port leak | `18830/18831/13330` absent from headers+body; negative control fires (`08`) | **PASS** |
| F1-9 | original `b2-*` untouched | b2 titles still `B2 v`/`B2 f`, containers `StartedAt 14:35Z` (not restarted), b2 DBs still `B2 v`/`B2 f` (`18`) | **PASS** |

## F2 — nginx `default_server` → 421 (D-077.2)

| # | Assertion | Observed | Result |
|---|---|---|---|
| F2-1 | assigned host still routes to its fixture | `case-s7h` → **200**, WP body; `case-scm` → **200**, WP body (`09`) | **PASS** |
| F2-2 | unknown Host → **421** | `case-zzz.lab.test` → **421**, 173 B `<title>421 Misdirected Request</title>` (`09`) | **PASS** |
| F2-3 | second unknown Host → **421** | `case-qqq.lab.test` → **421** (`09`) | **PASS** |
| F2-4 | unknown Host is **not forwarded** | 421 body has no `wp-content`/`wp-includes`/WP generator/title; `Server: nginx/1.26.3` (not the backend `Apache/2.4.54`) (`09`) | **PASS** |
| F2-5 | unknown Host also caught via raw `Host:` header | `GET 127.0.0.1:18080/` + `Host: case-zzz.lab.test:18080` → **421** (`09`) | **PASS** |

## F3 — `restore` vs `teardown`, sibling isolation (D-077.3)

| # | Assertion | Observed | Result |
|---|---|---|---|
| F3-1 | dirty one case | s7h: `blogname=B2 v`, plugin `inactive/1.9`; scanner sees `<title>B2 v</title>` (`10`) | **PASS** |
| F3-2 | `restore` returns s7h to ready | plugin `inactive → active 1.9`, `blogname B2 v → WordPress`, `whl_page=rqsecret`, `siteurl/home=http://case-s7h.lab.test:18080`; `EXIT=0` (`11`) | **PASS** |
| F3-3 | sibling unchanged throughout | scm: plugin `active/1.9.1`, `blogname=WordPress`, `whl_page=rqsecret`, ingress siteurl/home; readme `1.9.1`; `options.php` → 302 `?404`; `scan-labels` exit 0 (`10`, `12`) | **PASS** |
| F3-4 | `restore` fails loudly if sibling changed | smoke test: `restore sibling changed -> fail rc=1` + `ERROR: sibling … changed during restore` + `FAIL sibling … changed`; **43/43 PASS** (`12-f3-restore-failloud-smoke.txt`) | **PASS** |
| F3-5 | `teardown` is separate and warns | `siteurl/home → http://127.0.0.1:18830`, explicit "NEVER run between benchmark runs" warning; sibling unchanged (`13`) | **PASS** |
| F3-6 | teardown consequence observed | scanner then sees backend port: `Location: http://127.0.0.1:18830/…` (options.php) and `…:18830/…` (wp-login); `GET /` → 301 (`13`) | **PASS** |
| F3-7 | `restore` after teardown → ready | `127.0.0.1:18830 → http://case-s7h.lab.test:18080`; all ready assertions PASS (`14`) | **PASS** |
| F3-8 | `case-ops.sh verify` on both tokens | s7h **18/18 PASS** exit 0; scm **18/18 PASS** exit 0 (`15`, `16`) | **PASS** |

> "11/11" in the task refers to the Phase-1 checklist; the F1–F3 revision of
> `case-ops.sh verify` runs **18** checks (original 11 + neutral-title/RSS checks +
> sibling invariance). All original 11 are present and pass.

## Cross-cutting

| # | Assertion | Observed | Result |
|---|---|---|---|
| X-1 | loopback only | labtest: `127.0.0.1:80/13330/18830/18831`; no non-loopback published port; scanner sees only `127.0.0.1:18080` (`00`, `01`) | **PASS** |
| X-2 | synced files identical workspace ↔ VM | sha256 equal for all three files (`01`) | **PASS** |
| X-3 | Phase-1 evidence intact | `../verify/SHA256SUMS`: 45/45 `OK`, exit 0 (`17`) | **PASS** |
| X-4 | no CGI / no RCE / no Internet exposure | only HTTP GETs + wp-cli option/plugin state; no payload, no CGI, no external target | **PASS** |
| X-5 | no benchmark, no frozen-artifact change | none run; `cases.json`/mapping/snapshot/labels untouched | **PASS** |

## Deviations

1. `scan-labels.sh` has no `--resolve`; the scanner host has no `case-*.lab.test`
   `/etc/hosts` entry and no non-apt sudo. Used the unchanged script + a `curl`
   shim injecting `--resolve` (`05a`). The script's documented
   `ARMU_SCAN_HOST` + `127.0.0.1:18080` mode is equivalent.
2. `/feed/` returns the home page (plain permalinks); the script's documented
   `/?feed=rss2` fallback is used. Both were checked manually.
3. `teardown` and the dirty state were intentionally exercised on **s7h only**;
   `scm` was never mutated (asserted before/after and at the end).
4. No ops-script bug found. Minor cosmetic: the "B2 v|B2 f present?" line in `12`
   prints nothing when there is no match (pipeline exit status from `uniq`, not
   `grep`); the scan-labels exit code is the authoritative check.
