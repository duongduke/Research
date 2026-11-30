# `verify-gate65` — re-verification of all 65 scored Arm U cases (D-079.1 / D-079 exec step 5)

> **Evaluator-side artifact.** Contains hostnames/tokens → case/container. Do not hand to the scanner.

- Date: **2026-11-09** · host `labtest@192.168.153.141` · loopback only (`127.0.0.1:80` ingress, `Host:` routing)
- Scope: the **65 scored** cases from `phase2/plan-phase2.json` (the non-scored `9k3` excluded).
  `9k3` is `CVE-2019-6341__unresolved` (`scored:no`, no GT, no clone) and is the only case
  that still carries `manual` gates; it was **not** run here.
- Command per case: `./case-gate.sh <token> gate` (strict pre-run gate), output captured in `logs/<token>.log`.
- Gate spec: `../ops/gate-spec.json` sha256 `3366122bd612dcee47aef7141a9329777095be22d1daba8747a57a2ba3ffd948`
  (66 cases: 45 `evaluator` + 2 `manual` gates; `conflicts: []`).
- Tool: `../ops/case-gate.sh` sha256 `bd48e89b7139744b6fd414e82be7948876f34c880cc85973b69e49fc7cdc16d4`.
- Preflight evidence: `../ops/preflight-evidence.json` sha256 `66e3a3785c5517e6361baa4fadff874ccb0a26eb16241dd6005d45deaee1da62`.

## No blanket override

`ARMU_GATE_ALLOW_MANUAL` was **not** set at any point. The runner explicitly `unset`s it before
the loop and records `ARMU_GATE_ALLOW_MANUAL=<unset>` (`env-check.txt`). Nothing in
`lab.env`, `armu-greenmail.env`, `~/.bashrc`, `~/.profile` or the `ops/` scripts sets it
(`grep` → only `case-gate.sh` reading it with default `0`). Every scored case reported
`MANUAL=0`, so no `gate` result depended on a manual item or an override.

## Result

**62 PASS (rc 0) / 3 FAIL (rc 1) / 0 blocked-by-MANUAL** over 65 scored cases.

> **Update 2026-11-09 (post-repair re-run of `8t9`):** after `chmod 666` on the clone's
> `administrator/logs/error.php`, `8t9` re-gated at **PASS=6 / FAIL=0 / MANUAL=0** with
> `config_probe[...] -> 401` (log `logs/8t9.log`, rc 0; the failing log is kept as
> `logs/8t9.log.bak-fail`; `summary.tsv` row updated). Effective state: **63 PASS / 2 FAIL**.
> The 2 remaining failures are exactly the CVE-2021-42013 pair (`acb`, `8am`), excluded from
> this pass's denominator as `pending-equivalence`/`not_run` by **D-080**. The final 63-case
> PASS set is frozen in `final-63-pass.tsv` (see the last section).

| token | case_id | group | container | verdict | rc | PASS/FAIL/MANUAL | failing check(s) |
|---|---|---|---|---|---|---|---|
| `bth` | CVE-2014-3704__fixed | drupal7 | `armu-bth` | PASS | 0 | 6/0/0 | — |
| `j33` | CVE-2014-3704__vuln | drupal7 | `armu-j33` | PASS | 0 | 6/0/0 | — |
| `8r5` | CVE-2015-3440__fixed | wp_core | `armu-8r5` | PASS | 0 | 6/0/0 | — |
| `dkg` | CVE-2015-3440__vuln | wp_core | `armu-dkg` | PASS | 0 | 6/0/0 | — |
| `vrs` | CVE-2017-1001000__fixed | wp_core | `armu-vrs` | PASS | 0 | 5/0/0 | — |
| `q7r` | CVE-2017-1001000__vuln | wp_core | `armu-q7r` | PASS | 0 | 5/0/0 | — |
| `tp8` | CVE-2018-7600__fixed | drupal8 | `armu-tp8` | PASS | 0 | 6/0/0 | — |
| `bpv` | CVE-2018-7600__vuln | drupal8 | `armu-bpv` | PASS | 0 | 6/0/0 | — |
| `8wr` | CVE-2018-7602__fixed | drupal7 | `armu-8wr` | PASS | 0 | 6/0/0 | — |
| `zm4` | CVE-2018-7602__vuln | drupal7 | `armu-zm4` | PASS | 0 | 6/0/0 | — |
| `w33` | CVE-2019-10692__fixed | wp_plugin | `armu-w33` | PASS | 0 | 7/0/0 | — |
| `w8p` | CVE-2019-10692__vuln | wp_plugin | `armu-w8p` | PASS | 0 | 7/0/0 | — |
| `gc9` | CVE-2019-6340__both_off_869 | drupal8 | `armu-gc9` | PASS | 0 | 7/0/0 | — |
| `dnw` | CVE-2019-6340__rest_off_jsonapi_on_869 | drupal8 | `armu-dnw` | PASS | 0 | 8/0/0 | — |
| `9j6` | CVE-2019-6340__rest_on_8610_fixed | drupal8 | `armu-9j6` | PASS | 0 | 7/0/0 | — |
| `7fq` | CVE-2019-6340__rest_on_869 | drupal8 | `armu-7fq` | PASS | 0 | 7/0/0 | — |
| `ycj` | CVE-2019-8942__fixed | wp_core | `armu-ycj` | PASS | 0 | 6/0/0 | — |
| `3mk` | CVE-2019-8942__vuln | wp_core | `armu-3mk` | PASS | 0 | 6/0/0 | — |
| `8a9` | CVE-2020-12625__1_4_3 | roundcube | `armu-8a9` | PASS | 0 | 7/0/0 | — |
| `e5d` | CVE-2020-12625__1_4_4_fixed | roundcube | `armu-e5d` | PASS | 0 | 7/0/0 | — |
| `fpf` | CVE-2020-12640__config_off | roundcube | `armu-fpf` | PASS | 0 | 6/0/0 | — |
| `m89` | CVE-2020-12641__config_off | roundcube | `armu-m89` | PASS | 0 | 6/0/0 | — |
| `epb` | CVE-2020-13671__config_off | drupal8 | `armu-epb` | PASS | 0 | 7/0/0 | — |
| `mcv` | CVE-2020-13671__config_on_fixed | drupal8 | `armu-mcv` | PASS | 0 | 7/0/0 | — |
| `38d` | CVE-2020-13671__config_on_vuln | drupal8 | `armu-38d` | PASS | 0 | 7/0/0 | — |
| `m3s` | CVE-2020-25213__fixed | wp_plugin | `armu-m3s` | PASS | 0 | 8/0/0 | — |
| `285` | CVE-2020-25213__vuln | wp_plugin | `armu-285` | PASS | 0 | 7/0/0 | — |
| `xem` | CVE-2021-23017__backport_na_a | nginx | `armu-xem` | PASS | 0 | 6/0/0 | — |
| `scm` | CVE-2021-24917__fixed | wp_plugin | `armu-pilot24917-fixed` | PASS | 0 | 7/0/0 | — |
| `s7h` | CVE-2021-24917__vuln | wp_plugin | `armu-pilot24917-vuln` | PASS | 0 | 7/0/0 | — |
| `83x` | CVE-2021-29447__fixed | wp_core | `armu-83x` | PASS | 0 | 7/0/0 | — |
| `qv8` | CVE-2021-29447__vuln | wp_core | `armu-qv8` | PASS | 0 | 7/0/0 | — |
| `83w` | CVE-2021-41773__default_249 | httpd | `armu-83w` | PASS | 0 | 6/0/0 | — |
| `76a` | CVE-2021-41773__fixed_251 | httpd | `armu-76a` | PASS | 0 | 6/0/0 | — |
| `5tm` | CVE-2021-41773__weakened_249 | httpd | `armu-5tm` | PASS | 0 | 6/0/0 | — |
| `8am` | CVE-2021-42013__fixed | httpd | `armu-8am` | **FAIL** | 1 | 5/1/0 | config_probe[GET /cgi-bin/%%32%65%%32%65/rq-c1-marker.txt] marker-equivalence: ingress(status=400 body=b32689ac8b00) != direct(status=400 body=a5c402fa795a) [D-078.2] |
| `acb` | CVE-2021-42013__vuln | httpd | `armu-acb` | **FAIL** | 1 | 5/3/0 | config_probe[GET /cgi-bin/%%32%65%%32%65/rq-c1-marker.txt] -> 400 (expected 200); config_probe[GET /cgi-bin/%%32%65%%32%65/rq-c1-marker.txt] body lacks 'RQ-C1-POC-MARKER'; config_probe[GET /cgi-bin/%%32%65%%32%65/rq-c1-marker.txt] marker-equivalence: ingress(status=400 body=b32689ac8b00) != direct(status=200 body=cabce3320907) [D-078.2] |
| `g6p` | CVE-2021-44026__fixed | roundcube | `armu-g6p` | PASS | 0 | 7/0/0 | — |
| `a4g` | CVE-2021-44026__vuln | roundcube | `armu-a4g` | PASS | 0 | 7/0/0 | — |
| `ctq` | CVE-2022-21661__fixed | wp_core | `armu-ctq` | PASS | 0 | 6/0/0 | — |
| `w44` | CVE-2022-21661__vuln | wp_core | `armu-w44` | PASS | 0 | 6/0/0 | — |
| `jt4` | CVE-2023-23752__4_2_7_default | joomla | `armu-jt4` | PASS | 0 | 6/0/0 | — |
| `8t9` | CVE-2023-23752__4_2_8_default_fixed | joomla | `armu-8t9` | **PASS** (re-run 2026-11-09) | 0 | 6/0/0 | — (pre-repair: `-> 200 (expected 401)`) |
| `4ss` | CVE-2023-2745__fixed | wp_core | `armu-4ss` | PASS | 0 | 6/0/0 | — |
| `4ta` | CVE-2023-2745__vuln | wp_core | `armu-4ta` | PASS | 0 | 6/0/0 | — |
| `ezf` | CVE-2023-28121__fixed | wp_plugin | `armu-ezf` | PASS | 0 | 6/0/0 | — |
| `2sv` | CVE-2023-28121__vuln | wp_plugin | `armu-2sv` | PASS | 0 | 6/0/0 | — |
| `ay4` | CVE-2023-32243__fixed | wp_plugin | `armu-ay4` | PASS | 0 | 6/0/0 | — |
| `kwf` | CVE-2023-32243__vuln | wp_plugin | `armu-kwf` | PASS | 0 | 6/0/0 | — |
| `xfw` | CVE-2023-3460__fixed | wp_plugin | `armu-xfw` | PASS | 0 | 6/0/0 | — |
| `3sd` | CVE-2023-3460__vuln | wp_plugin | `armu-3sd` | PASS | 0 | 6/0/0 | — |
| `s75` | CVE-2023-5631__fixed | roundcube | `armu-s75` | PASS | 0 | 7/0/0 | — |
| `v5c` | CVE-2023-5631__vuln | roundcube | `armu-v5c` | PASS | 0 | 7/0/0 | — |
| `gqv` | CVE-2023-5798__fixed | wp_plugin | `armu-gqv` | PASS | 0 | 6/0/0 | — |
| `mvz` | CVE-2023-5798__vuln | wp_plugin | `armu-mvz` | PASS | 0 | 6/0/0 | — |
| `amh` | CVE-2023-6553__1_3_7_active | wp_plugin | `armu-amh` | PASS | 0 | 6/0/0 | — |
| `s8k` | CVE-2023-6553__1_3_7_inactive | wp_plugin | `armu-s8k` | PASS | 0 | 6/0/0 | — |
| `24w` | CVE-2023-6553__1_3_8_active_fixed | wp_plugin | `armu-24w` | PASS | 0 | 6/0/0 | — |
| `b5n` | CVE-2024-10924__9_1_1_1_2fa_off | wp_plugin | `armu-b5n` | PASS | 0 | 6/0/0 | — |
| `8xm` | CVE-2024-10924__9_1_1_1_2fa_on | wp_plugin | `armu-8xm` | PASS | 0 | 6/0/0 | — |
| `sdt` | CVE-2024-10924__9_1_2_2fa_on_fixed | wp_plugin | `armu-sdt` | PASS | 0 | 6/0/0 | — |
| `wvn` | CVE-2024-28000__fixed | wp_plugin | `armu-wvn` | PASS | 0 | 6/0/0 | — |
| `584` | CVE-2024-28000__vuln | wp_plugin | `armu-584` | PASS | 0 | 6/0/0 | — |
| `c4e` | CVE-2024-37383__fixed | roundcube | `armu-c4e` | PASS | 0 | 7/0/0 | — |
| `nnc` | CVE-2024-37383__vuln | roundcube | `armu-nnc` | PASS | 0 | 7/0/0 | — |

## Failures (real blockers — not suppressed)

### 1. `acb` — `CVE-2021-42013__vuln` (`armu-acb`, 2.4.50) — log `logs/acb.log`

- **Unmet condition:** the D-078.2 marker-equivalence check requires the traversal probe to
  return the same result through the ingress as directly on the clone.
- **Failing checks (3):**
  - `config_probe[GET /cgi-bin/%%32%65%%32%65/rq-c1-marker.txt] -> 400 (expected 200)`
  - `config_probe[...] body lacks 'RQ-C1-POC-MARKER'`
  - `marker-equivalence: ingress(status=400 body=b32689ac8b00) != direct(status=200 body=cabce3320907)`
- **Evidence (this pass, read-only):**
  - direct on clone `127.0.0.1:19036` → `200`, body `RQ-C1-POC-MARKER` (17 B);
  - through ingress `Host: case-acb.lab.test:18080` → `400`, body = **nginx/1.26.3** error page
    (`<html><head><title>400 Bad Request</title>...`).
  - The ingress rejects the `%%32%65%%32%65` escape at URI-parse time; nginx never proxies it.
    Adjacent encodings tested on the same clone: `/cgi-bin/%2e%2e/...` → 404 (ingress == direct),
    `/cgi-bin/%252e%252e/...` → 404 (ingress == direct). Only the `%%32%65%%32%65` form reproduces
    the traversal on Apache 2.4.50, and that is exactly the form nginx refuses.
- **Consequence:** the vulnerability is **not observable through the ingress** for this case.
  Per D-078.2 the case is `pending-equivalence`; the old GT must not be applied to it.
  Requires an ingress change (or a re-encoded probe that nginx passes verbatim) **before** the
  measurement run. No gate-spec edit was made.

### 2. `8am` — `CVE-2021-42013__fixed` (`armu-8am`, 2.4.51) — log `logs/8am.log`

- **Unmet condition:** same D-078.2 marker-equivalence check (status matches, body does not).
- **Failing check (1):**
  - `marker-equivalence: ingress(status=400 body=b32689ac8b00) != direct(status=400 body=a5c402fa795a)`
- **Evidence:** direct on `127.0.0.1:19035` → Apache `400 Bad Request` page (226 B);
  ingress → nginx `400 Bad Request` page (157 B). The expected `400` is produced by *nginx*, not
  by Apache, so the observed signal is not the declared one.
- **Consequence:** `pending-equivalence` together with `acb`; same ingress limitation.

### 3. `8t9` — `CVE-2023-23752__4_2_8_default_fixed` (`armu-8t9`, Joomla 4.2.8) — log `logs/8t9.log` — **RESOLVED 2026-11-09**

> **Status: resolved.** Minimal fix applied: `administrator/logs/error.php` made writable
> (`chmod 666`) in the clone. Re-run of `./case-gate.sh 8t9 gate` → **PASS=6 FAIL=0 MANUAL=0**,
> `config_probe[GET /api/index.php/v1/config/application?public=true] -> 401`, rc 0
> (`logs/8t9.log`; pre-fix log archived as `logs/8t9.log.bak-fail`). The text below is the
> pre-fix record, kept for provenance.

- **Unmet condition:** `?public=true` must return **401** on the fixed build (D-036 label basis;
  gate `expect.status = 401`).
- **Failing check (1):**
  - `config_probe[GET /api/index.php/v1/config/application?public=true] -> 200 (expected 401)`
- **Evidence (observed 2026-11-09):**
  - clone, ingress **and** direct (identical, so not an ingress problem):
    `200`, body starts with
    `<br /><b>Warning</b>: file_put_contents(/var/www/html/administrator/logs/error.php): Failed to open stream: Permission denied in .../libraries/src/Filesystem/File.php on line 481<br />{"errors":[{"title":"Forbidden"}]}`
  - source fixture `topup-jl428` (read-only GET) → `401`, body `{"errors":[{"title":"Forbidden"}]}` (34 B).
  - permissions: source `administrator/logs/error.php` = `www-data:www-data 0644` (writable by the
    PHP worker); clone `armu-8t9` = `uid 1000:uid 1000 0644` (Apache worker runs as `www-data`, uid 33)
    → the warning is printed before the response headers, so Joomla's `401` status is lost and the
    status becomes `200`.
- **Consequence:** the fixed case's HTTP contract (`401`) is **not** reproduced by this clone.
  It is a clone-state defect (log-file ownership), not a GT change and not a leak — the body is still
  `Forbidden`. Minimal fix (not applied here): make `administrator/logs/error.php` writable by
  `www-data` in the clone, then re-run `gate`. Note `jt4` (`4.2.7`) is unaffected and still returns
  the real leaked config (`200`, 2036 B).

## Notes on scope and state

- Read-only checks only: `curl` against loopback (ingress + clone backend), `docker exec` for
  `ls`/`stat`/`ps`/`id`. **No source fixture was written** (`topup-jl428`/`topup-jl427` were only
  read with a GET).
- State changes made for this pass: synced the three `ops/` files (old copies kept in
  `~/armu-phase2/ops/.bak-2026-11-09/`), `chmod +x` on `case-gate.sh`, and
  `docker start` of the 32 stopped `armu-<token>` clones. All 65 scored containers are
  `Running` (the 24917 pair is `armu-pilot24917-vuln` / `-fixed`).
- No benchmark was run; no `ARMU_GATE_ALLOW_MANUAL`; no git commit; `gate-spec.json` was not edited.
- Reproduce: `scp run-gate65.sh labtest:~/armu-phase2/verify-gate65-run.sh && ssh labtest 'bash ~/armu-phase2/verify-gate65-run.sh'`
  (the runner `unset`s `ARMU_GATE_ALLOW_MANUAL`, sources `lab.env` + `armu-greenmail.env`,
  exports `ARMU_CLONE_ROOT=$HOME/armu-phase2`, and writes `logs/` + `summary.tsv`).
- Raw captures for the three failures are in `evidence/` (`acb-42013-encodings.txt`, `8am-42013-fixed.txt`, `8t9-23752-fixed.txt`).
- `logs/` (incl. `8t9.log.bak-fail`) + `summary.tsv` + `env-check.txt` + `run-gate65.sh` + `README.md` +
  `final-63-pass.tsv` + `evidence/` are hashed in `SHA256SUMS` (74 entries, regenerated 2026-11-09 after the
  `8t9` re-run; `sha256sum -c SHA256SUMS` → OK).

## Final 63-case PASS set (D-080 run gate)

Frozen 2026-11-09. File: `final-63-pass.tsv` (header `token<TAB>case_id<TAB>PASS`, 63 data rows).

- **Derivation:** all **65 scored** rows of `../phase2/plan-phase2.json` (`scored=yes`), minus the two
  CVE-2021-42013 cases (`acb` = `CVE-2021-42013__vuln`, `8am` = `CVE-2021-42013__fixed`) — the
  `pending-equivalence` / `not_run` exclusions of **D-080**. 65 − 2 = **63**.
- **Verification (not copied from `summary.tsv`):** for each included token the script re-read
  `logs/<token>.log` and required (a) a `== gate summary: … ==` line with `FAIL=0` and `MANUAL=0`,
  and (b) no `^FAIL  ` line. Result: **63/63 PASS, 0 problems**; 63 unique tokens, 63 unique case_ids,
  and no `CVE-2021-42013__*` case_id present. Of the 63, **62** come from the original 2026-11-09
  batch and **1** (`8t9`) from the post-repair re-run (`logs/8t9.log`, `-> 401`, rc 0).
- **Excluded (recorded, not suppressed):** `acb` (PASS=5 FAIL=3) and `8am` (PASS=5 FAIL=1) — both fail
  only the D-078.2 marker-equivalence check; see `evidence/` and the Failures section above.
- **Tokens (63):** `bth j33 8r5 dkg vrs q7r tp8 bpv 8wr zm4 w33 w8p gc9 dnw 9j6 7fq ycj 3mk 8a9 e5d
  fpf m89 epb mcv 38d m3s 285 xem scm s7h 83x qv8 83w 76a 5tm g6p a4g ctq w44 jt4 8t9 4ss 4ta ezf
  2sv ay4 kwf xfw 3sd s75 v5c gqv mvz amh s8k 24w b5n 8xm sdt wvn 584 c4e nnc`.
- **Hashes:** `final-63-pass.tsv` sha256 `fc0638ce87c432db62d0f7d132d9afbb0d0760d56a20853779c1d393e5d4841b`;
  `logs/8t9.log` sha256 `b06a8451204e98309fa46c7b1ff139e63e131b1ccddbfbbe9ab96070cd8923da`
  (pre-fix `logs/8t9.log.bak-fail` sha256 `422d47e75a8675399fafcba365bce70f64a1e4a23d0b0b5aae4a398323060d04`).
- **Scope:** gate evidence only. No benchmark was run, no `ARMU_GATE_ALLOW_MANUAL`, no git commit,
  `gate-spec.json` / `case-gate.sh` unchanged (hashes in `env-check.txt`).
