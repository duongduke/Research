# Arm S — C-05 v2 fixture validation (Roundcube 1.4.3 / 1.4.4 on `labtest`)

- **run_id:** `arm-s-c05v2-12640-2026-10-29`
- **Date (UTC):** 2026-10-29, 15:14:40Z – 15:30:55Z
- **Host:** `labtest@192.168.153.141` (Ubuntu 24.04.5, Docker 29.8.2). **Loopback only.**
- **Scope authority:** `reviews/Phe_duyet_C05_v2_va_uu_tien_ma_tran_thu_Arm_S_2026-10-29.md` (D-060, authoritative addendum) applied on top of `notes/arm-s-12640-installer-recipe-2026-10-29.md` (v2). Protocol/schema: `notes/arm-s-collector-spec-draft-2026-10-29.md` (D-055).
- **What this run is:** validation of the **C-05 collector** (installer presence + installer reachable/unauthenticated UI, and the served-tree version read) on two *versioned* fixture states.
- **What this run is NOT:** not a benchmark input, **no ground-truth inheritance**, **no new GT**, no scanner/benchmark run, and it does **not** resolve the four pending facts of the historical 12640 benchmark cases. `cases.json` was not modified.

## Frozen anchors verified in this run (unchanged before/after)

| Artifact | sha256 (D-060 anchor) |
|---|---|
| `notes/collector-mapping-30cve.md` | `02eede519ef1d3e00d9d8cda90ad58eb9042294c526f9c1518f5f6dbfeadf3a3` |
| `experiments/methods/data/cases.json` | `504ecf9294a44d7cec07e20ca1727d8c50c280e6431515bf1068a38d31be6d5f` |
| `notes/arm-s-collector-spec-draft-2026-10-29.md` (D-055) | `de3ff7e53bcad4876c8aa9d619a8df2f10140ea5f19302be8353468b2a47e540` |
| This review/addendum (D-060) | `333f67661581b81e26aa2fb30be759f9e0621358a80367d7c667e7874136dc7e` |

Each `meta.json` carries `run_id`, `mapping_sha256`, `cases_sha256`, `spec_d055_sha256`; the two per-case states also carry `state_id` and `relation_to_historical_case`.

## Instances (verified live, not from READMEs)

| state_id | case_id (from `cases.json`) | Container | Host port | Image (identifier only) | Served tree | Version read in served tree |
|---|---|---|---|---|---|---|
| `rc143_config_on_v2` | `CVE-2020-12640__config_on_vuln` | `rc12640-v2-arm-s-c05v2-12640-2026-10-29-c143` (`6b8cf7caf02e…`) | `127.0.0.1:8851` | `roundcube/roundcubemail:1.4.3-apache` = `sha256:0ee2f1b7a008b719…78628c` (matches the pinned digest) | bind `/tmp/rc12640-v2/<run_id>/tree143` → `/var/www/html` | **1.4.3** (`program/include/iniset.php:23`, CHANGELOG `RELEASE 1.4.3`) |
| `rc144_config_on_v2` | `CVE-2020-12640__config_on_fixed` | `rc12640-v2-arm-s-c05v2-12640-2026-10-29-c144` (`1d56ab0678b1…`) | `127.0.0.1:8852` | `roundcube/roundcubemail:1.4.4-apache` = `sha256:de8facfa45587614…357cc` (matches the pinned digest) | bind `/tmp/rc12640-v2/<run_id>/tree144` → `/var/www/html` | **1.4.4** (`program/include/iniset.php:23`, CHANGELOG `RELEASE 1.4.4`) |

Both containers: explicit `--entrypoint apache2-foreground` (so the image's `docker-entrypoint.sh` never runs: no self-copy, no self-generated `config.inc.php`, no `initdb.sh`), private run bridge `rc12640-v2-<run_id>-app` (172.28.0.0/16), `--tmpfs /tmp/rc-temp` + `/tmp/rc-logs` for the fixture temp/log dirs, no `--cap-add`, no docker socket, no mount of any `b4-*`/`pilot-*`/original path.

## Source gate (G1) — passed, and the bytes are retained

| Item | Result |
|---|---|
| Fresh download S1/S2/S4/S5 into `RUN_ROOT/src` | `http=200`, 7 028 284 / 862 / 7 029 864 / 862 bytes |
| SHA256 of this download | `24f25028…e4e54bf` (1.4.3 complete) and `2b892383…11c7d7` (1.4.4 complete) — equal to the reviewed S1/S4 values. **This is the hash of this download, not an upstream-published digest** (GitHub Releases exposes no asset digest for these two releases) |
| GPG | key fetched by the pinned fingerprint, imported key fingerprint = `F3E4C04BB3DB5D4215C45F7F5AB2BAA141C4F7D5`, signing subkey `8970E37A…09CD56B4`; **Good signature** on both archives (`gpg_verify_1.4.3.txt`, `gpg_verify_1.4.4.txt`) |
| Trust limit | uid `Roundcube Developers <devs@roundcube.net>` is **not certified out-of-band**; gpg itself reports “not certified with a trusted signature” — recorded, not upgraded |
| Archive shape | exactly one top-level dir per archive, zero absolute/`..` entries, zero entries outside it; `installer/` present; extracted with `--strip-components=1` into empty `ref143`/`ref144` (3013 files each) |
| Installer tree-hash | `08d79bf3…0cfa1e7` (1.4.3) and `68096863…82ca9f` (1.4.4) — equal to the reviewed table; 12 files / 80 643 B and 80 743 B |
| Retention | archive/signature/key bytes re-verified and kept **outside** `RUN_ROOT` at `/home/labtest/rc12640-v2-source/<run_id>/` **and** copied into this workspace directory under `source/` (byte-identical; `source/SHA256SUMS.txt`, `source/gpg_verify_*.txt`) — the only copy was never deleted |

A first key-fetch attempt failed with `curl rc=6 Could not resolve host: keyserver.ubuntu.com`; it is kept as record `_shared__g1_3_gpg_key__…` with status `unavailable` and repeated over IPv4 (`g1_3b`). The failure is not hidden and is not evidence about the signature.

## Fixture state (declared delta from the pinned image)

Per clone, `state_effect: changed`:

1. docroot = the image's own `/usr/src/roundcubemail` tree, copied **without network** by a one-shot helper (`--network none`, explicit `/bin/sh` entrypoint), then `diff -r --exclude=installer` against the extracted release tree → **empty** (byte-identical to the release minus `installer/`).
2. `installer/` added **from the GPG-verified archive** of the same release (the dist image deletes it at build: `ls /usr/src/roundcubemail/installer` → no such file, rc=2).
3. `config/config.inc.php` = fixture **B**: `enable_installer=true` (**operator-set — `rcmail_install::create_config()` always writes `false`**), `db_dsnw='mysql://rc_nodb:invalid@127.0.0.1:1/rc_nodb'` (fake DSN, closed port; steps 1–2 do not connect), `plugins = array()`, no traversal/marker/PoC, no credential, `temp_dir`/`log_dir` outside the docroot, per-run random `des_key` (disposable fixture value: recorded by hash at staging, and also visible because the installer's step-2 form pre-fills config values — see the correction note in the `prep_config_stage` record). Installed `33:33`, mode `640`; `php -l` clean.
4. `--entrypoint apache2-foreground` override (declared; the image's real entrypoint/cmd is recorded in `_shared__b0_5_image_config__…`).

Final served tree == release tree **+ exactly one added file** (`config/config.inc.php`), and the served installer tree-hash equals the release installer tree-hash (`_shared__prep_tree_final_verify__…`).

**Deviation recorded (repo-level):** the copy-tree helper ran `tar` as root, so the run-owned docroots came out owned by the image build uid `501:80`; `cp`/hash as `labtest` then failed with **permission denied**. One additional single-purpose `--rm` maintenance container (`--network none`, no entrypoint script) copied `installer/` from `ref143`/`ref144`, restored `labtest` ownership of the two trees and installed the fixture config `33:33/640`. No extra mount was added to the app containers and no byte of the served content depends on that container. Records: `<case>__prep_copy_installer__…` = `unavailable/permission_denied` (the failed attempt), `_shared__prep_maint_install__…` = the effective step. **Lesson for the recipe:** the helper should run as `--user $(id -u):$(id -g)` (or tar with `--no-same-owner`).

## Result per clone

| state_id | State before → after | Server-read (vế 1) | HTTP (vế 2) | Config ↔ HTTP | Derived |
|---|---|---|---|---|---|
| `rc143_config_on_v2` | B fixture → B fixture (unchanged: config sha256 `8d7fb5c6…` and docroot tree-hash `2e84abc2…` identical pre/post) | installer dir **present** (`test -d` rc=0, 12 files, `installer/index.php` = `bae6022b…`), `enable_installer=true` (line 8), version **1.4.3** | B0 `?_step=1` → **200**; M1 `/installer/` → **302 `Location: ./?_step=1`** → (origin-checked) **200** step-1 UI; M2 `?_step=2` (fresh jar) → **200** Create-config form | **agree**: config says enabled, UI says enabled, no “installer is disabled” text | `CVE-2020-12640__config_on_vuln.p_installer_public` = `{dir_present:true, installer_screen:"confirmed", public:true}`; `.version` = `1.4.3` |
| `rc144_config_on_v2` | B fixture → B fixture (config `aa18afd2…`, tree `7de84b04…` identical pre/post) | installer dir **present** (12 files, `installer/index.php` = `92eab099…`), `enable_installer=true`, version **1.4.4** | B0 → **200**; M1 → **302** → **200** step-1 UI; M2 (fresh jar) → **200** step-2 form | **agree** | `CVE-2020-12640__config_on_fixed.p_installer_public` = confirmed/public; `.version` = `1.4.4` |

**Disagreements config↔HTTP: none.** Two non-disagreements worth flagging:

1. `200` on `/installer/` is *not* by itself “installer public”. In this state the root request answers **302** (configured instance) and the UI is only confirmed from the body markers (`<h1>Roundcube Webmail Installer</h1>`, `<ol id="progress">`, step body) in a **fresh unauth session**.
2. Step 2 sets `$_SESSION['allowinstaller']=true`; therefore every measurement used its own jar (six jars, six distinct `PHPSESSID`). M2 was never reused for another probe.

## HTTP budget / transport gate

- Offline gate tests (23 assertions, recipe §5.5) passed **on the VM copy** of `redirect_gate.py` before any lab request (`_shared__redirect_gate_offline_test__…`).
- No auto-follow: the gate reads `Location`, resolves/normalises, checks **exact** origin (scheme+host+port, no userinfo, no `localhost`/trailing-dot alias) **before** the next request; max 3 redirect hops; request budget from the mapping (`max_requests_per_case: 20`, `timeout_seconds: 10`).
- Requests actually used per state: **4** (B0 1 + M1 2 + M2 1); observed redirects per state: 1, same-origin.
- App root `/` was **never** requested. `_step=3`, POST, `_getconfig`, `_mergeconfig`, login/app requests: none. Confirmed from the container access logs: 4 × `"GET` per clone and `grep` for `POST|_step=3|_getconfig|_mergeconfig|"GET / HTTP` → **rc=1 (no hits)**.

## Isolation / no access to the original lab data

- Each clone is attached to **exactly** the run bridge (`{"rc12640-v2-…-app": …}`); no original network is joined; `HostIp=127.0.0.1` for both publications.
- Inside `c143`: `getent hosts b4-db` → rc=2, `getent hosts b4-rc-1443` → rc=2, TCP probe to `172.24.0.3:3306` → **timeout, no connect** (`bash /dev/tcp` rc=124; `curl -v` “Connection timed out”).
- `nc` is **absent** in both images (rc=127) → that specific probe is `tool_missing`, **not** evidence of isolation. No tool was installed to make a gate pass.
- **Gap (recorded):** the per-container isolation probe was run for `c143` only. For `c144` the run holds the deployment definition (single `--network` flag) and run-network membership, but **no direct probe**; record `<case_fixed>__b0_net_isolation_gap__…` (`unavailable`, reason `probe_not_executed`). This is reported as **unproven** for that clone, not as blocked.

## Cleanup / restore

| Step | Result |
|---|---|
| Ownership pre-check | ids equal the recorded `--cidfile` values; `rc12640.run` label = run_id; `rc12640.state` labels correct; bind sources are this RUN_ROOT; 3 anonymous volumes per app container (from the image-declared `/tmp/roundcube-temp`, `/var/roundcube/config`, `/var/roundcube/db`) |
| `docker rm -fv <app143 id> <app144 id>` | rc=0; the 6 anonymous volume ids no longer exist (`docker volume inspect` rc=1 each); volume count **38 → 32** (baseline) |
| `docker network rm rc12640-v2-<run_id>-app` | rc=0; not inspectable afterwards; the 13 original networks intact |
| `RUN_ROOT` | resolved path verified, then removed; `/tmp/rc12640-v2` gone; retained source bundle outside RUN_ROOT kept |
| Host restore | **61 containers before and after with identical (name, id, image, StartedAt)** — `_shared__cleanup_5_post_inventory__…` vs `_shared__b0_2_containers_inspect_pre__…`; `ss -tlnp` has no 8851/8852; no new volume; no `docker prune` was ever run |
| Originals | `b4-*`, `pilot-*`, `topup-*`, `b1/b2/b3/b0/brepl-*` untouched; their `Id`/`StartedAt` are identical to the baseline |

## Pending / limits (nothing hidden, no scope expansion)

1. **`c144` isolation probe not executed** (above) — `unavailable / probe_not_executed`.
2. **`nc` missing in both images** — the nc-based isolation probe could not run (`tool_missing`).
3. **The host user cannot read the fixture config** (`33:33`, `640`): the two `b0_config_hash_pre` records are `unavailable / permission_denied`; the same measurement was done inside the container (`b0_config_hash_pre_exec`). This is also the reason the recipe's 640/33 permission is *not* treated as “cannot be written”: the no-POST rule plus pre/post hash equality carry that weight.
4. **The helper's root-owned docroot** required one extra `--rm` maintenance container (see deviation). The draft recipe assumed `cp -a` as `labtest` would work.
5. **No DB, no app/login route, no impact path**: these clones only validate the C-05 *installer UI* by source+UI. They do **not** prove Roundcube works, that login works, or that the historical `plugins` traversal path is exploitable.
6. `p_installer_public=true` on the **1.4.4 (fixed) build is a precondition fact**, not a vulnerability verdict — and no verdict is claimed anywhere in this run.

## Layout / reproduction

```
tools/{collect.py,finalize.py,build_manifest.py,redirect_gate.py,redirect_gate_test.py,lab_lib.sh,finalize_all.sh}
records/<record_id>/{cmd,stdout,stderr,rc}.txt + meta.json
derived/<fact_id>.json
source/{roundcubemail-1.4.3-complete.tar.gz, …asc, roundcubemail-1.4.4-complete.tar.gz, …asc,
        roundcube-devs-key.asc, roundcube-devs-key.exported.asc, SHA256SUMS.txt, gpg_verify_1.4.*.txt}
MANIFEST.json / MANIFEST.md / RECORDS.md
```

`tools/collect.py` records the exact remote command, raw streams and a `PENDING_REVIEW` meta; `tools/finalize.py` writes the D-055 §2.1 status **after** the operator reads the raw streams (status is never derived from rc); `tools/finalize_all.sh` is the literal list of statuses applied. `tools/redirect_gate.py` is the origin gate actually used for all lab HTTP; `tools/redirect_gate_test.py` is its offline test.

Reproduce: `bash tools/redirect_gate_test.py` (offline, no lab) must pass first; then the record sequence in `RECORDS.md` order. The VM password is **not** stored in this directory (only `SSHPASS` at call time).
