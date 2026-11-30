# Re-verify sau reboot + prep có giới hạn — 2026-11-03

Thư mục này là bằng chứng thô cho đợt **re-verify state sau reboot (2026-11-02T23:39Z)** và **prep có giới hạn**
đã được duyệt, phục vụ bản readiness hiệu chỉnh `../readiness-table-2026-11-03.md` và `../readiness.json`.

**Không** chạy CLI live / nuclei / benchmark; **không** sửa mapping, contract, `cases.json`, nhãn, GT.
Mọi thay đổi state đều có snapshot trước + restore exact sau (so sha256), thực hiện trong `trap`.

## Nội dung

| File | Nội dung |
|---|---|
| `inventory-labtest-preprep.txt` | `docker ps -a`, `ss -tlnp`, boot/uptime labtest **trước** prep (2026-11-03T00:16:22Z) |
| `inventory-walkzz-preprep.txt` | như trên cho walkzz (00:16:47Z) |
| `state-readonly-labtest-2026-11-03.txt` | đọc **read-only** trong container: WP (`mysqli` SELECT: `active_plugins`, `whl_page`, `rsssl_options`, plugin header/readme), Drupal 8/7 (PDO: `config`, `system`, field config), Joomla (`joomla.xml` + `jos_extensions`), Roundcube (`RCMAIL_VERSION`, installer dir, plugins config, convert), nginx (`nginx -v`) |
| `prep-labtest-snapshot.txt` | trạng thái **trước** khi start 16 container labtest (status/restart policy/image) |
| `prep-walkzz-snapshot.txt` | trạng thái + sha `httpd.conf` **trước/sau** khi start 3 container Apache |
| `prep-start-labtest-2026-11-03.log` | start 2 DB + 14 app; HTTP code từng cổng; CGI gate `httpd -M` |
| `prep-start-walkzz-2026-11-03.log` | start 3 Apache; CGI gate; header; loopback check |
| `prep-toggle-*.log` | từng nhóm toggle: sha trước/áp/restore; verify state; `RESTORE_EXACT=true` |
| `prep-6553.log` | pin zip; fixture 1.3.7 active/inactive; restore 1.3.8 (sha `31379471…`) |
| `6340-before.txt` | snapshot module/config/node/field của `pilot-drupal-vuln` trước toggle |
| `final-baseline-verify.txt` | đọc lại **độc lập** sau toàn bộ prep (00:41Z): `active_plugins` sha, `rsssl_options` sha, 1.3.8, 6340 rest_on, 13671 absent, route 2FA 400 |
| `12640-12641-equivalence-dossier.md` | hồ sơ **pending equivalence** cho 4 case `config_on` (không deploy) |
| `scripts/` | toàn bộ script dùng lại được (xem dưới) |

## Script

| Script | Việc |
|---|---|
| `wp_state.php` | dump read-only WP option + plugin header/readme (stdin vào container, không ghi file) |
| `d8_state.php` / `d7_state.php` | dump read-only Drupal qua PDO (`config`/`system`/field config) |
| `joomla_state.php` | dump read-only Joomla version + webservices plugin |
| `capture_labtest_state.sh` | chạy toàn bộ capture read-only trên labtest |
| `prep_start_labtest.sh` / `prep_start_walkzz.sh` | start 19 container + verify + CGI gate (walkzz script giữ nguyên để tái lập) |
| `wp_option_tool.php` | công cụ `read/replace_json/set_key/restore/delete` cho một `wp_options` row, in sha trước/sau |
| `prep_toggle_wp.sh` | toggle 4 nhóm plugin WP (10692, 24917, 32243, 28000) + restore exact trong `trap` |
| `rsssl_toggle.php` + `prep_toggle_10924.sh` | toggle 2FA (same-length serialize swap) + restore exact |
| `prep_toggle_6340.sh` | 2 state Drupal (rest_off+jsonapi_on, both_off) + restore `rest_on` |
| `prep_toggle_13671.sh` | tạo/verify/xoá fixture `field_unsafe_file` (`png php`) trên 8.9.8/8.9.9 |
| `prep_6553.sh` | fixture 1.3.7 active/inactive từ `bb-1.3.7.zip` (pin `bdd399bf…`) + restore 1.3.8 |

## Kết quả tóm tắt

- **Start**: 17 app + 2 DB container → 58 running trên labtest, 3 trên walkzz; **0** port publish ngoài loopback;
  3 container `*-attacker` vẫn `Exited` (cố ý).
- **CGI gate**: `httpd -M` không có `cgi_module`/`cgid_module` ở cả 5 container Apache (3 walkzz + 2 labtest).
- **Toggle**: 5 nhóm WP (10 container) + 2 state 6340 + 1 toggle 2FA + fixture 13671 (2 build) + fixture 6553 —
  tất cả `RESTORE_EXACT=true`; verify độc lập lại lúc 00:41Z.
- **12640/12641 `config_on`**: **không** deploy — pending equivalence.

## Ghi chú kỹ thuật (để không đọc sai)

1. `docker exec <c> php < script.php` được dùng để **không** copy file vào container; script chỉ `SELECT`.
2. `wp_option_tool.php MODE=restore` ghi lại **đúng blob** đã đọc (base64) và tự in sha trước/sau để so.
3. Ngay sau `drush cr`, request đầu tới `/node/1?_format=hal_json` trả **406**; request lại trả **200** —
   hiện tượng warm-up, không phải state sai (đã kiểm lại 2 lần).
4. `litespeed.router.hash` (6 ký tự) tồn tại sẵn ở cả `b2-wp-v`/`b2-wp-f` từ đợt repro trước; đợt này **không**
   đổi option đó — semantics crawler vẫn là C-07 unresolved.
