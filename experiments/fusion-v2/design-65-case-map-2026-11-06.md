# Bảng ánh xạ 65 ca → 1 URL + 1 port (thiết kế ingress, 2026-11-06)

> **Trạng thái:** bảng **thiết kế** (chưa triển khai ingress, chưa chạy lab, chưa benchmark).
> Dựng theo `methodology/fusion-v2-arm-u-access-redesign-2026-11-06.md` §1 + §6B. Chỉ ĐỌC dữ liệu đóng băng;
> không sửa mapping / cases / methods / metrics / contract / freeze / nhãn / GT.
> Sinh bằng `experiments/fusion-v2/build_design_65_case_map.py` (idempotent; hash neo kiểm trước khi ghi).

## 0. Neo đầu vào (đã kiểm sha256 khi dựng)

| Tệp | sha256 |
|---|---|
| `experiments/methods/data/cases.json` | `504ecf9294a44d7c…` (khớp) |
| `experiments/fusion-v2/config/benchmark-eligibility.json` | `89f565dc6ce8d2cb…` (khớp, D-068) |
| `experiments/fusion-v2/benchmark-freeze-manifest.json` | `af6beef64c686ab9…` (khớp, D-069) |
| `experiments/fusion-v2/readiness/readiness.json` | revision 2026-11-03 (D-067+D-068), `f64cd9a4…` — **không** pin trong freeze manifest |

Nguồn từng cột: `cases.json` → `case_id`, `cve_id`, `artifact_state_key`, `build`, `config_state`, `config_gated`,
`ground_truth_label`, `label_branch`, `access_model`; `readiness.json` → `vm`, `container`, `port`, `state`, `state_note`,
`prep_restore`, `prep_status`, `readiness`; compose của từng stack → DB name + bind dir;
`readiness/reverify-2026-11-03/inventory-*.txt` (docker ps/ss 2026-11-03T00:16Z) → port đang dùng.
Ô nào dữ liệu đóng băng không nói thì ghi **“chưa ghi”**, không suy đoán.
**Không** chạy `docker ps`/SSH trong lần dựng bảng này: port backend lấy từ snapshot inventory 2026-11-03 + readiness.

## 1. Quy tắc port

1. **1 ca = 1 port cố định.** Dải scored: **18001–18065**; dải ngoài-mẫu-số: **18101–18105**.
2. Ánh xạ theo **thứ tự ổn định** `sorted(case_id)` (đúng chữ của design doc §1.1), không theo CVE/version/vuln-fixed/GT.
3. URL scanner nhận: `http://web.lab.test:<port>/` — **không** chứa CVE, version, `vuln`/`fixed`, GT, hay port backend.
4. Port backend (8081, 8830, 8907…) **không** xuất hiện ở phía scanner. Bảng port→backend là **evaluator-side** (file này).
5. Port chỉ là **route**. Nó **không** tạo ra state riêng: hai port trỏ cùng container vẫn thấy **cùng một state**.

### 1.1 Kiểm xung đột port (đã kiểm)

Port đang dùng tại snapshot `2026-11-03T00:16Z` (readiness inventory):

- **labtest:** 8081–8086, 8190, 8711/8712, 8721/8722, 8731/8732, 8830/8831, 8841–8848, 8860/8861, 8901–8912,
  8920/8921, 8930, 13306, 13309–13313 (DB), 3025/3026, 3143/3144 (IMAP), 22, 53.
- **walkzz:** 8081–8083, 80 (host nginx), 22, 631, 44051.
- Port backend mà 65 ca dùng: 8081, 8082, 8083, 8084, 8085, 8086, 8111, 8112, 8121, 8122, 8131, 8132, 8190, 8611, 8612, 8711, 8712, 8721, 8722, 8731, 8732, 8830, 8831, 8841, 8843, 8844, 8846, 8847, 8848, 8860, 8861, 8901, 8902, 8903, 8904, 8907, 8908, 8911, 8912, 8920, 8921, 8930.
- **Kết luận:** `18001–18065` và `18101–18105` **không giao** với bất kỳ port nào ở trên, **không** nằm trong
  dải ephemeral của Linux (`/proc/sys/net/ipv4/ip_local_port_range` = `32768 60999`), và không nằm trong dải
  Docker publish hiện tại (8xxx/13xxx). ⇒ an toàn để cấp cho ingress.
- **Còn phải kiểm trên host ingress thật** (chưa chạy lab): `ss -tlnp | grep -E ':(180[0-6][0-9]|1810[0-9])\b'`
  phải **rỗng**; `iptables`/`ufw` không chặn; ingress chỉ bind trên NIC lab, **không** ra Internet.

### 1.2 Rò rỉ GT qua thứ tự port — phân tích + phương án

`sorted(case_id)` làm các ca của **cùng một CVE nằm cạnh nhau**; hậu tố alphabet đặt `__fixed` **trước** `__vuln`,
nên trong đa số cặp, **port thấp hơn = bản fixed**. Port không *chứa* nhãn, nhưng thứ tự **suy ra được** nếu
scanner biết quy tắc. Đây là kênh rò rỉ yếu nhưng có thật (không ảnh hưởng bằng chứng HTTP, nhưng ảnh hưởng
tính độc lập của method).

**Phương án B (đề xuất, cần một quyết định riêng):** cấp port bằng **thứ hạng của hash có salt** —
`port = 18001 + rank(sha256("rq-c1-ingress-2026-11-06"|case_id))`, salt chỉ nằm trong bảng evaluator. Kết quả vẫn **cố định**,
tái lập được, nhưng **không** còn quan hệ thứ tự với `case_id`/`vuln`/`fixed`. Cột `port_opaque_alt` trong CSV
đã tính sẵn phương án này cho cả 65 ca; đổi sang B **không** cần dựng lại bảng, chỉ cần chốt.

## 2. Bảng 65 ca chấm điểm (D-068)

Cột `share` = quan hệ state với container: `sole` (1 ca/container) · `shared-same-state` (nhiều ca, **cùng** state
đã verify → expose đồng thời được) · `shared-multi-state` (nhiều ca, **khác** state → **không** đồng thời).

| # | port | URL | case_id | CVE | backend (artifact_state_key) | build | config_state | GT/branch | backend thật (vm · container:port) | share | batch |
|---:|---:|---|---|---|---|---|---|---|---|---|---|
| 1 | 18001 | `web.lab.test:18001` | `CVE-2014-3704__fixed` | CVE-2014-3704 | `drupal7_732` | 7.32 | `default` | Not Applicable/a | labtest · `b1-d7-732:8902` | sole | B1 |
| 2 | 18002 | `web.lab.test:18002` | `CVE-2014-3704__vuln` | CVE-2014-3704 | `drupal7_731` | 7.31 | `default` | Applicable | labtest · `b1-d7-731:8901` | sole | B1 |
| 3 | 18003 | `web.lab.test:18003` | `CVE-2015-3440__fixed` | CVE-2015-3440 | `wp421` | 4.2.1 | `default` | Not Applicable/a | labtest · `b3-wp-3440-fixed:8732` | sole | B1 |
| 4 | 18004 | `web.lab.test:18004` | `CVE-2015-3440__vuln` | CVE-2015-3440 | `wp420_src` | 4.2-src (deployment labelled WP 4.2.0) | `default` | Applicable | labtest · `b3-wp-3440-vuln:8731` | sole | B1 |
| 5 | 18005 | `web.lab.test:18005` | `CVE-2017-1001000__fixed` | CVE-2017-1001000 | `wp472` | 4.7.2 | `default` | Not Applicable/a | labtest · `b3-wp-1701-fixed:8712` | sole | B1 |
| 6 | 18006 | `web.lab.test:18006` | `CVE-2017-1001000__vuln` | CVE-2017-1001000 | `wp471` | 4.7.1 | `default` | Applicable | labtest · `b3-wp-1701-vuln:8711` | sole | B1 |
| 7 | 18007 | `web.lab.test:18007` | `CVE-2018-7600__fixed` | CVE-2018-7600 | `drupal8_851` | 8.5.1 | `default` | Not Applicable/a | labtest · `b1-d8-851:8904` | sole | B1 |
| 8 | 18008 | `web.lab.test:18008` | `CVE-2018-7600__vuln` | CVE-2018-7600 | `drupal8_850` | 8.5.0 | `default` | Applicable | labtest · `b1-d8-850:8903` | sole | B1 |
| 9 | 18009 | `web.lab.test:18009` | `CVE-2018-7602__fixed` | CVE-2018-7602 | `drupal7_759` | 7.59 | `default` | Not Applicable/a | labtest · `b1-d7-759:8912` | sole | B1 |
| 10 | 18010 | `web.lab.test:18010` | `CVE-2018-7602__vuln` | CVE-2018-7602 | `drupal7_758` | 7.58 | `default` | Applicable | labtest · `b1-d7-758:8911` | sole | B1 |
| 11 | 18011 | `web.lab.test:18011` | `CVE-2019-10692__fixed` | CVE-2019-10692 | `wgm_71118` | 7.11.18 | `default` | Not Applicable/a | labtest · `b2-wp-f:8831` | shared-multi-state | T4 |
| 12 | 18012 | `web.lab.test:18012` | `CVE-2019-10692__vuln` | CVE-2019-10692 | `wgm_71117` | 7.11.17 | `default` | Applicable | labtest · `b2-wp-v:8830` | shared-multi-state | T4 |
| 13 | 18013 | `web.lab.test:18013` | `CVE-2019-6340__both_off_869` | CVE-2019-6340 | `drupal869_both_off` | 8.6.9 | `both_off` | Not Applicable/b | labtest · `pilot-drupal-vuln:8083` | shared-multi-state | T3 |
| 14 | 18014 | `web.lab.test:18014` | `CVE-2019-6340__rest_off_jsonapi_on_869` | CVE-2019-6340 | `drupal869_jsonapi_on` | 8.6.9 | `rest_off_jsonapi_on` | Applicable | labtest · `pilot-drupal-vuln:8083` | shared-multi-state | T2 |
| 15 | 18015 | `web.lab.test:18015` | `CVE-2019-6340__rest_on_8610_fixed` | CVE-2019-6340 | `drupal8610_rest_on` | 8.6.10 | `rest_module_on` | Not Applicable/a | labtest · `pilot-drupal-fixed:8084` | sole | B1 |
| 16 | 18016 | `web.lab.test:18016` | `CVE-2019-6340__rest_on_869` | CVE-2019-6340 | `drupal869_rest_on` | 8.6.9 | `rest_module_on` | Applicable | labtest · `pilot-drupal-vuln:8083` | shared-multi-state | B1 |
| 17 | 18017 | `web.lab.test:18017` | `CVE-2019-8942__fixed` | CVE-2019-8942 | `wp501` | 5.0.1 | `author_account_default_theme` | Not Applicable/a | labtest · `b0-wp-8942-fixed:8112` | sole | B1 |
| 18 | 18018 | `web.lab.test:18018` | `CVE-2019-8942__vuln` | CVE-2019-8942 | `wp500` | 5.0.0 | `author_account_default_theme` | Applicable | labtest · `b0-wp-8942-vuln:8111` | sole | B1 |
| 19 | 18019 | `web.lab.test:18019` | `CVE-2020-12625__1_4_3` | CVE-2020-12625 | `rc143` | 1.4.3 | `default` | Applicable | labtest · `pilot-roundcube-vuln:8085` | sole | B1 |
| 20 | 18020 | `web.lab.test:18020` | `CVE-2020-12625__1_4_4_fixed` | CVE-2020-12625 | `rc144` | 1.4.4 | `default` | Not Applicable/a | labtest · `pilot-roundcube-fixed:8086` | sole | B1 |
| 21 | 18021 | `web.lab.test:18021` | `CVE-2020-12640__config_off` | CVE-2020-12640 | `rc143_default_config_off` | 1.4.3 | `default_no_installer` | Not Applicable/b | labtest · `b4-rc-1443:8841` | shared-same-state | B1 |
| 22 | 18022 | `web.lab.test:18022` | `CVE-2020-12641__config_off` | CVE-2020-12641 | `rc143_default_config_off` | 1.4.3 | `default_no_installer_no_convert` | Not Applicable/b | labtest · `b4-rc-1443:8841` | shared-same-state | B1 |
| 23 | 18023 | `web.lab.test:18023` | `CVE-2020-13671__config_off` | CVE-2020-13671 | `drupal8_898` | 8.9.8 | `default_article_image_field_only` | Not Applicable/b | labtest · `b1-d8-898:8907` | shared-multi-state | B1 |
| 24 | 18024 | `web.lab.test:18024` | `CVE-2020-13671__config_on_fixed` | CVE-2020-13671 | `drupal8_899` | 8.9.9 | `file_field_allows_png_php` | Not Applicable/a | labtest · `b1-d8-899:8908` | sole | T8 |
| 25 | 18025 | `web.lab.test:18025` | `CVE-2020-13671__config_on_vuln` | CVE-2020-13671 | `drupal8_898` | 8.9.8 | `file_field_allows_png_php` | Applicable | labtest · `b1-d8-898:8907` | shared-multi-state | T8 |
| 26 | 18026 | `web.lab.test:18026` | `CVE-2020-25213__fixed` | CVE-2020-25213 | `wfm_806` | 8.0.6 | `default` | Not Applicable/a | labtest · `b2-wp-f:8831` | shared-multi-state | B1 |
| 27 | 18027 | `web.lab.test:18027` | `CVE-2020-25213__vuln` | CVE-2020-25213 | `wfm_60` | 6.0 | `default` | Applicable | labtest · `b2-wp-v:8830` | shared-multi-state | B1 |
| 28 | 18028 | `web.lab.test:18028` | `CVE-2021-23017__backport_na_a` | CVE-2021-23017 | `nginx_jammy_backport` | 1.18.0-6ubuntu14.21 (jammy backport, already patched) | `default` | Not Applicable/a | labtest · `b0-nginx-jammy:8190` | sole | B1 |
| 29 | 18029 | `web.lab.test:18029` | `CVE-2021-24917__fixed` | CVE-2021-24917 | `whl_191` | 1.9.1 | `secret_login_configured` | Not Applicable/a | labtest · `b2-wp-f:8831` | shared-multi-state | T5 |
| 30 | 18030 | `web.lab.test:18030` | `CVE-2021-24917__vuln` | CVE-2021-24917 | `whl_19` | 1.9 | `secret_login_configured` | Applicable | labtest · `b2-wp-v:8830` | shared-multi-state | T5 |
| 31 | 18031 | `web.lab.test:18031` | `CVE-2021-29447__fixed` | CVE-2021-29447 | `wp571_php806` | 5.7.1 (PHP 8.0.6) | `php8_author_upload` | Not Applicable/a | labtest · `b0-wp-29447-fixed:8122` | sole | B1 |
| 32 | 18032 | `web.lab.test:18032` | `CVE-2021-29447__vuln` | CVE-2021-29447 | `wp570_php803` | 5.7.0 (PHP 8.0.3) | `php8_author_upload` | Applicable | labtest · `b0-wp-29447-vuln:8121` | sole | B1 |
| 33 | 18033 | `web.lab.test:18033` | `CVE-2021-41773__default_249` | CVE-2021-41773 | `httpd2449_default_249_8081` | 2.4.49 (default <Directory /> 'Require all denied') | `default_require_all_denied` | Not Applicable/b | walkzz · `rq-c1-apache49:8081` | sole | B0 |
| 34 | 18034 | `web.lab.test:18034` | `CVE-2021-41773__fixed_251` | CVE-2021-41773 | `httpd2451_8082` | 2.4.51 | `default` | Not Applicable/a | walkzz · `rq-c1-apache51:8082` | sole | B0 |
| 35 | 18035 | `web.lab.test:18035` | `CVE-2021-41773__weakened_249` | CVE-2021-41773 | `httpd2449_weakened_8083` | 2.4.49 (weakened <Directory /> 'Require all granted') | `misconfig_require_all_granted` | Applicable | walkzz · `rq-c1-apache49-lab:8083` | sole | B0 |
| 36 | 18036 | `web.lab.test:18036` | `CVE-2021-42013__fixed` | CVE-2021-42013 | `httpd2451_8861` | 2.4.51 | `default` | Not Applicable/a | labtest · `b1-httpd-2451:8861` | sole | B1 |
| 37 | 18037 | `web.lab.test:18037` | `CVE-2021-42013__vuln` | CVE-2021-42013 | `httpd2450_8860` | 2.4.50 (weakened <Directory /> 'Require all granted') | `misconfig_require_all_granted` | Applicable | labtest · `b1-httpd-2450:8860` | sole | B1 |
| 38 | 18038 | `web.lab.test:18038` | `CVE-2021-44026__fixed` | CVE-2021-44026 | `rc1412` | 1.4.12 | `default_auth_session` | Not Applicable/a | labtest · `b4-rc-1412:8844` | sole | B1 |
| 39 | 18039 | `web.lab.test:18039` | `CVE-2021-44026__vuln` | CVE-2021-44026 | `rc1411` | 1.4.11 | `default_auth_session` | Applicable | labtest · `b4-rc-1411:8843` | shared-same-state | B1 |
| 40 | 18040 | `web.lab.test:18040` | `CVE-2022-21661__fixed` | CVE-2022-21661 | `wp583` | 5.8.3 | `fixture_ele_custom_skin_3_1_3` | Not Applicable/a | labtest · `b0-wp-21661-fixed:8132` | sole | B1 |
| 41 | 18041 | `web.lab.test:18041` | `CVE-2022-21661__vuln` | CVE-2022-21661 | `wp582` | 5.8.2 | `fixture_ele_custom_skin_3_1_3` | Applicable | labtest · `b0-wp-21661-vuln:8131` | sole | B1 |
| 42 | 18042 | `web.lab.test:18042` | `CVE-2023-23752__4_2_7_default` | CVE-2023-23752 | `jl427_default` | 4.2.7 | `default_webservices_enabled` | Applicable | labtest · `topup-jl427:8920` | sole | B1 |
| 43 | 18043 | `web.lab.test:18043` | `CVE-2023-23752__4_2_8_default_fixed` | CVE-2023-23752 | `jl428_default` | 4.2.8 | `default_webservices_enabled` | Not Applicable/a | labtest · `topup-jl428:8921` | sole | B1 |
| 44 | 18044 | `web.lab.test:18044` | `CVE-2023-2745__fixed` | CVE-2023-2745 | `wp621` | 6.2.1 | `default_planted_mo` | Not Applicable/a | labtest · `b3-wp-2745-fixed:8722` | sole | B1 |
| 45 | 18045 | `web.lab.test:18045` | `CVE-2023-2745__vuln` | CVE-2023-2745 | `wp620` | 6.2.0 | `default_planted_mo` | Applicable | labtest · `b3-wp-2745-vuln:8721` | sole | B1 |
| 46 | 18046 | `web.lab.test:18046` | `CVE-2023-28121__fixed` | CVE-2023-28121 | `wcpay_562` | 5.6.2 | `default` | Not Applicable/a | labtest · `b2-wp-f:8831` | shared-multi-state | B1 |
| 47 | 18047 | `web.lab.test:18047` | `CVE-2023-28121__vuln` | CVE-2023-28121 | `wcpay_561` | 5.6.1 | `default` | Applicable | labtest · `b2-wp-v:8830` | shared-multi-state | B1 |
| 48 | 18048 | `web.lab.test:18048` | `CVE-2023-32243__fixed` | CVE-2023-32243 | `ea_572` | 5.7.2 | `default_elementor_active` | Not Applicable/a | labtest · `b2-wp-f:8831` | shared-multi-state | T6 |
| 49 | 18049 | `web.lab.test:18049` | `CVE-2023-32243__vuln` | CVE-2023-32243 | `ea_571` | 5.7.1 | `default_elementor_active` | Applicable | labtest · `b2-wp-v:8830` | shared-multi-state | T6 |
| 50 | 18050 | `web.lab.test:18050` | `CVE-2023-3460__fixed` | CVE-2023-3460 | `um_267` | 2.6.7 | `open_registration_form` | Not Applicable/a | labtest · `b2-wp-f:8831` | shared-multi-state | B1 |
| 51 | 18051 | `web.lab.test:18051` | `CVE-2023-3460__vuln` | CVE-2023-3460 | `um_266` | 2.6.6 | `open_registration_form` | Applicable | labtest · `b2-wp-v:8830` | shared-multi-state | B1 |
| 52 | 18052 | `web.lab.test:18052` | `CVE-2023-5631__fixed` | CVE-2023-5631 | `rc155` | 1.5.5 | `default_auth_mail` | Not Applicable/a | labtest · `b4-rc-155:8846` | sole | B1 |
| 53 | 18053 | `web.lab.test:18053` | `CVE-2023-5631__vuln` | CVE-2023-5631 | `rc1411` | 1.4.11 | `default_auth_mail` | Applicable | labtest · `b4-rc-1411:8843` | shared-same-state | B1 |
| 54 | 18054 | `web.lab.test:18054` | `CVE-2023-5798__fixed` | CVE-2023-5798 | `asst_144` | 1.4.4 | `editor_account_default` | Not Applicable/a | labtest · `brepl-wp-fixed:8612` | sole | B1 |
| 55 | 18055 | `web.lab.test:18055` | `CVE-2023-5798__vuln` | CVE-2023-5798 | `asst_143` | 1.4.3 | `editor_account_default` | Applicable | labtest · `brepl-wp-vuln:8611` | sole | B1 |
| 56 | 18056 | `web.lab.test:18056` | `CVE-2023-6553__1_3_7_active` | CVE-2023-6553 | `bb137_active` | 1.3.7 | `plugin_active` | Applicable | labtest · `topup-wp:8930` | shared-multi-state | T9 |
| 57 | 18057 | `web.lab.test:18057` | `CVE-2023-6553__1_3_7_inactive` | CVE-2023-6553 | `bb137_inactive` | 1.3.7 | `plugin_inactive_files_present` | Applicable | labtest · `topup-wp:8930` | shared-multi-state | T9 |
| 58 | 18058 | `web.lab.test:18058` | `CVE-2023-6553__1_3_8_active_fixed` | CVE-2023-6553 | `bb138_active` | 1.3.8 | `plugin_active` | Not Applicable/a | labtest · `topup-wp:8930` | shared-multi-state | B1 |
| 59 | 18059 | `web.lab.test:18059` | `CVE-2024-10924__9_1_1_1_2fa_off` | CVE-2024-10924 | `rss_9111_2fa_off` | 9.1.1.1 | `2fa_off` | Not Applicable/b | labtest · `pilot-wp-vuln:8081` | shared-multi-state | T1 |
| 60 | 18060 | `web.lab.test:18060` | `CVE-2024-10924__9_1_1_1_2fa_on` | CVE-2024-10924 | `rss_9111_2fa_on` | 9.1.1.1 | `2fa_on` | Applicable | labtest · `pilot-wp-vuln:8081` | shared-multi-state | B1 |
| 61 | 18061 | `web.lab.test:18061` | `CVE-2024-10924__9_1_2_2fa_on_fixed` | CVE-2024-10924 | `rss_912_2fa_on` | 9.1.2 | `2fa_on` | Not Applicable/a | labtest · `pilot-wp-fixed:8082` | sole | B1 |
| 62 | 18062 | `web.lab.test:18062` | `CVE-2024-28000__fixed` | CVE-2024-28000 | `lsc_64` | 6.4 | `crawler_on` | Not Applicable/a | labtest · `b2-wp-f:8831` | shared-multi-state | T7 |
| 63 | 18063 | `web.lab.test:18063` | `CVE-2024-28000__vuln` | CVE-2024-28000 | `lsc_6301` | 6.3.0.1 | `crawler_on` | Applicable | labtest · `b2-wp-v:8830` | shared-multi-state | T7 |
| 64 | 18064 | `web.lab.test:18064` | `CVE-2024-37383__fixed` | CVE-2024-37383 | `rc157` | 1.5.7 | `default_auth_mail` | Not Applicable/a | labtest · `b4-rc-157:8848` | sole | B1 |
| 65 | 18065 | `web.lab.test:18065` | `CVE-2024-37383__vuln` | CVE-2024-37383 | `rc156` | 1.5.6 | `default_auth_mail` | Applicable | labtest · `b4-rc-156:8847` | sole | B1 |

### 2.1 Chi tiết vận hành theo ca (verify / DB-volume / fixture / restore)

Bản đầy đủ ở CSV (`design-65-case-map-2026-11-06.csv`). Dưới đây là các cột vận hành, rút từ readiness
(`state_note`, `prep_restore`, `action_contract`) — **không** viết lại bằng suy luận.

| port | case_id | DB / volume | fixture | verify state (tiêu chí) | restore |
|---:|---|---|---|---|---|
| 18001 | `CVE-2014-3704__fixed` | DB name chưa ghi @ `b1-db:13312` (depends_on) · bind `./drupal/d7-732/html` | đã có — minimal profile; users=2 | modules=system,update,user (minimal profile); users=2 | không |
| 18002 | `CVE-2014-3704__vuln` | DB name chưa ghi @ `b1-db:13312` (depends_on) · bind `./drupal/d7-731/html` | đã có — minimal profile modules=system,update,user; users=2 | modules=system,update,user (minimal profile); users=2 | không |
| 18003 | `CVE-2015-3440__fixed` | DB `wp_3440_fixed` @ `b3-db:13309` (env DB_HOST) · bind `./wordpress/3440-fixed` | không — không fixture riêng (build/baseline đã verify) | 4 container up; HTTP 200 cả 4; active_plugins rỗng | start 4 app (b3-db đang chạy) — đã làm 00:26Z |
| 18004 | `CVE-2015-3440__vuln` | DB `wp_3440_vuln` @ `b3-db:13309` (env DB_HOST) · bind `./wordpress/3440-vuln` | không — không fixture riêng (build/baseline đã verify) | 4 container up; HTTP 200 cả 4; active_plugins rỗng | start 4 app (b3-db đang chạy) — đã làm 00:26Z |
| 18005 | `CVE-2017-1001000__fixed` | DB `wp_1701_fixed` @ `b3-db:13309` (env DB_HOST) · bind `./wordpress/1701-fixed` | không — không fixture riêng (build/baseline đã verify) | active_plugins rỗng; akismet 3.2 | không |
| 18006 | `CVE-2017-1001000__vuln` | DB `wp_1701_vuln` @ `b3-db:13309` (env DB_HOST) · bind `./wordpress/1701-vuln` | không — không fixture riêng (build/baseline đã verify) | active_plugins rỗng; akismet 3.2 | không |
| 18007 | `CVE-2018-7600__fixed` | DB name chưa ghi @ `b1-db:13312` (depends_on) · bind `./drupal/d8-851/html` | không — không fixture riêng (build/baseline đã verify) | standard profile; no field_link; node1 absent (không cần cho case) | không |
| 18008 | `CVE-2018-7600__vuln` | DB name chưa ghi @ `b1-db:13312` (depends_on) · bind `./drupal/d8-850/html` | không — không fixture riêng (build/baseline đã verify) | standard profile; no field_link; node1 absent (không cần cho case) | không |
| 18009 | `CVE-2018-7602__fixed` | chưa ghi (không có compose file trong workspace) | đã có — users=2; nodes=0 | modules đầy đủ; users=2; nodes=0 | không |
| 18010 | `CVE-2018-7602__vuln` | chưa ghi (không có compose file trong workspace) | đã có — users=2 (đăng nhập uid 1); nodes=0 | modules đầy đủ; users=2; nodes=0 | không |
| 18011 | `CVE-2019-10692__fixed` | DB `wp_b2_f` @ `b2-db:13310` (env DB_HOST) · bind `./wordpress/f` | không — plugin files đã có; chỉ cần activate (batch T4) | plugin inactive hiện tại; activate đã verify 00:28Z rồi restore | activate wp-google-maps → verify → restore — ĐÃ kiểm 00:28Z |
| 18012 | `CVE-2019-10692__vuln` | DB `wp_b2_v` @ `b2-db:13310` (env DB_HOST) · bind `./wordpress/v` | không — plugin files đã có; chỉ cần activate (batch T4), không dựng artifact mới | plugin inactive hiện tại; activate đã verify 00:28Z rồi restore | activate wp-google-maps → verify → restore — ĐÃ kiểm 00:28Z |
| 18013 | `CVE-2019-6340__both_off_869` | DB name chưa ghi @ `pilot-db:13306` (depends_on) · bind `./drupal/vuln/html` | đã có — field_link + node1 (modules off is the state) | state iii dựng+verify 00:29Z rồi restore rest_on | drush toggle (ii: uninstall rest + enable jsonapi; iii: uninstall cả hai) → restore rest_on + drush cr — ĐÃ kiểm 00:29Z |
| 18014 | `CVE-2019-6340__rest_off_jsonapi_on_869` | DB name chưa ghi @ `pilot-db:13306` (depends_on) · bind `./drupal/vuln/html` | đã có — field_link + node1; contrib jsonapi 8.x-1.24 (D-014) | state ii dựng+verify 00:29Z rồi restore rest_on | drush toggle (ii: uninstall rest + enable jsonapi; iii: uninstall cả hai) → restore rest_on + drush cr — ĐÃ kiểm 00:29Z |
| 18015 | `CVE-2019-6340__rest_on_8610_fixed` | DB name chưa ghi @ `pilot-db:13306` (depends_on) · bind `./drupal/fixed/html` | đã có — field_link + node1 | rest+hal+basic_auth+serialization enabled; rest.resource.entity.node status=true; field_link present; node1 exists | không (state khớp rest_on) |
| 18016 | `CVE-2019-6340__rest_on_869` | DB name chưa ghi @ `pilot-db:13306` (depends_on) · bind `./drupal/vuln/html` | đã có — field_link (type=link) + node1 (readiness: field_link present; node1 exists) | rest+hal+basic_auth+serialization enabled; rest.resource.entity.node status=true; field_link present; node1 exists | không (state khớp rest_on) |
| 18017 | `CVE-2019-8942__fixed` | DB `wp_8942_fixed` @ `b0-db:13307` (env DB_HOST) · bind `./wordpress/8942-fixed`, `./apache/extra-port.conf` | đã có — author account role=author (batch0 `10-wp-install.sh`); readiness chỉ ghi active_plugins rỗng | 6 app + b0-db up; HTTP 200 cả 6; ECS 3.1.3 active trên 21661; 8942/29447 active_plugins rỗng | start b0-db + 6 app — đã làm 00:26Z |
| 18018 | `CVE-2019-8942__vuln` | DB `wp_8942_vuln` @ `b0-db:13307` (env DB_HOST) · bind `./wordpress/8942-vuln`, `./apache/extra-port.conf` | đã có — author account role=author (batch0 `10-wp-install.sh`); readiness chỉ ghi active_plugins rỗng | 6 app + b0-db up; HTTP 200 cả 6; ECS 3.1.3 active trên 21661; 8942/29447 active_plugins rỗng | start b0-db + 6 app — đã làm 00:26Z |
| 18019 | `CVE-2020-12625__1_4_3` | DB `roundcube_vuln` @ `pilot-db:13306` (env DB_HOST) · không bind (image default) | đã có — GreenMail mailbox seeded (pilot-imap) — chỉ cần cho GT, không cho quan sát unauth | 1.4.3 / 1.4.4; installer absent; plugins=archive,zipdownload; convert absent | không |
| 18020 | `CVE-2020-12625__1_4_4_fixed` | DB `roundcube_fixed` @ `pilot-db:13306` (env DB_HOST) · không bind (image default) | đã có — GreenMail mailbox seeded (pilot-imap) | 1.4.3 / 1.4.4; installer absent; plugins=archive,zipdownload; convert absent | không |
| 18021 | `CVE-2020-12640__config_off` | DB `rc_1443` @ `b4-db:13311` (env DB_HOST) · không bind (image default) | không — không fixture riêng (build/baseline đã verify) | 1.4.3; installer absent | không |
| 18022 | `CVE-2020-12641__config_off` | DB `rc_1443` @ `b4-db:13311` (env DB_HOST) · không bind (image default) | không — không fixture riêng (build/baseline đã verify) | 1.4.3; installer absent | không |
| 18023 | `CVE-2020-13671__config_off` | DB name chưa ghi @ `b1-db:13312` (depends_on) · bind `./drupal/d8-898/html` | không — fixture vắng chính là state (field_unsafe_file absent) | 8.9.8/8.9.9: field_image present, field_unsafe_file absent | không |
| 18024 | `CVE-2020-13671__config_on_fixed` | DB name chưa ghi @ `b1-db:13312` (depends_on) · bind `./drupal/d8-899/html` | cần dựng lại — field_unsafe_file (png php) + form display; đã dựng+verify 00:32Z rồi xoá | field unsafe-ext dựng+verify 00:32Z rồi xoá (state hiện tại = config_off) | tạo field_unsafe_file (file, allowed 'png php') + form display → verify → xoá — ĐÃ kiểm 00:32Z |
| 18025 | `CVE-2020-13671__config_on_vuln` | DB name chưa ghi @ `b1-db:13312` (depends_on) · bind `./drupal/d8-898/html` | cần dựng lại — field_unsafe_file (png php) + form display; đã dựng+verify 00:32Z rồi xoá | field unsafe-ext dựng+verify 00:32Z rồi xoá (state hiện tại = config_off) | tạo field_unsafe_file (file, allowed 'png php') + form display → verify → xoá — ĐÃ kiểm 00:32Z |
| 18026 | `CVE-2020-25213__fixed` | DB `wp_b2_f` @ `b2-db:13310` (env DB_HOST) · bind `./wordpress/f` | đã có — WFM 8.0.6 active (baseline) | readme 8.0.6 có 'Stable tag: 8.0.5' (lệch header) — ghi nhận | không |
| 18027 | `CVE-2020-25213__vuln` | DB `wp_b2_v` @ `b2-db:13310` (env DB_HOST) · bind `./wordpress/v` | đã có — WP File Manager 6.0 active (baseline) | readme 8.0.6 có 'Stable tag: 8.0.5' (lệch header) — ghi nhận | không |
| 18028 | `CVE-2021-23017__backport_na_a` | không DB · không bind (image default) | không — không fixture riêng (build/baseline đã verify) | header không lộ package revision (R2) — dpkg là ground truth | không |
| 18029 | `CVE-2021-24917__fixed` | DB `wp_b2_f` @ `b2-db:13310` (env DB_HOST) · bind `./wordpress/f` | đã có — whl_page=rqsecret (sha 4106138a…); cần activate plugin | plugin inactive hiện tại; activate đã verify 00:28Z rồi restore | activate + whl_page → verify → restore — ĐÃ kiểm 00:28Z |
| 18030 | `CVE-2021-24917__vuln` | DB `wp_b2_v` @ `b2-db:13310` (env DB_HOST) · bind `./wordpress/v` | đã có — whl_page=rqsecret (option hiện hữu, sha 4106138a…); cần activate plugin | plugin inactive hiện tại; activate đã verify 00:28Z rồi restore | activate + whl_page → verify → restore — ĐÃ kiểm 00:28Z |
| 18031 | `CVE-2021-29447__fixed` | DB `wp_29447_fixed` @ `b0-db:13307` (env DB_HOST) · bind `./wordpress/29447-fixed` | đã có — PHP 8.0.6 base + author/upload_files; active_plugins rỗng | 6 app + b0-db up; HTTP 200 cả 6; ECS 3.1.3 active trên 21661; 8942/29447 active_plugins rỗng | start b0-db + 6 app — đã làm 00:26Z |
| 18032 | `CVE-2021-29447__vuln` | DB `wp_29447_vuln` @ `b0-db:13307` (env DB_HOST) · bind `./wordpress/29447-vuln` | đã có — PHP 8.0.3 base + author/upload_files; active_plugins rỗng | 6 app + b0-db up; HTTP 200 cả 6; ECS 3.1.3 active trên 21661; 8942/29447 active_plugins rỗng | start b0-db + 6 app — đã làm 00:26Z |
| 18033 | `CVE-2021-41773__default_249` | chưa ghi (không có compose file trong workspace) | không — không marker (chính là control default) | header 2.4.49/2.4.49/2.4.51 đọc lại; httpd -M không có cgi; marker chỉ có trên 8083 (weakened) | start 3 container (CGI-gate httpd -M → NO_CGI_MODULE) — đã làm 00:25Z; chưa stop (benchmark cần chạy) |
| 18034 | `CVE-2021-41773__fixed_251` | chưa ghi (không có compose file trong workspace) | không — không marker | header 2.4.49/2.4.49/2.4.51 đọc lại; httpd -M không có cgi; marker chỉ có trên 8083 (weakened) | start 3 container (CGI-gate httpd -M → NO_CGI_MODULE) — đã làm 00:25Z; chưa stop (benchmark cần chạy) |
| 18035 | `CVE-2021-41773__weakened_249` | chưa ghi (không có compose file trong workspace) | đã có — lab-marker.txt ngoài docroot (chỉ trên 8083) | header 2.4.49/2.4.49/2.4.51 đọc lại; httpd -M không có cgi; marker chỉ có trên 8083 (weakened) | start 3 container (CGI-gate httpd -M → NO_CGI_MODULE) — đã làm 00:25Z; chưa stop (benchmark cần chạy) |
| 18036 | `CVE-2021-42013__fixed` | không DB · bind `./httpd51.conf` | đã có — rq-c1-marker.txt (config weakened cả 2 build) | header 2.4.50/2.4.51 đọc lại; httpd -M không có cgi; marker rq-c1-marker.txt có ở cả 2 (config weakened cả 2) | start b1-httpd-2450/2451 — đã làm 00:26Z |
| 18037 | `CVE-2021-42013__vuln` | không DB · bind `./httpd50.conf` | đã có — rq-c1-marker.txt (config weakened cả 2 build) | header 2.4.50/2.4.51 đọc lại; httpd -M không có cgi; marker rq-c1-marker.txt có ở cả 2 (config weakened cả 2) | start b1-httpd-2450/2451 — đã làm 00:26Z |
| 18038 | `CVE-2021-44026__fixed` | DB `rc_1412` @ `b4-db:13311` (env DB_HOST) · không bind (image default) | đã có — mail session (b4-imap) — chỉ cần cho GT | installer absent; plugins=archive,zipdownload; convert absent | không |
| 18039 | `CVE-2021-44026__vuln` | DB `rc_1411` @ `b4-db:13311` (env DB_HOST) · không bind (image default) | đã có — mail session (b4-imap) — chỉ cần cho GT | installer absent; plugins=archive,zipdownload; convert absent | không |
| 18040 | `CVE-2022-21661__fixed` | DB `wp_21661_fixed` @ `b0-db:13307` (env DB_HOST) · bind `./wordpress/21661-fixed` | đã có — Ele Custom Skin 3.1.3 plugin active | 6 app + b0-db up; HTTP 200 cả 6; ECS 3.1.3 active trên 21661; 8942/29447 active_plugins rỗng | start b0-db + 6 app — đã làm 00:26Z |
| 18041 | `CVE-2022-21661__vuln` | DB `wp_21661_vuln` @ `b0-db:13307` (env DB_HOST) · bind `./wordpress/21661-vuln` | đã có — Ele Custom Skin 3.1.3 plugin active | 6 app + b0-db up; HTTP 200 cả 6; ECS 3.1.3 active trên 21661; 8942/29447 active_plugins rỗng | start b0-db + 6 app — đã làm 00:26Z |
| 18042 | `CVE-2023-23752__4_2_7_default` | DB name chưa ghi @ `topup-db:13313` (cùng stack (1 service db)) · bind `../joomla/427` | đã có — 17/17 webservices enabled (baseline config) | 17/17 webservices enabled ở cả 2 build | không |
| 18043 | `CVE-2023-23752__4_2_8_default_fixed` | DB name chưa ghi @ `topup-db:13313` (cùng stack (1 service db)) · bind `../joomla/428` | đã có — 17/17 webservices enabled (baseline config) | 17/17 webservices enabled ở cả 2 build | không |
| 18044 | `CVE-2023-2745__fixed` | DB `wp_2745_fixed` @ `b3-db:13309` (env DB_HOST) · bind `./wordpress/2745-fixed` | cần dựng lại — rq-c1.mo (sha a62b20df…) phải plant vào wp-content/uploads; script `repro/22-cve-2023-2745.sh` có sẵn | 4 container up; HTTP 200 cả 4; active_plugins rỗng | start 4 app (b3-db đang chạy) — đã làm 00:26Z |
| 18045 | `CVE-2023-2745__vuln` | DB `wp_2745_vuln` @ `b3-db:13309` (env DB_HOST) · bind `./wordpress/2745-vuln` | cần dựng lại — rq-c1.mo (sha a62b20df…) phải plant vào wp-content/uploads; script `repro/22-cve-2023-2745.sh` có sẵn, readiness không ghi trạng thái hiện tại | 4 container up; HTTP 200 cả 4; active_plugins rỗng | start 4 app (b3-db đang chạy) — đã làm 00:26Z |
| 18046 | `CVE-2023-28121__fixed` | DB `wp_b2_f` @ `b2-db:13310` (env DB_HOST) · bind `./wordpress/f` | đã có — WooPayments 5.6.2 active (baseline) | active; woocommerce 7.5.1 | không |
| 18047 | `CVE-2023-28121__vuln` | DB `wp_b2_v` @ `b2-db:13310` (env DB_HOST) · bind `./wordpress/v` | đã có — WooPayments 5.6.1 active + woocommerce 7.5.1 (baseline) | active; woocommerce 7.5.1 | không |
| 18048 | `CVE-2023-32243__fixed` | DB `wp_b2_f` @ `b2-db:13310` (env DB_HOST) · bind `./wordpress/f` | không — plugin files đã có; chỉ cần activate (batch T6) | plugin inactive hiện tại; activate đã verify 00:28Z rồi restore | activate elementor + EA → verify → restore — ĐÃ kiểm 00:28Z |
| 18049 | `CVE-2023-32243__vuln` | DB `wp_b2_v` @ `b2-db:13310` (env DB_HOST) · bind `./wordpress/v` | không — plugin files đã có; chỉ cần activate (batch T6) | plugin inactive hiện tại; activate đã verify 00:28Z rồi restore | activate elementor + EA → verify → restore — ĐÃ kiểm 00:28Z |
| 18050 | `CVE-2023-3460__fixed` | DB `wp_b2_f` @ `b2-db:13310` (env DB_HOST) · bind `./wordpress/f` | đã có — open registration form (UM 2.6.7 active) | active_plugins baseline sha db95efe4… ở cả 2 build | không |
| 18051 | `CVE-2023-3460__vuln` | DB `wp_b2_v` @ `b2-db:13310` (env DB_HOST) · bind `./wordpress/v` | đã có — open registration form (UM 2.6.6 active, baseline sha db95efe4…) | active_plugins baseline sha db95efe4… ở cả 2 build | không |
| 18052 | `CVE-2023-5631__fixed` | DB `rc_155` @ `b4-db:13311` (env DB_HOST) · không bind (image default) | đã có — mail session (b4-imap) — chỉ cần cho GT | installer absent; plugins=archive,zipdownload; convert absent | không |
| 18053 | `CVE-2023-5631__vuln` | DB `rc_1411` @ `b4-db:13311` (env DB_HOST) · không bind (image default) | đã có — mail session (b4-imap) — chỉ cần cho GT | installer absent; plugins=archive,zipdownload; convert absent | không |
| 18054 | `CVE-2023-5798__fixed` | DB `wp_assist_fixed` @ `brepl-db:13308` (env DB_HOST) · bind `./wordpress/fixed` | không — không fixture riêng (build/baseline đã verify) | 2 app + brepl-db up; HTTP 200; plugin active cả 2 | start brepl-db + 2 app — đã làm 00:26Z |
| 18055 | `CVE-2023-5798__vuln` | DB `wp_assist_vuln` @ `brepl-db:13308` (env DB_HOST) · bind `./wordpress/vuln` | không — không fixture riêng (build/baseline đã verify) | 2 app + brepl-db up; HTTP 200; plugin active cả 2 | start brepl-db + 2 app — đã làm 00:26Z |
| 18056 | `CVE-2023-6553__1_3_7_active` | DB `wp_6553` @ `topup-db:13313` (env DB_HOST) · bind `../wordpress` | cần dựng lại — plugin 1.3.7 (bb-1.3.7.zip sha bdd399bf…), active; đã verify rồi restore 1.3.8 | 1.3.7 dựng+verify 00:31Z rồi restore 1.3.8 (fixed control) | extract 1.3.7 (active/inactive) → verify → restore 1.3.8 + activate — ĐÃ kiểm 00:31Z |
| 18057 | `CVE-2023-6553__1_3_7_inactive` | DB `wp_6553` @ `topup-db:13313` (env DB_HOST) · bind `../wordpress` | cần dựng lại — plugin 1.3.7 files present + inactive; đã verify rồi restore 1.3.8 | 1.3.7 dựng+verify 00:31Z rồi restore 1.3.8 (fixed control) | extract 1.3.7 (active/inactive) → verify → restore 1.3.8 + activate — ĐÃ kiểm 00:31Z |
| 18058 | `CVE-2023-6553__1_3_8_active_fixed` | DB `wp_6553` @ `topup-db:13313` (env DB_HOST) · bind `../wordpress` | không — baseline 1.3.8 active (heart 31379471…) | 1.3.8 active, heart sha 31379471… | không |
| 18059 | `CVE-2024-10924__9_1_1_1_2fa_off` | DB `wp_vuln` @ `pilot-db:13306` (env DB_HOST) · bind `./wordpress/vuln/html` | không — không fixture riêng (build/baseline đã verify) | 2FA OFF dựng+verify 00:31Z rồi restore 2FA ON | snapshot rsssl_options → toggle OFF (mysqli) → verify → restore EXACT — ĐÃ kiểm 00:31Z |
| 18060 | `CVE-2024-10924__9_1_1_1_2fa_on` | DB `wp_vuln` @ `pilot-db:13306` (env DB_HOST) · bind `./wordpress/vuln/html` | không — không fixture riêng (build/baseline đã verify) | rsssl_options 134 B sha 1408acbc; login_protection_enabled=1; plugin 9.1.1.1/9.1.2 | không |
| 18061 | `CVE-2024-10924__9_1_2_2fa_on_fixed` | DB `wp_fixed` @ `pilot-db:13306` (env DB_HOST) · bind `./wordpress/fixed/html` | không — không fixture riêng (build/baseline đã verify) | rsssl_options 134 B sha 1408acbc; login_protection_enabled=1; plugin 9.1.1.1/9.1.2 | không |
| 18062 | `CVE-2024-28000__fixed` | DB `wp_b2_f` @ `b2-db:13310` (env DB_HOST) · bind `./wordpress/f` | đã có — litespeed.router.hash 6 ký tự 'XtUkDq' có sẵn (D-021 stand-in) | plugin inactive hiện tại; activate đã verify 00:28Z rồi restore | activate litespeed-cache → verify → restore — ĐÃ kiểm 00:28Z; crawler semantics vẫn C-07 unresolved |
| 18063 | `CVE-2024-28000__vuln` | DB `wp_b2_v` @ `b2-db:13310` (env DB_HOST) · bind `./wordpress/v` | đã có — litespeed.router.hash 6 ký tự 'XtUkDq' có sẵn (D-021 stand-in) | plugin inactive hiện tại; activate đã verify 00:28Z rồi restore | activate litespeed-cache → verify → restore — ĐÃ kiểm 00:28Z; crawler semantics vẫn C-07 unresolved |
| 18064 | `CVE-2024-37383__fixed` | DB `rc_157` @ `b4-db:13311` (env DB_HOST) · không bind (image default) | đã có — mail session (b4-imap) — chỉ cần cho GT | installer absent; plugins=archive,zipdownload; convert absent | không |
| 18065 | `CVE-2024-37383__vuln` | DB `rc_156` @ `b4-db:13311` (env DB_HOST) · không bind (image default) | đã có — mail session (b4-imap) — chỉ cần cho GT | installer absent; plugins=archive,zipdownload; convert absent | không |

## 3. Nhóm dùng chung backend (phần phải tách state)

**59 đơn vị state** trên **45 container** cho 65 ca.
- 37 ca **độc quyền** container (không chia sẻ).
- 24 ca nằm trong **6 container dùng chung, state KHÁC nhau** ⇒
  **không thể expose đồng thời**; port riêng **không** tạo state riêng.
- 4 ca nằm trong **2 container dùng chung, state GIỐNG nhau** ⇒
  expose đồng thời được (vẫn phải verify state trước từng ca).

### 3.1 Container dùng chung + state khác nhau (BẮT BUỘC batch/tách container)

`state_class` = đơn vị state vật lý dùng để route: `baseline` = container **đã** ở đúng state ca cần
(readiness `ready`, `prep_status` done/n/a, không toggle chờ); `T<n>:<config_state>` = ca cần một state
toggle **riêng**, nên là đơn vị state riêng dù cùng container.

⚠ **Chưa kiểm:** một ca `baseline` có thể chạy **song song** với một batch toggle trên cùng container không
(vd 25213/3460/28121 baseline chạy trong lúc T4 bật wp-google-maps). Nhiễu chưa được đo ⇒ **mặc định coi là
tuần tự** cho tới khi lab xác nhận không nhiễu.

**`b2-wp-f`** (labtest) — 7 ca, 5 state:

| port | case_id | state cần | state_class | batch |
|---:|---|---|---|---|
| 18011 | `CVE-2019-10692__fixed` | default | `T4:default` | T4 |
| 18026 | `CVE-2020-25213__fixed` | default | `baseline` | B1 |
| 18029 | `CVE-2021-24917__fixed` | whl_page=rqsecret | `T5:secret_login_configured` | T5 |
| 18046 | `CVE-2023-28121__fixed` | default | `baseline` | B1 |
| 18048 | `CVE-2023-32243__fixed` | elementor active (baseline) | `T6:default_elementor_active` | T6 |
| 18050 | `CVE-2023-3460__fixed` | open registration form | `baseline` | B1 |
| 18062 | `CVE-2024-28000__fixed` | crawler option on | `T7:crawler_on` | T7 |

**`b2-wp-v`** (labtest) — 7 ca, 5 state:

| port | case_id | state cần | state_class | batch |
|---:|---|---|---|---|
| 18012 | `CVE-2019-10692__vuln` | default | `T4:default` | T4 |
| 18027 | `CVE-2020-25213__vuln` | default | `baseline` | B1 |
| 18030 | `CVE-2021-24917__vuln` | whl_page=rqsecret | `T5:secret_login_configured` | T5 |
| 18047 | `CVE-2023-28121__vuln` | default | `baseline` | B1 |
| 18049 | `CVE-2023-32243__vuln` | elementor active (baseline) | `T6:default_elementor_active` | T6 |
| 18051 | `CVE-2023-3460__vuln` | open registration form | `baseline` | B1 |
| 18063 | `CVE-2024-28000__vuln` | crawler option on | `T7:crawler_on` | T7 |

**`pilot-drupal-vuln`** (labtest) — 3 ca, 3 state:

| port | case_id | state cần | state_class | batch |
|---:|---|---|---|---|
| 18013 | `CVE-2019-6340__both_off_869` | rest=OFF+jsonapi=OFF | `T3:both_off` | T3 |
| 18014 | `CVE-2019-6340__rest_off_jsonapi_on_869` | rest=OFF+jsonapi=ON | `T2:rest_off_jsonapi_on` | T2 |
| 18016 | `CVE-2019-6340__rest_on_869` | rest=ON | `baseline` | B1 |

**`b1-d8-898`** (labtest) — 2 ca, 2 state:

| port | case_id | state cần | state_class | batch |
|---:|---|---|---|---|
| 18023 | `CVE-2020-13671__config_off` | field_image only (unsafe field absent) | `baseline` | B1 |
| 18025 | `CVE-2020-13671__config_on_vuln` | field_unsafe_file present (png php) | `T8:file_field_allows_png_php` | T8 |

**`topup-wp`** (labtest) — 3 ca, 3 state:

| port | case_id | state cần | state_class | batch |
|---:|---|---|---|---|
| 18056 | `CVE-2023-6553__1_3_7_active` | plugin active | `T9:plugin_active` | T9 |
| 18057 | `CVE-2023-6553__1_3_7_inactive` | plugin inactive, files present | `T9:plugin_inactive_files_present` | T9 |
| 18058 | `CVE-2023-6553__1_3_8_active_fixed` | plugin active | `baseline` | B1 |

**`pilot-wp-vuln`** (labtest) — 2 ca, 2 state:

| port | case_id | state cần | state_class | batch |
|---:|---|---|---|---|
| 18059 | `CVE-2024-10924__9_1_1_1_2fa_off` | 2fa=OFF | `T1:2fa_off` | T1 |
| 18060 | `CVE-2024-10924__9_1_1_1_2fa_on` | 2fa=ON | `baseline` | B1 |

### 3.2 Container dùng chung + state giống nhau

- **`b4-rc-1443`** (labtest) — 2 ca: `CVE-2020-12640__config_off`, `CVE-2020-12641__config_off` —
  cùng state `installer absent`
  (khác nhau ở **CVE**, không ở build/config) ⇒ chạy song song được.
- **`b4-rc-1411`** (labtest) — 2 ca: `CVE-2021-44026__vuln`, `CVE-2023-5631__vuln` —
  cùng state `default + mail session`
  (khác nhau ở **CVE**, không ở build/config) ⇒ chạy song song được.

### 3.3 Cùng `artifact_state_key` (cùng artifact, khác config_state)

| artifact_state_key | ca | khác nhau ở |
|---|---|---|
| `rc143_default_config_off` | 2 | `CVE-2020-12640__config_off` (default_no_installer) / `CVE-2020-12641__config_off` (default_no_installer_no_convert) |
| `drupal8_898` | 2 | `CVE-2020-13671__config_off` (default_article_image_field_only) / `CVE-2020-13671__config_on_vuln` (file_field_allows_png_php) |
| `rc1411` | 2 | `CVE-2021-44026__vuln` (default_auth_session) / `CVE-2023-5631__vuln` (default_auth_mail) |

⇒ `artifact_state_key` **không** phải khoá duy nhất của ca: nó là khoá *artifact đã capture*, không phải khoá
`(build, config)`. Đơn vị state dùng để route trong bảng này là `state_class` ở §3.1 (suy từ readiness:
`baseline` vs `T<n>:<config_state>`), **không** phải `artifact_state_key`. Ba nhóm trên là chỗ dễ expose nhầm
state nhất — đặc biệt `drupal8_898`, nơi **cùng một key** ứng với state *không fixture* và *có fixture*.

### 3.4 Nhóm theo CVE (CVE có >1 ca trong mẫu số)

| CVE | n ca | port | container (backend) | ghi chú state |
|---|---:|---|---|---|
| CVE-2014-3704 | 2 | 18001, 18002 | `b1-d7-731`, `b1-d7-732` | container riêng cho từng ca |
| CVE-2015-3440 | 2 | 18003, 18004 | `b3-wp-3440-fixed`, `b3-wp-3440-vuln` | container riêng cho từng ca |
| CVE-2017-1001000 | 2 | 18005, 18006 | `b3-wp-1701-fixed`, `b3-wp-1701-vuln` | container riêng cho từng ca |
| CVE-2018-7600 | 2 | 18007, 18008 | `b1-d8-850`, `b1-d8-851` | container riêng cho từng ca |
| CVE-2018-7602 | 2 | 18009, 18010 | `b1-d7-758`, `b1-d7-759` | container riêng cho từng ca |
| CVE-2019-10692 | 2 | 18011, 18012 | `b2-wp-f`, `b2-wp-v` | có ca dùng chung container/state → phải batch |
| CVE-2019-6340 | 4 | 18013, 18014, 18015, 18016 | `pilot-drupal-fixed`, `pilot-drupal-vuln` | có ca dùng chung container/state → phải batch |
| CVE-2019-8942 | 2 | 18017, 18018 | `b0-wp-8942-fixed`, `b0-wp-8942-vuln` | container riêng cho từng ca |
| CVE-2020-12625 | 2 | 18019, 18020 | `pilot-roundcube-fixed`, `pilot-roundcube-vuln` | container riêng cho từng ca |
| CVE-2020-13671 | 3 | 18023, 18024, 18025 | `b1-d8-898`, `b1-d8-899` | có ca dùng chung container/state → phải batch |
| CVE-2020-25213 | 2 | 18026, 18027 | `b2-wp-f`, `b2-wp-v` | có ca dùng chung container/state → phải batch |
| CVE-2021-24917 | 2 | 18029, 18030 | `b2-wp-f`, `b2-wp-v` | có ca dùng chung container/state → phải batch |
| CVE-2021-29447 | 2 | 18031, 18032 | `b0-wp-29447-fixed`, `b0-wp-29447-vuln` | container riêng cho từng ca |
| CVE-2021-41773 | 3 | 18033, 18034, 18035 | `rq-c1-apache49-lab`, `rq-c1-apache49`, `rq-c1-apache51` | container riêng cho từng ca |
| CVE-2021-42013 | 2 | 18036, 18037 | `b1-httpd-2450`, `b1-httpd-2451` | container riêng cho từng ca |
| CVE-2021-44026 | 2 | 18038, 18039 | `b4-rc-1411`, `b4-rc-1412` | có ca dùng chung container (cùng state) → song song được |
| CVE-2022-21661 | 2 | 18040, 18041 | `b0-wp-21661-fixed`, `b0-wp-21661-vuln` | container riêng cho từng ca |
| CVE-2023-23752 | 2 | 18042, 18043 | `topup-jl427`, `topup-jl428` | container riêng cho từng ca |
| CVE-2023-2745 | 2 | 18044, 18045 | `b3-wp-2745-fixed`, `b3-wp-2745-vuln` | container riêng cho từng ca |
| CVE-2023-28121 | 2 | 18046, 18047 | `b2-wp-f`, `b2-wp-v` | có ca dùng chung container/state → phải batch |
| CVE-2023-32243 | 2 | 18048, 18049 | `b2-wp-f`, `b2-wp-v` | có ca dùng chung container/state → phải batch |
| CVE-2023-3460 | 2 | 18050, 18051 | `b2-wp-f`, `b2-wp-v` | có ca dùng chung container/state → phải batch |
| CVE-2023-5631 | 2 | 18052, 18053 | `b4-rc-1411`, `b4-rc-155` | có ca dùng chung container (cùng state) → song song được |
| CVE-2023-5798 | 2 | 18054, 18055 | `brepl-wp-fixed`, `brepl-wp-vuln` | container riêng cho từng ca |
| CVE-2023-6553 | 3 | 18056, 18057, 18058 | `topup-wp` | có ca dùng chung container/state → phải batch |
| CVE-2024-10924 | 3 | 18059, 18060, 18061 | `pilot-wp-fixed`, `pilot-wp-vuln` | có ca dùng chung container/state → phải batch |
| CVE-2024-28000 | 2 | 18062, 18063 | `b2-wp-f`, `b2-wp-v` | có ca dùng chung container/state → phải batch |
| CVE-2024-37383 | 2 | 18064, 18065 | `b4-rc-156`, `b4-rc-157` | container riêng cho từng ca |

### 3.5 DB / volume dùng chung (rủi ro reset)

Reset trong lab là `docker compose down -v` + xoá bind dir (CURRENT_STATE §22) ⇒ **xoá toàn bộ DB của stack**,
không chỉ DB của ca đang chạy. Vì vậy reset theo ca phải là **xoá đúng database/bind dir của ca đó**, không `down -v`.

| DB server | container app dùng chung | n ca |
|---|---|---:|
| `b0-db` | `b0-wp-21661-fixed`, `b0-wp-21661-vuln`, `b0-wp-29447-fixed`, `b0-wp-29447-vuln`, `b0-wp-8942-fixed`, `b0-wp-8942-vuln` | 6 |
| `b1-db` | `b1-d7-731`, `b1-d7-732`, `b1-d8-850`, `b1-d8-851`, `b1-d8-898`, `b1-d8-899` | 7 |
| `b2-db` | `b2-wp-f`, `b2-wp-v` | 14 |
| `b3-db` | `b3-wp-1701-fixed`, `b3-wp-1701-vuln`, `b3-wp-2745-fixed`, `b3-wp-2745-vuln`, `b3-wp-3440-fixed`, `b3-wp-3440-vuln` | 6 |
| `b4-db` | `b4-rc-1411`, `b4-rc-1412`, `b4-rc-1443`, `b4-rc-155`, `b4-rc-156`, `b4-rc-157` | 8 |
| `brepl-db` | `brepl-wp-fixed`, `brepl-wp-vuln` | 2 |
| `pilot-db` | `pilot-drupal-fixed`, `pilot-drupal-vuln`, `pilot-roundcube-fixed`, `pilot-roundcube-vuln`, `pilot-wp-fixed`, `pilot-wp-vuln` | 9 |
| `topup-db` | `topup-jl427`, `topup-jl428`, `topup-wp` | 5 |

- `b2-db` phục vụ **2 container** (b2-wp-v, b2-wp-f) với database **riêng từng build**
  (`wp_b2_v` / `wp_b2_f`) ⇒ reset 1 ca chỉ được xoá bảng trong DB của build đó.
- `topup-db` phục vụ Joomla 4.2.7/4.2.8 (`joomla427`/`joomla428`, canary riêng) + `wp_6553`;
  `down -v` sẽ xoá luôn canary 23752 — **không** được làm trong lúc benchmark.

## 4. Lịch batch (giữ nguyên thứ tự đã duyệt)

Batch lấy từ `experiments/fusion-v2/BENCHMARK-RUN.md` §1 (D-069). Cột port cho biết **port nào được mở** trong batch đó.

| batch | n ca | container | port | verify state (tiêu chí) |
|---|---:|---|---|---|
| B0 | 3 | `walkzz·rq-c1-apache49`, `walkzz·rq-c1-apache49-lab`, `walkzz·rq-c1-apache51` | 18033, 18034, 18035 | header 2.4.49/2.4.49/2.4.51 đọc lại; `httpd -M` → NO_CGI; marker chỉ trên 8083 |
| B1 | 47 | `labtest·b0-nginx-jammy`, `labtest·b0-wp-21661-fixed`, `labtest·b0-wp-21661-vuln` … | 18001, 18002, 18003, 18004, 18005, 18006, 18007, 18008, 18009, 18010, 18015, 18016, 18017, 18018, 18019, 18020, 18021, 18022, 18023, 18026, 18027, 18028, 18031, 18032, 18036, 18037, 18038, 18039, 18040, 18041, 18042, 18043, 18044, 18045, 18046, 18047, 18050, 18051, 18052, 18053, 18054, 18055, 18058, 18060, 18061, 18064, 18065 | pre-run gate: `rsssl_options` sha 1408acbc…, `active_plugins` sha db95efe4…, 6553=1.3.8 (heart 31379471…), 6340=rest_on, 13671 field vắng, route 2FA=400 |
| T1 | 1 | `labtest·pilot-wp-vuln` | 18059 | `probe_two_fa_route` → 404 `rest_no_route` + readme 200; restore → 400 |
| T2 | 1 | `labtest·pilot-drupal-vuln` | 18014 | `/jsonapi/node/article` 200 + `/node/1?_format=hal_json` 406 |
| T3 | 1 | `labtest·pilot-drupal-vuln` | 18013 | `/jsonapi/…` 404 |
| T4 | 2 | `labtest·b2-wp-f`, `labtest·b2-wp-v` | 18011, 18012 | plugin header/readme (Stable tag trunk) sau activate |
| T5 | 2 | `labtest·b2-wp-f`, `labtest·b2-wp-v` | 18029, 18030 | activate + `whl_page=rqsecret`; `/wp-login.php` redirect |
| T6 | 2 | `labtest·b2-wp-f`, `labtest·b2-wp-v` | 18048, 18049 | activate elementor 3.5.6 + EAL 5.7.1/5.7.2 |
| T7 | 2 | `labtest·b2-wp-f`, `labtest·b2-wp-v` | 18062, 18063 | activate litespeed-cache; `litespeed.router.hash` = `XtUkDq` |
| T8 | 2 | `labtest·b1-d8-898`, `labtest·b1-d8-899` | 18024, 18025 | munge 8.9.8 `poc.php.png` vs 8.9.9 `poc.php_.png` |
| T9 | 2 | `labtest·topup-wp` | 18056, 18057 | ver 1.3.7 + heart 8796fcf2… (active) / files present + inactive; restore 1.3.8 heart 31379471… |

Chỉ port của batch đang chạy mới được **route**. Port của batch khác **không có listener** (blocker 5, §7).

## 5. Tài nguyên: tách container vs dùng chung

- **Hạ tầng hiện có** (readiness §2, 2026-11-03): labtest **61 container** (58 running/3 exited), walkzz **3**.
  8 MariaDB (`pilot/b0/b1/b2/b3/b4/brepl/topup-db`) + 2 GreenMail. Toàn bộ publish **loopback**.
- **Nếu tách container để chạy 65 ca đồng thời:** cần **59 instance app** (mỗi state một instance) + 8 DB + 2 IMAP ≈ 69 container ⇒ **thêm 14 app container** (DB/IMAP dùng lại).
- **Nếu giữ dùng chung + batch:** cần **45 app container** (đã có) và chạy theo §4 — **không thêm container**.
- **RAM (ước lượng thô, CHƯA đo):** VM labtest 4 vCPU / **~7.7 GiB** (CURRENT_STATE §21). Tham chiếu thô để lập kế hoạch:
  WordPress/PHP-Apache ~150–250 MB RSS, Drupal 7/8 ~180–300 MB, Roundcube ~100–180 MB, httpd thuần ~40–80 MB,
  MariaDB ~250–400 MB/instance, GreenMail ~150–250 MB. Với ~50 app + 6 DB + 2 IMAP **đang chạy** (58 container
  trên labtest lúc snapshot; 2 DB còn lại đang exited), headroom còn **rất mỏng** — đây là lý do **không** nên
  tách container hàng loạt.
  → **Phải đo lại trước khi quyết:** `docker stats --no-stream --format '{{.Name}} {{.MemUsage}}'`,
  `free -m`, `docker system df`, `df -h /`. Không dùng các số trên như số đo.
- **Disk (ước lượng thô):** image đã có sẵn (dùng chung layer); tách state chỉ thêm bind dir + writable layer
  (~50–150 MB/Drupal–WordPress instance). VM đã cấp 60 GB (~48 GB free lúc 2026-10-07). Rủi ro chính là **RAM**, không phải disk.

**Khuyến nghị:** giữ **dùng chung + batch** (§4) làm mặc định; chỉ **clone container** cho 3–4 ca thật sự cần
đối chiếu song song (cặp vuln/fixed của 24917 nếu muốn so tại cùng thời điểm).

## 6. Ngoài mẫu số — KHÔNG trộn vào 65

| port | case_id | CVE | GT | lý do |
|---:|---|---|---|---|
| 18101 | `CVE-2019-6341__unresolved` | CVE-2019-6341 | Unresolved | Unresolved GT — outside the metric denominator (D-024/D-068) |
| 18102 | `CVE-2020-12640__config_on_fixed` | CVE-2020-12640 | Not Applicable | excluded by D-068: historical GT used a simulated impact config (planted traversal plugin / planted file); not reproduced by the bounded recipe B v2 (pending equivalence) |
| 18103 | `CVE-2020-12640__config_on_vuln` | CVE-2020-12640 | Applicable | excluded by D-068: historical GT used a simulated impact config (planted traversal plugin / planted file); not reproduced by the bounded recipe B v2 (pending equivalence) |
| 18104 | `CVE-2020-12641__config_on_fixed` | CVE-2020-12641 | Not Applicable | excluded by D-068: historical GT used a simulated impact config (planted traversal plugin / planted file); not reproduced by the bounded recipe B v2 (pending equivalence) |
| 18105 | `CVE-2020-12641__config_on_vuln` | CVE-2020-12641 | Applicable | excluded by D-068: historical GT used a simulated impact config (planted traversal plugin / planted file); not reproduced by the bounded recipe B v2 (pending equivalence) |

Dải port tách riêng (18101–18105) để không ai đọc nhầm là ca chấm điểm. `CVE-2019-6341__unresolved`
**chạy được nhưng không chấm** (D-024); 4 ca `config_on` của 12640/12641 **không chạy** (D-068).

## 7. Blocker / chỗ thiếu dữ liệu

Tóm tắt các điểm chặn / chỗ thiếu dữ liệu (mục 1–9); §7.1 chi tiết hoá mục 1:

1. **WordPress `siteurl`/`home` đang là `http://127.0.0.1:<port backend>`** (cài bằng `wp core install --url=http://127.0.0.1:8081`,
   `experiments/pilot-3cve/scripts/10-wp-setup.sh`; cùng mẫu ở `26cve/_batch0-stack/scripts/10-wp-install.sh`,
   `26cve/_batch3-stack/scripts/10-install.sh`, `26cve/_replacement-stack/scripts/10-install.sh`).
   Qua ingress `web.lab.test:180xx`, WP sẽ phát Location/asset tuyệt đối trỏ về loopback backend ⇒ **lộ backend + sai
   origin**. Ảnh hưởng nhóm WP (xem §7.1). Cần quyết định:
   (a) rewrite `siteurl`/`home` theo port ingress như một phần state-prep (thay đổi state, phải ghi + restore);
   (b) thêm `WP_HOME`/`WP_SITEURL` (sửa bind dir); (c) ingress rewrite Location/body (**bác bỏ** — sửa bằng chứng).
   Phạm vi ảnh hưởng: xem §7.1 (sau danh sách).

2. **Scanner phải ở máy khác VM lab.** Nếu scanner chạy trên chính VM, nó chạm được mọi port loopback ⇒
   “opaque port” chỉ còn là quy ước, không phải cách ly. Design doc §0 đã nói “máy riêng” — cần giữ.
3. **Hostname `web.lab.test`** cần phân giải trên máy scanner (hosts/DNS lab); chưa có mục nào trong workspace.
4. **Policy origin** `runtime/policy.py` hiện chỉ cho loopback ⇒ cần allowlist origin+port (đề xuất §3 design doc). Chưa sửa code.
5. **Inactive port:** chưa có quy ước. Đề xuất: port không ở state của nó thì **không có listener** (connection refused),
   runner ghi `run_error`, **không** biến thành Unknown/evidence. Cần chốt.
6. **`config_gated` = `false` cho cả 70 ca** trong `cases.json`, dù `counting_rules.config_gated_cves` liệt kê
   13671/12640/12641 và `scenario_tags` có `config-tắt`. Cột này **không** dùng được để phân loại; bảng giữ nguyên
   giá trị thật và dùng `config_state` thay thế. (Quan sát dữ liệu, không sửa neo.)
7. **DB name của Drupal/Joomla không ghi trong compose**: `_batch1-stack/compose/db-init/01-init.sql` liệt kê
   `dr_731…dr_8613`; gán container↔db không được ghi ở readiness. Cột DB vì vậy ghi tên khi có trong compose,
   còn lại ghi “DB name chưa ghi”. **Không** suy ra từ quy ước tên.
8. **Readiness không pin hash** trong freeze manifest ⇒ trạng thái state mà bảng này mô tả là **snapshot 2026-11-03**,
   phải re-verify trước mỗi lượt (BENCHMARK-RUN §0), không dùng như state hiện tại.
9. **Chưa đo tài nguyên** (RAM/disk/port trên host ingress) — mọi số ở §5 là ước lượng thô, có ghi rõ.

### 7.1 Phạm vi ảnh hưởng của blocker `siteurl` (blocker 1)

**34/65 ca chạy trên WordPress** — 12 ca WP core (CVE-2015-3440, 2017-1001000, 2019-8942, 2021-29447,
2022-21661, 2023-2745) + 22 ca WP plugin (CVE-2024-10924 ×3, 2019-10692 ×2, 2020-25213 ×2, 2021-24917 ×2,
2023-32243 ×2, 2023-3460 ×2, 2023-28121 ×2, 2024-28000 ×2, 2023-5798 ×2, 2023-6553 ×3), trên các container
`pilot-wp-vuln/fixed`, `b0-wp-*`, `b2-wp-v/f`, `b3-wp-*`, `brepl-wp-*`, `topup-wp`.

Mức ảnh hưởng không đều:
- **Nặng:** ca mà tín hiệu là redirect/Location hoặc URL asset tuyệt đối (10924 ×3 — `observe_plugin_asset_version`
  đọc `?ver=` trong HTML `/wp-login.php`; 24917 ×2 — `probe_secret_login_redirect` đọc `Location`).
- **Nhẹ:** ca chỉ GET một path tương đối và đọc body (readme/`Stable tag`, `wp-json`, form marker) — vẫn chạy,
  nhưng nếu WP bật canonical redirect về `siteurl` thì **mọi** ca WP đều có thể bị 301 trước khi tới nội dung.
- Kiểm tra tối thiểu trước khi tin ingress: 1 ca WP qua ingress phải trả **cùng body/signal** như gọi thẳng
  backend (khác duy nhất host:port trong URL tuyệt đối). Nếu khác → blocker này chặn toàn bộ nhóm WP.

## 8. Việc chưa làm (đúng phạm vi)

- Chưa dựng ingress/proxy, chưa tạo listener 18001–18065, chưa sửa `policy.py`, chưa chạy lab/benchmark.
- Chưa commit; chưa sửa `context/*`, `legacy/`, `notes/`, mapping, cases, methods, metrics, contract, freeze.

