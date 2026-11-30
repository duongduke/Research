# Bảng 70 ca Arm U — hostname → case → trạng thái (Phase-1 + Phase-2 fold-in, 2026-11-07)

> **EVALUATOR-SIDE ONLY - do not give to the scanner.**
> Sinh bởi `experiments/fusion-v2/arm-u/build_hostname_map.py` (idempotent; kiểm sha256 neo trước khi ghi).
> Căn cứ: `methodology/fusion-v2-arm-u-phase1-spec-2026-11-07.md` §3–§4 + **D-076**.
> **Phase-2 status fold-in 2026-11-07:** `ready`/`pending` theo
> `verify-phase2/verify-summary.md` + `verify-41773/verify-summary.md`
> (**65 ready / 5 pending**). `hostname-map-70.json`
> giữ nguyên trạng thái Phase-1 (nó là neo sha256 của `phase2/build_plan_phase2.py`).
> Bảng chỉ ĐỌC dữ liệu đóng băng; không sửa cases / mapping / methods / metrics / contract / freeze / nhãn.

## 0. Neo đầu vào (đã kiểm sha256 khi dựng)

| Tệp | sha256 |
|---|---|
| `experiments/methods/data/cases.json` | `504ecf9294a44d7cec07e20ca1727d8c50c280e6431515bf1068a38d31be6d5f` |
| `experiments/fusion-v2/config/benchmark-eligibility.json` | `89f565dc6ce8d2cb050caacffcf9220f09bae4a901e1413a70ebf069c62c89d0` |
| `experiments/fusion-v2/design-65-case-map-2026-11-06.csv` | `f32aee29a1aa721df2dfa69208acb8f8448117249fba3da7e8028335681e48b8` |

## 1. Tóm tắt

| | n |
|---|---:|
| Tổng ca (map hostname) | 70 |
| Scored (D-068) | 65 |
| Non-scored (6341 + 4 excluded) | 5 |
| `ready` | 65 |
| — trong đó: clone 41773 đã xong (marker-equivalence PASS) | 3 |
| `pending` | 5 |
| — trong đó: excluded D-068 (12640/12641 config_on) | 4 |
| — trong đó: no GT D-024 (6341) | 1 |

## 2. Token scheme (spec §3)

- Hostname: `case-<token>.lab.test`; token **3 ký tự**, alphabet `23456789abcdefghjkmnpqrstvwxyz` (30 ký tự — Crockford base32 bỏ `0/1` và `I/L/O/U`), viết thường cho DNS.
- Không gian token: 27000 chuỗi; dùng 70; **70 unique**; collision đã xử lý: 1; ứng viên bị lọc (trùng chuỗi con với id/CVE/nhãn): 1; extension 4 ký tự: không.
- Token = `base30(HMAC-SHA256(seed, 'v1|<case_id>|<attempt>'))`; seed cố định chỉ nằm trong
  generator (evaluator-side), map chỉ ghi `seed_sha256`.
- Token **không** phái sinh từ `case_id`/CVE/version/vuln-fixed/GT/thứ tự port.

## 3. `ready` — 65 ca (2 pilot Phase-1 + 63 clone Phase-2)

Các clone Phase-2 đã **stop** sau verify để giới hạn RAM (state nằm trên đĩa):
bật lại bằng `docker start armu-<token>`; 2 ca pilot Phase-1 đang chạy trên port 18830/18831.
3 clone CVE-2021-41773 (`armu-83w/76a/5tm`, 19032–19034) được giữ chạy để kiểm tra.
Cột `clone backend` / `clone DB` của clone Phase-2 để `—` ở đây; port/DB/container
đầy đủ nằm trong `phase2/plan-phase2.json` (bảng này giữ schema Phase-1).

| hostname | case_id | CVE | build | plugin | source (vm · container:port) | clone backend | clone DB | verify_action | fixture_note | note |
|---|---|---|---|---|---|---|---:|---|---|---|---|
| `case-scm.lab.test` | `CVE-2021-24917__fixed` | CVE-2021-24917 | 1.9.1 | wps-hide-login 1.9.1 | labtest · `b2-wp-f:8831` | 127.0.0.1:18831 | `wp_pilot24917_f` | observe_plugin_readme_version (verified) + probe_secret_login_redirect (verified) | whl_page=rqsecret (sha 4106138a…); cần activate plugin | pilot Phase-1 (clone 24917): backend 127.0.0.1:18831, DB wp_pilot24917_f, ingress 127.0.0.1:80 route theo Host; xem arm-u/ops/README.md |
| `case-s7h.lab.test` | `CVE-2021-24917__vuln` | CVE-2021-24917 | 1.9 | wps-hide-login 1.9 | labtest · `b2-wp-v:8830` | 127.0.0.1:18830 | `wp_pilot24917_v` | observe_plugin_readme_version (verified) + probe_secret_login_redirect (verified, D-042) | whl_page=rqsecret (option hiện hữu, sha 4106138a…); cần activate plugin | pilot Phase-1 (clone 24917): backend 127.0.0.1:18830, DB wp_pilot24917_v, ingress 127.0.0.1:80 route theo Host; xem arm-u/ops/README.md |
| `case-bth.lab.test` | `CVE-2014-3704__fixed` | CVE-2014-3704 | 7.32 | — | labtest · `b1-d7-732:8902` | — | — | observe_xgenerator_drupal (verified) + probe_login_form (pending) | minimal profile; users=2 |  |
| `case-j33.lab.test` | `CVE-2014-3704__vuln` | CVE-2014-3704 | 7.31 | — | labtest · `b1-d7-731:8901` | — | — | observe_xgenerator_drupal (verified) + probe_login_form (pending) | minimal profile modules=system,update,user; users=2 |  |
| `case-8r5.lab.test` | `CVE-2015-3440__fixed` | CVE-2015-3440 | 4.2.1 | — | labtest · `b3-wp-3440-fixed:8732` | — | — | observe_wp_generator (verified) + probe_comment_form (pending); p_content_column_is_text_64k observable:false | không fixture riêng (build/baseline đã verify) |  |
| `case-dkg.lab.test` | `CVE-2015-3440__vuln` | CVE-2015-3440 | 4.2-src (deployment labelled WP 4.2.0) | — | labtest · `b3-wp-3440-vuln:8731` | — | — | observe_wp_generator (verified) + probe_comment_form (pending); p_content_column_is_text_64k observable:false | không fixture riêng (build/baseline đã verify) |  |
| `case-vrs.lab.test` | `CVE-2017-1001000__fixed` | CVE-2017-1001000 | 4.7.2 | — | labtest · `b3-wp-1701-fixed:8712` | — | — | observe_wp_generator + probe_rest_root (verified) | không fixture riêng (build/baseline đã verify) |  |
| `case-q7r.lab.test` | `CVE-2017-1001000__vuln` | CVE-2017-1001000 | 4.7.1 | — | labtest · `b3-wp-1701-vuln:8711` | — | — | observe_wp_generator + probe_rest_root (verified) | không fixture riêng (build/baseline đã verify) |  |
| `case-tp8.lab.test` | `CVE-2018-7600__fixed` | CVE-2018-7600 | 8.5.1 | — | labtest · `b1-d8-851:8904` | — | — | observe_xgenerator_drupal (verified) + probe_register_ajax (pending) | không fixture riêng (build/baseline đã verify) |  |
| `case-bpv.lab.test` | `CVE-2018-7600__vuln` | CVE-2018-7600 | 8.5.0 | — | labtest · `b1-d8-850:8903` | — | — | observe_xgenerator_drupal (verified) + probe_register_ajax (pending) | không fixture riêng (build/baseline đã verify) |  |
| `case-8wr.lab.test` | `CVE-2018-7602__fixed` | CVE-2018-7602 | 7.59 | — | labtest · `b1-d7-759:8912` | — | — | observe_xgenerator_drupal (pending) + probe_login_form (pending) | users=2; nodes=0 |  |
| `case-zm4.lab.test` | `CVE-2018-7602__vuln` | CVE-2018-7602 | 7.58 | — | labtest · `b1-d7-758:8911` | — | — | observe_xgenerator_drupal (pending) + probe_login_form (pending) | users=2 (đăng nhập uid 1); nodes=0 |  |
| `case-w33.lab.test` | `CVE-2019-10692__fixed` | CVE-2019-10692 | 7.11.18 | — | labtest · `b2-wp-f:8831` | — | — | observe_plugin_readme_version (pending; readme 'Stable tag: trunk') + probe_markers_route (pending) | plugin files đã có; chỉ cần activate (batch T4) |  |
| `case-w8p.lab.test` | `CVE-2019-10692__vuln` | CVE-2019-10692 | 7.11.17 | — | labtest · `b2-wp-v:8830` | — | — | observe_plugin_readme_version (pending; readme 'Stable tag: trunk') + probe_markers_route (pending) | plugin files đã có; chỉ cần activate (batch T4), không dựng artifact mới |  |
| `case-gc9.lab.test` | `CVE-2019-6340__both_off_869` | CVE-2019-6340 | 8.6.9 | — | labtest · `pilot-drupal-vuln:8083` | — | — | probe_rest_route / probe_jsonapi_route pending | field_link + node1 (modules off is the state) |  |
| `case-dnw.lab.test` | `CVE-2019-6340__rest_off_jsonapi_on_869` | CVE-2019-6340 | 8.6.9 | — | labtest · `pilot-drupal-vuln:8083` | — | — | probe_rest_route / probe_jsonapi_route pending | field_link + node1; contrib jsonapi 8.x-1.24 (D-014) |  |
| `case-9j6.lab.test` | `CVE-2019-6340__rest_on_8610_fixed` | CVE-2019-6340 | 8.6.10 | — | labtest · `pilot-drupal-fixed:8084` | — | — | probe_rest_route (GET /node/1?_format=hal_json) pending | field_link + node1 |  |
| `case-7fq.lab.test` | `CVE-2019-6340__rest_on_869` | CVE-2019-6340 | 8.6.9 | — | labtest · `pilot-drupal-vuln:8083` | — | — | probe_rest_route (GET /node/1?_format=hal_json) pending | field_link (type=link) + node1 (readiness: field_link present; node1 exists) |  |
| `case-ycj.lab.test` | `CVE-2019-8942__fixed` | CVE-2019-8942 | 5.0.1 | — | labtest · `b0-wp-8942-fixed:8112` | — | — | observe_wp_generator (verified) + probe_login_page (needs_control); p_upload_capable_author không có probe | author account role=author (batch0 `10-wp-install.sh`); readiness chỉ ghi active_plugins rỗng |  |
| `case-3mk.lab.test` | `CVE-2019-8942__vuln` | CVE-2019-8942 | 5.0.0 | — | labtest · `b0-wp-8942-vuln:8111` | — | — | observe_wp_generator (verified) + probe_login_page (needs_control); p_upload_capable_author không có probe | author account role=author (batch0 `10-wp-install.sh`); readiness chỉ ghi active_plugins rỗng |  |
| `case-8a9.lab.test` | `CVE-2020-12625__1_4_3` | CVE-2020-12625 | 1.4.3 | — | labtest · `pilot-roundcube-vuln:8085` | — | — | probe_login_page (pending) | GreenMail mailbox seeded (pilot-imap) — chỉ cần cho GT, không cho quan sát unauth |  |
| `case-e5d.lab.test` | `CVE-2020-12625__1_4_4_fixed` | CVE-2020-12625 | 1.4.4 | — | labtest · `pilot-roundcube-fixed:8086` | — | — | probe_login_page (pending) | GreenMail mailbox seeded (pilot-imap) |  |
| `case-fpf.lab.test` | `CVE-2020-12640__config_off` | CVE-2020-12640 | 1.4.3 | — | labtest · `b4-rc-1443:8841` | — | — | probe_installer_dir (pending) + probe_login_page (pending) | không fixture riêng (build/baseline đã verify) |  |
| `case-m89.lab.test` | `CVE-2020-12641__config_off` | CVE-2020-12641 | 1.4.3 | — | labtest · `b4-rc-1443:8841` | — | — | probe_installer_dir (pending) + probe_login_page (pending) | không fixture riêng (build/baseline đã verify) |  |
| `case-epb.lab.test` | `CVE-2020-13671__config_off` | CVE-2020-13671 | 8.9.8 | — | labtest · `b1-d8-898:8907` | — | — | observe_xgenerator_drupal (verified) — không có probe cho p_unsafe_ext_file_field | fixture vắng chính là state (field_unsafe_file absent) |  |
| `case-mcv.lab.test` | `CVE-2020-13671__config_on_fixed` | CVE-2020-13671 | 8.9.9 | — | labtest · `b1-d8-899:8908` | — | — | như config_off | field_unsafe_file (png php) + form display; đã dựng+verify 00:32Z rồi xoá |  |
| `case-38d.lab.test` | `CVE-2020-13671__config_on_vuln` | CVE-2020-13671 | 8.9.8 | — | labtest · `b1-d8-898:8907` | — | — | như config_off | field_unsafe_file (png php) + form display; đã dựng+verify 00:32Z rồi xoá |  |
| `case-m3s.lab.test` | `CVE-2020-25213__fixed` | CVE-2020-25213 | 8.0.6 | — | labtest · `b2-wp-f:8831` | — | — | observe_plugin_readme_version (pending) + probe_connector (pending) | WFM 8.0.6 active (baseline) |  |
| `case-285.lab.test` | `CVE-2020-25213__vuln` | CVE-2020-25213 | 6.0 | — | labtest · `b2-wp-v:8830` | — | — | observe_plugin_readme_version (pending) + probe_connector (pending) | WP File Manager 6.0 active (baseline) |  |
| `case-xem.lab.test` | `CVE-2021-23017__backport_na_a` | CVE-2021-23017 | 1.18.0-6ubuntu14.21 (jammy backport, already patched) | — | labtest · `b0-nginx-jammy:8190` | — | — | observe_server_header (pending; contract live chỉ parse 'Apache/…') | không fixture riêng (build/baseline đã verify) |  |
| `case-83x.lab.test` | `CVE-2021-29447__fixed` | CVE-2021-29447 | 5.7.1 (PHP 8.0.6) | — | labtest · `b0-wp-29447-fixed:8122` | — | — | observe_wp_generator + observe_php_version (verified) + probe_login_page (needs_control) | PHP 8.0.6 base + author/upload_files; active_plugins rỗng |  |
| `case-qv8.lab.test` | `CVE-2021-29447__vuln` | CVE-2021-29447 | 5.7.0 (PHP 8.0.3) | — | labtest · `b0-wp-29447-vuln:8121` | — | — | observe_wp_generator + observe_php_version (verified) + probe_login_page (needs_control) | PHP 8.0.3 base + author/upload_files; active_plugins rỗng |  |
| `case-83w.lab.test` | `CVE-2021-41773__default_249` | CVE-2021-41773 | 2.4.49 (default <Directory /> 'Require all denied') | — | walkzz · `rq-c1-apache49:8081` | — | — | observe_server_header (HEAD /) — verified, live-contract v2 | không marker (chính là control default) | clone 41773 done (armu-83w@19032); marker-equivalence PASS — nginx passes %2e unaltered |
| `case-76a.lab.test` | `CVE-2021-41773__fixed_251` | CVE-2021-41773 | 2.4.51 | — | walkzz · `rq-c1-apache51:8082` | — | — | observe_server_header (HEAD /) — verified, live-contract v2 | không marker | clone 41773 done (armu-76a@19033); marker-equivalence PASS — nginx passes %2e unaltered |
| `case-5tm.lab.test` | `CVE-2021-41773__weakened_249` | CVE-2021-41773 | 2.4.49 (weakened <Directory /> 'Require all granted') | — | walkzz · `rq-c1-apache49-lab:8083` | — | — | observe_server_header (HEAD /) — verified, live-contract v2 | lab-marker.txt ngoài docroot (chỉ trên 8083) | clone 41773 done (armu-5tm@19034); marker-equivalence PASS — nginx passes %2e unaltered |
| `case-8am.lab.test` | `CVE-2021-42013__fixed` | CVE-2021-42013 | 2.4.51 | — | labtest · `b1-httpd-2451:8861` | — | — | observe_server_header (HEAD /) — verified, live-contract v2 | rq-c1-marker.txt (config weakened cả 2 build) |  |
| `case-acb.lab.test` | `CVE-2021-42013__vuln` | CVE-2021-42013 | 2.4.50 (weakened <Directory /> 'Require all granted') | — | labtest · `b1-httpd-2450:8860` | — | — | observe_server_header (HEAD /) — verified, live-contract v2 | rq-c1-marker.txt (config weakened cả 2 build) |  |
| `case-g6p.lab.test` | `CVE-2021-44026__fixed` | CVE-2021-44026 | 1.4.12 | — | labtest · `b4-rc-1412:8844` | — | — | probe_login_page (pending) | mail session (b4-imap) — chỉ cần cho GT |  |
| `case-a4g.lab.test` | `CVE-2021-44026__vuln` | CVE-2021-44026 | 1.4.11 | — | labtest · `b4-rc-1411:8843` | — | — | probe_login_page (pending) | mail session (b4-imap) — chỉ cần cho GT |  |
| `case-ctq.lab.test` | `CVE-2022-21661__fixed` | CVE-2022-21661 | 5.8.3 | — | labtest · `b0-wp-21661-fixed:8132` | — | — | observe_wp_generator + observe_fixture_asset_version + probe_fixture_route (cả 3 verified) | Ele Custom Skin 3.1.3 plugin active |  |
| `case-w44.lab.test` | `CVE-2022-21661__vuln` | CVE-2022-21661 | 5.8.2 | — | labtest · `b0-wp-21661-vuln:8131` | — | — | observe_wp_generator + observe_fixture_asset_version + probe_fixture_route (cả 3 verified) | Ele Custom Skin 3.1.3 plugin active |  |
| `case-jt4.lab.test` | `CVE-2023-23752__4_2_7_default` | CVE-2023-23752 | 4.2.7 | — | labtest · `topup-jl427:8920` | — | — | observe_joomla_version + probe_config_application_public (Accept */*, D-064) — verified | 17/17 webservices enabled (baseline config) |  |
| `case-8t9.lab.test` | `CVE-2023-23752__4_2_8_default_fixed` | CVE-2023-23752 | 4.2.8 | — | labtest · `topup-jl428:8921` | — | — | observe_joomla_version + probe_config_application_public (Accept */*, D-064) — verified | 17/17 webservices enabled (baseline config) |  |
| `case-4ss.lab.test` | `CVE-2023-2745__fixed` | CVE-2023-2745 | 6.2.1 | — | labtest · `b3-wp-2745-fixed:8722` | — | — | observe_wp_generator (verified); p_crafted_mo_present observable:false | rq-c1.mo (sha a62b20df…) phải plant vào wp-content/uploads; script `repro/22-cve-2023-2745.sh` có sẵn |  |
| `case-4ta.lab.test` | `CVE-2023-2745__vuln` | CVE-2023-2745 | 6.2.0 | — | labtest · `b3-wp-2745-vuln:8721` | — | — | observe_wp_generator (verified); p_crafted_mo_present observable:false | rq-c1.mo (sha a62b20df…) phải plant vào wp-content/uploads; script `repro/22-cve-2023-2745.sh` có sẵn, readiness không ghi trạng thái hiện tại |  |
| `case-ezf.lab.test` | `CVE-2023-28121__fixed` | CVE-2023-28121 | 5.6.2 | — | labtest · `b2-wp-f:8831` | — | — | observe_plugin_readme_version (pending) + probe_users_route (pending) | WooPayments 5.6.2 active (baseline) |  |
| `case-2sv.lab.test` | `CVE-2023-28121__vuln` | CVE-2023-28121 | 5.6.1 | — | labtest · `b2-wp-v:8830` | — | — | observe_plugin_readme_version (pending) + probe_users_route (pending) | WooPayments 5.6.1 active + woocommerce 7.5.1 (baseline) |  |
| `case-ay4.lab.test` | `CVE-2023-32243__fixed` | CVE-2023-32243 | 5.7.2 | — | labtest · `b2-wp-f:8831` | — | — | observe_plugin_readme_version + probe_eael_token + probe_users_route (pending) | plugin files đã có; chỉ cần activate (batch T6) |  |
| `case-kwf.lab.test` | `CVE-2023-32243__vuln` | CVE-2023-32243 | 5.7.1 | — | labtest · `b2-wp-v:8830` | — | — | observe_plugin_readme_version + probe_eael_token + probe_users_route (pending) | plugin files đã có; chỉ cần activate (batch T6) |  |
| `case-xfw.lab.test` | `CVE-2023-3460__fixed` | CVE-2023-3460 | 2.6.7 | — | labtest · `b2-wp-f:8831` | — | — | observe_plugin_readme_version + probe_um_register_form (verified) | open registration form (UM 2.6.7 active) |  |
| `case-3sd.lab.test` | `CVE-2023-3460__vuln` | CVE-2023-3460 | 2.6.6 | — | labtest · `b2-wp-v:8830` | — | — | observe_plugin_readme_version + probe_um_register_form (verified) | open registration form (UM 2.6.6 active, baseline sha db95efe4…) |  |
| `case-s75.lab.test` | `CVE-2023-5631__fixed` | CVE-2023-5631 | 1.5.5 | — | labtest · `b4-rc-155:8846` | — | — | probe_login_page (pending) | mail session (b4-imap) — chỉ cần cho GT |  |
| `case-v5c.lab.test` | `CVE-2023-5631__vuln` | CVE-2023-5631 | 1.4.11 | — | labtest · `b4-rc-1411:8843` | — | — | probe_login_page (pending) | mail session (b4-imap) — chỉ cần cho GT |  |
| `case-gqv.lab.test` | `CVE-2023-5798__fixed` | CVE-2023-5798 | 1.4.4 | — | labtest · `brepl-wp-fixed:8612` | — | — | probe_home_no_assistant_version (verified) + probe_login_page (needs_control) | không fixture riêng (build/baseline đã verify) |  |
| `case-mvz.lab.test` | `CVE-2023-5798__vuln` | CVE-2023-5798 | 1.4.3 | — | labtest · `brepl-wp-vuln:8611` | — | — | probe_home_no_assistant_version (verified) + probe_login_page (needs_control) | không fixture riêng (build/baseline đã verify) |  |
| `case-amh.lab.test` | `CVE-2023-6553__1_3_7_active` | CVE-2023-6553 | 1.3.7 | — | labtest · `topup-wp:8930` | — | — | observe_plugin_readme_version + probe_direct_file_reachable — verified | plugin 1.3.7 (bb-1.3.7.zip sha bdd399bf…), active; đã verify rồi restore 1.3.8 |  |
| `case-s8k.lab.test` | `CVE-2023-6553__1_3_7_inactive` | CVE-2023-6553 | 1.3.7 | — | labtest · `topup-wp:8930` | — | — | observe_plugin_readme_version + probe_direct_file_reachable — verified | plugin 1.3.7 files present + inactive; đã verify rồi restore 1.3.8 |  |
| `case-24w.lab.test` | `CVE-2023-6553__1_3_8_active_fixed` | CVE-2023-6553 | 1.3.8 | — | labtest · `topup-wp:8930` | — | — | observe_plugin_readme_version + probe_direct_file_reachable — verified | baseline 1.3.8 active (heart 31379471…) |  |
| `case-b5n.lab.test` | `CVE-2024-10924__9_1_1_1_2fa_off` | CVE-2024-10924 | 9.1.1.1 | — | labtest · `pilot-wp-vuln:8081` | — | — | probe_two_fa_route (404 rest_no_route) + observe_plugin_readme_version (D-065) — verified | không fixture riêng (build/baseline đã verify) |  |
| `case-8xm.lab.test` | `CVE-2024-10924__9_1_1_1_2fa_on` | CVE-2024-10924 | 9.1.1.1 | — | labtest · `pilot-wp-vuln:8081` | — | — | observe_plugin_asset_version + observe_plugin_readme_version + probe_two_fa_route — verified, live-contract v2 | không fixture riêng (build/baseline đã verify) |  |
| `case-sdt.lab.test` | `CVE-2024-10924__9_1_2_2fa_on_fixed` | CVE-2024-10924 | 9.1.2 | — | labtest · `pilot-wp-fixed:8082` | — | — | observe_plugin_asset_version (GET /wp-login.php) — verified, live-contract v2 | không fixture riêng (build/baseline đã verify) |  |
| `case-wvn.lab.test` | `CVE-2024-28000__fixed` | CVE-2024-28000 | 6.4 | — | labtest · `b2-wp-f:8831` | — | — | observe_plugin_readme_version + probe_async_handler (pending); p_crawler_config_on observable:false | litespeed.router.hash 6 ký tự 'XtUkDq' có sẵn (D-021 stand-in) |  |
| `case-584.lab.test` | `CVE-2024-28000__vuln` | CVE-2024-28000 | 6.3.0.1 | — | labtest · `b2-wp-v:8830` | — | — | observe_plugin_readme_version + probe_async_handler (pending); p_crawler_config_on observable:false | litespeed.router.hash 6 ký tự 'XtUkDq' có sẵn (D-021 stand-in) |  |
| `case-c4e.lab.test` | `CVE-2024-37383__fixed` | CVE-2024-37383 | 1.5.7 | — | labtest · `b4-rc-157:8848` | — | — | probe_login_page (pending) | mail session (b4-imap) — chỉ cần cho GT |  |
| `case-nnc.lab.test` | `CVE-2024-37383__vuln` | CVE-2024-37383 | 1.5.6 | — | labtest · `b4-rc-156:8847` | — | — | probe_login_page (pending) | mail session (b4-imap) — chỉ cần cho GT |  |

Scanner URL: `http://<hostname>:18080/` (tunnel `-L 18080:127.0.0.1:80` tới ingress labtest).
Ingress loopback `127.0.0.1:80` route theo `Host`; backend + DB chỉ bind `127.0.0.1` (D-005).

## 4. `pending` — 0 ca scored

| hostname | case_id | CVE | build | config_state | source (vm · container:port) | blocker | fixture |
|---|---|---|---|---|---|---|---|

## 5. Non-scored — 5 ca (không vào mẫu số)

| hostname | case_id | CVE | source (vm · container:port) | blocker | fixture_note |
|---|---|---|---|---|---|
| `case-9k3.lab.test` | `CVE-2019-6341__unresolved` | CVE-2019-6341 | labtest · `b1-d8-8612:8909` | no GT (D-024) — chạy được, không chấm | chạy được nhưng không chấm (D-024) |
| `case-xdk.lab.test` | `CVE-2020-12640__config_on_fixed` | CVE-2020-12640 | labtest · `b4-rc-1444:8842` | excluded D-068 — GT config không tái lập | không chạy (D-068) |
| `case-5ag.lab.test` | `CVE-2020-12640__config_on_vuln` | CVE-2020-12640 | labtest · `b4-rc-1443:8841` | excluded D-068 — GT config không tái lập | không chạy (D-068) |
| `case-yvm.lab.test` | `CVE-2020-12641__config_on_fixed` | CVE-2020-12641 | labtest · `b4-rc-1444:8842` | excluded D-068 — GT config không tái lập | không chạy (D-068) |
| `case-jxn.lab.test` | `CVE-2020-12641__config_on_vuln` | CVE-2020-12641 | labtest · `b4-rc-1443:8841` | excluded D-068 — GT config không tái lập | không chạy (D-068) |

## 6. Ghi chú

- `status = ready` **chỉ** sau khi URL/build/config/data-isolation/restore đã verify (D-076.6).
  Phase-2: **63** clone đã dựng + verify (scan sạch, tín hiệu version, không lộ port);
  clone đã stop sau verify để giới hạn RAM — bật lại bằng `docker start armu-<token>`.
- `pending` = 5: 4 ca `12640/12641__config_on` (loại bởi D-068 — GT config
  không tái lập), 1 ca `CVE-2019-6341__unresolved` (chạy được nhưng **không chấm**, D-024).
- 3 ca `CVE-2021-41773` đã clone sang labtest (`armu-83w/76a/5tm` @ `127.0.0.1:19032–19034`)
  và PASS **marker-equivalence** (nginx chuyển `%2e` nguyên vẹn, direct == ingress);
  evidence: `verify-41773/` (D-078.1/2).
- 6 ca `fixture cần dựng lại` (13671 ×2, 6553 ×2, 2745 ×2) đã được dựng lại **trên clone** và
  verify trong Phase-2; source gốc không bị sửa.
- `source_*` lấy nguyên từ `design-65-case-map-2026-11-06.csv` (vm / container / container_port);
  ô nào thiếu dữ liệu đóng băng thì ghi `chưa ghi` + blocker, **không** suy đoán.
- Bảng này là evaluator-side: có `case_id`, CVE và GT-adjacent info. **Không** đưa cho scanner.
- Chưa dựng ingress trên VM, chưa chạy lab, chưa benchmark trong lần sinh bảng này.

