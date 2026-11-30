# Arm U / Phase-2 — kế hoạch clone 70 ca (per-case isolated)

> **Evaluator-side.** Hostname ↔ case ↔ build/state. **Không** đưa cho scanner.
>
> Trạng thái: **workspace-only**. Chưa SSH/Docker/lab, chưa benchmark. Căn cứ **D-076 + D-077**.
> Sinh bởi `build_plan_phase2.py` từ `../hostname-map-70.json`, `../case-table-70.csv`,
> `../../design-65-case-map-2026-11-06.csv`. Sửa tay = drift; chạy lại generator.

## 0. Số liệu

| Hạng mục | Giá trị |
|---|---|
| Tổng ca | 70 |
| Scored (D-068) | 65 |
| Non-scored | 5 (1 no-GT `6341` + 4 excluded D-068) |
| `ready` | 65 |
| `pending` | 5 |
| Có clone port (được ingress route) | 66 |
| Có clone DB | 60 |
| Dải port clone | 19001–19064 (+ 2 ca ready giữ 18830/18831) |
| Xung đột port | 0 (dup/source/source-db/reserved đều rỗng) |

## 1. Nhóm app + neutral title

| app_group | Số ca | Neutral title | Cơ chế |
|---|---|---|---|
| `wp_core` | 12 | `WordPress` | wp option update blogname WordPress (wp-cli on the clone DB) |
| `wp_plugin` | 22 | `WordPress` | wp option update blogname WordPress (wp-cli on the clone DB) |
| `drupal7` | 4 | `Drupal` | TODO(drupal7): site_name via drush variable-set site_name Drupal; not implemented in clone-case.sh |
| `drupal8` | 10 | `Drupal` | TODO(drupal8): site_name via drush config-set system.site name Drupal; not implemented in clone-case.sh |
| `roundcube` | 14 | `Webmail` | no DB-backed site title in the stock image; scrub-only (scan-labels.sh) + TODO(roundcube) |
| `joomla` | 2 | `Joomla` | rewrite $sitename in the clone's configuration.php to Joomla |
| `httpd` | 5 | `It works!` | stock default page; no change (no configurable site title) |
| `nginx` | 1 | `Welcome to nginx!` | stock default page; no change (no configurable site title) |

## 2. Blocker (giữ nguyên từ `case-table-70.csv`)

| Blocker | Số ca |
|---|---|
| excluded D-068 — GT config không tái lập | 4 |
| no GT (D-024) — chạy được, không chấm | 1 |

## 3. Bảng 70 ca

| hostname | case_id | scored | app_group | source (vm:container:port) | source DB | clone port | clone container | clone DB | neutral title | status | blocker |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `case-bth.lab.test` | `CVE-2014-3704__fixed` | yes | `drupal7` | labtest:b1-d7-732:8902 | b1-db/chưa ghi | 19001 | `armu-bth` | `armu_bth` | Drupal | ready | — |
| `case-j33.lab.test` | `CVE-2014-3704__vuln` | yes | `drupal7` | labtest:b1-d7-731:8901 | b1-db/chưa ghi | 19002 | `armu-j33` | `armu_j33` | Drupal | ready | — |
| `case-8r5.lab.test` | `CVE-2015-3440__fixed` | yes | `wp_core` | labtest:b3-wp-3440-fixed:8732 | b3-db/wp_3440_fixed | 19003 | `armu-8r5` | `armu_8r5` | WordPress | ready | — |
| `case-dkg.lab.test` | `CVE-2015-3440__vuln` | yes | `wp_core` | labtest:b3-wp-3440-vuln:8731 | b3-db/wp_3440_vuln | 19004 | `armu-dkg` | `armu_dkg` | WordPress | ready | — |
| `case-vrs.lab.test` | `CVE-2017-1001000__fixed` | yes | `wp_core` | labtest:b3-wp-1701-fixed:8712 | b3-db/wp_1701_fixed | 19005 | `armu-vrs` | `armu_vrs` | WordPress | ready | — |
| `case-q7r.lab.test` | `CVE-2017-1001000__vuln` | yes | `wp_core` | labtest:b3-wp-1701-vuln:8711 | b3-db/wp_1701_vuln | 19006 | `armu-q7r` | `armu_q7r` | WordPress | ready | — |
| `case-tp8.lab.test` | `CVE-2018-7600__fixed` | yes | `drupal8` | labtest:b1-d8-851:8904 | b1-db/chưa ghi | 19007 | `armu-tp8` | `armu_tp8` | Drupal | ready | — |
| `case-bpv.lab.test` | `CVE-2018-7600__vuln` | yes | `drupal8` | labtest:b1-d8-850:8903 | b1-db/chưa ghi | 19008 | `armu-bpv` | `armu_bpv` | Drupal | ready | — |
| `case-8wr.lab.test` | `CVE-2018-7602__fixed` | yes | `drupal7` | labtest:b1-d7-759:8912 | chưa ghi | 19009 | `armu-8wr` | `armu_8wr` | Drupal | ready | — |
| `case-zm4.lab.test` | `CVE-2018-7602__vuln` | yes | `drupal7` | labtest:b1-d7-758:8911 | chưa ghi | 19010 | `armu-zm4` | `armu_zm4` | Drupal | ready | — |
| `case-w33.lab.test` | `CVE-2019-10692__fixed` | yes | `wp_plugin` | labtest:b2-wp-f:8831 | b2-db/wp_b2_f | 19011 | `armu-w33` | `armu_w33` | WordPress | ready | — |
| `case-w8p.lab.test` | `CVE-2019-10692__vuln` | yes | `wp_plugin` | labtest:b2-wp-v:8830 | b2-db/wp_b2_v | 19012 | `armu-w8p` | `armu_w8p` | WordPress | ready | — |
| `case-gc9.lab.test` | `CVE-2019-6340__both_off_869` | yes | `drupal8` | labtest:pilot-drupal-vuln:8083 | pilot-db/chưa ghi | 19013 | `armu-gc9` | `armu_gc9` | Drupal | ready | — |
| `case-dnw.lab.test` | `CVE-2019-6340__rest_off_jsonapi_on_869` | yes | `drupal8` | labtest:pilot-drupal-vuln:8083 | pilot-db/chưa ghi | 19014 | `armu-dnw` | `armu_dnw` | Drupal | ready | — |
| `case-9j6.lab.test` | `CVE-2019-6340__rest_on_8610_fixed` | yes | `drupal8` | labtest:pilot-drupal-fixed:8084 | pilot-db/chưa ghi | 19015 | `armu-9j6` | `armu_9j6` | Drupal | ready | — |
| `case-7fq.lab.test` | `CVE-2019-6340__rest_on_869` | yes | `drupal8` | labtest:pilot-drupal-vuln:8083 | pilot-db/chưa ghi | 19016 | `armu-7fq` | `armu_7fq` | Drupal | ready | — |
| `case-9k3.lab.test` | `CVE-2019-6341__unresolved` | no | `drupal8` | labtest:b1-d8-8612:8909 | b1-db/chưa ghi | 19017 | `armu-9k3` | `armu_9k3` | Drupal | pending | no GT (D-024) — chạy được, không chấm |
| `case-ycj.lab.test` | `CVE-2019-8942__fixed` | yes | `wp_core` | labtest:b0-wp-8942-fixed:8112 | b0-db/wp_8942_fixed | 19018 | `armu-ycj` | `armu_ycj` | WordPress | ready | — |
| `case-3mk.lab.test` | `CVE-2019-8942__vuln` | yes | `wp_core` | labtest:b0-wp-8942-vuln:8111 | b0-db/wp_8942_vuln | 19019 | `armu-3mk` | `armu_3mk` | WordPress | ready | — |
| `case-8a9.lab.test` | `CVE-2020-12625__1_4_3` | yes | `roundcube` | labtest:pilot-roundcube-vuln:8085 | pilot-db/roundcube_vuln | 19020 | `armu-8a9` | `armu_8a9` | Webmail | ready | — |
| `case-e5d.lab.test` | `CVE-2020-12625__1_4_4_fixed` | yes | `roundcube` | labtest:pilot-roundcube-fixed:8086 | pilot-db/roundcube_fixed | 19021 | `armu-e5d` | `armu_e5d` | Webmail | ready | — |
| `case-fpf.lab.test` | `CVE-2020-12640__config_off` | yes | `roundcube` | labtest:b4-rc-1443:8841 | b4-db/rc_1443 | 19022 | `armu-fpf` | `armu_fpf` | Webmail | ready | — |
| `case-xdk.lab.test` | `CVE-2020-12640__config_on_fixed` | no | `roundcube` | labtest:b4-rc-1444:8842 | b4-db/rc_1444 | — | — | — | Webmail | pending | excluded D-068 — GT config không tái lập |
| `case-5ag.lab.test` | `CVE-2020-12640__config_on_vuln` | no | `roundcube` | labtest:b4-rc-1443:8841 | b4-db/rc_1443 | — | — | — | Webmail | pending | excluded D-068 — GT config không tái lập |
| `case-m89.lab.test` | `CVE-2020-12641__config_off` | yes | `roundcube` | labtest:b4-rc-1443:8841 | b4-db/rc_1443 | 19023 | `armu-m89` | `armu_m89` | Webmail | ready | — |
| `case-yvm.lab.test` | `CVE-2020-12641__config_on_fixed` | no | `roundcube` | labtest:b4-rc-1444:8842 | b4-db/rc_1444 | — | — | — | Webmail | pending | excluded D-068 — GT config không tái lập |
| `case-jxn.lab.test` | `CVE-2020-12641__config_on_vuln` | no | `roundcube` | labtest:b4-rc-1443:8841 | b4-db/rc_1443 | — | — | — | Webmail | pending | excluded D-068 — GT config không tái lập |
| `case-epb.lab.test` | `CVE-2020-13671__config_off` | yes | `drupal8` | labtest:b1-d8-898:8907 | b1-db/chưa ghi | 19024 | `armu-epb` | `armu_epb` | Drupal | ready | — |
| `case-mcv.lab.test` | `CVE-2020-13671__config_on_fixed` | yes | `drupal8` | labtest:b1-d8-899:8908 | b1-db/chưa ghi | 19025 | `armu-mcv` | `armu_mcv` | Drupal | ready | — |
| `case-38d.lab.test` | `CVE-2020-13671__config_on_vuln` | yes | `drupal8` | labtest:b1-d8-898:8907 | b1-db/chưa ghi | 19026 | `armu-38d` | `armu_38d` | Drupal | ready | — |
| `case-m3s.lab.test` | `CVE-2020-25213__fixed` | yes | `wp_plugin` | labtest:b2-wp-f:8831 | b2-db/wp_b2_f | 19027 | `armu-m3s` | `armu_m3s` | WordPress | ready | — |
| `case-285.lab.test` | `CVE-2020-25213__vuln` | yes | `wp_plugin` | labtest:b2-wp-v:8830 | b2-db/wp_b2_v | 19028 | `armu-285` | `armu_285` | WordPress | ready | — |
| `case-xem.lab.test` | `CVE-2021-23017__backport_na_a` | yes | `nginx` | labtest:b0-nginx-jammy:8190 | no-db | 19029 | `armu-xem` | — | Welcome to nginx! | ready | — |
| `case-scm.lab.test` | `CVE-2021-24917__fixed` | yes | `wp_plugin` | labtest:b2-wp-f:8831 | b2-db/wp_b2_f | 18831 | `armu-scm` | `armu_scm` | WordPress | ready | — |
| `case-s7h.lab.test` | `CVE-2021-24917__vuln` | yes | `wp_plugin` | labtest:b2-wp-v:8830 | b2-db/wp_b2_v | 18830 | `armu-s7h` | `armu_s7h` | WordPress | ready | — |
| `case-83x.lab.test` | `CVE-2021-29447__fixed` | yes | `wp_core` | labtest:b0-wp-29447-fixed:8122 | b0-db/wp_29447_fixed | 19030 | `armu-83x` | `armu_83x` | WordPress | ready | — |
| `case-qv8.lab.test` | `CVE-2021-29447__vuln` | yes | `wp_core` | labtest:b0-wp-29447-vuln:8121 | b0-db/wp_29447_vuln | 19031 | `armu-qv8` | `armu_qv8` | WordPress | ready | — |
| `case-83w.lab.test` | `CVE-2021-41773__default_249` | yes | `httpd` | walkzz:rq-c1-apache49:8081 | chưa ghi | 19032 | `armu-83w` | — | It works! | ready | — |
| `case-76a.lab.test` | `CVE-2021-41773__fixed_251` | yes | `httpd` | walkzz:rq-c1-apache51:8082 | chưa ghi | 19033 | `armu-76a` | — | It works! | ready | — |
| `case-5tm.lab.test` | `CVE-2021-41773__weakened_249` | yes | `httpd` | walkzz:rq-c1-apache49-lab:8083 | chưa ghi | 19034 | `armu-5tm` | — | It works! | ready | — |
| `case-8am.lab.test` | `CVE-2021-42013__fixed` | yes | `httpd` | labtest:b1-httpd-2451:8861 | no-db | 19035 | `armu-8am` | — | It works! | ready | — |
| `case-acb.lab.test` | `CVE-2021-42013__vuln` | yes | `httpd` | labtest:b1-httpd-2450:8860 | no-db | 19036 | `armu-acb` | — | It works! | ready | — |
| `case-g6p.lab.test` | `CVE-2021-44026__fixed` | yes | `roundcube` | labtest:b4-rc-1412:8844 | b4-db/rc_1412 | 19037 | `armu-g6p` | `armu_g6p` | Webmail | ready | — |
| `case-a4g.lab.test` | `CVE-2021-44026__vuln` | yes | `roundcube` | labtest:b4-rc-1411:8843 | b4-db/rc_1411 | 19038 | `armu-a4g` | `armu_a4g` | Webmail | ready | — |
| `case-ctq.lab.test` | `CVE-2022-21661__fixed` | yes | `wp_core` | labtest:b0-wp-21661-fixed:8132 | b0-db/wp_21661_fixed | 19039 | `armu-ctq` | `armu_ctq` | WordPress | ready | — |
| `case-w44.lab.test` | `CVE-2022-21661__vuln` | yes | `wp_core` | labtest:b0-wp-21661-vuln:8131 | b0-db/wp_21661_vuln | 19040 | `armu-w44` | `armu_w44` | WordPress | ready | — |
| `case-jt4.lab.test` | `CVE-2023-23752__4_2_7_default` | yes | `joomla` | labtest:topup-jl427:8920 | topup-db/chưa ghi | 19041 | `armu-jt4` | `armu_jt4` | Joomla | ready | — |
| `case-8t9.lab.test` | `CVE-2023-23752__4_2_8_default_fixed` | yes | `joomla` | labtest:topup-jl428:8921 | topup-db/chưa ghi | 19042 | `armu-8t9` | `armu_8t9` | Joomla | ready | — |
| `case-4ss.lab.test` | `CVE-2023-2745__fixed` | yes | `wp_core` | labtest:b3-wp-2745-fixed:8722 | b3-db/wp_2745_fixed | 19043 | `armu-4ss` | `armu_4ss` | WordPress | ready | — |
| `case-4ta.lab.test` | `CVE-2023-2745__vuln` | yes | `wp_core` | labtest:b3-wp-2745-vuln:8721 | b3-db/wp_2745_vuln | 19044 | `armu-4ta` | `armu_4ta` | WordPress | ready | — |
| `case-ezf.lab.test` | `CVE-2023-28121__fixed` | yes | `wp_plugin` | labtest:b2-wp-f:8831 | b2-db/wp_b2_f | 19045 | `armu-ezf` | `armu_ezf` | WordPress | ready | — |
| `case-2sv.lab.test` | `CVE-2023-28121__vuln` | yes | `wp_plugin` | labtest:b2-wp-v:8830 | b2-db/wp_b2_v | 19046 | `armu-2sv` | `armu_2sv` | WordPress | ready | — |
| `case-ay4.lab.test` | `CVE-2023-32243__fixed` | yes | `wp_plugin` | labtest:b2-wp-f:8831 | b2-db/wp_b2_f | 19047 | `armu-ay4` | `armu_ay4` | WordPress | ready | — |
| `case-kwf.lab.test` | `CVE-2023-32243__vuln` | yes | `wp_plugin` | labtest:b2-wp-v:8830 | b2-db/wp_b2_v | 19048 | `armu-kwf` | `armu_kwf` | WordPress | ready | — |
| `case-xfw.lab.test` | `CVE-2023-3460__fixed` | yes | `wp_plugin` | labtest:b2-wp-f:8831 | b2-db/wp_b2_f | 19049 | `armu-xfw` | `armu_xfw` | WordPress | ready | — |
| `case-3sd.lab.test` | `CVE-2023-3460__vuln` | yes | `wp_plugin` | labtest:b2-wp-v:8830 | b2-db/wp_b2_v | 19050 | `armu-3sd` | `armu_3sd` | WordPress | ready | — |
| `case-s75.lab.test` | `CVE-2023-5631__fixed` | yes | `roundcube` | labtest:b4-rc-155:8846 | b4-db/rc_155 | 19051 | `armu-s75` | `armu_s75` | Webmail | ready | — |
| `case-v5c.lab.test` | `CVE-2023-5631__vuln` | yes | `roundcube` | labtest:b4-rc-1411:8843 | b4-db/rc_1411 | 19052 | `armu-v5c` | `armu_v5c` | Webmail | ready | — |
| `case-gqv.lab.test` | `CVE-2023-5798__fixed` | yes | `wp_plugin` | labtest:brepl-wp-fixed:8612 | brepl-db/wp_assist_fixed | 19053 | `armu-gqv` | `armu_gqv` | WordPress | ready | — |
| `case-mvz.lab.test` | `CVE-2023-5798__vuln` | yes | `wp_plugin` | labtest:brepl-wp-vuln:8611 | brepl-db/wp_assist_vuln | 19054 | `armu-mvz` | `armu_mvz` | WordPress | ready | — |
| `case-amh.lab.test` | `CVE-2023-6553__1_3_7_active` | yes | `wp_plugin` | labtest:topup-wp:8930 | topup-db/wp_6553 | 19055 | `armu-amh` | `armu_amh` | WordPress | ready | — |
| `case-s8k.lab.test` | `CVE-2023-6553__1_3_7_inactive` | yes | `wp_plugin` | labtest:topup-wp:8930 | topup-db/wp_6553 | 19056 | `armu-s8k` | `armu_s8k` | WordPress | ready | — |
| `case-24w.lab.test` | `CVE-2023-6553__1_3_8_active_fixed` | yes | `wp_plugin` | labtest:topup-wp:8930 | topup-db/wp_6553 | 19057 | `armu-24w` | `armu_24w` | WordPress | ready | — |
| `case-b5n.lab.test` | `CVE-2024-10924__9_1_1_1_2fa_off` | yes | `wp_plugin` | labtest:pilot-wp-vuln:8081 | pilot-db/wp_vuln | 19058 | `armu-b5n` | `armu_b5n` | WordPress | ready | — |
| `case-8xm.lab.test` | `CVE-2024-10924__9_1_1_1_2fa_on` | yes | `wp_plugin` | labtest:pilot-wp-vuln:8081 | pilot-db/wp_vuln | 19059 | `armu-8xm` | `armu_8xm` | WordPress | ready | — |
| `case-sdt.lab.test` | `CVE-2024-10924__9_1_2_2fa_on_fixed` | yes | `wp_plugin` | labtest:pilot-wp-fixed:8082 | pilot-db/wp_fixed | 19060 | `armu-sdt` | `armu_sdt` | WordPress | ready | — |
| `case-wvn.lab.test` | `CVE-2024-28000__fixed` | yes | `wp_plugin` | labtest:b2-wp-f:8831 | b2-db/wp_b2_f | 19061 | `armu-wvn` | `armu_wvn` | WordPress | ready | — |
| `case-584.lab.test` | `CVE-2024-28000__vuln` | yes | `wp_plugin` | labtest:b2-wp-v:8830 | b2-db/wp_b2_v | 19062 | `armu-584` | `armu_584` | WordPress | ready | — |
| `case-c4e.lab.test` | `CVE-2024-37383__fixed` | yes | `roundcube` | labtest:b4-rc-157:8848 | b4-db/rc_157 | 19063 | `armu-c4e` | `armu_c4e` | Webmail | ready | — |
| `case-nnc.lab.test` | `CVE-2024-37383__vuln` | yes | `roundcube` | labtest:b4-rc-156:8847 | b4-db/rc_156 | 19064 | `armu-nnc` | `armu_nnc` | Webmail | ready | — |

## 4. Ghi chú theo ca

- `CVE-2019-6341__unresolved` (`case-9k3.lab.test`): eligible to run, not scored (no GT, D-024); routed like a scored case
- `CVE-2020-12640__config_on_fixed` (`case-xdk.lab.test`): excluded by D-068 (config_on not reproducible); no port/container/DB, not routed by the ingress
- `CVE-2020-12640__config_on_vuln` (`case-5ag.lab.test`): excluded by D-068 (config_on not reproducible); no port/container/DB, not routed by the ingress
- `CVE-2020-12641__config_on_fixed` (`case-yvm.lab.test`): excluded by D-068 (config_on not reproducible); no port/container/DB, not routed by the ingress
- `CVE-2020-12641__config_on_vuln` (`case-jxn.lab.test`): excluded by D-068 (config_on not reproducible); no port/container/DB, not routed by the ingress
- `CVE-2021-24917__fixed` (`case-scm.lab.test`): Phase-1 live clone reused as-is: container armu-pilot24917-fixed, DB wp_pilot24917_f, backend 127.0.0.1:18831; clone-case.sh refuses without --reclone.
- `CVE-2021-24917__vuln` (`case-s7h.lab.test`): Phase-1 live clone reused as-is: container armu-pilot24917-vuln, DB wp_pilot24917_v, backend 127.0.0.1:18830; clone-case.sh refuses without --reclone.
- `CVE-2021-41773__default_249` (`case-83w.lab.test`): clone 41773 done (armu-83w@19032); marker-equivalence PASS — nginx passes %2e unaltered
- `CVE-2021-41773__fixed_251` (`case-76a.lab.test`): clone 41773 done (armu-76a@19033); marker-equivalence PASS — nginx passes %2e unaltered
- `CVE-2021-41773__weakened_249` (`case-5tm.lab.test`): clone 41773 done (armu-5tm@19034); marker-equivalence PASS — nginx passes %2e unaltered

## 5. Ghi chú chung

- 4 ca excluded D-068 (`12640/12641__config_on_*`) **không** có port/container/DB và
  **không** được route trong `nginx-ingress-all.conf` (chỉ comment).
- `CVE-2019-6341__unresolved` chạy được, không chấm (D-024) — vẫn được route như ca scored.
- `source_db_name = chưa ghi` ⇒ `clone-case.sh` **dừng** và yêu cầu `ARMU_SRC_DB_NAME`
  (cách tìm: `runbook.md` §a). Không suy đoán.
- 3 ca `CVE-2021-41773` đã clone sang **labtest** (`armu-83w/76a/5tm` @ `127.0.0.1:19032–19034`)
  và PASS **marker-equivalence** (nginx chuyển `%2e` nguyên vẹn, direct == ingress);
  evidence: `../verify-41773/verify-summary.md`.
- 65 ca `ready`: 2 ca giữ clone Phase-1 (port 18830/18831, container `armu-pilot24917-*`),
  clone Phase-2 đã **stop** sau verify để giới hạn RAM (state nằm trên đĩa);
  3 clone 41773 đang chạy; bật lại clone đã stop bằng `docker start armu-<token>`.
- 5 ca `pending`: 4 `12640/12641__config_on` (D-068),
  1 `CVE-2019-6341__unresolved` (no GT, D-024).
