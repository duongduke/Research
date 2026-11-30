# Nuclei-only scope table — N=63 re-collection through the ingress (D-088 §3)

Ngày 2026-11-12. Bảng `template × case × request × quyền đã duyệt × restore` cho baseline `nuclei_only`.
Nguồn: `TEMPLATE-CANDIDATE-REVIEW-2026-11-10.md` (19-template) + template YAML (`experiments/methods/nuclei/templates/*.yaml`)
+ catalog `config/nuclei-template-catalog.json`. Đây là **scope đóng băng cho lượt re-collect nuclei-only**; 19-template V12
đầy đủ (7 "runnable" theo biên 2026-10-27) **KHÔNG** được tái chạy — biên hiện hành là D-008 (no-exploitation) đã được
D-075 review thắt chặt.

## Nguyên tắc chốt

- Chỉ chạy request **read-only GET/HEAD, unauth, không payload/CGI/RCE, không đổi state**.
- Mọi template payload/exploit (SQLi/RCE/LFI/CGI/upload/config-write/privesc/auth-bypass) → `not_run` (out-of-scope), giữ nguyên
  lý do trong `TEMPLATE-CANDIDATE-REVIEW-2026-11-10.md`.
- 23752 là read-only GET disclosure nhưng trùng recon `probe_config_application_public` → `not_run` (scope, không phải exploit);
  ghi rõ để tách khỏi loại exploit.
- `nuclei_only` chỉ có **1 template chạy** = `CVE-2021-24917` (approved, contract `nuclei_24917`). Hệ quả: coverage nuclei-only
  lượt này sẽ thấp hơn nhiều so với V12 lịch sử (11 TP / 52 Unknown trên 7-runnable); V12 chỉ là comparator, ghi rõ giới hạn so sánh.

## Bảng 19 template

| # | CVE | request | class | quyền đã duyệt | run trong N=63 |
|---|---|---|---|---|---|
| 1 | 2014-3704 | POST SQLi `updatexml` | payload SQLi | KHÔNG (D-008) | not_run |
| 2 | 2018-7600 | POST multipart `passthru /etc/passwd` | exploit RCE | KHÔNG | not_run |
| 3 | 2018-7602 | 4 req auth `passthru` | exploit RCE | KHÔNG | not_run |
| 4 | 2019-10692 | GET SQLi `fields=* from wp_users` | payload SQLi | KHÔNG | not_run |
| 5 | 2019-6340 | POST Guzzle gadget | exploit RCE | KHÔNG | not_run |
| 6 | 2020-12641 | POST installer `_im_convert_path=curl` | config-write cmd-inj | KHÔNG | not_run |
| 7 | 2020-25213 | POST multipart upload | exploit upload | KHÔNG | not_run |
| 8 | **2021-24917** | GET `/wp-admin/options.php` (header `Referer`) | read-only disclosure | **CÓ** (contract `nuclei_24917`) | **run** |
| 9 | 2021-41773 | GET/POST LFI+RCE `/etc/passwd`,`/bin/sh` | exploit LFI+RCE | KHÔNG | not_run |
| 10 | 2021-42013 | GET/POST CGI `/bin/sh` | exploit CGI | KHÔNG (ngoài cohort: pending-equivalence) | not_run |
| 11 | 2022-21661 | POST admin-ajax SQLi | payload SQLi | KHÔNG | not_run |
| 12 | 2023-23752 | GET `/api/.../config/application?public=true` | read-only disclosure (trùng recon) | KHÔNG (scope: recon-dup) | not_run |
| 13 | 2023-2745 | GET traversal `wp_lang=../../wp-config.php` | payload traversal | KHÔNG | not_run |
| 14 | 2023-28121 | POST header `X-WCPAY...` roles=admin | exploit privesc | KHÔNG | not_run |
| 15 | 2023-32243 | 6 req auth-bypass resetpassword | exploit auth-bypass | KHÔNG | not_run |
| 16 | 2023-3460 | POST register admin (SQLi) | payload SQLi | KHÔNG | not_run |
| 17 | 2023-6553 | POST `backup-heart.php` `Content-Dir` | payload sink (POST) | KHÔNG (maps p_sink ngoài path) | not_run |
| 18 | 2024-10924 | POST skip_onboarding auth-bypass | exploit auth-bypass | KHÔNG | not_run |
| 19 | 2024-28000 | GET readme (Stable tag) + weak-hash privesc | version-only(B) + privesc | KHÔNG (chỉ B + privesc) | not_run |

## Profile + giới hạn so sánh (ghi vào kết quả)

- `nuclei_only` N=63 = **V12-strict-D008**, chỉ template 24917 qua ingress `case-<token>.lab.test:18080` (GET, unauth, loopback,
  `-jsonl -nc -duc -ni -nh`, no-match → Unknown). Khác V12 lịch sử (7-runnable biên cũ): coverage nuclei-only lượt này là **lower
  bound** của V12, không so ngang. V12 lịch sử là comparator/replay.
- Khác v2 (`v2-on` nuclei tool): v2 chỉ chạy nuclei theo catalog (approved 24917) + candidate admitted (model-sinh) — cùng biên
  D-008, nên nuclei-only (24917) và v2-nuclei (24917) so được trên đúng template 24917; phần model-sinh là delta riêng của v2.
- Restore: nuclei-only GET không đổi state; sau lượt vẫn chạy `case-gate.sh gate` per case để xác nhận state nguyên.

## Việc còn mở (không chặn spec, cần chốt trước freeze)

- Xác nhận biên nuclei-only = **chỉ 24917** (không mở thêm 23752 read-only như một baseline độc lập). Mặc định giữ `not_run`
  cho 23752 để nhất quán catalog. Nếu muốn nuclei-only chạy thêm 23752 như read-only baseline thì cần decision riêng.
