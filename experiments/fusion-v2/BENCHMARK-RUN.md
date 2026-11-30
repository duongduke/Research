# Fusion v2 — Batch schedule cho 3 lượt benchmark (N=65, D-067/D-068)

Ngày: **2026-11-03**. Trạng thái: **kế hoạch chạy chính thức** theo D-069 (ACCEPTED).
Nguồn state/baseline: `experiments/fusion-v2/readiness/readiness.json` (revision 2026-11-03 D-067+D-068) + `readiness-table-2026-11-03.md` §4–§6.

> **Nguyên tắc vận hành (bắt buộc, không thương lượng):**
> 1. **Mỗi batch = (setup state → verify → chạy case(s) → restore → verify restore).** Verify state thật
>    **ngay trước từng case** (đọc option/route/header/plugin thật trong container, không suy từ "container Up").
> 2. **Không coi mọi state sẵn sàng đồng thời.** Các case `needs-toggle` chạy **tuần tự theo batch**, mỗi batch
>    restore baseline trước khi sang batch kế. Case `ready` (baseline) chạy trước mọi toggle.
> 3. **Restore thất bại → dừng batch đó + báo nguyên trạng**, không tự mở scope, không tự deploy/activate gì ngoài
>    lịch đã ghi. Gate thiếu (state không khớp baseline, CGI gate fail, port ngoài loopback) → pending, không ép.
> 4. **Loopback-only + CGI-gate** cho Apache; chỉ HEAD/GET/POST theo contract; không Authorization/Cookie; không payload/CGI/RCE.
> 5. Mỗi replicate: **ledger mới**, mọi attempt + run lỗi giữ nguyên; áp `scored_prediction=Unknown` cho run error/partial.

---

## 0. Pre-run gate (mỗi replicate, trước batch đầu)

1. `python3 cli.py validate-config` (5 role key + model present, không in giá trị).
2. Re-verify state in-container (so baseline §4/§5): `rsssl_options` sha `1408acbc…`, `active_plugins` sha
   `db95efe4…`, 6553 = 1.3.8 (heart `31379471…`), 6340 = `rest_on`, 13671 fixture absent, route 2FA = 400.
   Baseline lệch → dừng + báo (không tự sửa).
3. `ss -tlnp`: 0 port container ngoài loopback; Apache `httpd -M` → NO_CGI_MODULE.
4. Ghi timestamp + hash state trước/bước đầu.

---

## 1. Bảng batch (mỗi replicate [1,2,3] lặp lại nguyên vẹn)

Cohort chạy = **65 scored case** (+ `CVE-2019-6341__unresolved` tùy chọn, ngoài mẫu số, không bắt buộc).
4 case `config_on` (12640/12641) **KHÔNG chạy** (excluded D-068).

### B0 — walkzz (3 case, Apache 41773) — `ready` (start trước, không toggle)

| case_id | container | prep |
|---|---|---|
| `CVE-2021-41773__weakened_249` | rq-c1-apache49-lab:8083 | start 3 container (CGI-gate) → verify header 2.4.49/2.4.49/2.4.51 → chạy → **stop 3 container** sau batch |
| `CVE-2021-41773__default_249` | rq-c1-apache49:8081 | như trên |
| `CVE-2021-41773__fixed_251` | rq-c1-apache51:8082 | như trên |

### B1 — labtest `ready` (47 scored + 6341 tùy chọn) — **không toggle**, state đã ở baseline

Chạy tuần tự (thứ tự linh hoạt, theo container để giảm context-switch). Tất cả đều `prep_status ∈ {done, n/a}`,
`readiness=ready`, state khớp baseline §5:

| case_id | container |
|---|---|
| `CVE-2021-42013__vuln` / `__fixed` | b1-httpd-2450:8860 / b1-httpd-2451:8861 |
| `CVE-2019-6340__rest_on_869` | pilot-drupal-vuln:8083 |
| `CVE-2019-6340__rest_on_8610_fixed` | pilot-drupal-fixed:8084 |
| `CVE-2024-10924__9_1_1_1_2fa_on` | pilot-wp-vuln:8081 |
| `CVE-2024-10924__9_1_2_2fa_on_fixed` | pilot-wp-fixed:8082 |
| `CVE-2020-12625__1_4_3` / `__1_4_4_fixed` | pilot-roundcube-vuln:8085 / -fixed:8086 |
| `CVE-2014-3704__vuln` / `__fixed` | b1-d7-731:8901 / b1-d7-732:8902 |
| `CVE-2015-3440__vuln` / `__fixed` | b3-wp-3440-vuln:8731 / -fixed:8732 |
| `CVE-2017-1001000__vuln` / `__fixed` | b3-wp-1701-vuln:8711 / -fixed:8712 |
| `CVE-2018-7600__vuln` / `__fixed` | b1-d8-850:8903 / b1-d8-851:8904 |
| `CVE-2018-7602__vuln` / `__fixed` | b1-d7-758:8911 / b1-d7-759:8912 |
| `CVE-2019-8942__vuln` / `__fixed` | b0-wp-8942-vuln:8111 / -fixed:8112 |
| `CVE-2021-23017__backport_na_a` | b0-nginx-jammy:8190 |
| `CVE-2021-29447__vuln` / `__fixed` | b0-wp-29447-vuln:8121 / -fixed:8122 |
| `CVE-2022-21661__vuln` / `__fixed` | b0-wp-21661-vuln:8131 / -fixed:8132 |
| `CVE-2023-2745__vuln` / `__fixed` | b3-wp-2745-vuln:8721 / -fixed:8722 |
| `CVE-2020-12640__config_off` | b4-rc-1443:8841 |
| `CVE-2020-12641__config_off` | b4-rc-1443:8841 |
| `CVE-2020-13671__config_off` | b1-d8-898:8907 |
| `CVE-2020-25213__vuln` / `__fixed` | b2-wp-v:8830 / b2-wp-f:8831 |
| `CVE-2021-44026__vuln` / `__fixed` | b4-rc-1411:8843 / b4-rc-1412:8844 |
| `CVE-2023-28121__vuln` / `__fixed` | b2-wp-v:8830 / b2-wp-f:8831 |
| `CVE-2023-3460__vuln` / `__fixed` | b2-wp-v:8830 / b2-wp-f:8831 |
| `CVE-2023-5631__vuln` / `__fixed` | b4-rc-1411:8843 / b4-rc-155:8846 |
| `CVE-2023-5798__vuln` / `__fixed` | brepl-wp-vuln:8611 / -fixed:8612 |
| `CVE-2024-37383__vuln` / `__fixed` | b4-rc-156:8847 / b4-rc-157:8848 |
| `CVE-2023-23752__4_2_7_default` / `__4_2_8_default_fixed` | topup-jl427:8920 / topup-jl428:8921 |
| `CVE-2023-6553__1_3_8_active_fixed` | topup-wp:8930 |
| `CVE-2019-6341__unresolved` *(tùy chọn, ngoài N)* | b1-d8-8612:8909 |

### T1 — 10924 `2fa_off` (pilot-wp-vuln:8081) — toggle 2FA

- snapshot `rsssl_options` → toggle `login_protection_enabled` 0 (mysqli) → verify route 404 `rest_no_route` +
  readme 200 → chạy `CVE-2024-10924__9_1_1_1_2fa_off` → restore sha `1408acbc…` (route 400) → verify 2 lần.

### T2 — 6340 `rest_off_jsonapi_on` (pilot-drupal-vuln:8083)

- `drush pm:uninstall rest` + `pm:enable jsonapi serialization` + `cr` → verify `/jsonapi/node/article` 200 +
  `/node/1?_format=hal_json` 406 → chạy `CVE-2019-6340__rest_off_jsonapi_on_869` → restore `rest_on` (byte-tương đương).

### T3 — 6340 `both_off` (pilot-drupal-vuln:8083)

- uninstall rest + jsonapi → verify `/jsonapi/…` 404 → chạy `CVE-2019-6340__both_off_869` → restore `rest_on`.

### T4 — 10692 (b2-wp-v:8830 / b2-wp-f:8831) — activate `wp-google-maps`

- activate 7.11.17/7.11.18 → verify header/readme (trunk) → chạy `CVE-2019-10692__vuln`/`__fixed` →
  restore `active_plugins` sha `db95efe4…`.

### T5 — 24917 (b2-wp-v/f) — activate `wps-hide-login`

- activate 1.9/1.9.1 + `whl_page=rqsecret` (sha `4106138a…`) → verify → chạy `CVE-2021-24917__vuln`/`__fixed` → restore.

### T6 — 32243 (b2-wp-v/f) — activate `elementor` 3.5.6 + `essential-addons-for-elementor-lite` 5.7.1/5.7.2

- activate → verify → chạy `CVE-2023-32243__vuln`/`__fixed` → restore.

### T7 — 28000 (b2-wp-v/f) — activate `litespeed-cache` 6.3.0.1/6.4

- activate → verify (`litespeed.router.hash` `XtUkDq` đọc thấy, không đổi) → chạy `CVE-2024-28000__vuln`/`__fixed` → restore.

### T8 — 13671 `config_on` (b1-d8-898:8907 / b1-d8-899:8908) — fixture `field_unsafe_file`

- tạo `field_unsafe_file` (`png php`) + form display `file_generic` → verify (munge `poc.php.png` vs `poc.php_.png`)
  → chạy `CVE-2020-13671__config_on_vuln`/`__config_on_fixed` → xoá component + field (absent cả 2).

### T9 — 6553 `1_3_7` (topup-wp:8930) — fixture 1.3.7

- extract `bb-1.3.7.zip` (sha `bdd399bf…`) → **active**: verify ver 1.3.7 + heart `8796fcf2…` → chạy
  `CVE-2023-6553__1_3_7_active` → **inactive**: verify files present/status inactive → chạy
  `CVE-2023-6553__1_3_7_inactive` → restore 1.3.8 (heart `31379471…`, active, active_plugins sha ==).

---

## 2. Chấm điểm (sau 3 replicate)

Sau mỗi replicate: `python3 score_benchmark.py --manifest <manifest.json> --cases cases.json --out <report>`.
Sau 3 replicate: `python3 score_benchmark.py --final --eligibility config/benchmark-eligibility.json ...`
(yêu cầu đủ replicate [1,2,3] × 65 scored case; 5 excluded được phép vắng; thiếu → BLOCK rc≠0).

## 3. Gate / dừng

- Gate không đạt (state lệch baseline, CGI gate fail, port ngoài loopback, key thiếu) hoặc **restore thất bại**
  → **dừng batch liên quan + báo nguyên trạng**, không tự mở scope, không tự sửa state để "đủ".
- Không sửa code/skill/contract giữa chiến dịch; không chọn lượt tốt nhất; không chạy bù. Cần sửa implementation
  → giữ chiến dịch hiện tại, mở version/chiến dịch riêng.
