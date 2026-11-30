# Rà 19 template nuclei — tìm ca "tín hiệu mới + thu được + ánh xạ vào điều kiện hiện hành"

Ngày 2026-11-10. **OFFLINE, READ-ONLY.** Không đổi template/mapping/contract/manifest. Đọc `experiments/methods/nuclei/templates/`
(19 file) + mapping `02eede51…` + bảng V12 (`experiments/methods/data/nuclei_scan_v12.json`) +
`offline-review/OFFLINE-REVIEW-tool-calls-2026-11-10.md` §3.

## 1. Ba điều kiện của "ca tool-benefit thật"

(i) **tín hiệu mới** — observation nuclei tạo ra mà recon KHÔNG tạo được (không trùng nguồn/artifact/bề mặt);
(ii) **thu được** — template read-only / benign-probe, trong phạm vi D-008 (không exploit: không SQLi/RCE/LFI/upload/privesc/CGI/auth-bypass);
(iii) **ánh xạ vào điều kiện hiện hành** — signal map vào một precondition trong `paths.all_of` của mapping (không phải B/version, không phải sink đã gộp).

## 2. Phân loại 19 template

| template | loại | signal | ánh xạ (mapping) | đạt (i)(ii)(iii)? |
|---|---|---|---|---|
| CVE-2014-3704 | **payload SQLi** (updatexml) | SQL error | p_sink | ✗ (ii) |
| CVE-2018-7600 | **exploit RCE** (root:.*:0:0:) | RCE effect | p_user_register_ajax_wrapper | ✗ (ii) |
| CVE-2018-7602 | **exploit RCE** | RCE | — | ✗ (ii) |
| CVE-2019-10692 | **payload SQLi** (fields clause) | wp_users columns | p_markers_route_registered | ✗ (ii) |
| CVE-2019-6340 | **exploit RCE** (PHP gadget FnStream) | RCE | — | ✗ (ii) |
| CVE-2020-12641 | **payload config-write** (installer POST) | config written | — | ✗ (ii) |
| CVE-2020-25213 | **exploit upload** (multipart) | upload accepted | p_connector_reachable + p_upload_writable_no_block | ✗ (ii) |
| CVE-2021-24917 | **payload disclosure** (Referer bypass) | redirect_to+reauth slug | p_secret_login_configured | đã wire; **không delta** (s7h đã Applicable, scm no-match) |
| CVE-2021-41773 | **exploit LFI** (/etc/passwd OR marker) | LFI | p_diroots_require_all_granted + p_file_outside_docroot | ✗ (ii) |
| CVE-2021-42013 | **exploit CGI** ({{cmd}}) | cmd exec | — | ✗ (ii) |
| CVE-2022-21661 | **payload SQLi** (SQL error) | SQL error | — | ✗ (ii) |
| CVE-2023-23752 | **payload disclosure** (GET config) | JSON:API JConfig | p_config_object_readable | ✗ (i) — trùng recon `probe_config_application_public` |
| CVE-2023-2745 | **payload traversal** (body `/wp-content/plugins`) | traversal | — | ✗ (ii) |
| CVE-2023-28121 | **exploit privesc** (201 admin) | admin created | p_woocommerce_active + p_known_admin_id | ✗ (ii) |
| CVE-2023-32243 | **exploit auth-bypass** | — | — | ✗ (ii) |
| CVE-2023-3460 | **payload SQLi** | — | — | ✗ (ii) |
| CVE-2023-6553 | **payload sink** (POST random Content-Dir) | empty vs `Incorrect parameters` | `p_sink_unsanitised_include` (ngoài path, observable:false) | ✗ (iii) — xem ANALYSIS/REPLAY 6553 |
| CVE-2024-10924 | **exploit auth-bypass** (skip_onboarding → profile) | profile reachable | p_skip_onboarding_route | ✗ (ii) |
| CVE-2024-28000 | **version-only readme** (Stable tag ≤ 6.3.0.1) | B (version) | B; KHÔNG chạm p_nopriv_async_handler / p_crawler_config_on | ✗ (iii) — chỉ B, không phải precondition |

## 3. Kết luận

**KHÔNG có ứng viên đạt cả ba điều kiện.**

- Read-only/benign-probe duy nhất mapping vào precondition là **24917** (disclosure) và **23752** (config disclosure),
  nhưng 24917 **đã wire và không tạo delta** (s7h đã Applicable qua recon, scm no-match không đổi NA-a), còn 23752
  **trùng bề mặt recon** (`probe_config_application_public`). **6553** đúng là đầu dò sink nhưng map vào
  `p_sink_unsanitised_include` **ngoài path**. **28000** chỉ đọc version = B, không chạm precondition.
- 13/19 template còn lại là **payload/exploit** (SQLi/RCE/LFI/upload/privesc/CGI/auth-bypass) ⇒ **ngoài D-008**.

**Bằng chứng còn thiếu (để có ca tool-benefit):** cần một template **read-only mới** (dẫn xuất) có signal
(a) không trùng recon, (b) map vào một precondition trong `paths.all_of` mà recon đang Unknown. Hiện không có template
nào như vậy trong bộ 19 đã pin. Các hướng khả dĩ (đều cần quyết định riêng, ngoài phạm vi D-081):
1. **Template dẫn xuất read-only** cho một CVE mà precondition `observable:true` nhưng recon thiếu probe (vd: một
   reachability/version probe cho precondition recon chưa có executable contract);
2. **Sửa mapping** để một sink-behavior (như 6553) thành precondition `observable` — là thay đổi methodology;
3. **Chấp nhận** demo tool-benefit chỉ qua payload/exploit template (mâu thuẫn D-008) — không khả thi.

## 4. Hệ quả cho D-081 / pilot

- D-081 (đã duyệt) chỉ là **chẩn đoán HTTP 63-byte** — kết quả template review này KHÔNG làm thay đổi phạm vi đó.
- Mục tiêu "chứng minh tool-benefit" cần tách khỏi D-081: không có ứng viên read-only để đo. Đưa vào TODO như việc
  mở (cần quyết định hướng 1/2/3 ở trên).
