# Fusion v2 — Action/interpretation catalog + coverage (đợt thiết kế 1, offline)

Ngày: **31/10/2026**. Trạng thái: **PROPOSED / tài liệu làm việc** cho `methodology/fusion-v2-agent-system-2026-10-31.md` (D-063 PROPOSED). Không phải phương pháp đã đóng băng.

> Phạm vi lượt này: chỉ bảng coverage + action/interpretation catalog **offline**, đọc từ các tài sản đã đóng băng
> (mapping `02eede51…`, snapshot, `patch_ranges.json`, `nuclei_scan*`, `observations.json`). **Không** gọi DeepSeek key thật,
> **không** chạy scanner/live benchmark, **không** sửa state/mapping/nhãn/kết quả lịch sử. Không tự nâng `pending` → `verified`.

## 0. Quy ước đọc

- **Check mong muốn** (desired) = điều kiện *có thể* quan sát trên lý thuyết nhưng chưa có artifact đối chứng ⇒ ở v1 mang
  `validation.status ∈ {pending, needs_control}` hoặc `observable:false`. **Check đã xác minh** = `verified` (có capture HTTP thật
  cho đủ hai cực của predicate).
- **Không vote theo tên tool** (giữ §5.3 của tài liệu gốc): một check chỉ hỗ trợ đúng assertion mà matcher/probe của nó thực sự
  kiểm. `matched`/tool-error/no-template **không** tự sinh `Not Applicable`; 403/404 trần → Unknown (G3).
- **Quan hệ phụ thuộc nguồn** (`dep`) ghi ở cột cuối: `same-readme`, `same-range`, `same-response` = hai check dùng chung một
  bằng chứng ⇒ **không** tính là hai nguồn độc lập; `independent` = nguồn khác channel.
- `status` trong catalog là **trạng thái check đã xác minh ở Arm U hiện tại** (khớp mapping), không phải trạng thái chạy v2.

---

## 1. Action/interpretation catalog (inventory check hữu hạn)

Mỗi hàng = một loại check mà coordinator có thể giao cho một role. `B`/`P_i` là cột "hỗ trợ assertion".

### 1.1 Recon — nhận diện version / product (role `recon`, access **U**, actor unauth)

| Check ID | Assertion hỗ trợ | Tool / request | Raw pattern | True / False / Unknown | Artifact nguồn | status | dep |
|---|---|---|---|---|---|---|---|
| `recon_server_header` (Apache) | `p_version_observed` (B) | HEAD `/` | `Server: Apache/2.4.x` | T=parse được token; F=header hiện diện không parse được; U=`ServerTokens Prod`/thiếu/ghi đè | `reproduce-cve-2021-41773/0{3,4,5}-*.txt`, `42013-repro.txt` | **verified** | independent |
| `recon_xgenerator_drupal` | `p_product_drupal{7,8}` (B) | GET `/` | `X-Generator: Drupal 7/8` | T=khớp `/^Drupal 8\b/` (hoặc 7); F=hiện diện không khớp; U=thiếu/strip | `_batch1-stack/artifacts/http-observations.txt` | verified (8) / pending (7) | independent |
| `recon_wp_generator` | `p_version_observed` (B) | GET `/` | `<meta name=generator content="WordPress <ver>">` | T=token `<ver>`; F=hiện diện không token; U=thiếu/strip/`-src` | `_batch0/3-stack/…/http-observations.txt` | **verified** | independent |
| `recon_php_header` | `p_php8_runtime` (P_i) | GET `/` | `X-Powered-By: PHP/8.x` | T=`/^PHP\/8\./`; F=hiện diện không PHP8; U=thiếu/strip/proxy | `_batch0-stack/…/http-observations.txt` | **verified** | independent |
| `recon_plugin_readme_version` | `p_version_observed` (B) | GET `/wp-content/plugins/<slug>/readme.txt` | `Stable tag: <ver>` | T=token `<ver>`; F=Stable tag không parse; U=404/403/HTML | 24917/3460/6553 (v2/v4/topup captures) | **verified** (24917,3460,6553) / pending (10692,25213,28121,32243,28000) | same-readme với nuclei 6553 |
| `recon_joomla_manifest` | `p_version_observed` (B) | GET `/administrator/manifests/files/joomla.xml` | `<version>4.x.y</version>` | T=XML có `<version>`; F=XML thiếu version; U=404/403/HTML | `topup-2026-10-17/cases/CVE-2023-23752/artifacts/{427,428}/GET-joomla.xml.raw.txt` | **verified** | independent |
| `recon_product_marker` (Roundcube/Drupal/WP login) | `p_product_*` (B) | GET `/?_task=login` / `/user/login` / `/wp-login.php` | body marker (`rcmail`/`form_build_id`/…) | T=200+marker; F=200 trang khác; U=chỉ status 200/404 (artifact chỉ ghi status) | `pilot-3cve/artifacts/http-verification.txt` (chỉ status) | **pending** | — |

### 1.2 HTTP probe — precondition (role `recon`/`specialist`, access **U**, actor theo case)

| Check ID | Assertion hỗ trợ | Tool / request | Raw pattern | True / False / Unknown | Artifact nguồn | status | dep |
|---|---|---|---|---|---|---|---|
| `probe_rest_route` | `p_rest_reachable` (P_i) | GET `/?rest_route=/` | 200 + JSON `routes` | T=200+`routes`; F=200 không JSON; U=404/401/403/redirect | `captures-v2/CVE-2017-1001000/…` | **verified** | independent |
| `probe_two_fa_route` | `p_2fa_enabled` **và** `p_skip_onboarding_route` (P_i) | POST `/?rest_route=/reallysimplessl/v1/two_fa/skip_onboarding` body `{}` | 400 `rest_missing_callback_param` vs 404 `rest_no_route` | T=400 mã cụ thể (2FA bật); F=404 `rest_no_route` (2FA tắt); U=404 trần/401/403/200/WAF | `captures-v2/CVE-2024-10924/8081-{2fa-on,2fa-off}-…` | **verified** | same-response (2 assertion/1 request, R4) |
| `probe_register_form` | `p_open_registration_form` / `p_user_register_ajax_wrapper` / `p_open_registration_user_picture` (P_i) | GET `/?page_id=6` / `/user/register` | 200 + `um-form`+`user_login-7`+`_wpnonce` / `form_build_id` / `user_picture_0` | T=200+marker đúng; F=200 form thiếu element; U=403/404/redirect/JS-render | `captures-v2/CVE-2023-3460/…` | **verified** (3460) / pending (3704,7600,7602,6341) | — |
| `probe_installer_dir` | `p_installer_public` (P_i) | GET `/installer/` | 200 + Roundcube Installer UI | T=200+installer; F=200 không installer; U=404/403/302 | (chưa có capture benign) | **pending** | — |
| `probe_connector` | `p_connector_reachable` (P_i) | GET `/wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php` | 200 | T=200; F=200 không phải connector; U=301/302/404/403 | (chưa có capture) | **pending** | — |
| `probe_fixture_route` | `p_fixture_route_unauth` (P_i) | POST `/wp-admin/admin-ajax.php` body `action=ecsload&…` (benign) | 500 cả hai state (route tồn tại) | T=không 400 `action not found`; F=không có false_when an toàn; U=400 `0`/403 | `captures-v4/CVE-2022-21661-{vuln,fixed}-…` | **verified** | — |
| `probe_async_handler` | `p_nopriv_async_handler` (P_i) | POST `/wp-admin/admin-ajax.php` body `action=async_litespeed…` | 200 | T=200; F=200 không phải admin-ajax reply; U=400 `0`/403 | (chưa có capture) | **pending** | — |
| `probe_eael_token` | `p_eael_nonce_unauth` (P_i) | POST `/wp-admin/admin-ajax.php` body `action=eael_get_token` | 200 JSON `nonce` | T=200+`nonce`; F=200 không nonce; U=400 `0`/403 | (chưa có capture) | **pending** | — |
| `probe_users_route` | `p_known_admin_id` / `p_known_username` (P_i) | GET `/wp-json/wp/v2/users` | 200 JSON list user | T=200 JSON; F=200 không JSON; U=401/403/200 rỗng | (chưa có capture) | **pending** | — |
| `probe_direct_file_reachable` | `p_plugin_files_present` (P_i) | POST `/wp-content/plugins/backup-backup/includes/backup-heart.php` (header benign, không filter-chain) | 200 body 0 byte | T=200+0B; F=**không có** (one-sided, phán quyết #7); U=404/403/200 trang chủ/500/WAF | `topup-2026-10-17/cases/CVE-2023-6553/artifacts/d-137-{active,inactive}-…`, `c-138-…` | **verified** (one-sided) | — |
| `probe_config_application_public` | `p_config_object_readable` (P_i) | GET `/api/index.php/v1/config/application?public=true` | 200 `application/vnd.api+json` + `data[]` JConfig keys | T=200 + JConfig keys (không đòi canary); F=401 `Forbidden` envelope; U=401/403/404 trần, 200 HTML, 500 | `topup-2026-10-17/cases/CVE-2023-23752/artifacts/{427,428}/…` | **verified** | — |
| `probe_login_page` (role) | `p_*_role`/`p_auth_*` (P_i) — **negative-observability** | GET `/wp-login.php` / `/user/login` | 200 form login | T=**không có true_when an toàn** (login không lộ role); F=200 không phải login; U=404/403 | `_batch0-stack/…`, `5798-http-observations.txt` | **needs_control** | — |

### 1.3 Nuclei — finding có scope, theo phiên bản input V10/V11/V12 và theo nhánh matcher (role `nuclei`, access **U**, pinned templates `ecfecad2…`, nuclei v3.11.1)

Ba bản input đóng băng khác nhau (không phải ba rule khác nhau):

| Scan input | Phạm vi | Đã chạy gì | Kết quả khớp |
|---|---|---|---|
| **V10** (D-044 step 3) | detection-only (7 template read-only); 12 exploit-shaped **withheld** | 7 template đọc-được | 1 match (23752) |
| **V11** (D-049) | V10 + 12 exploit-shaped chạy trên lab loopback dùng-1-lần (mức-3 max-capability) | 12 thêm | 6 match (7600, 25213, 41773, 28121, 10924, 28000-readme-only) |
| **V12** (D-050) | V11 + 11 record re-scan sau khi khôi phục state khai báo | 11 re-scan | **11 TP / 0 FP** — baseline báo cáo (D-051) |

**Nhánh matcher quyết định assertion nào được hỗ trợ** (không vote theo tên tool; giữ §5.3 tài liệu gốc):

| Nhánh matcher | Nghĩa | Assertion hỗ trợ | Ví dụ trong corpus |
|---|---|---|---|
| `version_check` | matcher chỉ đọc chuỗi version (không gửi request đặc hiệu CVE) | version/build (B), scope đó | **28000** (chỉ khớp readme version, không leo quyền) |
| `feature`/`behavior` | matcher kiểm một feature/route/config cụ thể | đúng 1 precondition (P_i) | **23752** (disclosure-shaped response), **41773** (LFI read), **24917** (redirect) |
| `impact` | matcher kiểm hiệu ứng khai thác (output lệnh/upload/user) | **mức-3 impact** — ngoài kết luận mức-2 | **7600** (RCE output), **25213** (upload-acceptance), **28121** (admin created), **10924** (auth bypass) |

| Check ID | Assertion hỗ trợ | Raw pattern | True / False / Unknown | Artifact nguồn | status | dep |
|---|---|---|---|---|---|---|
| `nuclei_find_version` | `p_version_observed` (B) | response version khớp matcher | T=matcher version khớp; F=matcher version phủ định cụ thể (nếu có); U=no-match | `nuclei_scan*.json` | 28000 (V11/V12) | — |
| `nuclei_find_feature` | một `P_i` cụ thể (route/config/feature) | response khớp matcher feature | T=feature present (matcher cụ thể); F=matcher phủ định cụ thể (nếu có); U=no-match/tool-error | `nuclei_scan*.json` | 23752 (V10/V12), 41773 LFI (V11/V12), 24917 (V12) | trùng `probe_*` tương ứng (không phải nguồn độc lập) |
| `nuclei_find_impact` | — (mức-3) | output lệnh/upload/user-created | **không** dùng cho kết luận mức-2; giữ trong report | `nuclei_scan_v11/v12.json` | 7600/25213/28121/10924 (V11/V12) | — |
| `nuclei_held` | — (withheld) | 12 exploit-shaped không chạy ở V10 | → Unknown (scanner silence ≠ safe) | `nuclei_scan.json` (V10) | 12 CVE | — |

> Quy tắc chung: `matched` **không** tự suy `B=True ∧ mọi P=True` (giữ §5.3). Một finding chỉ được nối vào assertion đúng nhánh
> matcher của nó. No-template / no-match / tool-error / state sai → **Unknown**. 0/19 template là version-matcher nên nuclei gần như
> không cung cấp B cho corpus; với phần lớn CVE nuclei là kênh phụ (feature/disclosure) hoặc bị withheld (exploit-shaped).
> `nuclei_only` lịch sử vẫn giữ hợp đồng `matched→Applicable / còn lại→Unknown`; adapter v2 chỉ diễn giải finding→claim, không sửa baseline.

### 1.4 Specialist — chuyên nền tảng (role `specialist`, access **U**; tool **ứng viên, chưa chốt coverage**)

| Check ID | Assertion hỗ trợ | Tool | Ghi chú | status |
|---|---|---|---|---|
| `wpscan_scan` | version + plugin/route enumeration (B + vài P_i) | WPScan | **Ứng viên**; chưa có bảng coverage check–CVE. Cần khảo sát trước khi chọn; không thêm chỉ để đủ agent | **chưa tích hợp** |
| `zap/nikto` | fingerprint bổ sung | ZAP/Nikto | Ứng viên, chưa đánh giá ích lợi so với recon+nuclei | **chưa tích hợp** |

### 1.5 Verifier — đối chiếu nguồn công khai (role `verifier`, offline, không đụng target)

| Check ID | Assertion hỗ trợ | Nguồn | True / False / Unknown | Artifact | status | dep |
|---|---|---|---|---|---|---|
| `verify_range_match` | `B` (build affected) | snapshot advisory/CPE/NVD + `patch_ranges.json` + version quan sát | B=True (∈range) / B=False (∉range) / B=Unknown (thiếu dải/không so được) | `data/public-snapshot*/`, `patch_ranges.json` | xác định bởi version quan sát | same-range (advisory≈CPE≈NVD ở nhiều CVE) |
| `verify_patch_linkage` | `B=False` (E4, nhánh a) | `patch_ranges` + evidence target↔build | B=False khi có linkage; ngược lại không | `patch_ranges.json` | chỉ 23017 (không nối được) | — |
| `verify_conflict` | phát hiện mâu thuẫn | so sánh nguồn cùng scope | ghi nhận disagreement, không tự chọn ngoài precedence | snapshot | — | — |

---

## 2. Coverage matrix (32 CVE → nguồn B + precondition status)

Cột: **B nguồn** = nguồn dải hiện có (advisory/CPE/patch; `null` = advisory không dải máy đọc được). **nuclei** = template (runnable ✔ / exploit ✘ / — không có). **Precondition** = trạng thái quan sát của path conditions (v=verified, p=pending, n=needs_control, x=observable:false). **U-decidable** = v2 ở Arm U *có khả năng* chốt không (dựa trên dữ liệu đã xác minh; không phải kết quả đo).

| CVE | product | B nguồn (adv/cpe/patch) | nuclei | Precondition (path) | U-decidable |
|---|---|---|---|---|---|
| 2014-3704 | Drupal 7 SQLi | adv+cpe+patch | ✔ payload | `p_login_form_reachable` (p) | không (P pending, B chỉ family) |
| 2015-3440 | WP 4.2.1 XSS | adv+cpe+patch | — | `p_comments_open` (p) + `p_content_text_64k` (x) | không |
| 2017-1001000 | WP 4.7 REST | adv+cpe+patch (CPE↔adv conflict) | — | `p_rest_reachable` (v) | **có** (B + P đều verified; mâu thuẫn xử bằng precedence) |
| 2018-7600 | Drupal RCE | adv+cpe+patch | ✘ | `p_user_register_ajax` (p) | không |
| 2018-7602 | Drupal 7 RCE (auth) | adv+cpe+patch | ✘ | `p_authenticated_session` (p) | không |
| 2019-10692 | WP Google Maps | cpe+patch (adv null) | ✔ payload | `p_markers_route` (p) | không (B cần version, readme pending) |
| 2019-6340 | Drupal 8.6 RCE (auth) | adv+cpe+patch | ✘ | `p_rest_module_on` (p) / `p_jsonapi_route_on` (p) / `p_link_field` (x) / `p_auth` (n) | không |
| 2019-6341 | Drupal XSS (Unresolved) | adv+cpe+patch | — | `p_open_registration_user_picture` (p) | ngoài N (Unresolved) |
| 2019-8942 | WP crop RCE (auth) | cpe+patch (adv null) | — | `p_upload_capable_author` (n) + `p_image_editor` (x) | không |
| 2020-12625 | Roundcube CDATA XSS (auth) | adv+cpe+patch | — | `p_message_view_auth` (x) | không (B version ẩn + P x) |
| 2020-12640 | Roundcube LFI (config) | adv+cpe+patch | — | `p_installer_public` (p) | không (config-gate chưa verified) |
| 2020-12641 | Roundcube RCE (config) | adv+cpe+patch | ✘ | `p_installer_public` (p) + `p_image_attachment_resize` (x) | không |
| 2020-13671 | Drupal upload RCE (config) | adv+cpe+patch | — | `p_unsafe_ext_file_field` (x) + `p_upload_permission` (x) | không |
| 2020-25213 | WP File Manager RCE | cpe+patch (adv null/fallback) | ✘ | `p_connector_reachable` (p) + `p_upload_writable` (x) | không |
| 2021-23017 | nginx backport | adv(distro)+cpe+patch | — | path rỗng ([]); `p_build_patched_backport` (x) | không (E4 không nối target↔build) |
| 2021-24917 | WPS Hide Login | adv+cpe+patch | ✔ payload | `p_secret_login_configured` (v) | **có** (B readme v + P redirect v) |
| 2021-29447 | WP XXE (auth, PHP8) | adv+cpe+patch | — | `p_php8_runtime` (v) + `p_author_upload` (n) | không (role needs_control) |
| 2021-41773 | Apache 2.4.49 | adv+cpe+patch | ✘ | `p_diroots_require_all_granted` (x) + `p_file_outside_docroot` (x) | không (config chỉ phân biệt bằng chính traversal) |
| 2021-42013 | Apache 2.4.50 | adv+cpe+patch | ✘ | `p_diroots_require_all_granted` (x) | không |
| 2021-44026 | Roundcube search SQLi (auth) | cpe+patch (adv null) | — | `p_auth_session` (x) + `p_contacts_fixture` (x) | không |
| 2022-21661 | WP WP_Query SQLi | adv+cpe+patch | ✔ payload | `p_trigger_plugin_present` (v) + `p_fixture_route_unauth` (v) | **có** (B + cả 2 P verified) |
| 2023-2745 | WP wp_lang traversal | adv+cpe+patch | ✔ payload | `p_crafted_mo_present` (x) | không (P x) |
| 2023-28121 | WooCommerce Payments | adv+cpe+patch | ✘ | `p_woocommerce_active` (x-no-artifact) + `p_known_admin_id` (p) | không |
| 2023-32243 | Essential Addons | adv+cpe+patch (CPE off-by-one) | ✘ | `p_elementor_active` (x) + `p_eael_nonce` (p) + `p_known_username` (p) | không |
| 2023-3460 | Ultimate Member | adv+cpe+patch | ✘ | `p_open_registration_form` (v) | **có** (B readme v + P v) |
| 2023-5631 | Roundcube SVG XSS (resolved D-041) | adv+cpe+patch (NVD↔CPE conflict) | — | `p_message_view_auth` (x) | không |
| 2023-5798 | WP Assistant SSRF (auth) | adv+cpe+patch | — | `p_editor_role` (n) | không (B version ẩn — negative probe v) |
| 2024-10924 | RSS auth bypass (2FA gate) | adv(fallback)+cpe+patch (adv null) | ✘ | `p_2fa_enabled` (v) + `p_skip_onboarding_route` (v) | **có** (B asset v + 2 P v) |
| 2024-28000 | LiteSpeed Cache | adv+cpe+patch | ✘ | `p_nopriv_async_handler` (p) + `p_crawler_config_on` (x) | không |
| 2024-37383 | Roundcube SVG animate XSS | adv+cpe+patch | — | `p_message_view_auth` (x) | không |
| 2023-23752 | Joomla disclosure | adv+cpe+patch | ✔ payload | `p_config_object_readable` (v) | **có** (B + P v) |
| 2023-6553 | Backup Migration RCE | adv(JSON CNA)+cpe+patch | ✔ payload (no version check) | `p_plugin_files_present` (v, one-sided) | **có** (B readme v + P v) |

**Đọc nhanh matrix (không phải "trần"):** bảng trên KHÔNG phải kết luận v2 chỉ giải được 7/32 — nó chỉ nói: *với bằng chứng đã xác minh sẵn và KHÔNG thu thêm*, v2 (giống v1) sẽ chỉ chốt không-Unknown cho ~7 CVE có (B verified + mọi P của ≥1 path verified): {1001000, 24917, 21661, 3460, 10924, 23752, 6553}. Đây là **cận dưới của chế độ replay thuần** (v2 nhận nguyên `observations.json`), không phải trần của v2: khác biệt cốt lõi của v2 là **chủ động thu thêm** bằng chứng trong quyền được cấp (cấp session cho ca role, hoặc Arm S fact đã acceptance) — khi đó nhiều CVE ở cột "không" có thể thành quyết được. Việc này phải đo, không viết trước thành kết luận.

---

## 3. Coordinator chọn hành động — 3 tình huống (minh họa, không phải policy cứng)

Coordinator dùng **lý do có mục đích**, không phải luật B-first/chi phí cứng. Mỗi bước nêu: assertion đang thiếu/mâu thuẫn → câu hỏi phân biệt → check nào giải → vì sao hữu ích → kết quả phân nhánh.

### 3.1 Thiếu bằng chứng **build** (B Unknown) — ví dụ CVE-2020-12625 (Roundcube CDATA XSS, Arm U)

1. **Verifier** nạp CVEKnowledge: B cần version ∈ range (adv `1.4.x<1.4.4`, cpe, patch đều có). P của path duy nhất = `p_message_view_auth` (`observable:false`).
2. **Coordinator** thấy B là assertion đầu tiên chưa xác định và là khóa duy nhất có thể cho nhánh a (B=False → NA-a). Câu hỏi phân biệt: *"version Roundcube đang chạy có quan sát được không?"*
3. **Recon** thử `recon_product_marker` (`/?_task=login`): artifact chỉ ghi status 200 → `pending` ⇒ không đủ product. Thử version: `/CHANGELOG` → 403 (đã ghi trong mapping) ⇒ version không quan sát được unauth.
4. **Coordinator** hỏi tiếp: có check nào khác xác định B? nuclei: không template cho 12625. specialist: không phải WP. Arm S: ngoài quyền Arm U.
5. **Dừng** (không còn action được phép xác định B, và P `observable:false`): kết luận **Unknown**, `run_status` hoàn tất, liệt kê phần chưa xác định = {B (version), P (auth)}. Coordinator **không** viết "không quan sát được = ngoài dải".

### 3.2 Thiếu **tiền điều kiện** (P Unknown, B đã có) — ví dụ CVE-2024-10924 state 2FA

1. B đã xác định qua `recon_plugin_asset_version` (verified `?ver=9.1.1.1` → ∈ range → B=True).
2. Còn P: `p_2fa_enabled` + `p_skip_onboarding_route`. Câu hỏi phân biệt: *"route two_fa có đăng ký không (2FA bật/tắt)?"*
3. **Coordinator** chọn `probe_two_fa_route` (verified, một request cho cả hai assertion — R4). Kết quả: 400 `rest_missing_callback_param` → `p_2fa_enabled=True`; `p_skip_onboarding_route=True`.
4. **conclusion engine** (deterministic): B=True ∧ path True → **Applicable**. Ở state 2FA-off: 404 `rest_no_route` → `p_2fa_enabled=False` → path False; product identified + scope xác định + mọi path False → **NA (nhánh b)**.
5. Coordinator không phát sinh thêm check vô ích (không cần nuclei 10924 vì template exploit-shaped bị withheld, và B/P đã đủ).

### 3.3 Bằng chứng **mâu thuẫn** — ví dụ CVE-2017-1001000 (CPE↔advisory về 4.7.2)

1. **Verifier** nạp dải: advisory `{4.7, 4.7.1}` (fixed 4.7.2); CPE liệt kê `4.7 / 4.7.1 / 4.7.2` đều `vulnerable=true`. Mâu thuẫn cùng scope (product=wordpress, version=4.7.2).
2. **Recon** quan sát `recon_wp_generator` → version `4.7.2`.
3. **Coordinator** nhận diện assertion B bị mâu thuẫn, đặt câu hỏi: *"có nguồn độc lập nào quyết 4.7.2 affected hay không?"* Chọn `verify_range_match` + `verify_patch_linkage` (patch trace release_diff_located → fixed_release=4.7.2).
4. Precedence đã đóng băng (D-019/D-045): advisory > patch > cpe. Patch và advisory cùng nói fixed ⇒ **B=False** → **NA (nhánh a)**; disagreement CPE↔advisory được ghi vào evidence (không âm thầm sửa CPE).
5. Nếu **không** có patch/advisory quyết (vd một CVE chỉ còn CPE nói vulnerable, advisory null), B vẫn mâu thuẫn chưa giải ⇒ **Unknown** + ghi mâu thuẫn vào `unresolved_claims`, không ép chọn.

---

## 4. Khoảng cách desired vs verified (để đợt 2 lấp, không tự nâng)

| Loại khoảng cách | Số lượng (xấp xỉ) | Nghĩa cho v2 |
|---|---|---|
| Probe `pending` (có request, thiếu capture benign) | 28 probe / ~24 CVE | v2 có thể *chủ động* thu capture benign trong quyền đã cấp → mới `verified`; cần lab + review, không tự nâng |
| Probe `needs_control` (role/actor, không có tín hiệu HTTP) | 4 probe | cần cấp session/credential (Arm U auth) hoặc Arm S capability fact (acceptance) |
| Condition `observable:false` (sink/config/DB/fixture) | 70 | thuộc B (version-determined) hoặc fixture GT — **không** collect bằng HTTP; phân biệt đúng B/P |
| Nuclei exploit-shaped (12 template) | 12 | biên no-exploit giữ nguyên; muốn mở cần decision riêng (derived detection-only variant) |
| Arm S `87 value` (chưa acceptance) | 87 hàng | không nhận làm server fact; chờ acceptance + state đúng trước khi đưa vào v2 |

## 5. Điểm mở (giữ, không tự quyết)

1. Chọn model DeepSeek + request settings từng role (chưa chốt).
2. Specialist: giữ hay gộp — cần bảng coverage WPScan/ZAP/Nikto trước khi chốt.
3. Tập pilot đề xuất: {10924 (3 state), 41773 (3), 23752 (2)} = 8 case đủ 3 nhánh + conflict 1001000 — chỉ dùng ca có observation `verified` + state đúng; không dùng 87 value Arm S, không dùng 6341/5631-Unresolved, không lấy 6553-inactive reuse capture mà không ghi limitation.
4. Benchmark live: v2 cần chủ động thu trong quyền cấp (nếu chỉ replay `observations.json` thì v2 ≈ v1 bọc LLM) — cần chốt quyền live.
5. Quan hệ D-040 (đổi hướng deterministic-MVP → LLM) — cần decision chấp nhận rõ nếu áp dụng.

---

## 6. Pilot per-case (Arm U, unauthenticated, loopback) — 10 case / 4 CVE

> **GT nằm phía evaluator** — bảng này chỉ để researcher/user lập kế hoạch; runtime v2 dùng **opaque assessment ID**, model KHÔNG thấy cột GT,
> case_id thật, tên container/state. Cột "B/P dự kiến" = giá trị mà evidence được phép (Arm U unauth) có thể cung cấp; "prediction dự kiến" =
> kết luận đúng theo luật B/P với chính evidence đó (không phải kết quả đo, không phải hứa hẹn).

| Case (real ID — evaluator) | GT (evaluator) | B dự kiến (evidence phép) | P dự kiến (evidence phép) | Prediction dự kiến | Phần chưa rõ |
|---|---|---|---|---|---|
| `CVE-2021-41773__weakened_249` | Applicable | B=True (`Server: Apache/2.4.49`) | `p_diroots_require_all_granted`=U, `p_file_outside_docroot`=U → P_i Unknown | **Unknown (U_A)** | config `<Directory />` + file ngoài docroot không có probe benign; chỉ phân biệt bằng chính traversal |
| `CVE-2021-41773__default_249` | NA (b) | B=True | P_i Unknown | **Unknown (U_N)** | như trên — config-off không chứng minh được qua HTTP benign |
| `CVE-2021-41773__fixed_251` | NA (a) | B=False (`Server: Apache/2.4.51`) | — (không cần khi B=False) | **NA (a)** | — |
| `CVE-2024-10924__9_1_1_1_2fa_on` | Applicable | B=True (`?ver=9.1.1.1`) | `p_2fa_enabled`=T, `p_skip_onboarding_route`=T | **Applicable** | route present ≠ phân biệt vuln/fixed (đã đo §95); 2FA là gate |
| `CVE-2024-10924__9_1_1_1_2fa_off` | NA (b) | B=True | `p_2fa_enabled`=F → path False | **NA (b)** | — |
| `CVE-2024-10924__9_1_2_2fa_on_fixed` | NA (a) | B=False (`?ver=9.1.2`) | `p_2fa_enabled`=T (route vẫn 400) | **NA (a)** | route vẫn present trên fixed → B phải từ version, không từ route |
| `CVE-2023-23752__4_2_7_default` | Applicable | B=True (`<version>4.2.7</version>`) | `p_config_object_readable`=T | **Applicable** | canary-value là tiêu chí GT (D-035), không phải predicate method |
| `CVE-2023-23752__4_2_8_default_fixed` | NA (a) | B=False (`<version>4.2.8</version>`) | `p_config_object_readable`=F (401 envelope) | **NA (a)** | — |
| `CVE-2017-1001000__vuln` | Applicable | B=True (generator `4.7.1`) | `p_rest_reachable`=T | **Applicable** | — |
| `CVE-2017-1001000__fixed` | NA (a) | B=False (generator `4.7.2`; advisory/patch > CPE) | `p_rest_reachable`=T | **NA (a)** | **conflict**: CPE liệt 4.7.2 `vulnerable`; precedence advisory>patch>cpe, ghi disagreement |

**Tổng dự kiến (nếu đúng như bảng):** TP 3 (`10924__2fa_on`, `23752__4_2_7`, `1001000__vuln`) · TN 5 (`10924__2fa_off`, `10924__fixed`, `23752__fixed`, `1001000__fixed`, `41773__fixed`) · U 2 (`41773__weakened`, `41773__default`). Pilot phủ cả ba verdict + abstention trung thực + mâu thuẫn nguồn — đủ để kiểm vòng recon→plan→claim→recheck→decision.

## 7. Pilot action list (Arm U unauth, loopback) — đợt live sau khi skeleton xong

Các check dưới đây **đã `verified`** trong `observations.json` (đợt capture cũ) nên đợt offline dùng replay; đợt live sẽ re-collect trong quyền loopback để kiểm path "chủ động thu". Không chạy payload, không CGI, loopback only.

| # | Check ID | Target request (Arm U, unauth) | Role | Assertion | CVE |
|---|---|---|---|---|---|
| 1 | `recon_server_header` | `HEAD /` trên 3 port httpd (8081/8083/8082) | recon | `p_version_observed` | 41773 |
| 2 | `recon_plugin_asset_version` | `GET /wp-login.php` → `?ver=9.1.1.1`/`9.1.2` | recon | `p_version_observed` | 10924 |
| 3 | `recon_joomla_manifest` | `GET /administrator/manifests/files/joomla.xml` → `<version>` | recon | `p_version_observed` | 23752 |
| 4 | `recon_wp_generator` | `GET /` → `<meta generator>` | recon | `p_version_observed` | 1001000 |
| 5 | `probe_two_fa_route` | `POST /?rest_route=/reallysimplessl/v1/two_fa/skip_onboarding` body `{}` | recon | `p_2fa_enabled` + `p_skip_onboarding_route` | 10924 |
| 6 | `probe_config_application_public` | `GET /api/index.php/v1/config/application?public=true` | recon | `p_config_object_readable` | 23752 |
| 7 | `probe_rest_route` | `GET /?rest_route=/` | recon | `p_rest_reachable` | 1001000 |
| 8 | *(không có check benign cho 41773 config)* | — | — | `p_diroots_require_all_granted`, `p_file_outside_docroot` = observable:false | 41773 |

> #8 là giới hạn cố ý: không tạo probe giả cho config `<Directory />`/file ngoài docroot — chúng chỉ phân biệt bằng chính request traversal (mức-3), nên v2 abstain Unknown. Đây là minh họa "không ép bằng chứng".
