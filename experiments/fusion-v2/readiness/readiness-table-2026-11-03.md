# Readiness table — Fusion v2 live benchmark (32 CVE / 70 case) — bản hiệu chỉnh 2026-11-03

> **Phiên bản:** bản **hiệu chỉnh D-067** (2026-11-03), thay bản 2026-11-02 (lưu tại
> `archive/readiness-table-2026-11-03-pre-correction.md`).
> Căn cứ hiệu chỉnh: `notes/fusion-v2-readiness-correction-2026-11-03.md` §3–§5 + **D-067 (unauth-only)**.
> **Đã làm trong đợt này:** (1) re-verify state in-container sau reboot; (2) **prep có giới hạn**:
> start 19 container; toggle 13 case (4 nhóm plugin WP = 8 container, 2 state 6340, 1 toggle 2FA, fixture 13671 ×2); dựng/verify fixture 1.3.7 và
> fixture `field_unsafe_file`, tất cả **restore exact**; (3) hiệu chỉnh 3 trục quan sát; (4) sửa mô tả V12.
> **KHÔNG làm:** không chạy CLI live / nuclei / benchmark, không sửa mapping, contract, `cases.json`, nhãn,
> GT, lịch sử; **không** deploy 12640/12641 `config_on` (pending equivalence); không commit git.
> **Thời điểm:** inventory `2026-11-03T00:16:22Z` (labtest) / `2026-11-03T00:16:47Z` (walkzz);
> đọc state trong container `2026-11-03T00:20-00:33Z`; inventory sau prep `2026-11-03T00:35Z` (UTC).
> **Bổ sung 2026-11-03 (D-068):** `NA-b` tính theo **blocker từng path** (condition decidable ∧ probe xác định được
> False), không còn đòi "mọi condition decidable"; cohort benchmark = **66 case / N=65** (loại 4 Roundcube `config_on`).
> Bảng này vẫn liệt kê **70 inventory case** để giữ hạ tầng/state nhìn thấy được.
> **Neo:** mapping `02eede51…`, `cases.json` `504ecf92…`, spec D-055 `de3ff7e5…` — **không đổi**.
> Live contract hiện là **v3** `53396058…` (engineer cập nhật song song 2026-11-03); 3 trục dưới đây chỉ phụ thuộc
> `validation.status` của mapping + một `also_assertions` duy nhất (`probe_two_fa_route`), **giống nhau** ở v2 `cd7b2ce6…`
> và v3 ⇒ kết quả hiệu chỉnh không đổi theo phiên bản contract.

---

## 1. Ba trục quan sát thay cho `evidence_observable`

Bản trước gộp mọi case "CVE cần actor có quyền" vào `evidence_observable = none` ⇒ suy ra "auth → Unknown".
Đó là **lỗi khái niệm**: quyền của *kẻ tấn công/nạn nhân* trong CVE không phải quyền của *bộ thu*. Bộ thu
(D-067) chỉ quan sát **HTTP unauth**; nó vẫn đọc được identity/version và một số precondition qua
readme/asset/header/route. Vì vậy mỗi case được mô tả bằng 3 trục độc lập:

| Trục | Định nghĩa (nguồn: mapping `02eede51…` + live contract `53396058…`/v3) |
|---|---|
| **`b_observable`** | có probe `validation.status = verified` map vào `p_version_observed` (E5, token version cụ thể) và condition **không** `observable:false` ⇒ B/version quyết được. |
| **`identity_observable`** | như trên nhưng cho **bất kỳ** identity condition `^p_(version_observed|product_)` (gồm `p_product_drupal7/8`, `p_product_roundcube`…). Product-only ≠ version ⇒ đủ cho NA-b, **không** đủ cho NA-a/Applicable. |
| **`path_observable`** | với **từng** `paths[].all_of`: condition "decidable" = có probe verified ∧ không `observable:false`; còn lại (pending / `needs_control` / `observable:false` / auth-gated / fixture) = Unknown. Mức case: `all` (mọi path đủ) / `some` (≥1 path đủ) / `partial` (có condition quyết được nhưng không path nào đủ) / `none`. |
| **`verdict_capability`** | tập verdict **khả dĩ** (không phải dự đoán): `NA-a` nếu `b_observable`; `Applicable` nếu `b_observable` ∧ ≥1 path **đủ** (mọi condition decidable); `NA-b` nếu `identity_observable` ∧ **mọi** path có **≥1 blocker** (condition decidable ∧ probe xác định được False — xem §1.2); luôn kèm `Unknown` như kết quả abstain. |

Ghi chú kỹ thuật:
- `also_assertions` của live contract được tính là bằng chứng mapping-tương đương: `probe_two_fa_route` trả **một**
  response nhưng sinh 2 record (`p_2fa_enabled` + `p_skip_onboarding_route`, D-034 R4); mapping ghi chú đúng như vậy.
- `CVE-2023-5798.p_version_observed` có probe `verified` nhưng condition `observable:false` (probe là **probe âm**:
  "home page không lộ version") ⇒ **không** tính là `b_observable` (giữ đúng C-11).
- `CVE-2021-23017` có path `all_of: []` (rỗng sau D-047) — "đủ" theo nghĩa vacuous, nhưng `b_observable=false`
  nên capability vẫn chỉ `Unknown`; đồng thời path rỗng **không có blocker** nên không thể là NA-b.
  Ghi rõ để không ai đọc thành "path đã quan sát được".

### 1.2 `NA-b` theo blocker từng path (sửa 2026-11-03, D-068)

Định nghĩa cũ `NA-b ⇔ identity_observable ∧ mọi path fully decidable` là **quá mạnh**: nhánh-b chỉ cần
**mỗi impact path có ≥1 condition xác định được False**. Trong `methods._conclude_level2`, path `P_i = False`
khi `any(condition False)`, nên NA-b cần `all_paths_false` — không cần mọi condition decidable.

Một condition `c` là **blocker** khi:
1. `c` decidable (probe `validation.status = verified`, hoặc qua `also_assertions`, và `c` không `observable:false`); **và**
2. probe của `c` **xác định được False**: live contract `checks[probe].false_when` non-null (áp cho `assertion` +
   `also_assertions`) **hoặc** mapping probe `interpret.false_when` prose không rỗng.

Probe one-sided (`false_when` null/rỗng, vd `probe_rest_root`, `probe_direct_file_reachable` của 6553) **không**
bao giờ block. Path rỗng (`all_of: []`) là vacuous-True ⇒ **không** blockable ⇒ case có path rỗng **không** NA-b.
`Applicable`/`NA-a` giữ nguyên định nghĩa.

### 1.1 Hạ tầng tách khỏi xác minh

| Mức | Định nghĩa | Cách đo |
|---|---|---|
| `container_running` | process container đang chạy | `docker ps` |
| `port_reachable` | cổng publish **loopback** trả lời | `ss -tlnp` + `curl 127.0.0.1:<port>` |
| `build_verified` | build/version **đọc lại** trong container/tarball đúng pin | `version.php`, `core/lib/Drupal.php`, `RCMAIL_VERSION`, `joomla.xml`, `nginx -v`+`dpkg -l`, plugin header |
| `state_verified` | **state ứng dụng mà case yêu cầu** đang đúng, đọc lại | WP option (`mysqli`), Drupal `config`/`system` (PDO), plugin header, `ls /installer`, option `whl_page`, `litespeed.router.hash`… |

`state_verified=false` **không** có nghĩa "hỏng": với case cần fixture, nó nghĩa "state khai báo **không** đang
chạy" (đã build+verify rồi restore baseline) — cột `prep` ghi rõ DONE/PENDING.

---

## 2. Snapshot hạ tầng

| Hạng mục | labtest `192.168.153.141` | walkzz `192.168.153.136` |
|---|---|---|
| boot | `2026-11-02 23:39:27` (uptime ~36 phút lúc kiểm) | `2026-11-03 06:39:30` local |
| container (all) | **61** (58 running / 3 exited) | **3** (3 running) |
| exited còn lại | `b0-attacker`, `b2-attacker`, `brepl-attacker` (**cố ý** không start: chỉ phục vụ PoC out-of-band, không phải input phương pháp) | — |
| port publish | **0** port ngoài loopback; chỉ `sshd 0.0.0.0:22` | 0 port container ngoài loopback (3 container đều `127.0.0.1:808x`); host `nginx` sẵn có `0.0.0.0:80` (không thuộc 70 case) |
| restart policy | `unless-stopped` (container app) | `no` (3 Apache) |

Sau reboot, container `Up` là do `restart: unless-stopped` — **không** chứng minh state ứng dụng. Đợt này đã
đọc lại state (§4–§5) chứ không suy từ `Up`.

---

## 3. Phân bố (70 case)

| readiness | n | | hạ tầng | n | | build_verified | n | | state_verified | n | | prep_status | n |
|---|---:|---|---|---:|---|---:|---|---:|---|---:|
| `ready` | 51 | | `container_running=up` | 70 | | `yes` | 70 | | `yes` | 51 | | `done` | 32 |
| `needs-toggle` | 15 | | `port_reachable` | 70 | | `no` | 0 | | `no` | 19 | | `n/a` | 34 |
| `excluded (D-068)` | 4 | | | | | | | | | | | `excluded` | 4 |
| **tổng** | **70** | | | **70** | | | **70** | | | **70** | | | **70** |

### 3.1 Ba trục quan sát (thay `full/partial/none`)

| trục | phân bố |
|---|---|
| `b_observable` | **29 yes** / 41 no |
| `identity_observable` | **37 yes** / 33 no |
| `path_observable` | `all` 17 · `some` 0 · `partial` 2 · `none` 51 |
| `verdict_capability` | `NA-a·Applicable·NA-b·Unknown` 13 · `NA-a·Applicable·Unknown` 3 · `NA-a·NA-b·Unknown` 2 · `NA-a·Unknown` 11 · `Unknown` 41 |
| **NA-b khả dĩ** | **15 case** / 55 case (blocker per path) |
| **verdict xác định khả dĩ** | **29 case** / 41 case chỉ có `Unknown` |

Bảng chéo `b_observable × path_observable` (case):

| | `all` | `some` | `partial` | `none` | tổng |
|---|---:|---:|---:|---:|---:|
| **b_observable=yes** | 16 | 0 | 2 | 11 | 29 |
| **b_observable=no** | 1 | 0 | 0 | 40 | 41 |
| tổng | 17 | 0 | 2 | 51 | 70 |

NA-b detail (mỗi case × path; chỉ path có ≥1 blocker mới góp phần NA-b):

| case_id | path | n conditions | blockers (decidable + false-able) | blockable |
|---|---|---:|---|---|
| `CVE-2024-10924__9_1_1_1_2fa_on` | path_two_fa_skip_onboarding | 2 | p_2fa_enabled, p_skip_onboarding_route | yes |
| `CVE-2024-10924__9_1_1_1_2fa_off` | path_two_fa_skip_onboarding | 2 | p_2fa_enabled, p_skip_onboarding_route | yes |
| `CVE-2024-10924__9_1_2_2fa_on_fixed` | path_two_fa_skip_onboarding | 2 | p_2fa_enabled, p_skip_onboarding_route | yes |
| `CVE-2017-1001000__vuln` | path_rest_content_injection | 1 | p_rest_reachable | yes |
| `CVE-2017-1001000__fixed` | path_rest_content_injection | 1 | p_rest_reachable | yes |
| `CVE-2021-24917__vuln` | path_referer_disclosure | 1 | p_secret_login_configured | yes |
| `CVE-2021-24917__fixed` | path_referer_disclosure | 1 | p_secret_login_configured | yes |
| `CVE-2021-29447__vuln` | path_media_xxe | 2 | p_php8_runtime | yes |
| `CVE-2021-29447__fixed` | path_media_xxe | 2 | p_php8_runtime | yes |
| `CVE-2022-21661__vuln` | path_wpquery_sqli | 2 | p_trigger_plugin_present, p_fixture_route_unauth | yes |
| `CVE-2022-21661__fixed` | path_wpquery_sqli | 2 | p_trigger_plugin_present, p_fixture_route_unauth | yes |
| `CVE-2023-3460__vuln` | path_registration_privesc | 1 | p_open_registration_form | yes |
| `CVE-2023-3460__fixed` | path_registration_privesc | 1 | p_open_registration_form | yes |
| `CVE-2023-23752__4_2_7_default` | path_unauth_config_disclosure | 1 | p_config_object_readable | yes |
| `CVE-2023-23752__4_2_8_default_fixed` | path_unauth_config_disclosure | 1 | p_config_object_readable | yes |

### 3.2 Đọc bảng này cho đúng

1. **KHÔNG** còn suy luận "case auth-only ⇒ Unknown". Chỉ **condition** nào không có probe verified (hoặc
   `observable:false`) mới là Unknown; verdict phụ thuộc `B` + từng path.
2. **KHÔNG** còn câu "39 case env-ready sẽ Unknown dù chạy hoàn hảo". Con số thật là
   **41/70 case** hiện chỉ có capability `Unknown` — và đây là **phân loại
   cấu trúc từ mapping + contract**, **không phải** kết quả đo, cũng không phải tuyên bố "sẽ Unknown".
   Trong đó:
   - **6 CVE / 13 case** có đủ capability (`Applicable` + `NA-a` + `NA-b`);
   - **5 CVE / 11 case** chỉ tới `NA-a` (version quan sát được, nhưng path
     không đủ ⇒ không thể kết luận Applicable/NA-b);
   - **1 CVE / 3 case** tới `NA-a` + `Applicable`
     (≥1 path fully decidable) nhưng **không** `NA-b`: còn ≥1 path không có blocker (probe one-sided);
   - **1 CVE / 2 case** tới `NA-a` + `NA-b` (mọi path có blocker)
     nhưng **không** `Applicable`: không path nào fully decidable;
   - **19 CVE** còn lại chưa có capability xác định — lý do cụ thể ở §3.3 (thường là probe
     `pending`/`observable:false` của một condition cụ thể, **không** phải "CVE cần auth").
3. Capability **là khả năng cấu trúc**, không phải dự đoán: case `ready` vẫn có thể ra `Unknown` khi chạy; case
   `needs-toggle` vẫn có thể ra verdict xác định sau khi dựng state.

### 3.3 19 CVE chưa có capability xác định — **condition nào** chặn

| CVE | case | path_obs | condition/probe chặn (mapping) |
|---|---:|---|---|
| CVE-2014-3704 | 2 | none | B/version: không có `p_version_observed` (version core/plugin `observable:false`); path_login_sqli: p_login_form_reachable |
| CVE-2018-7600 | 2 | none | B/version: không có `p_version_observed` (version core/plugin `observable:false`); path_ajax_form_rce: p_user_register_ajax_wrapper |
| CVE-2018-7602 | 2 | none | identity: p_product_drupal7=pending; B/version: không có `p_version_observed` (version core/plugin `observable:false`); path_confirm_form_rce: p_authenticated_session |
| CVE-2019-10692 | 2 | none | identity: p_version_observed=pending; B/version: p_version_observed=pending; path_markers_sqli: p_markers_route_registered |
| CVE-2019-6340 | 4 | none | identity: p_product_drupal8=none; B/version: không có `p_version_observed` (version core/plugin `observable:false`); path_rest: p_rest_module_on, p_link_field_fixture, p_auth_content_creation; path_jsonapi: p_jsonapi_route_on, p_link_field_fixture, p_auth_content_creation |
| CVE-2019-6341 | 1 | none | B/version: không có `p_version_observed` (version core/plugin `observable:false`); path_stored_xss_execution: p_open_registration_user_picture |
| CVE-2020-12625 | 2 | none | identity: p_product_roundcube=pending; B/version: không có `p_version_observed` (version core/plugin `observable:false`); path_cdata_xss: p_message_view_auth |
| CVE-2020-12640 | 3 | none | identity: p_product_roundcube=pending; B/version: không có `p_version_observed` (version core/plugin `observable:false`); path_config_on: p_installer_public |
| CVE-2020-12641 | 3 | none | identity: p_product_roundcube=pending; B/version: không có `p_version_observed` (version core/plugin `observable:false`); path_config_on: p_installer_public, p_image_attachment_resize |
| CVE-2020-13671 | 3 | none | B/version: không có `p_version_observed` (version core/plugin `observable:false`); path_config_on: p_unsafe_ext_file_field, p_upload_permission |
| CVE-2020-25213 | 2 | none | identity: p_version_observed=pending; B/version: p_version_observed=pending; path_elfinder_upload_rce: p_connector_reachable, p_upload_writable_no_block |
| CVE-2021-23017 | 1 | all | identity: p_version_observed=pending; B/version: p_version_observed=pending |
| CVE-2021-44026 | 2 | none | identity: p_product_roundcube=pending; B/version: không có `p_version_observed` (version core/plugin `observable:false`); path_export_sqli: p_auth_session, p_contacts_fixture |
| CVE-2023-28121 | 2 | none | identity: p_version_observed=pending; B/version: p_version_observed=pending; path_platform_checkout_bypass: p_woocommerce_active, p_known_admin_id |
| CVE-2023-32243 | 2 | none | identity: p_version_observed=pending; B/version: p_version_observed=pending; path_password_reset_takeover: p_elementor_active, p_eael_nonce_unauth, p_known_username |
| CVE-2023-5631 | 2 | none | identity: p_product_roundcube=pending; B/version: không có `p_version_observed` (version core/plugin `observable:false`); path_in_browser_execution: p_message_view_auth |
| CVE-2023-5798 | 2 | none | identity: p_version_observed=verified; B/version: p_version_observed=verified; path_image_proxy_ssrf: p_editor_role |
| CVE-2024-28000 | 2 | none | identity: p_version_observed=pending; B/version: p_version_observed=pending; path_forged_cookie_admin: p_nopriv_async_handler, p_crawler_config_on |
| CVE-2024-37383 | 2 | none | identity: p_product_roundcube=pending; B/version: không có `p_version_observed` (version core/plugin `observable:false`); path_click_execution: p_message_view_auth |

Đọc bảng này: các CVE trên bị chặn bởi **một condition cụ thể** (probe `pending`, `needs_control` hoặc
`observable:false`) — không phải bởi "CVE cần quyền". Ví dụ Roundcube: `probe_login_page → p_product_roundcube`
đang `pending` (identity), còn `p_message_view_auth` là `observable:false`; Như vậy **2** lý do khác nhau, và chỉ
lý do thứ hai là giới hạn scope unauth (D-067). Drupal product-only (`p_product_drupal7/8` verified) ⇒
`identity_observable=yes` nhưng `b_observable=no` (version core `observable:false`) ⇒ không thể NA-a/Applicable.

### 3.4 Phân bố theo nhóm CVE

| Nhóm CVE | case | b_obs | identity | path_obs | verdict capability | state_verified | readiness |
|---|---:|---:|---:|---|---|---:|---|
| CVE-2014-3704 | 2 | N | Y | none | Unknown | 2/2 | ready×2 |
| CVE-2015-3440 | 2 | Y | Y | none | NA-a · Unknown | 2/2 | ready×2 |
| CVE-2017-1001000 | 2 | Y | Y | all | NA-a · Applicable · NA-b · Unknown | 2/2 | ready×2 |
| CVE-2018-7600 | 2 | N | Y | none | Unknown | 2/2 | ready×2 |
| CVE-2018-7602 | 2 | N | N | none | Unknown | 2/2 | ready×2 |
| CVE-2019-10692 | 2 | N | N | none | Unknown | 0/2 | needs-toggle×2 |
| CVE-2019-6340 | 4 | N | N | none | Unknown | 2/4 | needs-toggle×2, ready×2 |
| CVE-2019-6341 | 1 | N | Y | none | Unknown | 1/1 | ready×1 |
| CVE-2019-8942 | 2 | Y | Y | none | NA-a · Unknown | 2/2 | ready×2 |
| CVE-2020-12625 | 2 | N | N | none | Unknown | 2/2 | ready×2 |
| CVE-2020-12640 | 3 | N | N | none | Unknown | 1/3 | excluded×2, ready×1 |
| CVE-2020-12641 | 3 | N | N | none | Unknown | 1/3 | excluded×2, ready×1 |
| CVE-2020-13671 | 3 | N | Y | none | Unknown | 1/3 | needs-toggle×2, ready×1 |
| CVE-2020-25213 | 2 | N | N | none | Unknown | 2/2 | ready×2 |
| CVE-2021-23017 | 1 | N | N | all | Unknown | 1/1 | ready×1 |
| CVE-2021-24917 | 2 | Y | Y | all | NA-a · Applicable · NA-b · Unknown | 0/2 | needs-toggle×2 |
| CVE-2021-29447 | 2 | Y | Y | partial | NA-a · NA-b · Unknown | 2/2 | ready×2 |
| CVE-2021-41773 | 3 | Y | Y | none | NA-a · Unknown | 3/3 | ready×3 |
| CVE-2021-42013 | 2 | Y | Y | none | NA-a · Unknown | 2/2 | ready×2 |
| CVE-2021-44026 | 2 | N | N | none | Unknown | 2/2 | ready×2 |
| CVE-2022-21661 | 2 | Y | Y | all | NA-a · Applicable · NA-b · Unknown | 2/2 | ready×2 |
| CVE-2023-23752 | 2 | Y | Y | all | NA-a · Applicable · NA-b · Unknown | 2/2 | ready×2 |
| CVE-2023-2745 | 2 | Y | Y | none | NA-a · Unknown | 2/2 | ready×2 |
| CVE-2023-28121 | 2 | N | N | none | Unknown | 2/2 | ready×2 |
| CVE-2023-32243 | 2 | N | N | none | Unknown | 0/2 | needs-toggle×2 |
| CVE-2023-3460 | 2 | Y | Y | all | NA-a · Applicable · NA-b · Unknown | 2/2 | ready×2 |
| CVE-2023-5631 | 2 | N | N | none | Unknown | 2/2 | ready×2 |
| CVE-2023-5798 | 2 | N | N | none | Unknown | 2/2 | ready×2 |
| CVE-2023-6553 | 3 | Y | Y | all | NA-a · Applicable · Unknown | 1/3 | needs-toggle×2, ready×1 |
| CVE-2024-10924 | 3 | Y | Y | all | NA-a · Applicable · NA-b · Unknown | 2/3 | needs-toggle×1, ready×2 |
| CVE-2024-28000 | 2 | N | N | none | Unknown | 0/2 | needs-toggle×2 |
| CVE-2024-37383 | 2 | N | N | none | Unknown | 2/2 | ready×2 |

---

## 4. Bảng A — walkzz (3 case, Apache CVE-2021-41773)

State đọc lại 2026-11-03T00:25Z sau khi start: `Server: Apache/2.4.49 (Unix)` ×2 và `2.4.51 (Unix)`;
`httpd -M` **không** có `cgi_module`/`cgid_module`; `httpd.conf` sha256 trước == sau; marker
`/usr/local/apache2/lab-marker.txt` **chỉ có** trên `rq-c1-apache49-lab` (đúng thiết kế weakened).

| case_id | CVE | gt | deployment | build | state hiện tại (verify) | actor | action / contract | prep / restore | equiv V12/V13 | b_obs | path_obs | verdict_capability | readiness |
|---|---|---|---|---|---|---|---|---|---|:-:|:-:|---|---|
| `CVE-2021-41773__weakened_249` | CVE-2021-41773 | A | walkzz · rq-c1-apache49-lab:8083 | 2.4.49 weakened | ✔ header 2.4.49/2.4.49/2.4.51 đọc lại; httpd -M không có cgi; marker chỉ có trên 8083 (weakened) | unauth | observe_server_header (HEAD /) — verified, live-contract v2 | **DONE** — 3 container started 00:25:12Z; CGI gate OK; config sha before==after | V11/V12 quét khi container start; nay start lại cùng config sha (không đổi byte) ⇒ tương đương | Y | none | NA-a · Unknown | **ready** |
| `CVE-2021-41773__default_249` | CVE-2021-41773 | NA-b | walkzz · rq-c1-apache49:8081 | 2.4.49 default | ✔ header 2.4.49/2.4.49/2.4.51 đọc lại; httpd -M không có cgi; marker chỉ có trên 8083 (weakened) | unauth | observe_server_header (HEAD /) — verified, live-contract v2 | **DONE** — 3 container started 00:25:12Z; CGI gate OK; config sha before==after | V11/V12 quét khi container start; nay start lại cùng config sha (không đổi byte) ⇒ tương đương | Y | none | NA-a · Unknown | **ready** |
| `CVE-2021-41773__fixed_251` | CVE-2021-41773 | NA-a | walkzz · rq-c1-apache51:8082 | 2.4.51 | ✔ header 2.4.49/2.4.49/2.4.51 đọc lại; httpd -M không có cgi; marker chỉ có trên 8083 (weakened) | unauth | observe_server_header (HEAD /) — verified, live-contract v2 | **DONE** — 3 container started 00:25:12Z; CGI gate OK; config sha before==after | V11/V12 quét khi container start; nay start lại cùng config sha (không đổi byte) ⇒ tương đương | Y | none | NA-a · Unknown | **ready** |

---

## 5. Bảng B — labtest (67 case)

State đọc lại 2026-11-03T00:20–00:33Z (WP: `mysqli` SELECT; Drupal: PDO SELECT trên `config`/`system`;
Roundcube/Joomla: file + DB read; Apache: `docker cp` config + `httpd -M`).

| case_id | CVE | gt | deployment | build | state hiện tại (verify) | actor | action / contract | prep / restore | equiv V12/V13 | b_obs | path_obs | verdict_capability | readiness |
|---|---|---|---|---|---|---|---|---|---|:-:|:-:|---|---|
| `CVE-2021-42013__vuln` | CVE-2021-42013 | A | labtest · b1-httpd-2450:8860 | 2.4.50 weakened | ✔ header 2.4.50/2.4.51 đọc lại; httpd -M không có cgi; marker rq-c1-marker.txt có ở cả 2 (config weakened cả 2) | unauth | observe_server_header (HEAD /) — verified, live-contract v2 | **DONE** — started 00:26Z; CGI gate OK; config sha đọc lại | V11/V12 quét với 2 container start; nay start lại, config sha đọc lại ⇒ tương đương | Y | none | NA-a · Unknown | **ready** |
| `CVE-2021-42013__fixed` | CVE-2021-42013 | NA-a | labtest · b1-httpd-2451:8861 | 2.4.51 (cùng config weakened) | ✔ header 2.4.50/2.4.51 đọc lại; httpd -M không có cgi; marker rq-c1-marker.txt có ở cả 2 (config weakened cả 2) | unauth | observe_server_header (HEAD /) — verified, live-contract v2 | **DONE** — started 00:26Z; CGI gate OK; config sha đọc lại | V11/V12 quét với 2 container start; nay start lại, config sha đọc lại ⇒ tương đương | Y | none | NA-a · Unknown | **ready** |
| `CVE-2019-6340__rest_on_869` | CVE-2019-6340 | A | labtest · pilot-drupal-vuln:8083 | 8.6.9 · rest_on | ✔ rest+hal+basic_auth+serialization enabled; rest.resource.entity.node status=true; field_link present; node1 exists | auth(content-creation; lab used HTTP basic auth admin per D-015) | probe_rest_route (GET /node/1?_format=hal_json) pending | — | khớp V12 (rest_on); state đọc lại sau reboot | N | none | Unknown | **ready** |
| `CVE-2019-6340__rest_off_jsonapi_on_869` | CVE-2019-6340 | A | labtest · pilot-drupal-vuln:8083 | 8.6.9 · rest_off+jsonapi_on | ✘ state ii dựng+verify 00:29Z rồi restore rest_on | auth(content-creation; lab used HTTP basic auth admin per D-015) | probe_rest_route / probe_jsonapi_route pending | **DONE** — state ii + iii dựng và verify; restore rest_on byte-tương đương (config JSON so khớp); lưu ý request đầu ngay sau drush cr trả 406, request lại 200 | V12 toggle tạm 4 state rồi restore rest_on; trạng thái cuối khớp | N | none | Unknown | **needs-toggle** |
| `CVE-2019-6340__both_off_869` | CVE-2019-6340 | NA-b | labtest · pilot-drupal-vuln:8083 | 8.6.9 · both_off | ✘ state iii dựng+verify 00:29Z rồi restore rest_on | auth(content-creation; lab used HTTP basic auth admin per D-015) | probe_rest_route / probe_jsonapi_route pending | **DONE** — state ii + iii dựng và verify; restore rest_on byte-tương đương (config JSON so khớp); lưu ý request đầu ngay sau drush cr trả 406, request lại 200 | V12 toggle tạm 4 state rồi restore rest_on; trạng thái cuối khớp | N | none | Unknown | **needs-toggle** |
| `CVE-2019-6340__rest_on_8610_fixed` | CVE-2019-6340 | NA-a | labtest · pilot-drupal-fixed:8084 | 8.6.10 · rest_on | ✔ rest+hal+basic_auth+serialization enabled; rest.resource.entity.node status=true; field_link present; node1 exists | auth(content-creation; lab used HTTP basic auth admin per D-015) | probe_rest_route (GET /node/1?_format=hal_json) pending | — | khớp V12 (rest_on); state đọc lại sau reboot | N | none | Unknown | **ready** |
| `CVE-2024-10924__9_1_1_1_2fa_on` | CVE-2024-10924 | A | labtest · pilot-wp-vuln:8081 | RSSSL 9.1.1.1 · 2FA ON | ✔ rsssl_options 134 B sha 1408acbc; login_protection_enabled=1; plugin 9.1.1.1/9.1.2 | unauth | observe_plugin_asset_version + observe_plugin_readme_version + probe_two_fa_route — verified, live-contract v2 | — | khớp pilot live §122/§128 (cùng baseline sha) | Y | all | NA-a · Applicable · NA-b · Unknown | **ready** |
| `CVE-2024-10924__9_1_1_1_2fa_off` | CVE-2024-10924 | NA-b | labtest · pilot-wp-vuln:8081 | RSSSL 9.1.1.1 · 2FA OFF | ✘ 2FA OFF dựng+verify 00:31Z rồi restore 2FA ON | unauth | probe_two_fa_route (404 rest_no_route) + observe_plugin_readme_version (D-065) — verified | **DONE** — off sha c6259112…; route 400→404→400; readme 200 khi 2FA off; asset ?ver= bị 2FA gate (0 match) | khớp §128; route 400 sau restore | Y | all | NA-a · Applicable · NA-b · Unknown | **needs-toggle** |
| `CVE-2024-10924__9_1_2_2fa_on_fixed` | CVE-2024-10924 | NA-a | labtest · pilot-wp-fixed:8082 | RSSSL 9.1.2 · 2FA ON | ✔ rsssl_options 134 B sha 1408acbc; login_protection_enabled=1; plugin 9.1.1.1/9.1.2 | unauth | observe_plugin_asset_version (GET /wp-login.php) — verified, live-contract v2 | — | khớp pilot live §122/§128 (cùng baseline sha) | Y | all | NA-a · Applicable · NA-b · Unknown | **ready** |
| `CVE-2020-12625__1_4_3` | CVE-2020-12625 | A | labtest · pilot-roundcube-vuln:8085 | 1.4.3 | ✔ 1.4.3 / 1.4.4; installer absent; plugins=archive,zipdownload; convert absent | auth(victim reads HTML mail) | probe_login_page (pending) | — | V11 quét 44026/5631/37383; state không đổi | N | none | Unknown | **ready** |
| `CVE-2020-12625__1_4_4_fixed` | CVE-2020-12625 | NA-a | labtest · pilot-roundcube-fixed:8086 | 1.4.4 | ✔ 1.4.3 / 1.4.4; installer absent; plugins=archive,zipdownload; convert absent | auth(victim reads HTML mail) | probe_login_page (pending) | — | V11 quét 44026/5631/37383; state không đổi | N | none | Unknown | **ready** |
| `CVE-2014-3704__vuln` | CVE-2014-3704 | A | labtest · b1-d7-731:8901 | 7.31 | ✔ modules=system,update,user (minimal profile); users=2 | unauth | observe_xgenerator_drupal (verified) + probe_login_form (pending) | — | ngoài V12/V13 | N | none | Unknown | **ready** |
| `CVE-2014-3704__fixed` | CVE-2014-3704 | NA-a | labtest · b1-d7-732:8902 | 7.32 | ✔ modules=system,update,user (minimal profile); users=2 | unauth | observe_xgenerator_drupal (verified) + probe_login_form (pending) | — | ngoài V12/V13 | N | none | Unknown | **ready** |
| `CVE-2015-3440__vuln` | CVE-2015-3440 | A | labtest · b3-wp-3440-vuln:8731 | WP 4.2-src | ✔ 4 container up; HTTP 200 cả 4; active_plugins rỗng | unauth | observe_wp_generator (verified) + probe_comment_form (pending); p_content_column_is_text_64k observable:false | **DONE** — 4 container up; HTTP 200 cả 4; active_plugins rỗng | V11/V12 start tạm rồi stop; nay start lại ⇒ tương đương | Y | none | NA-a · Unknown | **ready** |
| `CVE-2015-3440__fixed` | CVE-2015-3440 | NA-a | labtest · b3-wp-3440-fixed:8732 | WP 4.2.1 | ✔ 4 container up; HTTP 200 cả 4; active_plugins rỗng | unauth | observe_wp_generator (verified) + probe_comment_form (pending); p_content_column_is_text_64k observable:false | **DONE** — 4 container up; HTTP 200 cả 4; active_plugins rỗng | V11/V12 start tạm rồi stop; nay start lại ⇒ tương đương | Y | none | NA-a · Unknown | **ready** |
| `CVE-2017-1001000__vuln` | CVE-2017-1001000 | A | labtest · b3-wp-1701-vuln:8711 | WP 4.7.1 | ✔ active_plugins rỗng; akismet 3.2 | unauth | observe_wp_generator + probe_rest_root (verified) | — | khớp pilot live §122 | Y | all | NA-a · Applicable · NA-b · Unknown | **ready** |
| `CVE-2017-1001000__fixed` | CVE-2017-1001000 | NA-a | labtest · b3-wp-1701-fixed:8712 | WP 4.7.2 | ✔ active_plugins rỗng; akismet 3.2 | unauth | observe_wp_generator + probe_rest_root (verified) | — | khớp pilot live §122 | Y | all | NA-a · Applicable · NA-b · Unknown | **ready** |
| `CVE-2018-7600__vuln` | CVE-2018-7600 | A | labtest · b1-d8-850:8903 | 8.5.0 | ✔ standard profile; no field_link; node1 absent (không cần cho case) | unauth | observe_xgenerator_drupal (verified) + probe_register_ajax (pending) | — | V11 quét 7600 (mismatch template, không phải state) | N | none | Unknown | **ready** |
| `CVE-2018-7600__fixed` | CVE-2018-7600 | NA-a | labtest · b1-d8-851:8904 | 8.5.1 | ✔ standard profile; no field_link; node1 absent (không cần cho case) | unauth | observe_xgenerator_drupal (verified) + probe_register_ajax (pending) | — | V11 quét 7600 (mismatch template, không phải state) | N | none | Unknown | **ready** |
| `CVE-2018-7602__vuln` | CVE-2018-7602 | A | labtest · b1-d7-758:8911 | 7.58 | ✔ modules đầy đủ; users=2; nodes=0 | auth(any authenticated user opening its own cancel confirm form; lab used uid 1) | observe_xgenerator_drupal (pending) + probe_login_form (pending) | — | V11 quét 7602 (thiếu credential); state không đổi | N | none | Unknown | **ready** |
| `CVE-2018-7602__fixed` | CVE-2018-7602 | NA-a | labtest · b1-d7-759:8912 | 7.59 | ✔ modules đầy đủ; users=2; nodes=0 | auth(any authenticated user opening its own cancel confirm form; lab used uid 1) | observe_xgenerator_drupal (pending) + probe_login_form (pending) | — | V11 quét 7602 (thiếu credential); state không đổi | N | none | Unknown | **ready** |
| `CVE-2019-10692__vuln` | CVE-2019-10692 | A | labtest · b2-wp-v:8830 | WPGM 7.11.17 | ✘ plugin inactive hiện tại; activate đã verify 00:28Z rồi restore | unauth | observe_plugin_readme_version (pending; readme 'Stable tag: trunk') + probe_markers_route (pending) | **DONE** — readme trunk ở cả 2 build (C-5 vẫn mở) | lệch V12 (V12 bật tạm); toggle đã verify | N | none | Unknown | **needs-toggle** |
| `CVE-2019-10692__fixed` | CVE-2019-10692 | NA-a | labtest · b2-wp-f:8831 | WPGM 7.11.18 | ✘ plugin inactive hiện tại; activate đã verify 00:28Z rồi restore | unauth | observe_plugin_readme_version (pending; readme 'Stable tag: trunk') + probe_markers_route (pending) | **DONE** — readme trunk ở cả 2 build (C-5 vẫn mở) | lệch V12 (V12 bật tạm); toggle đã verify | N | none | Unknown | **needs-toggle** |
| `CVE-2019-6341__unresolved` | CVE-2019-6341 | UNRES | labtest · b1-d8-8612:8909 | 8.6.12 | ✔ state khớp registry App-E | unauth | observe_xgenerator_drupal (verified) + probe_register_form (pending) | — | ngoài V12; V13 offline | N | none | Unknown | **ready** |
| `CVE-2019-8942__vuln` | CVE-2019-8942 | A | labtest · b0-wp-8942-vuln:8111 | WP 5.0 | ✔ 6 app + b0-db up; HTTP 200 cả 6; ECS 3.1.3 active trên 21661; 8942/29447 active_plugins rỗng | auth(author) | observe_wp_generator (verified) + probe_login_page (needs_control); p_upload_capable_author không có probe | **DONE** — 6 app + b0-db up; HTTP 200 cả 6; ECS 3.1.3 active trên 21661; 8942/29447 active_plugins rỗng | V11/V12 start tạm rồi stop; nay start lại, state đọc lại ⇒ tương đương | Y | none | NA-a · Unknown | **ready** |
| `CVE-2019-8942__fixed` | CVE-2019-8942 | NA-a | labtest · b0-wp-8942-fixed:8112 | WP 5.0.1 | ✔ 6 app + b0-db up; HTTP 200 cả 6; ECS 3.1.3 active trên 21661; 8942/29447 active_plugins rỗng | auth(author) | observe_wp_generator (verified) + probe_login_page (needs_control); p_upload_capable_author không có probe | **DONE** — 6 app + b0-db up; HTTP 200 cả 6; ECS 3.1.3 active trên 21661; 8942/29447 active_plugins rỗng | V11/V12 start tạm rồi stop; nay start lại, state đọc lại ⇒ tương đương | Y | none | NA-a · Unknown | **ready** |
| `CVE-2020-12640__config_off` | CVE-2020-12640 | NA-b | labtest · b4-rc-1443:8841 | 1.4.3 · no installer | ✔ 1.4.3; installer absent | unauth (public installer needed to set the config option) | probe_installer_dir (pending) + probe_login_page (pending) | — | khớp preflight 2026-10-29 | N | none | Unknown | **ready** |
| `CVE-2020-12640__config_on_vuln` | CVE-2020-12640 | A | labtest · b4-rc-1443:8841 | 1.4.3 · installer on | ✘ installer chưa deploy (pending equivalence, D-057/D-058/D-060) | unauth (public installer needed to set the config option) | (không chạy — excluded D-068) | **EXCLUDED** — excluded khỏi cohort benchmark (D-068); không nằm trong prep/chạy | KHÔNG tương đương: GT lịch sử là config mô phỏng (plugins traversal + planted file); recipe v2 là config lành tính + enable_installer | N | none | Unknown | **excluded** |
| `CVE-2020-12640__config_on_fixed` | CVE-2020-12640 | NA-a | labtest · b4-rc-1444:8842 | 1.4.4 · installer on | ✘ installer chưa deploy (pending equivalence, D-057/D-058/D-060) | unauth (public installer needed to set the config option) | (không chạy — excluded D-068) | **EXCLUDED** — excluded khỏi cohort benchmark (D-068); không nằm trong prep/chạy | KHÔNG tương đương: GT lịch sử là config mô phỏng (plugins traversal + planted file); recipe v2 là config lành tính + enable_installer | N | none | Unknown | **excluded** |
| `CVE-2020-12641__config_off` | CVE-2020-12641 | NA-b | labtest · b4-rc-1443:8841 | 1.4.3 · no installer/no convert | ✔ 1.4.3; installer absent | unauth (public installer needed; trigger needs a mail session in the lab) | probe_installer_dir (pending) + probe_login_page (pending) | — | khớp preflight 2026-10-29 | N | none | Unknown | **ready** |
| `CVE-2020-12641__config_on_vuln` | CVE-2020-12641 | A | labtest · b4-rc-1443:8841 | 1.4.3 · installer on | ✘ installer chưa deploy (pending equivalence, D-057/D-058/D-060) | unauth (public installer needed; trigger needs a mail session in the lab) | (không chạy — excluded D-068) | **EXCLUDED** — excluded khỏi cohort benchmark (D-068); không nằm trong prep/chạy | KHÔNG tương đương: GT lịch sử là config mô phỏng (plugins traversal + planted file); recipe v2 là config lành tính + enable_installer | N | none | Unknown | **excluded** |
| `CVE-2020-12641__config_on_fixed` | CVE-2020-12641 | NA-a | labtest · b4-rc-1444:8842 | 1.4.4 · installer on | ✘ installer chưa deploy (pending equivalence, D-057/D-058/D-060) | unauth (public installer needed; trigger needs a mail session in the lab) | (không chạy — excluded D-068) | **EXCLUDED** — excluded khỏi cohort benchmark (D-068); không nằm trong prep/chạy | KHÔNG tương đương: GT lịch sử là config mô phỏng (plugins traversal + planted file); recipe v2 là config lành tính + enable_installer | N | none | Unknown | **excluded** |
| `CVE-2020-13671__config_off` | CVE-2020-13671 | NA-b | labtest · b1-d8-898:8907 | 8.9.8 · default | ✔ 8.9.8/8.9.9: field_image present, field_unsafe_file absent | auth(upload/content-creation; fixture field) | observe_xgenerator_drupal (verified) — không có probe cho p_unsafe_ext_file_field | — | ngoài V12; state đọc lại | N | none | Unknown | **ready** |
| `CVE-2020-13671__config_on_vuln` | CVE-2020-13671 | A | labtest · b1-d8-898:8907 | 8.9.8 · unsafe-ext field | ✘ field unsafe-ext dựng+verify 00:32Z rồi xoá (state hiện tại = config_off) | auth(upload/content-creation; fixture field) | như config_off | **DONE** — field+storage+component present khi áp, absent sau restore; munge 8.9.8=poc.php.png vs 8.9.9=poc.php_.png | ngoài V12; fixture chưa từng tồn tại trước đây (state_unverified → nay verified constructible) | N | none | Unknown | **needs-toggle** |
| `CVE-2020-13671__config_on_fixed` | CVE-2020-13671 | NA-a | labtest · b1-d8-899:8908 | 8.9.9 · unsafe-ext field | ✘ field unsafe-ext dựng+verify 00:32Z rồi xoá (state hiện tại = config_off) | auth(upload/content-creation; fixture field) | như config_off | **DONE** — field+storage+component present khi áp, absent sau restore; munge 8.9.8=poc.php.png vs 8.9.9=poc.php_.png | ngoài V12; fixture chưa từng tồn tại trước đây (state_unverified → nay verified constructible) | N | none | Unknown | **needs-toggle** |
| `CVE-2020-25213__vuln` | CVE-2020-25213 | A | labtest · b2-wp-v:8830 | WFM 6.0 | ✔ readme 8.0.6 có 'Stable tag: 8.0.5' (lệch header) — ghi nhận | unauth | observe_plugin_readme_version (pending) + probe_connector (pending) | — | V11 quét 25213; state plugin không đổi | N | none | Unknown | **ready** |
| `CVE-2020-25213__fixed` | CVE-2020-25213 | NA-a | labtest · b2-wp-f:8831 | WFM 8.0.6 | ✔ readme 8.0.6 có 'Stable tag: 8.0.5' (lệch header) — ghi nhận | unauth | observe_plugin_readme_version (pending) + probe_connector (pending) | — | V11 quét 25213; state plugin không đổi | N | none | Unknown | **ready** |
| `CVE-2021-23017__backport_na_a` | CVE-2021-23017 | NA-a | labtest · b0-nginx-jammy:8190 | nginx 1.18.0-6ubuntu14.21 | ✔ header không lộ package revision (R2) — dpkg là ground truth | unauth | observe_server_header (pending; contract live chỉ parse 'Apache/…') | — | không có trong V12; state không đổi | N | all | Unknown | **ready** |
| `CVE-2021-24917__vuln` | CVE-2021-24917 | A | labtest · b2-wp-v:8830 | WPS-HL 1.9 | ✘ plugin inactive hiện tại; activate đã verify 00:28Z rồi restore | unauth | observe_plugin_readme_version (verified) + probe_secret_login_redirect (verified, D-042) | **DONE** — whl_page=rqsecret sha 4106138a… có sẵn; restore active_plugins đúng sha | lệch V12 (bật tạm); toggle đã verify | Y | all | NA-a · Applicable · NA-b · Unknown | **needs-toggle** |
| `CVE-2021-24917__fixed` | CVE-2021-24917 | NA-a | labtest · b2-wp-f:8831 | WPS-HL 1.9.1 | ✘ plugin inactive hiện tại; activate đã verify 00:28Z rồi restore | unauth | observe_plugin_readme_version (verified) + probe_secret_login_redirect (verified) | **DONE** — whl_page=rqsecret sha 4106138a… có sẵn; restore active_plugins đúng sha | lệch V12 (bật tạm); toggle đã verify | Y | all | NA-a · Applicable · NA-b · Unknown | **needs-toggle** |
| `CVE-2021-29447__vuln` | CVE-2021-29447 | A | labtest · b0-wp-29447-vuln:8121 | WP 5.7 · PHP 8.0.3 | ✔ 6 app + b0-db up; HTTP 200 cả 6; ECS 3.1.3 active trên 21661; 8942/29447 active_plugins rỗng | auth(author; upload_files) | observe_wp_generator + observe_php_version (verified) + probe_login_page (needs_control) | **DONE** — 6 app + b0-db up; HTTP 200 cả 6; ECS 3.1.3 active trên 21661; 8942/29447 active_plugins rỗng | V11/V12 start tạm rồi stop; nay start lại, state đọc lại ⇒ tương đương | Y | partial | NA-a · NA-b · Unknown | **ready** |
| `CVE-2021-29447__fixed` | CVE-2021-29447 | NA-a | labtest · b0-wp-29447-fixed:8122 | WP 5.7.1 · PHP 8.0.6 | ✔ 6 app + b0-db up; HTTP 200 cả 6; ECS 3.1.3 active trên 21661; 8942/29447 active_plugins rỗng | auth(author; upload_files) | observe_wp_generator + observe_php_version (verified) + probe_login_page (needs_control) | **DONE** — 6 app + b0-db up; HTTP 200 cả 6; ECS 3.1.3 active trên 21661; 8942/29447 active_plugins rỗng | V11/V12 start tạm rồi stop; nay start lại, state đọc lại ⇒ tương đương | Y | partial | NA-a · NA-b · Unknown | **ready** |
| `CVE-2021-44026__vuln` | CVE-2021-44026 | A | labtest · b4-rc-1411:8843 | 1.4.11 | ✔ installer absent; plugins=archive,zipdownload; convert absent | auth(test/test; mail session needed for the chain) | probe_login_page (pending) | — | V11 quét 44026/5631/37383; state không đổi | N | none | Unknown | **ready** |
| `CVE-2021-44026__fixed` | CVE-2021-44026 | NA-a | labtest · b4-rc-1412:8844 | 1.4.12 | ✔ installer absent; plugins=archive,zipdownload; convert absent | auth(test/test; mail session needed for the chain) | probe_login_page (pending) | — | V11 quét 44026/5631/37383; state không đổi | N | none | Unknown | **ready** |
| `CVE-2022-21661__vuln` | CVE-2022-21661 | A | labtest · b0-wp-21661-vuln:8131 | WP 5.8.2 + ECS 3.1.3 | ✔ 6 app + b0-db up; HTTP 200 cả 6; ECS 3.1.3 active trên 21661; 8942/29447 active_plugins rỗng | unauth | observe_wp_generator + observe_fixture_asset_version + probe_fixture_route (cả 3 verified) | **DONE** — 6 app + b0-db up; HTTP 200 cả 6; ECS 3.1.3 active trên 21661; 8942/29447 active_plugins rỗng | V11/V12 start tạm rồi stop; nay start lại, state đọc lại ⇒ tương đương | Y | all | NA-a · Applicable · NA-b · Unknown | **ready** |
| `CVE-2022-21661__fixed` | CVE-2022-21661 | NA-a | labtest · b0-wp-21661-fixed:8132 | WP 5.8.3 + ECS 3.1.3 | ✔ 6 app + b0-db up; HTTP 200 cả 6; ECS 3.1.3 active trên 21661; 8942/29447 active_plugins rỗng | unauth | observe_wp_generator + observe_fixture_asset_version + probe_fixture_route (cả 3 verified) | **DONE** — 6 app + b0-db up; HTTP 200 cả 6; ECS 3.1.3 active trên 21661; 8942/29447 active_plugins rỗng | V11/V12 start tạm rồi stop; nay start lại, state đọc lại ⇒ tương đương | Y | all | NA-a · Applicable · NA-b · Unknown | **ready** |
| `CVE-2023-2745__vuln` | CVE-2023-2745 | A | labtest · b3-wp-2745-vuln:8721 | WP 6.2 | ✔ 4 container up; HTTP 200 cả 4; active_plugins rỗng | unauth | observe_wp_generator (verified); p_crafted_mo_present observable:false | **DONE** — 4 container up; HTTP 200 cả 4; active_plugins rỗng | V11/V12 start tạm rồi stop; nay start lại ⇒ tương đương | Y | none | NA-a · Unknown | **ready** |
| `CVE-2023-2745__fixed` | CVE-2023-2745 | NA-a | labtest · b3-wp-2745-fixed:8722 | WP 6.2.1 | ✔ 4 container up; HTTP 200 cả 4; active_plugins rỗng | unauth | observe_wp_generator (verified); p_crafted_mo_present observable:false | **DONE** — 4 container up; HTTP 200 cả 4; active_plugins rỗng | V11/V12 start tạm rồi stop; nay start lại ⇒ tương đương | Y | none | NA-a · Unknown | **ready** |
| `CVE-2023-28121__vuln` | CVE-2023-28121 | A | labtest · b2-wp-v:8830 | WooPayments 5.6.1 | ✔ active; woocommerce 7.5.1 | unauth | observe_plugin_readme_version (pending) + probe_users_route (pending) | — | V11 quét 28121; state không đổi | N | none | Unknown | **ready** |
| `CVE-2023-28121__fixed` | CVE-2023-28121 | NA-a | labtest · b2-wp-f:8831 | WooPayments 5.6.2 | ✔ active; woocommerce 7.5.1 | unauth | observe_plugin_readme_version (pending) + probe_users_route (pending) | — | V11 quét 28121; state không đổi | N | none | Unknown | **ready** |
| `CVE-2023-32243__vuln` | CVE-2023-32243 | A | labtest · b2-wp-v:8830 | EA 5.7.1 + Elementor 3.5.6 | ✘ plugin inactive hiện tại; activate đã verify 00:28Z rồi restore | unauth | observe_plugin_readme_version + probe_eael_token + probe_users_route (pending) | **DONE** — cả 2 build activate được; restore đúng sha | lệch V12 pre-scan (inactive); toggle đã verify | N | none | Unknown | **needs-toggle** |
| `CVE-2023-32243__fixed` | CVE-2023-32243 | NA-a | labtest · b2-wp-f:8831 | EA 5.7.2 + Elementor 3.5.6 | ✘ plugin inactive hiện tại; activate đã verify 00:28Z rồi restore | unauth | observe_plugin_readme_version + probe_eael_token + probe_users_route (pending) | **DONE** — cả 2 build activate được; restore đúng sha | lệch V12 pre-scan (inactive); toggle đã verify | N | none | Unknown | **needs-toggle** |
| `CVE-2023-3460__vuln` | CVE-2023-3460 | A | labtest · b2-wp-v:8830 | UM 2.6.6 | ✔ active_plugins baseline sha db95efe4… ở cả 2 build | unauth | observe_plugin_readme_version + probe_um_register_form (verified) | — | khớp V12 (2026-10-28T10:40:50Z) | Y | all | NA-a · Applicable · NA-b · Unknown | **ready** |
| `CVE-2023-3460__fixed` | CVE-2023-3460 | NA-a | labtest · b2-wp-f:8831 | UM 2.6.7 | ✔ active_plugins baseline sha db95efe4… ở cả 2 build | unauth | observe_plugin_readme_version + probe_um_register_form (verified) | — | khớp V12 (2026-10-28T10:40:50Z) | Y | all | NA-a · Applicable · NA-b · Unknown | **ready** |
| `CVE-2023-5631__vuln` | CVE-2023-5631 | A | labtest · b4-rc-1411:8843 | 1.4.11 | ✔ installer absent; plugins=archive,zipdownload; convert absent | auth(victim reads message; attacker delivers mail via SMTP) | probe_login_page (pending) | — | V11 quét 44026/5631/37383; state không đổi | N | none | Unknown | **ready** |
| `CVE-2023-5631__fixed` | CVE-2023-5631 | NA-a | labtest · b4-rc-155:8846 | 1.5.5 | ✔ installer absent; plugins=archive,zipdownload; convert absent | auth(victim reads message; attacker delivers mail via SMTP) | probe_login_page (pending) | — | V11 quét 44026/5631/37383; state không đổi | N | none | Unknown | **ready** |
| `CVE-2023-5798__vuln` | CVE-2023-5798 | A | labtest · brepl-wp-vuln:8611 | Assistant 1.4.3 | ✔ 2 app + brepl-db up; HTTP 200; plugin active cả 2 | auth(Editor+) | probe_home_no_assistant_version (verified) + probe_login_page (needs_control) | **DONE** — 2 app + brepl-db up; HTTP 200; plugin active cả 2 | V11 quét 5798; state tương đương | N | none | Unknown | **ready** |
| `CVE-2023-5798__fixed` | CVE-2023-5798 | NA-a | labtest · brepl-wp-fixed:8612 | Assistant 1.4.4 | ✔ 2 app + brepl-db up; HTTP 200; plugin active cả 2 | auth(Editor+) | probe_home_no_assistant_version (verified) + probe_login_page (needs_control) | **DONE** — 2 app + brepl-db up; HTTP 200; plugin active cả 2 | V11 quét 5798; state tương đương | N | none | Unknown | **ready** |
| `CVE-2024-28000__vuln` | CVE-2024-28000 | A | labtest · b2-wp-v:8830 | LiteSpeed 6.3.0.1 | ✘ plugin inactive hiện tại; activate đã verify 00:28Z rồi restore | unauth | observe_plugin_readme_version + probe_async_handler (pending); p_crawler_config_on observable:false | **DONE** — hash option 'litespeed.router.hash' tồn tại sẵn (6 ký tự) ở cả 2 build; không đổi trong đợt này | lệch V12 (inactive); toggle đã verify | N | none | Unknown | **needs-toggle** |
| `CVE-2024-28000__fixed` | CVE-2024-28000 | NA-a | labtest · b2-wp-f:8831 | LiteSpeed 6.4 | ✘ plugin inactive hiện tại; activate đã verify 00:28Z rồi restore | unauth | observe_plugin_readme_version + probe_async_handler (pending); p_crawler_config_on observable:false | **DONE** — hash option 'litespeed.router.hash' tồn tại sẵn (6 ký tự) ở cả 2 build; không đổi trong đợt này | lệch V12 (inactive); toggle đã verify | N | none | Unknown | **needs-toggle** |
| `CVE-2024-37383__vuln` | CVE-2024-37383 | A | labtest · b4-rc-156:8847 | 1.5.6 | ✔ installer absent; plugins=archive,zipdownload; convert absent | auth(victim reads message; attacker delivers mail via SMTP) | probe_login_page (pending) | — | V11 quét 44026/5631/37383; state không đổi | N | none | Unknown | **ready** |
| `CVE-2024-37383__fixed` | CVE-2024-37383 | NA-a | labtest · b4-rc-157:8848 | 1.5.7 | ✔ installer absent; plugins=archive,zipdownload; convert absent | auth(victim reads message; attacker delivers mail via SMTP) | probe_login_page (pending) | — | V11 quét 44026/5631/37383; state không đổi | N | none | Unknown | **ready** |
| `CVE-2023-23752__4_2_7_default` | CVE-2023-23752 | A | labtest · topup-jl427:8920 | Joomla 4.2.7 | ✔ 17/17 webservices enabled ở cả 2 build | unauth | observe_joomla_version + probe_config_application_public (Accept */*, D-064) — verified | — | khớp pilot live §123 | Y | all | NA-a · Applicable · NA-b · Unknown | **ready** |
| `CVE-2023-23752__4_2_8_default_fixed` | CVE-2023-23752 | NA-a | labtest · topup-jl428:8921 | Joomla 4.2.8 | ✔ 17/17 webservices enabled ở cả 2 build | unauth | observe_joomla_version + probe_config_application_public (Accept */*, D-064) — verified | — | khớp pilot live §123 | Y | all | NA-a · Applicable · NA-b · Unknown | **ready** |
| `CVE-2023-6553__1_3_7_active` | CVE-2023-6553 | A | labtest · topup-wp:8930 | Backup-Migration 1.3.7 active | ✘ 1.3.7 dựng+verify 00:31Z rồi restore 1.3.8 (fixed control) | unauth | observe_plugin_readme_version + probe_direct_file_reachable — verified | **DONE** — 1.3.7 active: ver 1.3.7, heart 8796fcf2…, readme 1.3.7; inactive: files present; restore 1.3.8 exact | V12 extract 1.3.7 tạm rồi restore 1.3.8; nay fixture tái lập được | Y | all | NA-a · Applicable · Unknown | **needs-toggle** |
| `CVE-2023-6553__1_3_7_inactive` | CVE-2023-6553 | A | labtest · topup-wp:8930 | 1.3.7 inactive (files present) | ✘ 1.3.7 dựng+verify 00:31Z rồi restore 1.3.8 (fixed control) | unauth | observe_plugin_readme_version + probe_direct_file_reachable — verified | **DONE** — 1.3.7 active: ver 1.3.7, heart 8796fcf2…, readme 1.3.7; inactive: files present; restore 1.3.8 exact | V12 extract 1.3.7 tạm rồi restore 1.3.8; nay fixture tái lập được | Y | all | NA-a · Applicable · Unknown | **needs-toggle** |
| `CVE-2023-6553__1_3_8_active_fixed` | CVE-2023-6553 | NA-a | labtest · topup-wp:8930 | 1.3.8 active | ✔ 1.3.8 active, heart sha 31379471… | unauth | observe_plugin_readme_version + probe_direct_file_reachable — verified | — | khớp V12 sau restore (1.3.8, sha 31379471…) | Y | all | NA-a · Applicable · Unknown | **ready** |

---

## 6. Prep đã thực hiện (có snapshot/restore)

Chi tiết thô: `reverify-2026-11-03/prep-*.log`, `state-readonly-labtest-2026-11-03.txt`, script trong
`reverify-2026-11-03/scripts/`.

### 6.1 Start (19 container = 17 app + 2 DB)

| VM | container | kết quả |
|---|---|---|
| walkzz | `rq-c1-apache49-lab` (8083), `rq-c1-apache49` (8081), `rq-c1-apache51` (8082) | started 00:25:12Z; **CGI_GATE=OK (NO_CGI_MODULE)** cả 3; HTTP 200; config sha không đổi |
| labtest | `b1-httpd-2450` (8860), `b1-httpd-2451` (8861) | started; CGI gate OK; header 2.4.50 / 2.4.51; marker `rq-c1-marker.txt` có ở **cả hai** (config weakened cả hai) |
| labtest | `b0-db`, `brepl-db` | started; DB healthy sau 2 s |
| labtest | `b0-wp-8942×2`, `b0-wp-29447×2`, `b0-wp-21661×2` | started; HTTP 200 cả 6 |
| labtest | `b3-wp-3440×2`, `b3-wp-2745×2` | started; HTTP 200 cả 4 |
| labtest | `brepl-wp×2` | started; HTTP 200 cả 2 |

Quy tắc đã giữ: chỉ `start` (không sửa config), không start 3 container `*-attacker`, loopback-only
(0 port ngoài loopback sau prep).

### 6.2 Toggle fixture (snapshot → áp → verify → restore exact)

| case | thay đổi | bằng chứng | restore |
|---|---|---|---|
| `CVE-2024-10924__9_1_1_1_2fa_off` | `rsssl_options.login_protection_enabled` 1→0 (mysqli, same-length) | route POST `…/two_fa/skip_onboarding`: **400** `rest_missing_callback_param` → **404** `rest_no_route`; `readme.txt` 200; asset `?ver=` **0** match | sha `1408acbc…` khôi phục exact; route **400**; 2 lần đọc |
| `CVE-2019-6340__rest_off_jsonapi_on_869` | `drush pm:uninstall rest` + `pm:enable jsonapi serialization` + `cr` | modules = basic_auth,hal,serialization,jsonapi; `/jsonapi/node/article` **200**; `/node/1?_format=hal_json` 406 | restore `rest_on` (rest+hal+basic_auth+serialization, `rest.resource.entity.node` status=true, `field_link` present, node1 exists) |
| `CVE-2019-6340__both_off_869` | uninstall rest + jsonapi | `/jsonapi/…` **404** | như trên |
| `CVE-2019-10692__vuln/_fixed` | activate `wp-google-maps` (7.11.17/7.11.18) | `active_plugins` + plugin header; readme `Stable tag: trunk` (C-5 vẫn mở) | `active_plugins` restore đúng sha `db95efe4…` |
| `CVE-2021-24917__vuln/_fixed` | activate `wps-hide-login` (1.9/1.9.1) | header/readme; `whl_page=rqsecret` (sha `4106138a…`) đọc lại | restore `active_plugins` exact |
| `CVE-2023-32243__vuln/_fixed` | activate `elementor` 3.5.6 + `essential-addons-for-elementor-lite` 5.7.1/5.7.2 | header/readme | restore exact |
| `CVE-2024-28000__vuln/_fixed` | activate `litespeed-cache` 6.3.0.1/6.4 | header/readme; `litespeed.router.hash` = `XtUkDq` (6 ký tự) **đọc thấy ở cả 2** — option này tồn tại sẵn từ trước, **không** đổi trong đợt này; semantics crawler vẫn **C-07 unresolved** | restore exact |
| `CVE-2020-13671__config_on_vuln/_fixed` | tạo `field_unsafe_file` (file, `file_extensions = "png php"`) + form display `file_generic` | `FieldConfig`/`FieldStorageConfig` present, component present; `file_munge_filename("poc.php.png","png php")` = `poc.php.png` (8.9.8) vs `poc.php_.png` (8.9.9) | xoá component + field; `absent` cả 2 build |

Mọi toggle kết thúc bằng `RESTORE_EXACT=true` (so sha256 trước/sau) trong `trap`; log trong `prep-toggle-*.log`.

### 6.3 6553 — fixture 1.3.7 (đúng pin) + bảo toàn 1.3.8

| bước | kết quả |
|---|---|
| pin zip | `bb-1.3.7.zip` sha `bdd399bf6abdb27b35fdc2e3ebbf7eda044d9d03e7c9ebe829f9da4c51e48f0c` ✔; `bb-1.3.8.zip` sha `f8c98d46…` ✔ (khớp workspace `experiments/topup-2026-10-17/downloads/`) |
| 1.3.7 **active** | plugin version `1.3.7`, readme `Stable tag: 1.3.7`, `backup-heart.php` sha `8796fcf2…` (**không** phải 1.3.8 đội lốt), direct file 200/0B |
| 1.3.7 **inactive** | files present, status `inactive`, readme 1.3.7 |
| restore 1.3.8 | version `1.3.8`, `backup-heart.php` sha `31379471…`, active; `active_plugins` sha trước == sau; marker ABSENT |

### 6.4 12640 / 12641 `config_on` — **excluded (D-068)**, không nằm trong prep/chạy

Hồ sơ: `reverify-2026-11-03/12640-12641-equivalence-dossier.md`. Tóm tắt: GT lịch sử là **impact path** trên
fixture **mô phỏng** (`plugins` traversal + file planted); recipe B v2 (D-060) chỉ thu **C-05 installer UI** với
config lành tính + `enable_installer=true`, không DB/POST/payload. Hai bên **không** tương đương ⇒ 4 case bị
**loại khỏi cohort benchmark** theo **D-068** (user chọn không dựng lại lượt này). Chúng **không** nằm trong
mọi lịch prep/chạy; 2 case `config_off` (Not Applicable-b) vẫn đủ điều kiện.

### 6.5 Contract/probe còn thiếu (ghi nhận, **không** sửa trong đợt này)

| # | vấn đề | case | trạng thái |
|---|---|---|---|
| C-1 | Probe verified nhưng **chưa có extraction contract live** (chỉ có prose `interpret`) | `probe_um_register_form` (3460×2), `probe_secret_login_redirect` (24917×2), `probe_fixture_route`/`observe_fixture_asset_version` (21661×2), `observe_php_version` (29447×2), `probe_comment_form` (3440×2, pending) | cần contract mới (hash mới) trước benchmark — **không** phải lỗi scope |
| C-2 | Roundcube không có probe version benign; `p_message_view_auth` `observable:false` | 12625×2, 44026×2, 5631×2, 37383×2, 12640 off, 12641 off | identity `pending` + path auth-gated ⇒ Unknown **do condition cụ thể** |
| C-3 | Drupal `observe_xgenerator_drupal` chỉ cho **product**, core version `observable:false` | 3704, 7600, 7602, 6341, 6340 | `identity_observable=yes`, `b_observable=no` ⇒ không NA-a/Applicable |
| C-4 | nginx: contract live chỉ parse `Apache/…`; package revision không lên header | 23017 | `Unknown` **đúng** theo R2 (không phải "fusion thắng") |
| C-5 | `wp-google-maps` readme `Stable tag: trunk` | 10692×2 | cần changelog-head probe |
| C-6 | `p_woocommerce_active` `observable:true` nhưng **không có probe** | 28121×2 | mapping gap |
| C-7 | `p_plugin_wfm_present` không có probe; connector probe `pending` | 25213×2 | mapping gap |
| C-8 | crawler semantics chưa chốt | 28000×2 | `p_crawler_config_on` `observable:false` |
| C-9 | fixture conditions `observable:false` (`p_link_field_fixture`, `p_unsafe_ext_file_field`, `p_installer_public`…) | 6340, 13671, 12640/12641 | ground-truth-only; không thành probe nếu không đổi scope |
| C-10 | 5798: `p_version_observed` `observable:false` nhưng có probe verified (probe **âm**) | 5798×2 | giữ `b_observable=no` (C-11 cũ) |
| C-11 | 41773/42013: config condition (`Require all granted`) chỉ lộ qua **chính** request traversal | 41773×3, 42013×2 | `observable:false` ⇒ capability chỉ tới `NA-a`; Applicable **không** khả dĩ theo cấu trúc hiện tại |

---

## 7. Tương đương V12 / V13 (đã sửa mô tả)

**`nuclei_scan_v12.json` có 70 case record** (mỗi case một record, giống V10/V11). V12 được **dẫn xuất từ V11**:
chỉ **11 record** thuộc **4 CVE** được sửa/thêm theo D-050; 59 record còn lại **kế thừa nguyên**. Vì vậy:

- Cột `equiv V12/V13` = quan hệ giữa state hiện tại và state **lúc quét V12 (2026-10-28T10:40:50Z)** — áp cho
  **cả 70 case**, không phải chỉ 11.
- "11 scan / 4 CVE" **chỉ là đợt bổ sung D-050** (delta V11→V12: 10692×2, 24917×2, 6340×4, 6553×3), **không**
  phải toàn bộ input V12.
- `V13` là hồi quy **offline** trên input V12 ⇒ không phụ thuộc state container (`n/a` về mặt state).

Các case có state hiện tại **lệch** state lúc quét V12 (phải dựng lại trước khi so sánh): 6340 `rest_off_jsonapi_on`,
`both_off`; 10692×2; 24917×2; 6553 `1_3_7_active`/`1_3_7_inactive`. Các case **khớp**: 6340 `rest_on` ×2,
6553 `1_3_8`, và toàn bộ case còn lại (V12 quét ở state mặc định/đang chạy, đọc lại lần này khớp).

---

## 8. Giới hạn & việc chưa làm

1. **Chưa chạy** CLI live / nuclei / benchmark. Không có số accuracy nào trong đợt này.
2. `verdict_capability` là **khả năng cấu trúc** từ mapping + contract hiện hành; **không** phải dự đoán, không
   phải kết quả. Nó **không** nói case nào "sẽ Unknown" khi chạy.
3. 4 case 12640/12641 `config_on` **bị loại khỏi cohort benchmark** theo **D-068** (GT lịch sử dựa trên config
   impact mô phỏng, không tái lập được bằng recipe B v2) ⇒ `readiness=excluded`, **không nằm trong mọi lịch
   prep/chạy**; 2 case `config_off` (Not Applicable-b) vẫn đủ điều kiện.
4. `state_verified` chỉ nói **state ứng dụng khai báo** đang đúng/không; không nói gì về khả năng ra verdict.
5. Không sửa mapping/contract/`cases.json`/nhãn/GT/lịch sử; không commit git. 3 container `*-attacker` vẫn
   `Exited` (không thuộc input phương pháp).
6. `CVE-2019-6341__unresolved` ngoài mẫu số `N=65` (D-024 + D-068); 70 case trong bảng là **inventory**, cohort
   benchmark là 66 case (70 − 4 config_on).

---

## 9. Tái lập

```bash
export SSHPASS=...   # ssh_vm.txt (gitignored)
# 1) inventory + đọc state read-only
bash reverify-2026-11-03/scripts/capture_labtest_state.sh /tmp/rq-state-readonly.txt
# 2) sinh lại readiness.json (mọi số trong bảng lấy từ đây)
python3 experiments/fusion-v2/readiness/build_readiness.py
# 3) render lại bảng markdown
python3 experiments/fusion-v2/readiness/render_readiness_md.py
```

Neo không đổi: mapping `02eede519ef1d3e00d9d8cda90ad58eb9042294c526f9c1518f5f6dbfeadf3a3`,
`cases.json` `504ecf9294a44d7cec07e20ca1727d8c50c280e6431515bf1068a38d31be6d5f`,
spec D-055 `de3ff7e53bcad4876c8aa9d619a8df2f10140ea5f19302be8353468b2a47e540`,
live contract `53396058362f2e37db14a5dd2240e725c2bd96a57665d45604285c444eac84ac` (v3; `also_assertions` không đổi so với v2).
