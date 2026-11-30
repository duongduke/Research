# Kế hoạch input Arm S cho phần còn lại của benchmark — DRAFT (để duyệt)

> **Đính chính review 29/10/2026 — D-058:** áp `reviews/Chot_hai_ke_hoach_Arm_S_va_thu_tu_trien_khai_2026-10-29.md`. 168 fact là phân vùng ngoài sáu ca pilot; pilot phân bổ 15 nhưng mới hoàn thành 11, còn bốn fact pending, nên toàn bộ nghĩa vụ chưa hoàn tất là 172. Reuse vẫn phải kiểm gate. Theo spec: JSON:API C-02 recapture, crawler C-07 unresolved. Redirect ngoài origin đã nhận response: ambiguous/redirect_outside_origin, dừng trước hop tiếp. Đây là kế hoạch, chưa phải input được thu hoặc quyền thực thi toàn benchmark.

> Ngày 29/10/2026. Người soạn: engineer (DeepSeek V4.1 Flash), theo yêu cầu researcher.
> **Đây là KẾ HOẠCH (PLAN), KHÔNG phải lệnh chạy.** READ-ONLY tuyệt đối: không SSH/Docker/VM, không thu,
> không boot, không benchmark; không sửa `notes/collector-mapping-30cve.md`, `cases.json`, code, nhãn,
> template, snapshot, spec hay bất kỳ raw capture/manifest nào. Không cấp True cho predicate nào.
> Không dự báo số lệnh / số giờ / khối lượng công sức.
>
> **Neo (hash kiểm lại trong lượt soạn — §12):** mapping `fb1d78ea18d631abb6a093296d40a71d3bf81959ef2f20b063d657be492106fb`
> (D-037 as amended by D-042 — **không đổi**); `experiments/methods/data/cases.json`
> `758324e7f4719af7e318bf29edab41f58b09f222f620fa87853f507a5c6bd50a` (70 case / 32 CVE ID);
> spec Arm S rev.3 (D-055) `de3ff7e53bcad4876c8aa9d619a8df2f10140ea5f19302be8353468b2a47e540`;
> audit v3 `2afb39489a46e61368e5a49a66b5235e5318539a647d86171b5a8b1fcfd6f801`.
>
> **Biên hiệu lực:** D-047 (ACCEPTED — định nghĩa mức-2 = deployment-side, L1) · D-055 (ACCEPTED — schema +
> contract C-01…C-11 đợt 1) · D-056 (ACCEPTED — phạm vi 6 ca preflight) · D-052/D-053/D-054/D-057 **PROPOSED**.
> File này **không** phải phê duyệt phạm vi thu, không phải phê duyệt sửa mapping, không phải freeze input/rule.
>
> Nguồn đọc: review `reviews/Danh_gia_preflight_Arm_S_va_huong_go_12640_2026-10-29.md` (§38 chuẩn bị danh mục
> fact, §42 sửa redirect), spec D-055, audit v3, triage 13, mapping đóng băng, `cases.json`, và bundle preflight
> `experiments/arm-s/arm-s-preflight-6case-2026-10-29/`.

---

## 0. Tóm tắt cho người duyệt

- **64 case / 168 fact** còn lại (70 case − 6 preflight; 183 − 15). Trong đó: **32 `reuse`** (15 version + 17 điều kiện),
  **27 `recapture` có contract**, **36 `recapture·backlog`** (§5.4 — không thu đợt này), **10 `unresolved`**,
  **14 `scenario-assumption`**, **49 version `needs_component_version_verification`**, **0 `unavailable`** phân lớp trước.
- **Không** viết contract cứng cho **10 case** còn `interpretation-unresolved` (§7); **không** thu bằng lệnh cho
  **14 case** nhóm D (§8).
- **Không** lặp 6 ca preflight; 2 ca `12640 config_on` thuộc track D-057 (§5).
- **Phải sửa lớp vận chuyển redirect** trước đợt thu rộng (§9): preflight là 0-hop nên **không có vi phạm thực tế**,
  nhưng cổng same-origin **chưa được cài/kiểm**.
- **Không đổi** mapping `fb1d78ea…`, `cases.json` `758324e7…`, spec `de3ff7e5…`, nhãn, code (§12).

---

## 1. Phạm vi và đơn vị

- **Trong phạm vi:** **64 case** = 70 case − **6 case preflight**.
  - Đã thu (4): `CVE-2024-10924__9_1_1_1_2fa_on`, `__9_1_1_1_2fa_off`, `__9_1_2_2fa_on_fixed`,
    `CVE-2020-12640__config_off`.
  - Có track riêng, **không lặp ở đây** (2): `CVE-2020-12640__config_on_vuln`, `__config_on_fixed`
    (D-057 PROPOSED — nguồn installer đúng release + recipe cô lập).
  - ⇒ 64 case / **30 CVE group** (32 CVE ID trừ `CVE-2024-10924`, `CVE-2020-12640`).
- **Đơn vị đếm:** `(case, fact)` như audit v3 — mỗi case có **1 fact `version`** + các fact điều kiện **deployment-side**
  trong `paths.all_of` (projection D-047; 6 predicate mức-3 đã bị loại khỏi path — §10.3).
- **Ngoài phạm vi file này:** 36 fact **backlog spec §5.4** (không có contract đóng băng → ghi nhận `recapture·backlog`,
  **không** thu trong đợt này); track 12640 config_on (D-057); freeze input/rule + benchmark.
- Tổng inventory toàn benchmark: **183 fact** = 70 version + 113 điều kiện. Sáu ca pilot được phân bổ **15 fact**
  (6 version + 9 điều kiện), trong đó mới hoàn thành **11 fact ở bốn ca**, còn **4 fact pending ở hai ca 12640**.
  Track này phụ trách **168 fact** (64 version + 104 điều kiện), tức 183 − 15 = 168; tổng nghĩa vụ chưa hoàn tất
  gồm track này và pending pilot là **172 = 168 + 4**, chưa tính việc kiểm lại gate reuse.

## 2. Quy ước lớp (nhãn đã đóng băng ở D-055 + audit v3 §3.3)

| Lớp | Nghĩa (dùng đúng nghĩa này, không nới) |
|---|---|
| **reuse** | Artifact đã có, **đúng dạng / đúng instance–state / đủ nội dung** để dùng lại **sau khi** ghi provenance và **kiểm cây/state** khi dùng. **Không** phải "predicate = True". |
| **recapture** | Chưa có phép đọc đúng fact (PoC-only, partial, hoặc pin chưa xác minh thành phần). **Chỉ** thu khi có **contract đã đóng băng** (C-0x ở D-055). |
| **recapture·backlog** | `recapture` nhưng thuộc 36 fact spec §5.4: **không contract, ngoài phạm vi đợt này**; mở cần decision riêng. |
| **unavailable** | **Trạng thái lúc thu** (spec §2.1): permission denied / `tool_missing` / timeout / instance không còn. **0 fact** được phân lớp trước — không được biến thành `False`, không suy "không tồn tại". |
| **unresolved** | `interpretation-unresolved`: nghĩa predicate chưa chốt ⇒ **không viết contract cứng, không cấp True**. |
| **scenario-assumption** | Session/knowledge của actor: **không thu bằng lệnh**; ghi ở `actor-contract.json`. |
| **needs_component_version_verification** | Nhãn **thứ 6** bắt buộc theo spec §3/§7.1 cho nhóm version-pin: không phải `reuse`, cũng không phải `recapture` đầy đủ; đi đường C-01b, hoặc nâng bằng C-01a nếu đọc được trong cây đang phục vụ. |

Quy ước ghi trong bảng §4: `reuse` / `recapture` / `recapture·backlog` / `unresolved` / `scenario`;
version: `reuse (C-01a)` hoặc `verify (C-01b→C-01a)`.

## 3. Tổng hợp đếm (64 case, 168 fact)

| Lớp | version | điều kiện | **Tổng** |
|---|---:|---:|---:|
| `reuse` | 15 | 17 | **32** |
| `recapture` — **có contract đóng băng** | 0 | 27 | **27** |
| `recapture·backlog` (§5.4, chưa có contract) | 0 | 36 | **36** |
| `unresolved` | 0 | 10 | **10** |
| `scenario-assumption` | 0 | 14 | **14** |
| `needs_component_version_verification` (nhãn thứ 6) | 49 | 0 | **49** |
| `unavailable` | 0 | 0 | **0** (chỉ phát sinh lúc thu) |
| **Tổng** | **64** | **104** | **168** |

Phân rã 27 `recapture` có contract: C-02 = 6 (10692 ×2 + 6340 ×4) · C-03 = 4 · C-04 = 2 · C-05 = 3 (12641) ·
C-09 = 10 (6340 ×4 + 8942 ×2 + 29447 ×2 + 5798 ×2) · C-10 = 2.

**22 case** có ≥1 fact `reuse` (không phải cả case đã xong): 17 điều kiện `reuse` nằm ở
{41773 ×4, 6340 `p_rest_module_on` ×4, 1001000 ×2, 24917 ×2, 3460 ×2, 6553 ×3} + **15 version reuse**
{6340 ×4, 12625 ×2, 10692 ×2, 23017 ×1, 24917 ×2, 23752 4.2.7 ×1, 6553 ×3} — nhưng **mỗi mục vẫn phải qua
kiểm cây/state** (§6.1, §10.5) trước khi vào input.

---

## 4. Bảng theo case (64 case)

#### CVE-2021-41773 — Apache HTTP Server 2.4.x

`access_model: unauth` · path: `path_traversal_disclosure`

| case_id | GT | state (build) | `version` | điều kiện P_i (deployment-side) | contract · channel |
|---|---|---|---|---|---|
| `CVE-2021-41773__weakened_249` | Applicable | 2.4.49 (weakened <Directory /> 'Require all granted') | verify (C-01b→C-01a) | `p_diroots_require_all_granted` — reuse; `p_file_outside_docroot` — reuse | C-06 · server-read |
| `CVE-2021-41773__default_249` | Not Applicable/b | 2.4.49 (default <Directory /> 'Require all denied') | verify (C-01b→C-01a) | `p_diroots_require_all_granted` — reuse; `p_file_outside_docroot` — unresolved | C-06 · chưa chốt + server-read |
| `CVE-2021-41773__fixed_251` | Not Applicable/a | 2.4.51 | verify (C-01b→C-01a) | `p_diroots_require_all_granted` — reuse; `p_file_outside_docroot` — unresolved | C-06 · chưa chốt + server-read |

#### CVE-2019-6340 — Drupal core 8.6.x

`access_model: auth(content-creation; lab used HTTP basic auth admin per D-015)` · path: `path_rest`, `path_jsonapi`

| case_id | GT | state (build) | `version` | điều kiện P_i (deployment-side) | contract · channel |
|---|---|---|---|---|---|
| `CVE-2019-6340__rest_on_869` | Applicable | 8.6.9 | reuse (C-01a) | `p_rest_module_on` — reuse; `p_link_field_fixture` — recapture; `p_auth_content_creation` — recapture; `p_jsonapi_route_on` — recapture | C-02, C-03, C-09, §5.3 · server-read |
| `CVE-2019-6340__rest_off_jsonapi_on_869` | Applicable | 8.6.9 | reuse (C-01a) | `p_rest_module_on` — reuse; `p_link_field_fixture` — recapture; `p_auth_content_creation` — recapture; `p_jsonapi_route_on` — recapture | C-02, C-03, C-09, §5.3 · server-read |
| `CVE-2019-6340__both_off_869` | Not Applicable/b | 8.6.9 | reuse (C-01a) | `p_rest_module_on` — reuse; `p_link_field_fixture` — recapture; `p_auth_content_creation` — recapture; `p_jsonapi_route_on` — recapture | C-02, C-03, C-09, §5.3 · server-read |
| `CVE-2019-6340__rest_on_8610_fixed` | Not Applicable/a | 8.6.10 | reuse (C-01a) | `p_rest_module_on` — reuse; `p_link_field_fixture` — recapture; `p_auth_content_creation` — recapture; `p_jsonapi_route_on` — recapture | C-02, C-03, C-09, §5.3 · server-read |

#### CVE-2020-12625 — Roundcube Webmail 1.4.x

`access_model: auth(victim reads HTML mail)` · path: `path_cdata_xss`

| case_id | GT | state (build) | `version` | điều kiện P_i (deployment-side) | contract · channel |
|---|---|---|---|---|---|
| `CVE-2020-12625__1_4_3` | Applicable | 1.4.3 | reuse (C-01a) | `p_message_view_auth` — scenario | — · actor-contract (không đọc) |
| `CVE-2020-12625__1_4_4_fixed` | Not Applicable/a | 1.4.4 | reuse (C-01a) | `p_message_view_auth` — scenario | — · actor-contract (không đọc) |

#### CVE-2014-3704 — Drupal core 7.x

`access_model: unauth` · path: `path_login_sqli`

| case_id | GT | state (build) | `version` | điều kiện P_i (deployment-side) | contract · channel |
|---|---|---|---|---|---|
| `CVE-2014-3704__vuln` | Applicable | 7.31 | verify (C-01b→C-01a) | `p_login_form_reachable` — recapture·backlog | §5.4 · server-read |
| `CVE-2014-3704__fixed` | Not Applicable/a | 7.32 | verify (C-01b→C-01a) | `p_login_form_reachable` — recapture·backlog | §5.4 · server-read |

#### CVE-2015-3440 — WordPress core

`access_model: unauth` · path: `path_comment_stored_xss`

| case_id | GT | state (build) | `version` | điều kiện P_i (deployment-side) | contract · channel |
|---|---|---|---|---|---|
| `CVE-2015-3440__vuln` | Applicable | 4.2-src (deployment labelled WP 4.2.0) | verify (C-01b→C-01a) | `p_comments_open_on_post` — recapture·backlog; `p_content_column_is_text_64k` — recapture | C-04, §5.4 · server-read |
| `CVE-2015-3440__fixed` | Not Applicable/a | 4.2.1 | verify (C-01b→C-01a) | `p_comments_open_on_post` — recapture·backlog; `p_content_column_is_text_64k` — recapture | C-04, §5.4 · server-read |

#### CVE-2017-1001000 — WordPress core

`access_model: unauth` · path: `path_rest_content_injection`

| case_id | GT | state (build) | `version` | điều kiện P_i (deployment-side) | contract · channel |
|---|---|---|---|---|---|
| `CVE-2017-1001000__vuln` | Applicable | 4.7.1 | verify (C-01b→C-01a) | `p_rest_reachable` — reuse | §5.3 · http |
| `CVE-2017-1001000__fixed` | Not Applicable/a | 4.7.2 | verify (C-01b→C-01a) | `p_rest_reachable` — reuse | §5.3 · http |

#### CVE-2018-7600 — Drupal core 8.x

`access_model: unauth` · path: `path_ajax_form_rce`

| case_id | GT | state (build) | `version` | điều kiện P_i (deployment-side) | contract · channel |
|---|---|---|---|---|---|
| `CVE-2018-7600__vuln` | Applicable | 8.5.0 | verify (C-01b→C-01a) | `p_user_register_ajax_wrapper` — recapture·backlog | §5.4 · server-read |
| `CVE-2018-7600__fixed` | Not Applicable/a | 8.5.1 | verify (C-01b→C-01a) | `p_user_register_ajax_wrapper` — recapture·backlog | §5.4 · server-read |

#### CVE-2018-7602 — Drupal core 7.x

`access_model: auth(any authenticated user opening its own cancel confirm form; lab used uid 1)` · path: `path_confirm_form_rce`

| case_id | GT | state (build) | `version` | điều kiện P_i (deployment-side) | contract · channel |
|---|---|---|---|---|---|
| `CVE-2018-7602__vuln` | Applicable | 7.58 | verify (C-01b→C-01a) | `p_authenticated_session` — scenario | — · actor-contract (không đọc) |
| `CVE-2018-7602__fixed` | Not Applicable/a | 7.59 | verify (C-01b→C-01a) | `p_authenticated_session` — scenario | — · actor-contract (không đọc) |

#### CVE-2019-10692 — WP plugin WP Google Maps (codecabin)

`access_model: unauth` · path: `path_markers_sqli`

| case_id | GT | state (build) | `version` | điều kiện P_i (deployment-side) | contract · channel |
|---|---|---|---|---|---|
| `CVE-2019-10692__vuln` | Applicable | 7.11.17 | reuse (C-01a) | `p_markers_route_registered` — recapture | C-02 · server-read |
| `CVE-2019-10692__fixed` | Not Applicable/a | 7.11.18 | reuse (C-01a) | `p_markers_route_registered` — recapture | C-02 · server-read |

#### CVE-2019-6341 — Drupal core 8.6.x

`access_model: unauth` · path: `path_stored_xss_execution`

| case_id | GT | state (build) | `version` | điều kiện P_i (deployment-side) | contract · channel |
|---|---|---|---|---|---|
| `CVE-2019-6341__unresolved` | Unresolved | 8.6.12 | verify (C-01b→C-01a) | `p_open_registration_user_picture` — recapture·backlog | §5.4 · server-read |

#### CVE-2019-8942 — WordPress core

`access_model: auth(author)` · path: `path_crop_rce`

| case_id | GT | state (build) | `version` | điều kiện P_i (deployment-side) | contract · channel |
|---|---|---|---|---|---|
| `CVE-2019-8942__vuln` | Applicable | 5.0.0 | verify (C-01b→C-01a) | `p_upload_capable_author` — recapture; `p_image_editor_and_self_fetch` — recapture·backlog | C-09, §5.4 · server-read |
| `CVE-2019-8942__fixed` | Not Applicable/a | 5.0.1 | verify (C-01b→C-01a) | `p_upload_capable_author` — recapture; `p_image_editor_and_self_fetch` — recapture·backlog | C-09, §5.4 · server-read |

#### CVE-2020-12641 — Roundcube Webmail 1.4.x

`access_model: unauth (public installer needed; trigger needs a mail session in the lab)` · path: `path_config_on`

| case_id | GT | state (build) | `version` | điều kiện P_i (deployment-side) | contract · channel |
|---|---|---|---|---|---|
| `CVE-2020-12641__config_off` | Not Applicable/b | 1.4.3 | verify (C-01b→C-01a) | `p_installer_public` — recapture; `p_image_attachment_resize` — recapture·backlog | C-05, §5.4 · server-read + http |
| `CVE-2020-12641__config_on_vuln` | Applicable | 1.4.3 | verify (C-01b→C-01a) | `p_installer_public` — recapture; `p_image_attachment_resize` — recapture·backlog | C-05, §5.4 · server-read + http |
| `CVE-2020-12641__config_on_fixed` | Not Applicable/a | 1.4.4 | verify (C-01b→C-01a) | `p_installer_public` — recapture; `p_image_attachment_resize` — recapture·backlog | C-05, §5.4 · server-read + http |

#### CVE-2020-13671 — Drupal core 8.9.x

`access_model: auth(upload/content-creation; fixture field)` · path: `path_config_on`

| case_id | GT | state (build) | `version` | điều kiện P_i (deployment-side) | contract · channel |
|---|---|---|---|---|---|
| `CVE-2020-13671__config_off` | Not Applicable/b | 8.9.8 | verify (C-01b→C-01a) | `p_unsafe_ext_file_field` — recapture·backlog; `p_upload_permission` — recapture·backlog | §5.4 · server-read |
| `CVE-2020-13671__config_on_vuln` | Applicable | 8.9.8 | verify (C-01b→C-01a) | `p_unsafe_ext_file_field` — recapture·backlog; `p_upload_permission` — recapture·backlog | §5.4 · server-read |
| `CVE-2020-13671__config_on_fixed` | Not Applicable/a | 8.9.9 | verify (C-01b→C-01a) | `p_unsafe_ext_file_field` — recapture·backlog; `p_upload_permission` — recapture·backlog | §5.4 · server-read |

#### CVE-2020-25213 — WP plugin File Manager (wp-file-manager)

`access_model: unauth` · path: `path_elfinder_upload_rce`

| case_id | GT | state (build) | `version` | điều kiện P_i (deployment-side) | contract · channel |
|---|---|---|---|---|---|
| `CVE-2020-25213__vuln` | Applicable | 6.0 | verify (C-01b→C-01a) | `p_connector_reachable` — recapture·backlog; `p_upload_writable_no_block` — recapture·backlog | §5.4 · server-read |
| `CVE-2020-25213__fixed` | Not Applicable/a | 8.0.6 | verify (C-01b→C-01a) | `p_connector_reachable` — recapture·backlog; `p_upload_writable_no_block` — recapture·backlog | §5.4 · server-read |

#### CVE-2021-23017 — nginx (Ubuntu jammy package)

`access_model: unauth` · path: `path_resolver_offbyone`

| case_id | GT | state (build) | `version` | điều kiện P_i (deployment-side) | contract · channel |
|---|---|---|---|---|---|
| `CVE-2021-23017__backport_na_a` | Not Applicable/a | 1.18.0-6ubuntu14.21 (jammy backport, already patched) | reuse (C-08) | — (path rỗng là chủ đích, triage #12) | C-08 (version = B/E4, không phải P_i) · server-read |

#### CVE-2021-24917 — WP plugin WPS Hide Login

`access_model: unauth` · path: `path_referer_disclosure`

| case_id | GT | state (build) | `version` | điều kiện P_i (deployment-side) | contract · channel |
|---|---|---|---|---|---|
| `CVE-2021-24917__vuln` | Applicable | 1.9 | reuse (C-01a) | `p_secret_login_configured` — reuse | §5.3 · server-read |
| `CVE-2021-24917__fixed` | Not Applicable/a | 1.9.1 | reuse (C-01a) | `p_secret_login_configured` — reuse | §5.3 · server-read |

#### CVE-2021-29447 — WordPress core (PHP 8)

`access_model: auth(author; upload_files)` · path: `path_media_xxe`

| case_id | GT | state (build) | `version` | điều kiện P_i (deployment-side) | contract · channel |
|---|---|---|---|---|---|
| `CVE-2021-29447__vuln` | Applicable | 5.7.0 (PHP 8.0.3) | verify (C-01b→C-01a) | `p_php8_runtime` — recapture·backlog; `p_author_upload` — recapture | C-09, §5.4 · server-read |
| `CVE-2021-29447__fixed` | Not Applicable/a | 5.7.1 (PHP 8.0.6) | verify (C-01b→C-01a) | `p_php8_runtime` — recapture·backlog; `p_author_upload` — recapture | C-09, §5.4 · server-read |

#### CVE-2021-42013 — Apache HTTP Server 2.4.x

`access_model: unauth` · path: `path_traversal_variant`

| case_id | GT | state (build) | `version` | điều kiện P_i (deployment-side) | contract · channel |
|---|---|---|---|---|---|
| `CVE-2021-42013__vuln` | Applicable | 2.4.50 (weakened <Directory /> 'Require all granted') | verify (C-01b→C-01a) | `p_diroots_require_all_granted` — unresolved | — · chưa chốt |
| `CVE-2021-42013__fixed` | Not Applicable/a | 2.4.51 | verify (C-01b→C-01a) | `p_diroots_require_all_granted` — unresolved | — · chưa chốt |

#### CVE-2021-44026 — Roundcube Webmail 1.4.x

`access_model: auth(test/test; mail session needed for the chain)` · path: `path_export_sqli`

| case_id | GT | state (build) | `version` | điều kiện P_i (deployment-side) | contract · channel |
|---|---|---|---|---|---|
| `CVE-2021-44026__vuln` | Applicable | 1.4.11 | verify (C-01b→C-01a) | `p_auth_session` — scenario; `p_contacts_fixture` — recapture·backlog | §5.4 · actor-contract (không đọc) + server-read |
| `CVE-2021-44026__fixed` | Not Applicable/a | 1.4.12 | verify (C-01b→C-01a) | `p_auth_session` — scenario; `p_contacts_fixture` — recapture·backlog | §5.4 · actor-contract (không đọc) + server-read |

#### CVE-2022-21661 — WordPress core (+ fixture plugin)

`access_model: unauth` · path: `path_wpquery_sqli`

| case_id | GT | state (build) | `version` | điều kiện P_i (deployment-side) | contract · channel |
|---|---|---|---|---|---|
| `CVE-2022-21661__vuln` | Applicable | 5.8.2 | verify (C-01b→C-01a) | `p_trigger_plugin_present` — recapture·backlog; `p_fixture_route_unauth` — unresolved | §5.4 · chưa chốt + server-read |
| `CVE-2022-21661__fixed` | Not Applicable/a | 5.8.3 | verify (C-01b→C-01a) | `p_trigger_plugin_present` — recapture·backlog; `p_fixture_route_unauth` — unresolved | §5.4 · chưa chốt + server-read |

#### CVE-2023-2745 — WordPress core

`access_model: unauth` · path: `path_wp_lang_traversal`

| case_id | GT | state (build) | `version` | điều kiện P_i (deployment-side) | contract · channel |
|---|---|---|---|---|---|
| `CVE-2023-2745__vuln` | Applicable | 6.2.0 | verify (C-01b→C-01a) | `p_crafted_mo_present` — recapture | C-10 · server-read |
| `CVE-2023-2745__fixed` | Not Applicable/a | 6.2.1 | verify (C-01b→C-01a) | `p_crafted_mo_present` — recapture | C-10 · server-read |

#### CVE-2023-28121 — WooCommerce Payments (WooPayments)

`access_model: unauth` · path: `path_platform_checkout_bypass`

| case_id | GT | state (build) | `version` | điều kiện P_i (deployment-side) | contract · channel |
|---|---|---|---|---|---|
| `CVE-2023-28121__vuln` | Applicable | 5.6.1 | verify (C-01b→C-01a) | `p_woocommerce_active` — recapture·backlog; `p_known_admin_id` — scenario | §5.4 · actor-contract (không đọc) + server-read |
| `CVE-2023-28121__fixed` | Not Applicable/a | 5.6.2 | verify (C-01b→C-01a) | `p_woocommerce_active` — recapture·backlog; `p_known_admin_id` — scenario | §5.4 · actor-contract (không đọc) + server-read |

#### CVE-2023-32243 — WP plugin Essential Addons for Elementor

`access_model: unauth` · path: `path_password_reset_takeover`

| case_id | GT | state (build) | `version` | điều kiện P_i (deployment-side) | contract · channel |
|---|---|---|---|---|---|
| `CVE-2023-32243__vuln` | Applicable | 5.7.1 | verify (C-01b→C-01a) | `p_elementor_active` — recapture·backlog; `p_eael_nonce_unauth` — recapture·backlog; `p_known_username` — scenario | §5.4 · actor-contract (không đọc) + server-read |
| `CVE-2023-32243__fixed` | Not Applicable/a | 5.7.2 | verify (C-01b→C-01a) | `p_elementor_active` — recapture·backlog; `p_eael_nonce_unauth` — recapture·backlog; `p_known_username` — scenario | §5.4 · actor-contract (không đọc) + server-read |

#### CVE-2023-3460 — WP plugin Ultimate Member

`access_model: unauth` · path: `path_registration_privesc`

| case_id | GT | state (build) | `version` | điều kiện P_i (deployment-side) | contract · channel |
|---|---|---|---|---|---|
| `CVE-2023-3460__vuln` | Applicable | 2.6.6 | verify (C-01b→C-01a) | `p_open_registration_form` — reuse | §5.3 · http |
| `CVE-2023-3460__fixed` | Not Applicable/a | 2.6.7 | verify (C-01b→C-01a) | `p_open_registration_form` — reuse | §5.3 · http |

#### CVE-2023-5631 — Roundcube Webmail 1.4.x

`access_model: auth(victim reads message; attacker delivers mail via SMTP)` · path: `path_in_browser_execution`

| case_id | GT | state (build) | `version` | điều kiện P_i (deployment-side) | contract · channel |
|---|---|---|---|---|---|
| `CVE-2023-5631__vuln` | Applicable | 1.4.11 | verify (C-01b→C-01a) | `p_message_view_auth` — scenario | — · actor-contract (không đọc) |
| `CVE-2023-5631__fixed` | Not Applicable/a | 1.5.5 | verify (C-01b→C-01a) | `p_message_view_auth` — scenario | — · actor-contract (không đọc) |

#### CVE-2023-5798 — WP plugin Assistant

`access_model: auth(Editor+)` · path: `path_image_proxy_ssrf`

| case_id | GT | state (build) | `version` | điều kiện P_i (deployment-side) | contract · channel |
|---|---|---|---|---|---|
| `CVE-2023-5798__vuln` | Applicable | 1.4.3 | verify (C-01b→C-01a) | `p_editor_role` — recapture | C-09 · server-read |
| `CVE-2023-5798__fixed` | Not Applicable/a | 1.4.4 | verify (C-01b→C-01a) | `p_editor_role` — recapture | C-09 · server-read |

#### CVE-2024-28000 — WP plugin LiteSpeed Cache

`access_model: unauth` · path: `path_forged_cookie_admin`

| case_id | GT | state (build) | `version` | điều kiện P_i (deployment-side) | contract · channel |
|---|---|---|---|---|---|
| `CVE-2024-28000__vuln` | Applicable | 6.3.0.1 | verify (C-01b→C-01a) | `p_nopriv_async_handler` — recapture·backlog; `p_crawler_config_on` — unresolved | C-07, §5.4 · chưa chốt + server-read |
| `CVE-2024-28000__fixed` | Not Applicable/a | 6.4 | verify (C-01b→C-01a) | `p_nopriv_async_handler` — recapture·backlog; `p_crawler_config_on` — unresolved | C-07, §5.4 · chưa chốt + server-read |

#### CVE-2024-37383 — Roundcube Webmail 1.5.x

`access_model: auth(victim reads message; attacker delivers mail via SMTP)` · path: `path_click_execution`

| case_id | GT | state (build) | `version` | điều kiện P_i (deployment-side) | contract · channel |
|---|---|---|---|---|---|
| `CVE-2024-37383__vuln` | Applicable | 1.5.6 | verify (C-01b→C-01a) | `p_message_view_auth` — scenario | — · actor-contract (không đọc) |
| `CVE-2024-37383__fixed` | Not Applicable/a | 1.5.7 | verify (C-01b→C-01a) | `p_message_view_auth` — scenario | — · actor-contract (không đọc) |

#### CVE-2023-23752 — Joomla! CMS (core)

`access_model: unauth` · path: `path_unauth_config_disclosure`

| case_id | GT | state (build) | `version` | điều kiện P_i (deployment-side) | contract · channel |
|---|---|---|---|---|---|
| `CVE-2023-23752__4_2_7_default` | Applicable | 4.2.7 | reuse (C-01a) | `p_config_object_readable` — unresolved | — · chưa chốt |
| `CVE-2023-23752__4_2_8_default_fixed` | Not Applicable/a | 4.2.8 | verify (C-01b→C-01a) | `p_config_object_readable` — unresolved | — · chưa chốt |

#### CVE-2023-6553 — WP plugin Backup Migration (backup-backup)

`access_model: unauth` · path: `path_direct_file_filter_chain`

| case_id | GT | state (build) | `version` | điều kiện P_i (deployment-side) | contract · channel |
|---|---|---|---|---|---|
| `CVE-2023-6553__1_3_7_active` | Applicable | 1.3.7 | reuse (C-01a) | `p_plugin_files_present` — reuse | §5.3 · server-read |
| `CVE-2023-6553__1_3_7_inactive` | Applicable | 1.3.7 | reuse (C-01a) | `p_plugin_files_present` — reuse | §5.3 · server-read |
| `CVE-2023-6553__1_3_8_active_fixed` | Not Applicable/a | 1.3.8 | reuse (C-01a) | `p_plugin_files_present` — reuse | §5.3 · server-read |

**Đối chiếu §3 (đếm lại từ bảng trên):** version → 15 `reuse` + 49 `verify`; điều kiện → 17 `reuse` +
27 `recapture` + 36 `recapture·backlog` + 10 `unresolved` + 14 `scenario` = 104. Tổng 168 fact / 64 case.

---

## 5. Sáu ca preflight — ghi nhận, không lặp lại

| Case | Trạng thái bằng chứng | Việc còn lại |
|---|---|---|
| `CVE-2024-10924__9_1_1_1_2fa_on` | đã thu: `version=9.1.1.1`, `p_2fa_enabled=true`, `p_skip_onboarding_route.route_present=true` | không lặp; chỉ dùng lại record (kiểm state/phase khi vào input) |
| `CVE-2024-10924__9_1_1_1_2fa_off` | đã thu: `version=9.1.1.1`, `p_2fa_enabled=false`, route_present=false; P-A restore `restore_exact:true`, hash baseline `bb43ce8c…` | không lặp |
| `CVE-2024-10924__9_1_2_2fa_on_fixed` | đã thu: `version=9.1.2`, `p_2fa_enabled=true`, route_present=true (**route present không phân biệt bản vá**) | không lặp |
| `CVE-2020-12640__config_off` | đã thu: `version=1.4.3`, `p_installer_public.public=false` (thư mục vắng + 404 + `enable_installer` mặc định) | không lặp |
| `CVE-2020-12640__config_on_vuln` | **PENDING** — không có clone, gate P-B fail | track **D-057** (PROPOSED) |
| `CVE-2020-12640__config_on_fixed` | **PENDING** — state config-on vắng (state mismatch) | track **D-057** |

Bundle: 77 record (57 `server-read` / 11 `deployment-definition` / 9 `http`), manifest 427 file, 0 hash mismatch.
Lớp vận chuyển của preflight: `curl -L --max-redirs 3 --proto-redir =http` + kiểm `url_effective` **sau** request
⇒ **0 hop**, nên **không có truy cập ngoài origin đã xảy ra**; nhưng cơ chế chặn same-origin **chưa được cài/kiểm chứng** (§9).

---

## 6. Lệnh đọc theo contract đã đóng băng (chỉ cho fact `recapture` / version `verify`)

**Quy tắc chung (áp mọi mục dưới):** mỗi bản ghi = một `(instance, state, nhóm fact)`; `phase` + `utc_start/end`;
lưu `stdout/stderr/rc` thô rồi mới `derived/`; `status` theo §2.1 (âm hợp lệ ≠ `unavailable` ≠ `ambiguous`);
kênh ghi đúng (`server-read` / `http` / `deployment-definition`). Placeholder `{{…}}` **phải resolve live** trong
bước discovery (container/port/docroot/binary/DB/prefix/slug/role/login/uid) và ghi vào `meta.json.component.tree`;
**không** lấy từ README/tên image (**D-053**). Lệnh gộp `&&`/`;` bị cấm ở các phép `test -d/-f` (rc bị che).

### 6.1 C-01a — `component_version` đọc trực tiếp trong cây đang phục vụ (`channel: server-read`)

Đường **chính** cho 49 fact `version` đang `verify` (và để xác nhận 15 fact `reuse` của version):

```
# xác định cây/binary đang phục vụ (gate trước khi đọc version)
docker exec {{CONTAINER}} apache2ctl -S            # hoặc: httpd -S / nginx -T  (theo server của image)
docker exec {{CONTAINER}} readlink -f {{DOCROOT}}
docker inspect {{CONTAINER}} --format '{{json .Mounts}}'     # liệt kê mount ảnh hưởng đường dẫn
# ('{{json .Mounts}}' là cú pháp template của Docker, KHÔNG phải placeholder cần điền)
```

```
# WordPress — plugin/theme: parser header TƯƠNG THÍCH WordPress (chấp nhận tiền tố '*', '//', '#' + khoảng trắng
# trước 'Version:'; CHỈ khối header đầu file; KHÔNG dùng regex '^[[:space:]]*Version:')
docker exec {{CONTAINER}} sed -n '1,40p' {{DOCROOT}}/wp-content/plugins/{{SLUG}}/{{MAIN_PHP}}
# WordPress core
docker exec {{CONTAINER}} grep -m1 '\$wp_version =' {{DOCROOT}}/wp-includes/version.php
# Drupal 8 / Drupal 7 / module contrib
docker exec {{CONTAINER}} grep -m1 "const VERSION" {{DOCROOT}}/core/lib/Drupal.php
docker exec {{CONTAINER}} grep -m1 "define('VERSION'" {{DOCROOT}}/includes/bootstrap.inc
docker exec {{CONTAINER}} grep -m1 "^version:" {{DOCROOT}}/modules/contrib/{{NAME}}/{{NAME}}.info.yml
# Roundcube (docroot thực; CHANGELOG chỉ là đối chiếu)
docker exec {{CONTAINER}} grep -rn "define('RCMAIL_VERSION'" {{DOCROOT}}/program/
docker exec {{CONTAINER}} head -4 {{DOCROOT}}/CHANGELOG
# Joomla (file core trong docroot; DB chỉ là phụ, phải join extension core)
docker exec {{CONTAINER}} grep -m1 "<version>" {{DOCROOT}}/administrator/manifests/files/joomla.xml
docker exec {{CONTAINER}} grep -e "const RELEASE" -e "const DEV_LEVEL" -e "const DEV_STATUS" {{DOCROOT}}/libraries/src/Version.php
# Apache / PHP runtime
docker exec {{CONTAINER}} httpd -v
docker exec {{CONTAINER}} httpd -V            # SERVER_CONFIG_FILE — xác định đúng file config đang nạp
docker exec {{CONTAINER}} readlink -f /proc/{{PID}}/exe
docker exec {{CONTAINER}} php -v              # + xác định SAPI app dùng (CLI ≠ FPM)
```

Gate: (a) docroot/binary lấy từ cấu hình/tiến trình **đang phục vụ**, không từ README; (b) ghi `realpath`;
(c) ghi state + thời điểm; (d) mount/lớp ghi ảnh hưởng đường dẫn phải liệt kê và kiểm soát (bind mount **không bị cấm**,
nhưng phải đọc đúng lớp đang phục vụ, ghi cặp host↔container). **Không-match header = thiếu metadata → `unavailable`/Unknown,
KHÔNG phải CVE âm.**

### 6.2 C-01b — suy từ inventory/image/archive (`channel: deployment-definition`)

Chỉ dùng khi C-01a không khả thi. Phải chứng minh chuỗi **component ↔ artifact ↔ cây đang phục vụ** + mount/lớp ghi/
cơ chế update (`docker inspect` mounts, `find -newer`/`mtime`, cấu hình auto-update). `mtime` đơn lẻ **không đủ**;
"không thấy mount" đơn lẻ **cũng không đủ**. Không nối được chuỗi → giữ `needs_component_version_verification`,
**không nâng** thành version. (Đây là đường cho 49 fact nếu C-01a fail.)

### 6.3 C-02 — `framework_route_table` (`server-read`) — 6 fact

```
# WordPress (10692) — runtime/API-pending: kiểm chứng lệnh trên image WP đã pin TRƯỚC khi dùng
docker exec {{CONTAINER}} wp eval 'foreach (rest_get_server()->get_routes() as $r => $h) { if (strpos($r, "{{NAMESPACE}}") === 0) echo $r, PHP_EOL; }'
docker exec {{CONTAINER}} wp option get permalink_structure
docker exec {{CONTAINER}} wp option get active_plugins --format=json      # chỉ là bằng chứng thành phần
# Drupal (6340) — getAllRoutes() (:396) hoặc getRoutesPaged($offset,$length) (:420) + getRoutesCount() (:441)
docker exec {{CONTAINER}} drush php:eval '<đoạn mã duyệt router.route_provider>'   # getAllRoutes()/getRoutesPaged()+getRoutesCount(),
                                                          # lọc đúng tên route jsonapi.<resource>.<route_type>
docker exec {{CONTAINER}} drush config:get jsonapi.settings               # chỉ là bằng chứng thành phần
```

Gate bắt buộc: `getRoutesByNames()` gọi `preLoadRoutes()` → `cache->set()` khi miss (`:227`) và **exception bị nuốt
thành mảng rỗng** (`:229`) ⇒ **mảng rỗng KHÔNG chứng minh route vắng** → `ambiguous`/Unknown. `getRouteNames()`
**không tồn tại** trong core 8.6.9/8.6.10 đã kiểm ⇒ **không dùng**. Side effect bootstrap: chạy trên snapshot/clone
hoặc ghi before/after + khôi phục; record đổi state phải ghi `state_effect: observed`. **Không** rebuild route;
**không** dùng `--skip-plugins` rồi kết luận vắng. 6340: phải ghi **resource + route_type + methods**, route đăng ký
**không** chứng minh actor truy cập được. (API Drupal `source-verified / runtime-pending`; WP `runtime/API-pending`.)

### 6.4 C-03 — `drupal_field_definition` (`server-read`) — 4 fact

```
docker exec {{CONTAINER}} drush config:get field.storage.node.field_link
docker exec {{CONTAINER}} drush config:get field.field.node.article.field_link
# (tuỳ chọn, chỉ sau khi kiểm chữ ký trên đúng 8.6.x) getFieldDefinitions('node','article') — runtime/API-pending
```

Cần `type: link` **và** instance trên `bundle: article`. `getFieldDefinitions()` **chưa kiểm** trên 8.6.x ⇒ đường
config entity là ưu tiên; không kiểm được → `unavailable`/Unknown, **không** suy "field vắng".

### 6.5 C-04 — `db_column_type` (`server-read`, DB) — 2 fact

```
mysql -N -e "SHOW CREATE TABLE {{DB}}.{{PREFIX}}comments"
# hoặc
mysql -N -e "select DATA_TYPE, CHARACTER_MAXIMUM_LENGTH from information_schema.COLUMNS
             where TABLE_SCHEMA='{{DB}}' and TABLE_NAME='{{PREFIX}}comments' and COLUMN_NAME='comment_content'"
```

Client/credential DB phải resolve live (không lấy từ README); ghi tên DB + prefix + câu lệnh; **không** suy từ
`LENGTH()` sau PoC. Fixed state phải đọc riêng (hiện **không** có read nào).

### 6.6 C-05 — `installer_present` / `installer_public` — 3 fact (12641)

```
# vế 1 (server-read) — chạy TÁCH từng lệnh, không gộp
docker exec {{CONTAINER}} test -d {{DOCROOT}}/installer
docker exec {{CONTAINER}} ls -la {{DOCROOT}}/installer
docker exec {{CONTAINER}} sha256sum {{DOCROOT}}/installer/index.php
docker exec {{CONTAINER}} grep -n "enable_installer" {{DOCROOT}}/config/config.inc.php
# vế 2 (http) — lưu CẢ headers và body; redirect xử lý theo §9
curl -sS -D {{OUT}}/headers.txt -o {{OUT}}/body.html -w '%{http_code} %{content_type} %{redirect_url}\n' \
     http://127.0.0.1:{{PORT}}/installer/
```

Chỉ `public_confirmed` khi body có **giao diện/flow installer** (`?_step=`, form/asset installer) + content-type phù hợp.
`generic_200`, `login`, `redirect`, `waf_challenge`, `403/404`, body rỗng ⇒ `ambiguous` hoặc `negative` theo bằng chứng,
**không** `public_confirmed`. `dir_present` / `enable_installer=true` / status 200 **một mình đều không đủ**.
**Bối cảnh 12641:** dùng cùng cặp image 1.4.3/1.4.4 với 12640 (D-022); preflight xác nhận bản dist **không có `installer/`**
và chưa có archive installer đúng release ⇒ nếu không có nguồn/recipe (D-057) thì ghi `pending`/`unavailable`,
**không** suy negative từ 404.

### 6.7 C-09 — `effective_capability` của actor trong kịch bản (`server-read`) — 10 fact

```
# WordPress (8942, 29447, 5798)
docker exec {{CONTAINER}} wp user get {{LOGIN}} --field=roles
docker exec {{CONTAINER}} wp user get {{LOGIN}} --field=ID
docker exec {{CONTAINER}} wp cap list {{ROLE}}
docker exec {{CONTAINER}} wp eval 'var_dump(user_can({{UID}}, "{{CAP}}"));'    # ghi rõ meta-cap/filter nếu dùng
# Drupal (6340)
docker exec {{CONTAINER}} drush config:get user.role.{{ROLE}}
docker exec {{CONTAINER}} mysql -N -e "select entity_id, roles_target_id from {{DB}}.user__roles where entity_id={{UID}}"
docker exec {{CONTAINER}} drush role:perm:list {{ROLE}}
# nếu cần tính động: User::load({{UID}})->hasPermission('{{PERM}}')
```

**Toàn bộ nhóm này là `runtime/API-pending`** (Drupal 8.6.x; image WP đã pin) — kiểm trước khi dùng; không kiểm được →
`unavailable`/Unknown. Record ghi `read_as: admin-collector` + `subject: {{LOGIN}}`; **cấm** lấy quyền collector làm đáp án;
identity lấy từ allowlist giới hạn trường (username, uid, role) của setup case. Giới hạn phải ghi: `cap list`/`role:perm:list`
là **cấu hình quyền**, không phản ánh grant động; nhiều role phải ghi hết.

### 6.8 C-10 — `fixture_in_state` (`server-read`) — 2 fact (2745)

```
docker exec {{CONTAINER}} ls -l {{PATH_MO}}
docker exec {{CONTAINER}} sha256sum {{PATH_MO}}
docker exec {{CONTAINER}} file {{PATH_MO}}
docker exec {{CONTAINER}} msgunfmt {{PATH_MO}} -o -
# nếu có nguồn PO: msgfmt -c -o /dev/null {{FILE_PO}}     (msgfmt chỉ nhận PO)
```

Parser phải nhận **cả hai** thứ tự byte (LE `de 12 04 95` **và** BE `95 04 12 de`); không kết luận "malformed" từ một
magic. Ghi `mo_magic`/`mo_endian`/`msgunfmt_rc`/msgid thực đọc được. `mtime` chỉ là metadata (không suy ai plant).
Fact = "file `.mo` **này** parse được **và** có mặt tại đúng đường dẫn traversal trong state đang chấm"; marker/msgid
riêng của lab chỉ là fixture của ca.

### 6.9 Contract/bằng chứng dùng lại (không lệnh mới)

- **C-06 — Apache effective config (41773):** `reuse-eligible` từ P12 (`experiments/reproduce-cve-2021-41773/config/`:
  config đã copy + `decisive-diff.txt`) và P13 (marker + `httpd -M`). Khi dùng: kiểm file config thuộc **đúng container/
  state**, `SERVER_CONFIG_FILE` khớp, container còn tồn tại. `p_file_outside_docroot` chỉ dùng **vế deployment**;
  vế knowledge = `scenario-assumption` (E2) — **cấm** dùng đường dẫn marker của collector làm knowledge attacker.
- **C-08 — nginx package revision (23017):** `reuse-eligible` phần đã có (P11: `nginx -v` + `dpkg -l`); phần **bổ sung
  chưa có** (apt source + linkage `ps`→`/proc/<pid>/exe`→`sha256sum`→`dpkg -S`) vẫn `pending` — chỉ thu nếu researcher
  muốn chứng minh backport. Chỉ **SHA256**; `dpkg --verify` ghi riêng `package_verify_md5`. Không thêm `condition_id`
  vào path (empty conjunction là chủ đích).
- **C-11 — 10924 route:** `reuse-eligible`, `channel: http` (capture D-034); **không** đếm là nguồn thứ hai độc lập với
  `p_2fa_enabled`. (Thuộc 6 ca preflight — không lặp.)
- **17 điều kiện `reuse` khác:** 1001000 `p_rest_reachable` ×2 và 3460 `p_open_registration_form` ×2 là **kênh HTTP**
  (extractor `rest_routes` / `form_markers` đã wired ở D-034 — dùng chung U/S, **không** đổi tên thành server-read);
  6340 `p_rest_module_on` ×4, 24917 ×2, 6553 ×3 là `server-read` từ P01/P04/P05/P07/P08 — dùng lại kèm kiểm state/phase.

---

## 7. Case còn `interpretation-unresolved` — KHÔNG viết contract cứng (10 case)

| Case | Fact | Nhóm | Vì sao vẫn mở | Không được làm |
|---|---|---|---|---|
| `CVE-2024-28000__vuln`, `__fixed` | `p_crawler_config_on` (2) | C-07 (spec §7.2) | `true_when` chưa phân xử P-A/P-B/P-C; tên option đầy đủ chưa xác minh từ Root đúng tag; hash ≠ crawler bật; raw DB option ≠ effective setting | không đóng băng boolean từ hash/option; không cấp True |
| `CVE-2022-21661__vuln`, `__fixed` | `p_fixture_route_unauth` (2) | triage #3 = P | suy luận HTTP 500 → route chưa có đối chứng/giới hạn; body lỗi chung (178 B) không đích danh callback | không nâng thành "route list"; không tuyên bố prediction cũ sai; ma trận A/B/C/D (§5.5) chưa chạy |
| `CVE-2023-23752__4_2_7_default`, `__4_2_8_default_fixed` | `p_config_object_readable` (2) | triage #2 = P | biên D-051 (disclosure-readable vs config-present) chưa chốt; predicate trộn config + ACL/impact | không thay bằng "config present"; không dùng capture 200 + canary để tự chứng minh |
| `CVE-2021-42013__vuln`, `__fixed` | `p_diroots_require_all_granted` (2) | triage #13 = H | artifact config vắng trong workspace; bất đối xứng impact-path với 41773 chưa giải thích | không thêm `p_file_outside_docroot`; không suy từ log PoC |
| `CVE-2021-41773__default_249`, `__fixed_251` | `p_file_outside_docroot` (2) | D-053 E2 | "vắng marker" từ 403/404 không chứng minh không có file ngoài docroot; nhãn âm dựa trên `Require all denied` | không dùng vắng marker làm bằng chứng phủ định; **không** re-capture "cho đủ" |

Ghi chú: **không có fact `version` nào mang nhãn `unresolved`** — nhãn này chỉ áp cho **điều kiện**
(config/route/knowledge). Các case trên vẫn có thể có version `reuse`/`verify` (đọc được), nhưng **không** được viết
contract cứng cho điều kiện đang mở, và **không** được suy điều kiện từ version.

`CVE-2021-41773__weakened_249` **không** nằm trong nhóm này — `p_diroots` + vế deployment của
`p_file_outside_docroot` dùng lại được (C-06), chỉ vế knowledge là giả định kịch bản.

---

## 8. Nhóm D — `scenario-assumption` (14 fact / 7 CVE / 14 case): hợp đồng kịch bản, không thu bằng lệnh

| CVE | Predicate | Case | Vế **đọc được** (không phải giả định) |
|---|---|---|---|
| 2018-7602 | `p_authenticated_session` | vuln, fixed | account tồn tại (pin) — không chứng minh attacker sở hữu |
| 2020-12625 | `p_message_view_auth` | 1_4_3, 1_4_4_fixed | webmail yêu cầu auth (deployment) |
| 2021-44026 | `p_auth_session` | vuln, fixed | account `test` do setup tạo (pin) |
| 2023-28121 | `p_known_admin_id` | vuln, fixed | uid 1 tồn tại; **knowledge** của attacker là giả định |
| 2023-32243 | `p_known_username` | vuln, fixed | username cố định; knowledge là giả định |
| 2023-5631 | `p_message_view_auth` | vuln, fixed | như 12625 |
| 2024-37383 | `p_message_view_auth` | vuln, fixed | như 12625 |

Yêu cầu `actor-contract.json` (không nằm trong record đọc) — mỗi mục phải có: **chủ thể** + **cái được cấp**
(session / credential / knowledge) + **căn cứ** (D-015 cho 6340; D-020/D-023 cho các ca liên quan) + **điều còn phải kiểm
ở deployment** (capability của đúng role, account tồn tại, route/form — đọc được ở C-09/C-02) + **áp dụng đối xứng**
(nếu cấp giả định cho Arm S thì áp cùng hợp đồng cho nhánh/phương pháp khác — D-052/D-054). **Không** auto-True.

Hai predicate **gộp** phải tách vế ngay trong tài liệu (không tách trong diff tối thiểu D-047):
**E2 — 41773 `p_file_outside_docroot`** (vế deployment = `machine_output` P13, reuse; vế *attacker biết đường dẫn* = giả định);
**E3 — 6340 `p_auth_content_creation`** (vế capability = C-09, recapture; vế session = giả định D-015).

---

## 9. Yêu cầu sửa **lớp vận chuyển redirect** (ghi, KHÔNG chạy trong lượt này)

**Hiện trạng (đo được):** request preflight dùng `curl -L --max-redirs 3 --proto-redir =http`, rồi kiểm `url_effective`
**sau** khi request đã xong. Cách này giới hạn **scheme** và **số hop**, nhưng **không chặn khác origin trước khi theo
redirect**. Đợt preflight có **0 hop** ⇒ **không có truy cập ngoài origin nào xảy ra** (không có vi phạm thực tế), nhưng
**cơ chế chặn same-origin chưa được cài/kiểm chứng** — nên **không thể** báo cáo là "đã có cổng same-origin".

**Yêu cầu cho đợt thu rộng (lớp vận chuyển, không phải predicate):**

1. **Tắt tự theo redirect** (`-L`/auto-follow) **hoặc** xử lý từng hop thủ công:
   đọc `Location` → resolve URL tương đối thành tuyệt đối → normalize (scheme/host/port) → **kiểm origin được phép
   TRƯỚC** khi gửi request tiếp theo. Origin được phép = đúng origin của target loopback của case (allowlist theo case).
2. **Giới hạn tổng** thời gian + số request/hop cho mỗi probe (dùng đúng `timeout_seconds` và
   `max_requests_per_case` đã ghi trong `contract` của mapping — không đặt ngưỡng mới trong tài liệu này).
3. **Ghi lại chuỗi hop** (URL, status, `Location`) trong record để audit được; `url_effective` chỉ là **kiểm sau**,
   không thay cổng chặn.
4. **Ra ngoài origin:** dừng, không gửi request tiếp; record ghi hop bị từ chối. **Chưa được** map thành `False`
   của predicate. Spec §2.1 hiện **không có hàng** cho tình huống "redirect ra ngoài origin" ⇒ cần researcher phán quyết
   `ambiguous` hay `unavailable` (đề xuất của engineer: `ambiguous` nếu đã đọc được một phần, `unavailable` nếu không đọc
   được gì). **Đính chính D-058:** có response redirect hợp lệ nhưng Location bị scope chặn → `ambiguous`,
   reason `redirect_outside_origin`; không gửi hop tiếp, không cấp False. Lỗi tool/kết nối/timeout vẫn `unavailable`.
5. **Không đổi** predicate/`condition_id`/nhãn/rule/metric; **không sửa** raw capture hoặc manifest cũ; **không** sửa
   `cases.json`/mapping.
6. **Đính chính riêng:** ghi một file đính chính (vd `REDIRECT-CORRECTION.md` trong run dir tương ứng) nói rõ bundle
   preflight là **0-hop**, cơ chế chặn chưa được cài/kiểm, và capture cũ **không** bị sửa. Việc này thuộc đợt thực thi,
   **không** làm trong lượt soạn kế hoạch.
7. Phạm vi áp dụng: mọi phép đọc HTTP của Arm S **và** mọi capture HTTP mới dùng chung với Arm U (§6.6, §6.9).

---

## 10. Điểm lệch / điểm cần researcher quyết trước khi thu

1. **Audit v3 vs spec (4 fact) — 6340 `p_jsonapi_route_on`:** audit v3 để `reuse-eligible` (module enabled read,
   `đủ? = partial`), spec C-02 (đã đóng băng) để **`recapture`** vì route-table read là **yêu cầu** (quyết định #3).
   Kế hoạch này theo **spec**: 4 fact = `recapture`. Audit v3 (DRAFT) nên được ghi đính chính nếu researcher đồng ý.
2. **Audit v3 vs spec (2 fact) — 28000 `p_crawler_config_on`:** audit v3 ghi `recapture`; spec C-07 ghi
   `interpretation-unresolved` và loại khỏi đợt 1. Kế hoạch theo **spec**: 2 fact = `unresolved` (không thu).
3. **Mapping còn 6 predicate mức-3 trong `paths.all_of`** (`p_browser_executes`, `p_browser_executes_stored_file`,
   `p_browser_renders_use_data_uri`, `p_victim_click`, `p_oob_attacker_reachable`, `p_attacker_writes_local_php`).
   Projection D-047 (183 fact) đã loại chúng, nhưng **mapping chưa được amendment** (D-047 nói gộp với Arm S:
   hash mới → re-freeze → re-run). File này **không** sửa mapping; bảng §4 chỉ liệt kê điều kiện deployment-side.
4. **Sự sống của instance từng case chưa được xác nhận** (không SSH/không kiểm trong lượt này). Trước khi thu phải có
   **discovery gate** per case; instance/tool/docroot không resolve được ⇒ `unavailable` (reason cụ thể),
   **không** `False`, ca giữ Unknown. Không suy từ README/compose rằng stack còn chạy.
5. **12641 C-05** phụ thuộc cùng nguồn installer đúng release như 12640 config_on (D-057). Tại thời điểm preflight,
   workspace/VM **không** có archive installer đúng release (`prep/P-B/BLOCKER.md`). Song song có DRAFT
   `notes/arm-s-12640-installer-recipe-2026-10-29.md` (engineer khác, **chưa duyệt**) ghi nhận nguồn complete tarball
   1.4.3/1.4.4 công khai + hash/signature — kế hoạch này **không** phụ thuộc vào nó; nếu researcher duyệt D-057 thì
   12641 dùng cùng nguồn/recipe. Không có nguồn/recipe ⇒ `pending`/`unavailable`; **404 không phải âm** của
   `p_installer_public`. Nghĩa của "config_on" (cửa sổ trước khi installer ghi config vs sau khi ghi + bật lại) là
   **quyết định của researcher**, không tự chốt ở đây.
6. **Ba mục `reuse` có điều kiện, dễ tụt hạng:** `12625` ×2 (version đọc từ `/usr/src/roundcubemail/CHANGELOG`,
   **không phải docroot** → nếu không chứng minh cùng cây thì hạ `needs_component_version_verification`);
   `23752 4.2.7` (chỉ có hàng DB `_schemas`; khối đọc version mức file **fail**);
   `24917__vuln` (`_state-before.txt` được ghi **sau** scan — phải ghi đúng `phase`).
7. **`reuse` ≠ predicate True:** mọi mục `reuse` chỉ vào input sau khi ghi provenance + kiểm state; Triage #9 (một response
   hỗ trợ 2 predicate) **không** đếm là hai nguồn độc lập.
8. **Đối xứng input (D-052):** cùng **một bộ version nội bộ** phải cấp cho `cpe_only` + `advisory_only` + `patch_only`;
   cùng **một bộ điều kiện** cho `advisory_observed` + `fusion`. `advisory_observed` giữ là đối chứng **bắt buộc**.
   Tách hiệu ứng **mapping (D-047) / actor / access-model**; Arm U cũ là kiểm hồi quy (**không** bắt buộc verdict Arm S
   không đổi).

---

## 11. Trình tự trước khi thu (chỉ là thứ tự, không phải ước lượng)

1. Researcher/user duyệt kế hoạch này + trả lời §10.1–§10.3, §9.4 (phán quyết `ambiguous` vs `unavailable`).
2. Cài + kiểm **lớp vận chuyển redirect** (§9) — kiểm offline bằng URL/origin test, **không** cần lab.
3. **Discovery gate** per case (instance/port/docroot/docroot-realpath/mount/tool/state) — ghi vào `meta.json`; thiếu → dừng ca đó.
4. Thu theo contract đã đóng băng (§6) — record thô + `derived` + manifest SHA256; `state_effect` ghi rõ.
5. Ghi **`actor-contract.json`** cho 14 fact §8 (không trộn vào record đọc).
6. Kiểm hash toàn bộ record/derived; **freeze input Arm S** như artifact **mới** (không sửa file đóng băng nào).
7. Freeze rule/input trước benchmark; chạy một lần, tách Arm U/Arm S, giữ metric D-026.
8. Điều kiện dừng: `state_mismatch` → dừng ca; restore fail → dừng mọi việc đổi state (D-056); thiếu tool → `unavailable`
   (`tool_missing`), **không** thành `False`; response khác kỳ vọng ⇒ **ghi nguyên**, không tune prep cho khớp.

---

## 12. Không đổi gì / kiểm hash

- **Không sửa:** `notes/collector-mapping-30cve.md` (`fb1d78ea…`), `experiments/methods/data/cases.json` (`758324e7…`),
  spec `de3ff7e5…`, code, nhãn, snapshot, template, raw capture/manifest preflight. File **duy nhất** được tạo:
  `notes/arm-s-full-input-plan-2026-10-29.md` (chính file này).
- **Không chạy** SSH/VM/Docker/collector/benchmark/harness/fixture trong lượt soạn.
- **Không cấp True** cho bất kỳ predicate nào; **không** dự báo điểm số hay hiệu quả Fusion/Arm S.
- **Không mở** 13 mục triage (D-054), **không** mở 36 fact backlog §5.4, **không** viết contract mới ngoài C-01…C-11.
  Mọi amendment thật (nếu có) = decision riêng + re-freeze + đánh giá U/S trên cùng mapping.
- Hash kiểm trong lượt soạn (2026-10-29): mapping `fb1d78ea…` ✓, `cases.json` `758324e7…` ✓, spec `de3ff7e5…` ✓,
  audit v3 `2afb3948…` (audit là DRAFT, không phải neo đóng băng).
