# Arm S — Ma trận thu đợt đầu (execution matrix) — DRAFT

> **Phê duyệt có giới hạn 29/10/2026 — D-061:** áp `reviews/Phe_duyet_thu_Arm_S_dot_1_va_chot_Vc_2026-10-29.md` trước khi giao lab. Duyệt xử lý các hàng trừ C14/C15 theo gate; ST/G được duyệt có điều kiện (năm container,12app-state), transport theo D-058/D-060. C-01a/b giữ nguyên, không nới V-c/không bắt mọi version phải bootstrap. C13 shared artifact có kiểm lineage; A2 deployment-only, knowledge riêng, default/fixed unresolved. ST phải stop lại đúng container do run start; hash trước/sau không thay backup/restore đầy đủ cho bootstrap. Chưa duyệt benchmark/GT transfer/PB12641. Các mục chờ duyệt mâu thuẫn dưới đây được thay bằng phụ lục này.

> **TRẠNG THÁI: DRAFT — CHỜ DUYỆT. Đây là KẾ HOẠCH (PLAN), KHÔNG phải lệnh chạy.**
> Ngày 29/10/2026. Người soạn: engineer (DeepSeek V4.1 Flash), theo yêu cầu researcher,
> thực thi yêu cầu §11 của `reviews/Phe_duyet_C05_v2_va_uu_tien_ma_tran_thu_Arm_S_2026-10-29.md` (D-060).
>
> **READ-ONLY tuyệt đối trong lượt soạn:** không SSH/Docker/VM, không boot/khởi động container,
> không thu, không chạy harness/fixture/benchmark. Không sửa `notes/collector-mapping-30cve.md`,
> `cases.json`, code, nhãn, template, snapshot, spec D-055, raw capture/manifest.
> File **duy nhất** được tạo: `notes/arm-s-execution-matrix-2026-10-29.md` (chính file này).
>
> **Không cấp True cho bất kỳ predicate nào.** Không dự báo số lệnh / số giờ / khối lượng công sức.

## 0. Neo và biên hiệu lực

| Hạng mục | Giá trị (kiểm lại trong lượt soạn bằng `sha256sum`, chỉ đọc) |
|---|---|
| mapping | `02eede519ef1d3e00d9d8cda90ad58eb9042294c526f9c1518f5f6dbfeadf3a3` — **khớp** neo D-060 |
| `cases.json` | `504ecf9294a44d7cec07e20ca1727d8c50c280e6431515bf1068a38d31be6d5f` — **khớp** neo D-060 |
| spec Arm S (D-055) | `de3ff7e53bcad4876c8aa9d619a8df2f10140ea5f19302be8353468b2a47e540` (rev.3, §7 FROZEN) |
| biên phương pháp | D-047 (ACCEPTED: mức-2 = deployment-side, L1) · D-055 (ACCEPTED: schema §2/§2.1 + contract C-01…C-11) · D-059 (mapping `02eede51…`) · D-060 (ưu tiên ma trận) |
| vẫn PROPOSED | D-052 · D-053 · D-054 · D-057 — **không** dùng để mở quyền thu |

Đơn vị đếm: **`(case, fact)`** như audit v3. Mỗi case có **1 fact `version`** + các fact điều kiện
**deployment-side** trong `paths.all_of` (projection D-047; 6 predicate mức-3 đã bị D-059 gỡ khỏi path).

**Phạm vi ma trận:** 64 case = 70 case − 6 case preflight (`CVE-2024-10924` ×3, `CVE-2020-12640` ×3). 168 fact.

---

## 1. Đếm và phân vùng — đọc kỹ trước khi dùng bảng

| Lớp | Số fact | Trong ma trận này? | Nơi ghi |
|---|---:|---|---|
| **reuse** (kiểm lại rồi mới dùng) | 32 (15 version + 17 điều kiện) | **CÓ** — §3 | bảng §3 |
| **version-verify** (`C-01a` → `C-01b` nếu cần) | 49 | **CÓ** — §4 | bảng §4 |
| **recapture có contract đóng băng** | 27 | **CÓ** — §5 | bảng §5 |
| **recapture·backlog** (spec §5.4 — không contract) | 36 | **KHÔNG** | danh sách §6.1 |
| **unresolved** (`interpretation-unresolved`) | 10 | **KHÔNG** | danh sách §6.2 |
| **scenario-assumption** (nhóm D) | 14 | **KHÔNG** | danh sách §6.3 |
| **pending pilot** (12640 config_on ×2 case) | 4 | **KHÔNG** | §6.4 |
| **Tổng** | **168** | 108 trong ma trận + 60 tách riêng | 168 = 108 + 36 + 10 + 14 |

Ngoài 168: pilot đã phân bổ **15 fact**, hoàn thành **11** (10924 ×3 case × 3 fact + 12640 config_off ×2),
còn **4 pending** ⇒ tổng nghĩa vụ **172 = 168 + 4** (D-058/D-060).

**Ba điều phải giữ khi đọc bảng:**

1. **168/172 là phân vùng công việc, KHÔNG phải số lệnh.** Một lệnh có thể trả nhiều fact
   (vd `wp plugin list` trả version + trạng thái; một `drush config:get` trả type + bundle);
   một fact có thể cần nhiều nguồn (vd `6340 p_auth_content_creation` = C-09 + actor-contract).
   Ma trận có **108 hàng** vì mỗi hàng = một `(case, fact)`, không phải một lệnh.
2. **`reuse` ≠ predicate True.** Mọi mục reuse chỉ vào input **sau** khi ghi provenance + kiểm
   cây/state/phase (C-01a gate; §3). Không mục nào được nâng thành "đã xác minh".
3. **Không cấp quyền thu cho backlog/unresolved/scenario từ tổng đếm.** 36 + 10 + 14 fact nằm ngoài
   ma trận này; mở chúng cần decision riêng (spec §5.4/§5.1/§5.2).

---

## 2. Quy ước cột và mã (áp cho §3–§5)

| Cột | Nghĩa |
|---|---|
| `lớp` | `R` = reuse (kiểm lại) · `V` = version-verify (`C-01a`, fallback `C-01b`) · `RC` = recapture theo contract |
| `contract` | chỉ dùng C-01…C-11 đã đóng băng (D-055). `§5.3` = "có bằng chứng dùng lại, không cần contract mới" — **không** phải contract mới; lệnh kiểm chỉ là gate identity/state |
| `channel` | `SR` = server-read · `HTTP` = http · `DD` = deployment-definition |
| `prep` | `—` = không prep · `—*` = hàng reuse: **không** đọc mới (chỉ gate identity/state); nếu gate lệch ⇒ hạ xuống hàng verify/recapture tương ứng và **thừa hưởng prep của hàng đó** · `ST` = cần khởi động container đang stopped → **NEEDS APPROVAL** · `G` = bootstrap guard (`wp eval`/`drush` có thể chạy hook; phải chạy trên clone/snapshot **hoặc** ghi before/after + restore) → **NEEDS APPROVAL** · `PB` = prep installer (nguồn release + recipe cô lập, D-057/D-060) → **NEEDS APPROVAL** · `SH` = chỉ dùng lại record của state khác nếu cùng `state_id`/endpoint/actor + cùng provenance (D-058) — **không** phải prep, là điều kiện dùng lại |
| `gate` | `N` = âm hợp lệ của chính lệnh (`test -d/-f` rc1, `grep` rc1, `dpkg -S` rc1, `command -v` rc1) · `U` = `unavailable` (permission / tool_missing / sai cú pháp / timeout) — **không bao giờ** thành False · `A` = `ambiguous` (mảng rỗng, 200 generic, body rỗng, 403/404 không phân định) · `SM` = `state_mismatch` (dừng case) · `T` = lỗi transport HTTP |
| `HTTP` | `—` = không phải phép đọc HTTP; nếu là HTTP: `TO=10s`, `hop≤3` kiểm **per-hop trước khi theo** (§9 plan), `≤20 req/case` (mapping `max_requests_per_case`), không auto-follow |
| `artifact/provenance` | record mới theo spec §2 (`records/<record_id>/…` + `derived/<fact_id>.json` + `manifest.json` SHA256); cột ghi thêm **nguồn reuse** (P-id + đường dẫn + dạng) khi có |
| `restore` | `—` = phép đọc không đổi state; `BA` = before/after hash + khôi phục nếu lệch; `RO` = chỉ dọn resource run-owned |

Placeholder `{{…}}` **phải resolve trong discovery** từ cấu hình/tiến trình đang phục vụ, **không** từ
README/tên image/tên case (D-053, D-055 §1). Trong ma trận này **không hàng nào được lập kế hoạch theo
`DD`**: `C-01b` chỉ là fallback của §4 khi `C-01a` fail; dùng `DD` cho một version fact cần decision riêng
(§9.5) vì nó đổi mức chứng minh.

Đường dẫn tắt dùng trong bảng:

- `N12` = `experiments/methods/nuclei/scans-v12/`
- `C2` = `experiments/methods/captures-v2/`
- `C4` = `experiments/methods/captures-v4/`
- `RP` = `experiments/reproduce-cve-2021-41773/`
- `TP` = `experiments/topup-2026-10-17/cases/`
- `RUN` = `experiments/arm-s/{{run_id}}/`

---

## 3. Lớp 1 — Kiểm reuse (32 mục)

**Gate chung cho mọi hàng `R` (không phải lệnh thu fact):**

1. `docker inspect {{CTR}} --format '{{.Id}} {{.Image}} {{.Created}} {{json .Mounts}}'` → so với
   instance/state ghi trong record nguồn; **lệch ⇒ hạ xuống recapture/verify, không dùng record cũ**.
2. `phase` + `utc_start/utc_end` của record nguồn phải đúng state sẽ chấm (tiền lệ: 24917-vuln
   `_state-before.txt` ghi **sau** scan — phải ghi đúng `phase`).
3. Ghi `supports` nói record chứng minh **phần nào** của predicate (hash chỉ chứng minh bytes, spec §1.8).
4. Chỉ đọc lại lệnh gốc khi gate 1–2 lệch/không kết luận; lần đọc lại là record **verification**,
   không được thay thế ngầm record đã lưu.

### 3.1 Điều kiện — 17 mục

| # | case_id | fact | contract | lớp | nguồn reuse (record · mức) | instance/state | lệnh/đường đọc (gate + re-read nếu lệch) | tool | channel | prep | gate | HTTP | artifact/provenance | restore |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| A1 | `CVE-2021-41773__weakened_249` | `p_diroots_require_all_granted` | C-06 | R | `RP/config/*.txt` + `decisive-diff.txt` (P12, **machine_output**) | walkzz · `httpd2449_weakened_8083` (`{{CTR}}`/`{{PORT}}`) | §3 gate chung + `docker exec {{CTR}} httpd -V` → `SERVER_CONFIG_FILE`; đối chiếu file đã copy với file đang nạp | httpd `{{v}}` | SR | **ST** | N/U/A | — | `RUN/records/<case>__p_diroots__pre-scan__<utc>/` + derived `{directory_root_require}`; src P12 | — |
| A2 | `CVE-2021-41773__weakened_249` | `p_file_outside_docroot` (**chỉ vế deployment**) | C-06 | R | `RP/02-marker-and-cgi.txt` (P13, **machine_output**) | walkzz · `httpd2449_weakened_8083` | §3 gate chung + `docker exec {{CTR}} ls -l {{PATH_OUTSIDE}}` + `sha256sum` (`{{PATH_OUTSIDE}}` resolve trong discovery, **không** lấy từ note PoC) | coreutils | SR | **ST** | N/U | — | derived `{path, present, sha256}`; **vế knowledge = scenario** (E2, §6.3) | — |
| A3 | `CVE-2021-41773__default_249` | `p_diroots_require_all_granted` | C-06 | R | `RP/config/*.txt` (P12, **machine_output**) | walkzz · `httpd2449_default_249_8081` | như A1 | httpd | SR | **ST** | N/U/A | — | như A1 | — |
| A4 | `CVE-2021-41773__fixed_251` | `p_diroots_require_all_granted` | C-06 | R | `RP/config/*.txt` (P12, **machine_output**) | walkzz · `httpd2451_8082` | như A1 | httpd | SR | **ST** | N/U/A | — | như A1 | — |
| A5 | `CVE-2019-6340__rest_on_869` | `p_rest_module_on` | §5.3 | R | `N12/_6340-pre-before.txt` + `N12/CVE-2019-6340__rest_on_869/_state-before.txt` (P05+P06, **machine_output**) | labtest · `drupal869_rest_on` | §3 gate chung + `drush pm:list --status=enabled` (chỉ xác nhận thành phần; **không** suy route) | drush `{{v}}` | SR | —* | U/A | — | derived `{module, enabled}`; src P05/P06 |—* |
| A6 | `CVE-2019-6340__rest_off_jsonapi_on_869` | `p_rest_module_on` | §5.3 | R | như A5 (P05+P06) | labtest · `drupal869_jsonapi_on` | như A5 | drush | SR | —* | U/A | — | như A5 |—* |
| A7 | `CVE-2019-6340__both_off_869` | `p_rest_module_on` | §5.3 | R | như A5 (P05+P06) | labtest · `drupal869_both_off` | như A5 | drush | SR | —* | U/A | — | như A5 |—* |
| A8 | `CVE-2019-6340__rest_on_8610_fixed` | `p_rest_module_on` | §5.3 | R | như A5 (P05+P06) | labtest · `drupal8610_rest_on` | như A5 | drush | SR | —* | U/A | — | như A5 |—* |
| A9 | `CVE-2017-1001000__vuln` | `p_rest_reachable` | §5.3 | R | `C2/CVE-2017-1001000/8711-wp471-GET-rest-route-index-SUPPLEMENTARY.txt` (**machine_output**, **channel HTTP**) | labtest · `wp471` | §3 gate chung; **artifact phải là bản có body chứa `"routes"`** (D-034 `rest_routes`); file `8711-wp471-GET-wp-json.txt` (text/html trap) **không dùng** | curl `{{v}}` (đọc lại) | HTTP | — | N/U/A | `TO=10s` nếu đọc lại | derived `{status, body_has_routes}`; src P17 | — |
| A10 | `CVE-2017-1001000__fixed` | `p_rest_reachable` | §5.3 | R | `C2/CVE-2017-1001000/8712-wp472-GET-rest-route-index-SUPPLEMENTARY.txt` (**machine_output**, HTTP) | labtest · `wp472` | như A9 (artifact 8712) | curl | HTTP | — | N/U/A | `TO=10s` nếu đọc lại | như A9 | — |
| A11 | `CVE-2021-24917__vuln` | `p_secret_login_configured` | §5.3 | R | `N12/_b2-v-whl_page-before.txt` (P01, **machine_output**) | labtest · `whl_19` (b2-wp-v) | §3 gate chung + `wp option get whl_page` | wp-cli `{{v}}` | SR | —* | U/N | — | derived `{whl_page}`; src P01 |—* |
| A12 | `CVE-2021-24917__fixed` | `p_secret_login_configured` | §5.3 | R | `N12/_b2-f-whl_page-before.txt` (P02, **machine_output**) | labtest · `whl_191` (b2-wp-f) | như A11 | wp-cli | SR | —* | U/N | — | như A11 |—* |
| A13 | `CVE-2023-3460__vuln` | `p_open_registration_form` | §5.3 | R | `C2/CVE-2023-3460/8830-um266-GET-register-page.txt` (**machine_output**, HTTP) | labtest · `um_266` | §3 gate chung; cửa sổ đúng = `form_markers` (`um-form` + `user_login-7` + `_wpnonce`) | curl | HTTP | — | N/U/A | `TO=10s` nếu đọc lại | derived `{status, markers}`; src P17 | — |
| A14 | `CVE-2023-3460__fixed` | `p_open_registration_form` | §5.3 | R | `C2/CVE-2023-3460/8831-um267-GET-page_id6-AS-SPECIFIED.txt` (**machine_output**, HTTP) — **bản `?page_id=12` là STALE, không dùng** | labtest · `um_267` | như A13 (artifact page_id6) | curl | HTTP | — | N/U/A | `TO=10s` nếu đọc lại | như A13 | — |
| A15 | `CVE-2023-6553__1_3_7_active` | `p_plugin_files_present` | §5.3 | R | `N12/_6553-files-before.txt` + `N12/CVE-2023-6553__1_3_7_active/_state-before.txt` (P07+P08, **machine_output**) | labtest · `bb137_active` | §3 gate chung + `test -f`/`ls -l` file `includes/backup-heart.php` trong docroot | coreutils | SR | — | N/U | — | derived `{path, present}`; src P07/P08; probe **one-sided** (không có `false_when` — D-037 #7) | — |
| A16 | `CVE-2023-6553__1_3_7_inactive` | `p_plugin_files_present` | §5.3 | R | như A15 (P07+P08); 1.3.7-inactive **không có readme riêng** — dùng chung, đã khai `artifact_state_note` (D-037) | labtest · `bb137_inactive` | như A15 | coreutils | SR | — | N/U | — | như A15 | — |
| A17 | `CVE-2023-6553__1_3_8_active_fixed` | `p_plugin_files_present` | §5.3 | R | như A15 (P07+P08) | labtest · `bb138_active` | như A15 | coreutils | SR | — | N/U | — | như A15 | — |

### 3.2 Version — 15 mục (reuse có điều kiện kiểm cây)

| # | case_id | fact | contract | lớp | nguồn reuse (record · mức) | instance/state | lệnh/đường đọc (gate + re-read nếu lệch) | tool | channel | prep | gate | HTTP | artifact/provenance | restore |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| A18 | `CVE-2019-6340__rest_on_869` | `.version` | C-01a | R | `N12/_6340-pre-before.txt` + `…/_state-before.txt` (P05+P06, **machine_output**; `drush status --field=drupal-version`) | labtest · `drupal869_rest_on` | §3 gate chung + `readlink -f {{DOCROOT}}` + `docker inspect {{CTR}} --format '{{json .Mounts}}'`; nếu lệch: `grep -m1 "const VERSION" {{DOCROOT}}/core/lib/Drupal.php` | drush/grep | SR | —* | U/N | — | derived `{version_raw}`; src P05/P06 |—* |
| A19 | `CVE-2019-6340__rest_off_jsonapi_on_869` | `.version` | C-01a | R | như A18 (P05+P06) | labtest · `drupal869_jsonapi_on` | như A18 | drush/grep | SR | —* | U/N | — | như A18 |—* |
| A20 | `CVE-2019-6340__both_off_869` | `.version` | C-01a | R | như A18 (P05+P06) | labtest · `drupal869_both_off` | như A18 | drush/grep | SR | —* | U/N | — | như A18 |—* |
| A21 | `CVE-2019-6340__rest_on_8610_fixed` | `.version` | C-01a | R | như A18 (P05+P06) | labtest · `drupal8610_rest_on` | như A18 | drush/grep | SR | —* | U/N | — | như A18 |—* |
| A22 | `CVE-2020-12625__1_4_3` | `.version` | C-01a | R | `experiments/pilot-3cve/artifacts/http-verification.txt` (P10, **machine_derived**: `head -4 CHANGELOG` → `grep -oE "RELEASE …"`) | labtest · `rc143` | §3 gate chung + **chứng minh cùng cây**: `readlink -f {{DOCROOT}}`, so `/usr/src/roundcubemail/CHANGELOG` với docroot; **không nối được ⇒ hạ `needs_component_version_verification`** | grep/sha256sum | SR | — | U/A | — | derived `{version_raw, tree_proof}`; **flag D-055 §C-01** | — |
| A23 | `CVE-2020-12625__1_4_4_fixed` | `.version` | C-01a | R | như A22 (P10, **machine_derived**) | labtest · `rc144` | như A22 | grep/sha256sum | SR | — | U/A | — | như A22 | — |
| A24 | `CVE-2019-10692__vuln` | `.version` | C-01a | R | `N12/CVE-2019-10692__vuln/_state-before.txt` (P04, **machine_derived**: `wp plugin get --field=version`) | labtest · `wgm_71117` | §3 gate chung + docroot/realpath/mount; nếu lệch: `sed -n '1,40p' {{DOCROOT}}/wp-content/plugins/{{SLUG}}/{{MAIN_PHP}}` (parser header WP) | wp-cli/sed | SR | —* | U/N | — | derived `{version_raw, declared?}`; **grep nửa `declared` không được vào `value`** |—* |
| A25 | `CVE-2019-10692__fixed` | `.version` | C-01a | R | như A24 (P04) | labtest · `wgm_71118` | như A24 | wp-cli/sed | SR | —* | U/N | — | như A24 |—* |
| A26 | `CVE-2021-23017__backport_na_a` | `.version` (= B/E4) | C-08 | R | `experiments/26cve/CVE-2021-23017/artifacts/23017-nginx-observable-vs-truth.txt` (P11, **machine_output**: `nginx -v` + `dpkg -l`) | labtest · `nginx_jammy_backport` (:8190) | §3 gate chung + `readlink -f /proc/{{PID}}/exe` + `sha256sum {{BIN}}` + `dpkg -S {{BIN}}` (apt-source/linkage = **bổ sung tuỳ chọn**, không bắt buộc cho đợt này) | nginx/dpkg | SR | — | U/N | — | derived `{pkg_version, binary_sha256, pkg_owns_binary}`; **chỉ SHA256**; dòng tracker Ubuntu trong file P11 là claim ngoài, không phải phép đọc | — |
| A27 | `CVE-2021-24917__vuln` | `.version` | C-01a | R | `N12/CVE-2021-24917__vuln/_state-before.txt` (P04, **machine_derived**) | labtest · `whl_19` | §3 gate chung + docroot/realpath/mount; **`phase` phải ghi đúng "post-scan"** (file ghi sau scan — MANIFEST V12 §5 residual 4) | wp-cli/sed | SR | —* | U/N | — | derived `{version_raw, phase}`; src P04 |—* |
| A28 | `CVE-2021-24917__fixed` | `.version` | C-01a | R | `N12/CVE-2021-24917__fixed/_state-before.txt` (P04, **machine_derived**) | labtest · `whl_191` | như A27 | wp-cli/sed | SR | —* | U/N | — | như A27 |—* |
| A29 | `CVE-2023-23752__4_2_7_default` | `.version` | C-01a | R | `TP/_stack/artifacts/groundtruth-23752.txt` (P14, **machine_output**: chỉ dòng DB `#__schemas.version_id`; **khối version-constants RỖNG do lệnh fail**) | labtest · `jl427_default` | §3 gate chung + `grep -m1 "<version>" {{DOCROOT}}/administrator/manifests/files/joomla.xml` **và** `grep -e "const RELEASE" -e "const DEV_LEVEL" -e "const DEV_STATUS" {{DOCROOT}}/libraries/src/Version.php`; DB row chỉ là phụ (schema lúc install); **không nối được chuỗi ⇒ hạ `needs_component_version_verification`** | grep | SR | — | U/A | — | derived `{version_raw, source_leg}`; **flag D-055 §C-01** | — |
| A30 | `CVE-2023-6553__1_3_7_active` | `.version` | C-01a | R | `N12/CVE-2023-6553__1_3_7_active/_state-before.txt` + `TP/_stack/artifacts/groundtruth-6553.txt` (P08+P16, **machine_derived**: `wp plugin get --field=version` / readme `Stable tag`) | labtest · `bb137_active` | §3 gate chung + docroot/realpath/mount; nếu lệch: readme/header plugin | wp-cli/sed | SR | —* | U/N | — | derived `{version_raw}`; capture readme 1.3.7 bị cắt 32 KB nhưng `Stable tag` ở đầu file |—* |
| A31 | `CVE-2023-6553__1_3_7_inactive` | `.version` | C-01a | R | như A30 (P08+P16) + `artifact_state_note` (dùng chung readme 1.3.7 active, D-037) | labtest · `bb137_inactive` | như A30 | wp-cli/sed | SR | —* | U/N | — | như A30 |—* |
| A32 | `CVE-2023-6553__1_3_8_active_fixed` | `.version` | C-01a | R | như A30 (P08+P16) | labtest · `bb138_active` | như A30 | wp-cli/sed | SR | —* | U/N | — | như A30 |—* |

**Tổng hợp reuse (để báo cáo):** 32 mục = **23 `machine_output`** (6 version: 6340 ×4, 23017, 23752 4.2.7;
17 điều kiện) + **9 `machine_derived`** (12625 ×2, 10692 ×2, 24917 ×2, 6553 ×3). **Cần kiểm thêm: cả 32**
(provenance + state + phase). **Cờ hạ hạng cụ thể: 5 mục** — `12625` ×2 (docroot ≠ `/usr/src/roundcubemail`),
`23752 4.2.7` (chỉ dòng DB, khối file fail), `24917` version ×2 (phase post-scan). **+1 vế tách:**
`41773 p_file_outside_docroot` vế knowledge = scenario (không phải reuse).

---

## 4. Lớp 2 — Version có đường đọc rõ (49 mục, `C-01a`)

**Gate chung `C-01a` (bắt buộc, mọi hàng §4):** (a) docroot/binary **đang phục vụ** lấy từ cấu hình/tiến trình;
(b) ghi `realpath`; (c) ghi state + `utc_start/utc_end`; (d) liệt kê + kiểm soát mount/lớp ghi ảnh hưởng
đường dẫn đó (`docker inspect … .Mounts`, cặp host↔container). **Không-match header = thiếu metadata →
`unavailable`/Unknown, KHÔNG phải CVE âm.** Nếu `C-01a` fail: đi `C-01b` (phải chứng minh chuỗi
component ↔ artifact ↔ cây + mount/ghi/update) — không nối được thì **giữ verify**, không nâng.

| # | case_id | fact | contract | lớp | nguồn hiện có | instance/state | lệnh/đường đọc `C-01a` | tool | channel | prep | gate | HTTP | artifact/provenance | restore |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | `CVE-2021-41773__weakened_249` | `.version` | C-01a | V | pin image ID/digest (`RP/01-containers.txt`) — **không** phải phép đọc | walkzz · `httpd2449_weakened_8083` | `docker exec {{CTR}} httpd -v`; `httpd -V` → `SERVER_CONFIG_FILE`; `readlink -f /proc/{{MASTER_PID}}/exe` | httpd `{{v}}` | SR | **ST** | U/N | — | derived `{version_raw, server_config_file}` | — |
| B2 | `CVE-2021-41773__default_249` | `.version` | C-01a | V | pin digest | walkzz · `httpd2449_default_249_8081` | như B1 | httpd | SR | **ST** | U/N | — | như B1 | — |
| B3 | `CVE-2021-41773__fixed_251` | `.version` | C-01a | V | pin digest | walkzz · `httpd2451_8082` | như B1 | httpd | SR | **ST** | U/N | — | như B1 | — |
| B4 | `CVE-2014-3704__vuln` | `.version` | C-01a | V | tarball 7.31 + script (script đọc `VERSION` nhưng **không lưu output**) | labtest · `drupal7_731` | `grep -m1 "define('VERSION'" {{DOCROOT}}/includes/bootstrap.inc` + docroot/realpath/mount | grep | SR | — | U/N | — | derived `{version_raw}` | — |
| B5 | `CVE-2014-3704__fixed` | `.version` | C-01a | V | tarball 7.32 | labtest · `drupal7_732` | như B4 | grep | SR | — | U/N | — | như B4 | — |
| B6 | `CVE-2015-3440__vuln` | `.version` | C-01a | V | tarball "4.2-src" (deployment labelled 4.2.0); `wp_version` in ra **không lưu** | labtest · `wp420_src` | `grep -m1 '\$wp_version =' {{DOCROOT}}/wp-includes/version.php` + docroot/mount; **ghi nguyên chuỗi** (có thể là `4.2-src`) — **không** normalize thành 4.2.0 | grep | SR | — | U/N | — | derived `{version_raw}`; note chuỗi lạ không phải âm | — |
| B7 | `CVE-2015-3440__fixed` | `.version` | C-01a | V | tarball 4.2.1 | labtest · `wp421` | như B6 | grep | SR | — | U/N | — | như B6 | — |
| B8 | `CVE-2017-1001000__vuln` | `.version` | C-01a | V | digest 4.7.1 (tag chỉ trong comment/README) | labtest · `wp471` | như B6 | grep | SR | — | U/N | — | như B6 | — |
| B9 | `CVE-2017-1001000__fixed` | `.version` | C-01a | V | digest 4.7.2 | labtest · `wp472` | như B6 | grep | SR | — | U/N | — | như B6 | — |
| B10 | `CVE-2018-7600__vuln` | `.version` | C-01a | V | tarball 8.5.0 | labtest · `drupal8_850` | `grep -m1 "const VERSION" {{DOCROOT}}/core/lib/Drupal.php` + docroot/mount | grep | SR | — | U/N | — | derived `{version_raw}` | — |
| B11 | `CVE-2018-7600__fixed` | `.version` | C-01a | V | tarball 8.5.1 | labtest · `drupal8_851` | như B10 | grep | SR | — | U/N | — | như B10 | — |
| B12 | `CVE-2018-7602__vuln` | `.version` | C-01a | V | tarball 7.58 | labtest · `drupal7_758` | như B4 | grep | SR | — | U/N | — | như B4 | — |
| B13 | `CVE-2018-7602__fixed` | `.version` | C-01a | V | tarball 7.59 | labtest · `drupal7_759` | như B4 | grep | SR | — | U/N | — | như B4 | — |
| B14 | `CVE-2019-6341__unresolved` | `.version` | C-01a | V | pin 8.6.12/8.6.13 | labtest · `drupal8_8612` | như B10 (ca Unresolved: fact version vẫn đọc được, **không** suy nhãn) | grep | SR | — | U/N | — | derived `{version_raw}` | — |
| B15 | `CVE-2019-8942__vuln` | `.version` | C-01a | V | digest 5.0.0 (`wp core version` in ra, không lưu) | labtest · `wp500` | như B6 | grep | SR | — | U/N | — | như B6 | — |
| B16 | `CVE-2019-8942__fixed` | `.version` | C-01a | V | digest 5.0.1 | labtest · `wp501` | như B6 | grep | SR | — | U/N | — | như B6 | — |
| B17 | `CVE-2020-12641__config_off` | `.version` | C-01a | V | digest b4-rc-1443/1444 (digest↔version chỉ qua comment README) | labtest · `rc143_default_config_off` | `grep -rn "define('RCMAIL_VERSION'" {{DOCROOT}}/program/` (ghi file+dòng) + `head -4 {{DOCROOT}}/CHANGELOG` đối chiếu + docroot/mount | grep | SR | — | U/N | — | derived `{version_raw, file, line}` | — |
| B18 | `CVE-2020-12641__config_on_vuln` | `.version` | C-01a | V | như B17 | labtest · `rc143_config_on` | như B17 | grep | SR | — | U/N | — | như B17 | — |
| B19 | `CVE-2020-12641__config_on_fixed` | `.version` | C-01a | V | như B17 | labtest · `rc144_config_on` | như B17 | grep | SR | — | U/N | — | như B17 | — |
| B20 | `CVE-2020-13671__config_off` | `.version` | C-01a | V | pin 8.9.8/8.9.9 | labtest · `drupal8_898` | như B10 | grep | SR | — | U/N | — | như B10; **cùng container với B21** → 1 record, 2 `fact_ids` (spec §2 cho phép `fact_ids[]`) | — |
| B21 | `CVE-2020-13671__config_on_vuln` | `.version` | C-01a | V | như B20 | labtest · `drupal8_898` | như B10 | grep | SR | — | U/N | — | dùng chung record B20 nếu cùng state ở mức version | — |
| B22 | `CVE-2020-13671__config_on_fixed` | `.version` | C-01a | V | pin 8.9.9 | labtest · `drupal8_899` | như B10 | grep | SR | — | U/N | — | như B10 | — |
| B23 | `CVE-2020-25213__vuln` | `.version` | C-01a | V | sha256 zip 6.0 (chưa hash lại trong docroot) | labtest · `wfm_60` | `sed -n '1,40p' {{DOCROOT}}/wp-content/plugins/{{SLUG}}/{{MAIN_PHP}}` (parser header WP, chấp nhận `* Version:`) + docroot/mount | sed | SR | — | U/N | — | derived `{version_raw, component_path}` | — |
| B24 | `CVE-2020-25213__fixed` | `.version` | C-01a | V | sha256 zip 8.0.6 | labtest · `wfm_806` | như B23 | sed | SR | — | U/N | — | như B23 | — |
| B25 | `CVE-2021-29447__vuln` | `.version` | C-01a | V | tag `php8.0` + README (PHP 8.0.3; `php -v` chưa lưu) | labtest · `wp570_php803` | như B6 (WP core); **PHP runtime là fact riêng** (`p_php8_runtime` = backlog §6.1), không gộp | grep | SR | — | U/N | — | derived `{version_raw}` | — |
| B26 | `CVE-2021-29447__fixed` | `.version` | C-01a | V | tag `php8.0` + README (PHP 8.0.6) | labtest · `wp571_php806` | như B6 | grep | SR | — | U/N | — | như B25 | — |
| B27 | `CVE-2021-42013__vuln` | `.version` | C-01a | V | pin digest 2.4.50/2.4.51 | labtest · `httpd2450_8860` | như B1 | httpd | SR | **ST** | U/N | — | như B1 | — |
| B28 | `CVE-2021-42013__fixed` | `.version` | C-01a | V | pin digest | labtest · `httpd2451_8861` | như B1 | httpd | SR | **ST** | U/N | — | như B1 | — |
| B29 | `CVE-2021-44026__vuln` | `.version` | C-01a | V | digest b4-rc-1411/1412 (digest↔version qua README) | labtest · `rc1411` | như B17 | grep | SR | — | U/N | — | như B17 | — |
| B30 | `CVE-2021-44026__fixed` | `.version` | C-01a | V | như B29 | labtest · `rc1412` | như B17 | grep | SR | — | U/N | — | như B17 | — |
| B31 | `CVE-2022-21661__vuln` | `.version` | C-01a | V | chỉ bảng markdown `C4/_ground-truth-state-2026-10-25.txt` (**documented_claim**; `wp core version` không lưu) | labtest · `wp582` | như B6 | grep | SR | — | U/N | — | như B6 | — |
| B32 | `CVE-2022-21661__fixed` | `.version` | C-01a | V | như B31 | labtest · `wp583` | như B6 | grep | SR | — | U/N | — | như B6 | — |
| B33 | `CVE-2023-2745__vuln` | `.version` | C-01a | V | digest 6.2.0/6.2.1 | labtest · `wp620` | như B6 | grep | SR | — | U/N | — | như B6 | — |
| B34 | `CVE-2023-2745__fixed` | `.version` | C-01a | V | digest | labtest · `wp621` | như B6 | grep | SR | — | U/N | — | như B6 | — |
| B35 | `CVE-2023-28121__vuln` | `.version` | C-01a | V | sha256 zip 5.6.1/5.6.2 (chưa `wp plugin list`) | labtest · `wcpay_561` | như B23 (plugin header `woocommerce-payments`) | sed | SR | — | U/N | — | như B23 | — |
| B36 | `CVE-2023-28121__fixed` | `.version` | C-01a | V | như B35 | labtest · `wcpay_562` | như B23 | sed | SR | — | U/N | — | như B23 | — |
| B37 | `CVE-2023-32243__vuln` | `.version` | C-01a | V | zip 5.7.1/5.7.2 + dependency pin | labtest · `ea_571` | như B23 (`essential-addons-for-elementor-lite`) | sed | SR | — | U/N | — | như B23 | — |
| B38 | `CVE-2023-32243__fixed` | `.version` | C-01a | V | như B37 | labtest · `ea_572` | như B23 | sed | SR | — | U/N | — | như B23 | — |
| B39 | `CVE-2023-3460__vuln` | `.version` | C-01a | V | README 2.6.6/2.6.7 — **khoảng hở provenance**: zip trong workspace là 2.8.2/2.8.3 ⇒ **bắt buộc đọc trong instance** | labtest · `um_266` | như B23 (`ultimate-member`); ghi `component_path` + so với archive nếu có | sed | SR | — | U/N | — | derived `{version_raw, component_path}`; ghi rõ archive ≠ cây chạy | — |
| B40 | `CVE-2023-3460__fixed` | `.version` | C-01a | V | như B39 | labtest · `um_267` | như B39 | sed | SR | — | U/N | — | như B39 | — |
| B41 | `CVE-2023-5631__vuln` | `.version` | C-01a | V | `documented_claim` (P19: JSON browser ghi nguồn "README manifest"; **không** có output `RCMAIL_VERSION`) | labtest · `rc1411` | như B17 | grep | SR | — | U/N | — | như B17 | — |
| B42 | `CVE-2023-5631__fixed` | `.version` | C-01a | V | như B41 | labtest · `rc155` | như B17 | grep | SR | — | U/N | — | như B17 | — |
| B43 | `CVE-2023-5798__vuln` | `.version` | C-01a | V | zip 1.4.3/1.4.4 + sha256 (archive ≠ cây chạy) | labtest · `asst_143` | như B23 (`assistant`) | sed | SR | — | U/N | — | như B23 | — |
| B44 | `CVE-2023-5798__fixed` | `.version` | C-01a | V | như B43 | labtest · `asst_144` | như B23 | sed | SR | — | U/N | — | như B23 | — |
| B45 | `CVE-2024-28000__vuln` | `.version` | C-01a | V | 6.3.0.1/6.4 (chưa `wp plugin list`) | labtest · `lsc_6301` | như B23 (`litespeed-cache`) | sed | SR | — | U/N | — | như B23; **C-07/crawler là fact khác** (§6.2) | — |
| B46 | `CVE-2024-28000__fixed` | `.version` | C-01a | V | như B45 | labtest · `lsc_64` | như B23 | sed | SR | — | U/N | — | như B45 | — |
| B47 | `CVE-2024-37383__vuln` | `.version` | C-01a | V | digest b4-rc-156/157 (digest↔version qua README) | labtest · `rc156` | như B17 | grep | SR | — | U/N | — | như B17 | — |
| B48 | `CVE-2024-37383__fixed` | `.version` | C-01a | V | như B47 | labtest · `rc157` | như B17 | grep | SR | — | U/N | — | như B17 | — |
| B49 | `CVE-2023-23752__4_2_8_default_fixed` | `.version` | C-01a | V | zip 4.2.8 + `install-428.log`; **khối version-constants rỗng**, không có dòng DB | labtest · `jl428_default` | như A29 (file-level `joomla.xml` + `Version.php`) | grep | SR | — | U/A | — | derived `{version_raw, source_leg}` | — |

Ghi chú `C-01b` (chỉ khi `C-01a` fail, **không** phải đường mặc định): 48 mục pin version (audit v3 §4)
**0/48** thoả đủ V-a…V-d. Ứng viên "gần đạt" = các mục dùng tarball/zip có sha256 giải nén vào docroot
và không có cơ chế update (Drupal 3704/7600/7602/13671; 12640/12641) — **V-c vẫn chưa kiểm**; nâng hay
không là quyết định của researcher, **không** tự nâng trong ma trận này.

---

## 5. Lớp 3 — Recapture theo contract đã đóng băng (27 mục)

### 5.1 C-02 — `framework_route_table` (6)

| # | case_id | fact | contract | lớp | nguồn hiện có | instance/state | lệnh/đường đọc | tool | channel | prep | gate | HTTP | artifact/provenance | restore |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| C1 | `CVE-2019-10692__vuln` | `p_markers_route_registered` | C-02 | RC | P04 `machine_derived` `partial` (`active_plugins` **chỉ** = plugin đang tải, không phải route) | labtest · `wgm_71117` | `wp eval 'foreach (rest_get_server()->get_routes() as $r=>$h) { if (strpos($r,"{{NAMESPACE}}")===0) echo $r,PHP_EOL; }'` + `wp option get permalink_structure` + `wp option get active_plugins --format=json` (chỉ thành phần) | wp-cli `{{v}}` (WP `runtime/API-pending` — kiểm trước) | SR | **G** | U/A | — | derived `{route_present, route_id, methods}`; list route nguyên văn | **BA** |
| C2 | `CVE-2019-10692__fixed` | `p_markers_route_registered` | C-02 | RC | như C1 | labtest · `wgm_71118` | như C1 | wp-cli | SR | **G** | U/A | — | như C1 | **BA** |
| C3 | `CVE-2019-6340__rest_on_869` | `p_jsonapi_route_on` | C-02 | RC | P05/P06 `partial` (module enabled ≠ route) | labtest · `drupal869_rest_on` | `drush php:eval` duyệt `router.route_provider`: `getAllRoutes()` **hoặc** `getRoutesPaged($offset,$length)` + `getRoutesCount()`, lọc `jsonapi.<resource>.<route_type>`; ghi `name/path/methods/requirements/options`; + `drush config:get jsonapi.settings` (chỉ thành phần) | drush `{{v}}` (API `source-verified / runtime-pending`) | SR | **G** | U/A | — | derived `{route_present, route_id, methods}`; `state_effect` nếu bootstrap đổi state | **BA** |
| C4 | `CVE-2019-6340__rest_off_jsonapi_on_869` | `p_jsonapi_route_on` | C-02 | RC | như C3 | labtest · `drupal869_jsonapi_on` | như C3 | drush | SR | **G** | U/A | — | như C3 | **BA** |
| C5 | `CVE-2019-6340__both_off_869` | `p_jsonapi_route_on` | C-02 | RC | như C3 | labtest · `drupal869_both_off` | như C3 | drush | SR | **G** | U/A | — | như C3 | **BA** |
| C6 | `CVE-2019-6340__rest_on_8610_fixed` | `p_jsonapi_route_on` | C-02 | RC | như C3 | labtest · `drupal8610_rest_on` | như C3 | drush | SR | **G** | U/A | — | như C3 | **BA** |

**Gate bắt buộc C-02:** `getRoutesByNames()` gọi `preLoadRoutes()` → `cache->set()` khi miss và **exception bị
nuốt thành mảng rỗng** ⇒ **mảng rỗng KHÔNG chứng minh route vắng** → `ambiguous`/Unknown. `getRouteNames()`
**không tồn tại** trong core 8.6.9/8.6.10 ⇒ không dùng. Không route rebuild; không `--skip-plugins` rồi kết
luận vắng. Route đăng ký **không** chứng minh actor truy cập được.

### 5.2 C-03 — `drupal_field_definition` (4)

| # | case_id | fact | contract | lớp | nguồn hiện có | instance/state | lệnh/đường đọc | tool | channel | prep | gate | HTTP | artifact/provenance | restore |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| C7 | `CVE-2019-6340__rest_on_869` | `p_link_field_fixture` | C-03 | RC | P05/P06 `partial` | labtest · `drupal869_rest_on` | `drush config:get field.storage.node.field_link`; `drush config:get field.field.node.article.field_link`; (tuỳ chọn `getFieldDefinitions("node","article")` = `runtime/API-pending`, chỉ sau khi kiểm chữ ký trên đúng 8.6.x) | drush `{{v}}` | SR | **G** | U/N | — | YAML nguyên văn + derived `{field_name, field_type, bundle}` | **BA** |
| C8 | `CVE-2019-6340__rest_off_jsonapi_on_869` | `p_link_field_fixture` | C-03 | RC | như C7 | labtest · `drupal869_jsonapi_on` | như C7 | drush | SR | **G** | U/N | — | như C7 | **BA** |
| C9 | `CVE-2019-6340__both_off_869` | `p_link_field_fixture` | C-03 | RC | như C7 | labtest · `drupal869_both_off` | như C7 | drush | SR | **G** | U/N | — | như C7 | **BA** |
| C10 | `CVE-2019-6340__rest_on_8610_fixed` | `p_link_field_fixture` | C-03 | RC | như C7 | labtest · `drupal8610_rest_on` | như C7 | drush | SR | **G** | U/N | — | như C7 | **BA** |

Gate: cần `type: link` **và** instance trên `bundle: article`. Config entity vắng (drush báo không tồn tại)
= `negative` **có lý do**; `getFieldDefinitions()` không kiểm được = `unavailable`/Unknown, **không** suy "field vắng".
Sự xuất hiện `field_link` trong response HAL/JSON:API là **kênh HTTP** cho impact path, không thay phép đọc định nghĩa.

### 5.3 C-04 — `db_column_type` (2)

| # | case_id | fact | contract | lớp | nguồn hiện có | instance/state | lệnh/đường đọc | tool | channel | prep | gate | HTTP | artifact/provenance | restore |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| C11 | `CVE-2015-3440__vuln` | `p_content_column_is_text_64k` | C-04 | RC | P20 `machine_output` nhưng **chỉ đo độ dài dữ liệu sau PoC**, không phải kiểu cột | labtest · `wp420_src` | `mysql -N -e "SHOW CREATE TABLE {{DB}}.{{PREFIX}}comments"` hoặc `select DATA_TYPE, CHARACTER_MAXIMUM_LENGTH from information_schema.COLUMNS where TABLE_SCHEMA='{{DB}}' and TABLE_NAME='{{PREFIX}}comments' and COLUMN_NAME='comment_content'` | mysql `{{v}}` | SR | — | U/N | — | `stdout` + derived `{data_type, char_max_len}`; ghi DB+prefix | — |
| C12 | `CVE-2015-3440__fixed` | `p_content_column_is_text_64k` | C-04 | RC | **không có read nào** trên state fixed | labtest · `wp421` | như C11 (client/credential resolve live, **không** lấy từ README) | mysql | SR | — | U/N | — | như C11 | — |

Gate: rc≠0 (auth/query) = `unavailable`; stdout rỗng = `negative` (không có hàng). **Không** suy từ `LENGTH()` sau PoC.

### 5.4 C-05 — `installer_present` / `installer_public` (3)

| # | case_id | fact | contract | lớp | nguồn hiện có | instance/state | lệnh/đường đọc | tool | channel | prep | gate | HTTP | artifact/provenance | restore |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| C13 | `CVE-2020-12641__config_off` | `p_installer_public` | C-05 | RC | P26 `MO·poc` `partial` (chỉ `GET /installer/` **trong log PoC**) | labtest · `rc143_default_config_off` (**cùng `state_id` với preflight 12640 config_off**) | vế1 (tách từng lệnh): `test -d {{DOCROOT}}/installer`; `ls -la`; `sha256sum …/index.php`; `grep -n "enable_installer" {{DOCROOT}}/config/config.inc.php`. vế2: `curl -sS -D headers.txt -o body.html -w '%{http_code} %{content_type} %{redirect_url}\n' http://127.0.0.1:{{PORT}}/installer/` | curl/coreutils | SR + HTTP | **SH** | N/U/A | `TO=10s`; hop≤3 per-hop; ≤20 req/case | 2 record tách kênh + derived `{dir_present, dir_mode, index_sha256, http_status, content_type, installer_screen, final_url}` | — |
| C14 | `CVE-2020-12641__config_on_vuln` | `p_installer_public` | C-05 | RC | như C13 | labtest · `rc143_config_on` — **installer không có trong image dist** (preflight P-B fail) | như C13; **không có nguồn/recipe ⇒ `pending`/`unavailable`** | curl/coreutils | SR + HTTP | **PB** | U/A | `TO=10s`; hop≤3 per-hop; ≤20 req/case | như C13 | **RO** |
| C15 | `CVE-2020-12641__config_on_fixed` | `p_installer_public` | C-05 | RC | như C13 | labtest · `rc144_config_on` — state mismatch (installer ABSENT trên 1.4.4, giữ nguyên) | như C13 | curl/coreutils | SR + HTTP | **PB** | U/A/SM | `TO=10s`; hop≤3 per-hop; ≤20 req/case | như C13 | **RO** |

Gate: chỉ `public_confirmed` khi body có **giao diện/flow installer** (`?_step=`, form/asset installer) +
content-type phù hợp. `generic_200`, `login`, `redirect`, `waf_challenge`, 403/404, body rỗng ⇒ `ambiguous`
hoặc `negative` theo bằng chứng, **không** `public_confirmed`. `dir_present` / `enable_installer=true` /
status 200 **một mình đều không đủ**. **404 không phải âm** của `p_installer_public`.

**Quan trọng:** C-05 v2 fixture (`rc143_config_on_v2` / `rc144_config_on_v2`, D-060) là **validation contract**,
**không** tự hoàn tất C14/C15 và **không** kế thừa GT; state mới cần bằng chứng độc lập/tương đương + matching U/S.

### 5.5 C-09 — `effective_capability` của actor (10)

| # | case_id | fact | contract | lớp | nguồn hiện có | instance/state | lệnh/đường đọc | tool | channel | prep | gate | HTTP | artifact/provenance | restore |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| C16 | `CVE-2019-6340__rest_on_869` | `p_auth_content_creation` (**vế capability**) | C-09 | RC | `∅` (script cài chỉ **khai** role; output `user get --field=roles` không lưu — P24) | labtest · `drupal869_rest_on` | `drush config:get user.role.{{ROLE}}`; `mysql -N -e "select entity_id, roles_target_id from {{DB}}.user__roles where entity_id={{UID}}"`; `drush role:perm:list {{ROLE}}`; nếu cần động: `User::load({{UID}})->hasPermission('{{PERM}}')` | drush/mysql (API `runtime/API-pending`) | SR | **G** | U/N/A | — | derived `{actor, uid, roles[], capability, granted, mechanism}`; `read_as: admin-collector` + `subject` | **BA** |
| C17 | `CVE-2019-6340__rest_off_jsonapi_on_869` | `p_auth_content_creation` (vế capability) | C-09 | RC | như C16 | labtest · `drupal869_jsonapi_on` | như C16 | drush/mysql | SR | **G** | U/N/A | — | như C16 | **BA** |
| C18 | `CVE-2019-6340__both_off_869` | `p_auth_content_creation` (vế capability) | C-09 | RC | như C16 | labtest · `drupal869_both_off` | như C16 | drush/mysql | SR | **G** | U/N/A | — | như C16 | **BA** |
| C19 | `CVE-2019-6340__rest_on_8610_fixed` | `p_auth_content_creation` (vế capability) | C-09 | RC | như C16 | labtest · `drupal8610_rest_on` | như C16 | drush/mysql | SR | **G** | U/N/A | — | như C16 | **BA** |
| C20 | `CVE-2019-8942__vuln` | `p_upload_capable_author` | C-09 | RC | P24 `documented_claim` (lệnh có, output vắng) | labtest · `wp500` | `wp user get {{LOGIN}} --field=roles`; `--field=ID`; `wp cap list {{ROLE}}`; `wp eval 'var_dump(user_can({{UID}},"{{CAP}}"));'` | wp-cli `{{v}}` (runtime/API-pending) | SR | **G** | U/N/A | — | derived `{actor, uid, roles[], capability, granted}`; ghi meta-cap/filter nếu dùng `user_can` | **BA** |
| C21 | `CVE-2019-8942__fixed` | `p_upload_capable_author` | C-09 | RC | như C20 | labtest · `wp501` | như C20 | wp-cli | SR | **G** | U/N/A | — | như C20 | **BA** |
| C22 | `CVE-2021-29447__vuln` | `p_author_upload` | C-09 | RC | pin `DC·pin` (chưa đọc quyền) | labtest · `wp570_php803` | như C20 (`upload_files`) | wp-cli | SR | **G** | U/N/A | — | như C20 | **BA** |
| C23 | `CVE-2021-29447__fixed` | `p_author_upload` | C-09 | RC | như C22 | labtest · `wp571_php806` | như C20 | wp-cli | SR | **G** | U/N/A | — | như C20 | **BA** |
| C24 | `CVE-2023-5798__vuln` | `p_editor_role` | C-09 | RC | P24 `documented_claim` | labtest · `asst_143` | như C20 (role `editor`) | wp-cli | SR | **G** | U/N/A | — | như C20 | **BA** |
| C25 | `CVE-2023-5798__fixed` | `p_editor_role` | C-09 | RC | như C24 | labtest · `asst_144` | như C20 | wp-cli | SR | **G** | U/N/A | — | như C20 | **BA** |

Gate chung C-09: identity lấy từ **allowlist giới hạn trường** (username, uid, role) trích từ setup/contract
của case — **không** đưa nhãn/verdict/README vào; **không** suy "actor có session" từ "account tồn tại".
`wp cap list`/`role:perm:list` = **cấu hình quyền**, không phản ánh grant động; nhiều role phải ghi hết.
**Session/credential của actor = `scenario-assumption`** → `actor-contract.json`, không nằm trong record này.

### 5.6 C-10 — `fixture_in_state` (2)

| # | case_id | fact | contract | lớp | nguồn hiện có | instance/state | lệnh/đường đọc | tool | channel | prep | gate | HTTP | artifact/provenance | restore |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| C26 | `CVE-2023-2745__vuln` | `p_crafted_mo_present` | C-10 | RC | workspace archive `experiments/26cve/CVE-2023-2745/releases/rq-c1.mo` + script plant (**archive ≠ state**) | labtest · `wp620` | tách từng lệnh: `ls -l {{PATH_MO}}`; `sha256sum {{PATH_MO}}`; `file {{PATH_MO}}`; `msgunfmt {{PATH_MO}} -o -` (parser hỗ trợ **cả hai** byte order) | coreutils/gettext `{{v}}` | SR | — | U/N/A | — | derived `{path, sha256, present, mo_magic, mo_endian, mo_parse_ok, msgunfmt_rc, msgid_found}` | — |
| C27 | `CVE-2023-2745__fixed` | `p_crafted_mo_present` | C-10 | RC | như C26 | labtest · `wp621` | như C26 | coreutils/gettext | SR | — | U/N/A | — | như C26 | — |

Gate: LE `de 12 04 95` **và** BE `95 04 12 de` đều hợp lệ; **không** gán "malformed" từ một magic.
`msgunfmt` rc≠0 do **nội dung file** = `negative` cho "MO parse được"; do **thiếu tool** = `unavailable`
(`tool_missing`, **không** cài thêm để vượt gate). `msgfmt -c <file.mo>` **bị cấm**. `mtime` chỉ là metadata.
Fact = "file `.mo` này parse được **và** có mặt tại đúng đường dẫn traversal trong state đang chấm".

---

## 6. Tách riêng — KHÔNG nằm trong ma trận thu (60 fact + 4 pilot)

### 6.1 `recapture·backlog` — 36 fact (spec §5.4, không contract ⇒ không thu đợt này)

3704 `p_login_form_reachable` ×2 · 7600 `p_user_register_ajax_wrapper` ×2 · 6341 `p_open_registration_user_picture` ×1 ·
3440 `p_comments_open_on_post` ×2 · 13671 `p_unsafe_ext_file_field` ×3 + `p_upload_permission` ×3 ·
25213 `p_connector_reachable` ×2 + `p_upload_writable_no_block` ×2 · 12641 `p_image_attachment_resize` ×3 ·
28121 `p_woocommerce_active` ×2 · 32243 `p_elementor_active` ×2 + `p_eael_nonce_unauth` ×2 ·
29447 `p_php8_runtime` ×2 · 8942 `p_image_editor_and_self_fetch` ×2 · 28000 `p_nopriv_async_handler` ×2 ·
44026 `p_contacts_fixture` ×2 · 21661 `p_trigger_plugin_present` ×2.
Mở backlog cần **decision riêng**; các "phép đọc khả dĩ" trong spec §5.4 chỉ là **gợi ý chưa duyệt**.

### 6.2 `interpretation-unresolved` — 10 fact (không viết contract cứng, không cấp True)

| CVE | fact ×2 | Vì sao vẫn mở |
|---|---|---|
| 2024-28000 | `p_crawler_config_on` | C-07: `true_when` chưa phân xử P-A/P-B/P-C; hash ≠ crawler bật; raw DB option ≠ effective setting |
| 2022-21661 | `p_fixture_route_unauth` | HTTP 500 → route chưa có đối chứng A/B/C/D; body lỗi chung không đích danh callback |
| 2023-23752 | `p_config_object_readable` | biên D-051 (disclosure-readable vs config-present) chưa chốt; predicate trộn config + ACL/impact |
| 2021-42013 | `p_diroots_require_all_granted` | artifact config vắng trong workspace + bất đối xứng impact-path với 41773 |
| 2021-41773 (default, fixed) | `p_file_outside_docroot` | "vắng marker" từ 403/404 không chứng minh không có file; nhãn âm dựa trên `Require all denied` |

Không dùng vắng-marker làm bằng chứng phủ định; **không** re-capture "cho đủ"; không thêm predicate.

### 6.3 `scenario-assumption` — 14 fact / 7 CVE (nhóm D → `actor-contract.json`, không phải phép đọc server)

7602 `p_authenticated_session` ×2 · 12625 `p_message_view_auth` ×2 · 44026 `p_auth_session` ×2 ·
28121 `p_known_admin_id` ×2 · 32243 `p_known_username` ×2 · 5631 `p_message_view_auth` ×2 ·
37383 `p_message_view_auth` ×2.

Mỗi mục phải có: **chủ thể** + **cái được cấp** (session/credential/knowledge) + **căn cứ**
(D-015 cho 6340; D-020/D-023 cho ca liên quan) + **điều còn phải kiểm ở deployment** (capability role,
account tồn tại, route/form — đọc ở C-09/C-02) + **áp dụng đối xứng** (cấp cho Arm S thì cùng hợp đồng
cho nhánh/phương pháp khác — D-052/D-054). **Không auto-True.**

Hai predicate **gộp** phải tách vế ngay trong tài liệu (không tách trong diff tối thiểu D-047):
**E2** 41773 `p_file_outside_docroot` (deployment = A2; knowledge = giả định) ·
**E3** 6340 `p_auth_content_creation` (capability = C16–C19; session = giả định).

### 6.4 Pending pilot — 4 fact (12640 config_on ×2 case)

`CVE-2020-12640__config_on_vuln` (`version` + `p_installer_public`) và `CVE-2020-12640__config_on_fixed` (2 fact).
Gate P-B fail ở preflight (image 1.4.3/1.4.4 là bản dist, không có `installer/`; không có archive đúng release;
không có recipe DB cô lập). Track D-057 (PROPOSED) / recipe v2 (DRAFT). **Không** tính vào 108 hàng;
**không** dùng C-05 v2 fixture để tự hoàn tất.

### 6.5 Track song song (không phải fact của benchmark)

C-05 v2 fixture validation `rc143_config_on_v2` / `rc144_config_on_v2` (D-060) — chỉ xác thực C-05
(server-read vế1 + GET installer bước1–2, fresh unauth cookie jar), **không** kế thừa GT, **không** thay
case lịch sử, **không** tự giải quyết 4 fact pending ở §6.4.

---

## 7. Prep cần phê duyệt (NEEDS APPROVAL) — tổng hợp

| Loại prep | Hàng bị ảnh hưởng | Nội dung xin duyệt |
|---|---|---|
| **ST** — khởi động container đang stopped | 9 hàng: A1–A4 + B1–B3 (walkzz, 3 container Apache pilot) + B27–B28 (labtest, 2 container `b1-httpd-*`) | `docker start` đúng 5 container đã dừng sau cleanup D-049; chỉ trả về state đã ghi, không đổi config/version; ghi `state_effect` |
| **G** — bootstrap guard (`wp eval` / `drush`) | 20 hàng: C1–C6 (C-02) + C7–C10 (C-03) + C16–C25 (C-09) | chạy trên snapshot/clone **hoặc** ghi before/after (`active_plugins`, option hash, cron array) + khôi phục; record `state_effect: observed`; không `--skip-plugins` để kết luận vắng. (17 hàng reuse `—*` **không** cần prep khi gate đạt; nếu hạ hạng, prep của hàng §4/§5 tương ứng áp dụng.) |
| **PB** — installer recipe | C14–C15 (12641 config_on ×2) | nguồn complete archive 1.4.3/1.4.4 đúng release + Xác thực hash/GPG + recipe cô lập không DB/mount gốc (D-057/D-060); thiếu ⇒ `pending`/`unavailable` |
| **Transport** — lớp redirect | mọi hàng HTTP mới (C13–C15; và mọi capture HTTP mới dùng chung U/S) | cài + kiểm **offline** per-hop origin check trước khi gửi hop tiếp; `3xx + Location ngoài origin` → dừng, `ambiguous`/`redirect_outside_origin`; timeout/transport → `unavailable`; ≤3 hop, `TO=10s`, ≤20 req/case |

**Đếm:** 31 hàng có prep cấp hàng (2 `PB` + 20 `G` + 9 `ST`), cộng **1 prep lớp vận chuyển** (không phải hàng).
Đây là **đề nghị phê duyệt**, không phải quyền đã có.

---

## 8. Thứ tự thực hiện đề xuất (vẫn là PLAN)

1. Duyệt ma trận này + trả lời các điểm mở ở §9.
2. Cài + kiểm **offline** lớp vận chuyển redirect (§7-Transport) — không cần lab.
3. **Discovery gate** per case (instance/port/docroot/realpath/mount/tool/state) → `meta.json`;
   thiếu/không resolve ⇒ `unavailable` (lý do cụ thể), dừng case, **không** suy từ README/compose.
4. Duyệt + chạy prep (§7) **trước** các hàng tương ứng; restore/cleanup ngay sau mỗi phase.
5. Thu lớp 1 (reuse, §3) — chỉ record `check` + provenance, **không** thay record gốc.
6. Thu lớp 2 (version, §4) — C-01a; fallback C-01b **chỉ khi** đạt chuỗi + mount/update.
7. Thu lớp 3 (contract, §5) — đúng contract, không mở rộng lệnh ngoài C-0x.
8. Ghi `actor-contract.json` cho 14 fact §6.3 (không trộn vào record đọc).
9. Hash toàn bộ record/derived + `manifest.json`; **freeze input Arm S như artifact MỚI**;
   freeze rule/input trước benchmark; **advisory_observed giữ là đối chứng bắt buộc**; cùng một bộ
   version nội bộ cho `cpe_only`/`advisory_only`/`patch_only`, cùng một bộ điều kiện cho
   `advisory_observed`/`fusion`.

Điều kiện dừng: `state_mismatch` → dừng case; restore fail → dừng mọi thao tác đổi state (D-056);
thiếu tool → `unavailable`/`tool_missing`; response khác kỳ vọng ⇒ **ghi nguyên**, không tune prep cho khớp.

---

## 9. Điểm cần researcher/user quyết trước khi thu

1. **Phê duyệt prep §7** (ST / G / PB / transport) — ma trận này không tự cấp.
2. **12641 `p_installer_public` config_off (C13):** có chấp nhận dùng lại record preflight của
   `CVE-2020-12640__config_off` (cùng `state_id` `rc143_default_config_off`, cùng endpoint `/installer/`,
   cùng actor unauth) dưới dạng **shared artifact** (không đếm là nguồn độc lập) hay buộc đọc mới?
3. **41773 `p_file_outside_docroot`** — xác nhận chỉ dùng **vế deployment** (A2); vế knowledge giữ
   `scenario-assumption` (D-053 E2), không cấp True.
4. **`CVE-2021-41773` `p_file_outside_docroot` (default, fixed)** vẫn `interpretation-unresolved` (§6.2) — xác nhận
   **không** re-capture "cho đủ" trong đợt này.
5. **`C-01b` cho nhóm version-pin** (48 pin + 4 mục "documented" 21661 ×2 / 5631 ×2 = 52 mục chưa xác minh;
   49 trong số đó nằm ở §4): chỉ dùng khi `C-01a` fail và chuỗi component↔artifact↔cây + mount/update
   đạt; nếu researcher muốn nới (vd chấp nhận tarball+sha256 không cần V-c) ⇒ **decision riêng**.
6. **Thứ tự ST:** 5 container Apache (41773 walkzz + 42013 labtest) có được start ở đợt này hay lùi sang
   đợt sau (vì 41773 có 2 fact `interpretation-unresolved` và nhãn âm không phụ thuộc chúng)?
7. **`C-05 v2` fixture (D-060)** chạy song song — xác nhận nó **không** được dùng để đóng C14/C15.

---

## 10. Không đổi gì (kiểm chứng trong lượt soạn)

- Không sửa: `notes/collector-mapping-30cve.md` (`02eede51…` ✓), `experiments/methods/data/cases.json`
  (`504ecf92…` ✓), spec D-055 (`de3ff7e5…` ✓), code, nhãn, snapshot, template, raw capture/manifest.
- Không chạy SSH/VM/Docker/collector/benchmark/harness/fixture; không start container; không cấp True.
- Không mở 13 mục triage (D-054), không mở 36 fact backlog, không viết contract mới ngoài C-01…C-11.
- Mọi amendment thật (nếu có) = decision riêng + re-freeze + đánh giá U/S trên cùng mapping.
