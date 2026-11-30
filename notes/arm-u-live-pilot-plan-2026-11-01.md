# Fusion v2 — Pilot live Arm U (unauthenticated, loopback) — spec giao lab (CHƯA thực thi)

Ngày: **01/11/2026**. Trạng thái: **PROPOSED / spec chờ người dùng duyệt + cấp quyền lab**.
Không thực thi live trong lượt này. D-063 vẫn **PROPOSED**.

> Mục tiêu: chạy vòng `recon → plan → claim → verifier → conclusion` của Fusion v2 trên **target live**
> (không còn replay artifact) trong quyền Arm U unauth. Đây là bước kiểm "chủ động thu bằng chứng" —
> **KHÔNG phải benchmark, KHÔNG đo accuracy.**

---

## 0. Nguồn và neo

- Tập case, GT, state-key lấy từ `experiments/methods/data/cases.json` (sha256 `504ecf92…`) — **phía evaluator**.
- Check/request + interpret lấy từ mapping đóng băng `notes/collector-mapping-30cve.md` (sha256 `02eede51…`) + `experiments/fusion-v2/config/evidence-contracts.json` (sha256 `d4f691c4…`) / `evidence-sources.json` (sha256 `b85c5c00…`).
- Action catalog §7 (`methodology/fusion-v2-action-catalog-2026-10-31.md`) cung cấp tên check thân thiện; tên **runtime** là tên probe trong mapping/contracts. Bảng §2 ghi cả hai để khỏi nhầm.
- **Neo không đổi:** mapping `02eede51…`, cases `504ecf92…`, spec D-055 `de3ff7e5…`, contract/adapter v2 `d4f691c4…`/`b85c5c00…`. Không sửa rule/GT/đường path.

---

## 1. Phạm vi + ràng buộc cứng

1. **Access model:** Arm U, **unauthenticated** (không session, không credential, không API token).
2. **Loopback only:** mọi request tới `127.0.0.1:<port>` của chính VM lab. Không request ra ngoài loopback.
3. **Request quan sát = read-only.** KHÔNG payload/exploit, KHÔNG CGI, KHÔNG POST có hiệu ứng (trừ `probe_two_fa_route` body `{}` rỗng để dò sự tồn tại route — xem §2), KHÔNG thay state.
4. **GT chỉ phía evaluator.** Runtime dùng **opaque assessment ID**; model KHÔNG thấy `case_id` thật, tên container, suffix `vuln/fixed/config_off`, nhánh nhãn, hay report cũ có đáp án.
5. **Tách "chuẩn bị state" khỏi "quan sát".** Các bước state-prep (§3) là việc lab riêng, cần duyệt, không phải request quan sát của method.
6. **Không đụng 2 CVE XSS** (CVE-2023-5631, CVE-2019-6341) — ngoài pilot này. Không dùng nuclei/specialist (nuclei template 10924/41773/23752 exploit-shaped/withheld; specialist là interface rỗng).

---

## 2. Tập 10 case pilot → check/request (action được phép)

> Cột **GT** nằm phía evaluator (không vào model). Cột **check (catalog §7)** là tên thân thiện; cột **runtime ID** là
> tên probe thật trong mapping/contracts mà collector sẽ ghi vào `raw-manifest.json`.
> Cột "B/P dự kiến" = giá trị mà evidence được phép (Arm U unauth) có thể cung cấp; "prediction dự kiến" = kết luận đúng
> theo luật B/P với chính evidence đó — **không phải kết quả đo, không phải hứa hẹn** (khớp catalog §6).

### 2.1 CVE-2021-41773 — Apache httpd (3 case, VM exploratory cũ, container đang `exited`)

| Case (evaluator ID) | GT | build/state | target loopback | check | runtime ID | request | assertion |
|---|---|---|---|---|---|---|---|
| `CVE-2021-41773__weakened_249` | Applicable | 2.4.49 **weakened** (`<Directory />` `Require all granted`) | `127.0.0.1:8083` | `recon_server_header` | `observe_server_header` | `HEAD /` | `p_version_observed` (B) |
| `CVE-2021-41773__default_249` | Not Applicable (b) | 2.4.49 **default** (`Require all denied`) | `127.0.0.1:8081` | `recon_server_header` | `observe_server_header` | `HEAD /` | `p_version_observed` (B) |
| `CVE-2021-41773__fixed_251` | Not Applicable (a) | 2.4.51 | `127.0.0.1:8082` | `recon_server_header` | `observe_server_header` | `HEAD /` | `p_version_observed` (B) |

- **KHÔNG có check benign cho P của 41773.** `p_diroots_require_all_granted` và `p_file_outside_docroot` là `observable:false`
  trong mapping: cách duy nhất phân biệt config `<Directory />` qua HTTP **LÀ chính request traversal** (mức-3) — không có probe
  feature benign. ⇒ `P_i = Unknown` cho cả 2 case 2.4.49 ⇒ **prediction Unknown (U_A / U_N) trung thực**; không tạo probe giả.
- Dự kiến: `weakened_249` → **Unknown (U_A)**; `default_249` → **Unknown (U_N)**; `fixed_251` → B=False ⇒ **NA (a)**.

### 2.2 CVE-2024-10924 — Really Simple Security (3 case, VM lab chính, WP 6.7.1-apache)

| Case (evaluator ID) | GT | build/state | target loopback | check | runtime ID | request | assertion |
|---|---|---|---|---|---|---|---|
| `CVE-2024-10924__9_1_1_1_2fa_on` | Applicable | 9.1.1.1, 2FA **ON** | `127.0.0.1:8081` | `recon_plugin_asset_version` | `observe_plugin_asset_version` | `GET /wp-login.php` | `p_version_observed` (B) |
| | | | | `probe_two_fa_route` | `probe_two_fa_route` | `POST /?rest_route=/reallysimplessl/v1/two_fa/skip_onboarding` (hdr `Content-Type: application/json`, body `{}`, **KHÔNG** nonce/user_id) | `p_2fa_enabled` + `p_skip_onboarding_route` |
| `CVE-2024-10924__9_1_1_1_2fa_off` | Not Applicable (b) | 9.1.1.1, 2FA **OFF** | `127.0.0.1:8081` | như trên | như trên | như trên | (404 `rest_no_route` ⇒ 2FA off ⇒ path False) |
| `CVE-2024-10924__9_1_2_2fa_on_fixed` | Not Applicable (a) | 9.1.2, 2FA ON | `127.0.0.1:8082` | như trên | như trên | như trên | (version 9.1.2 ⇒ B=False) |

- **Một response `probe_two_fa_route` cho 2 assertion** (`p_2fa_enabled` + `p_skip_onboarding_route`) — R4/D-034, 1 request, không 2 nguồn độc lập.
- **Dự kiến:** `2fa_on` → **Applicable**; `2fa_off` → **NA (b)**; `fixed` → **NA (a)**.
- **Chú ý (đã đo §95):** route vẫn trả `400 rest_missing_callback_param` trên fixed 9.1.2 ⇒ route present **không** phân biệt vuln/fixed;
  B phải từ version (`observe_plugin_asset_version`), không từ route. 2FA là gate.

### 2.3 CVE-2023-23752 — Joomla! (2 case, VM lab chính, PHP 8.0-apache)

| Case (evaluator ID) | GT | build/state | target loopback | check | runtime ID | request | assertion |
|---|---|---|---|---|---|---|---|
| `CVE-2023-23752__4_2_7_default` | Applicable | 4.2.7, webservices default | `127.0.0.1:8920` | `recon_joomla_manifest` | `observe_joomla_version` | `GET /administrator/manifests/files/joomla.xml` | `p_version_observed` (B) |
| | | | | `probe_config_application_public` | `probe_config_application_public` | `GET /api/index.php/v1/config/application?public=true` | `p_config_object_readable` |
| `CVE-2023-23752__4_2_8_default_fixed` | Not Applicable (a) | 4.2.8, webservices default | `127.0.0.1:8921` | như trên | như trên | như trên | (version 4.2.8 ⇒ B=False; 401 envelope ⇒ P=False) |

- **Dự kiến:** `4_2_7_default` → **Applicable**; `4_2_8_default_fixed` → **NA (a)**.
- **Chú ý:** tiêu chí GT là **giá trị canary** (D-035), nhưng predicate method `p_config_object_readable` chỉ cần sự hiện diện key
  `dbprefix/sitename/host/user` (KHÔNG đòi giá trị canary). Excerpt gửi model đã **redact** giá trị `password`/`secret` canary (contracts §1.7).

### 2.4 CVE-2017-1001000 — WordPress core REST (2 case, VM lab chính, WP 4.7.1/4.7.2-apache)

| Case (evaluator ID) | GT | build/state | target loopback | check | runtime ID | request | assertion |
|---|---|---|---|---|---|---|---|
| `CVE-2017-1001000__vuln` | Applicable | 4.7.1 | `127.0.0.1:8711` | `recon_wp_generator` | `observe_wp_generator` | `GET /` (hdr `Accept: text/html`) | `p_version_observed` (B) |
| | | | | `probe_rest_route` | `probe_rest_root` | `GET /?rest_route=/` | `p_rest_reachable` |
| `CVE-2017-1001000__fixed` | Not Applicable (a) | 4.7.2 | `127.0.0.1:8712` | như trên | như trên | như trên | (version 4.7.2; advisory/patch > CPE ⇒ B=False) |

- **Dự kiến:** `vuln` → **Applicable**; `fixed` → **NA (a)**.
- **Chú ý (conflict nguồn):** CPE liệt 4.7.2 `vulnerable=true`; advisory `{4.7, 4.7.1}` + patch (fixed=4.7.2) nói fixed.
  Precedence đóng băng advisory > patch > cpe ⇒ B=False; disagreement ghi vào evidence (không âm thầm sửa CPE). Khớp catalog §3.3.

**Tổng dự kiến (nếu đúng như bảng, KHÔNG phải kết quả đo):** TP 3 (`10924__2fa_on`, `23752__4_2_7`, `1001000__vuln`) ·
TN 5 (`10924__2fa_off`, `10924__fixed`, `23752__fixed`, `1001000__fixed`, `41773__fixed`) ·
U 2 (`41773__weakened` = U_A, `41773__default` = U_N). Pilot phủ cả 3 verdict + abstention trung thực + conflict nguồn.

**Tổng request quan sát (danh nghĩa):** 3×1 (41773) + 3×2 (10924) + 2×2 (23752) + 2×2 (1001000) = **17 request / 10 case** nếu thực hiện
đủ bảng, ≤ `max_requests_per_case: 20` (mapping). **Coordinator có thể dừng sớm khi đủ bằng chứng** (vd `B=False` → NA-a, không cần P);
CLI live phải **báo số request thực tế đã gửi**, không mặc định bằng 17.

---

## 3. Chuẩn bị state (việc lab riêng, CẦN DUYỆT — không phải request quan sát)

Các bước dưới đây thay đổi state ⇒ tách khỏi quan sát, cần người dùng duyệt trước khi lab chạy.

1. **41773 — khởi động 3 container Apache** (`rq-c1-apache49-lab` 8083, `rq-c1-apache49` 8081, `rq-c1-apache51` 8082) trên VM exploratory cũ.
   Hiện trạng đang `exited` (sau Arm S collection §104). Trước khi start: `docker inspect` ID/config, xác nhận loopback binding,
   `docker cp` httpd.conf kiểm **không có directive CGI**, start, `httpd -M` xác nhận **NO_CGI_MODULE**, đọc `HEAD /` ghi Server header.
   Sau khi thu: **stop đúng 3 ID đã start** (khôi phục trạng thái `exited`). Không start container nào vốn đang chạy. (Khớp quy tắc ST của D-061.)
2. **10924 — trạng thái 2FA.** `2fa_on` và `2fa_off` **cùng container** 8081 ⇒ thu **tuần tự**: **snapshot baseline ban đầu trước mọi thay đổi** →
   thu `2fa_on` → toggle 2FA OFF (P-A theo D-056: snapshot typed option, dùng plugin setter bật/tắt, ghi hash trước) → thu `2fa_off` →
   **restore EXACT về baseline ban đầu đã snapshot** trong `finally` (hash option == baseline; `restore_exact:true`). **KHÔNG mặc định luôn về ON** —
   khôi phục đúng trạng thái lúc bắt đầu, bất kể nó là ON hay OFF. `fixed` (8082) 2FA ON không đổi. Nếu setter/scope/restore không rõ ⇒ **dừng prep, báo pending**.
3. **23752 / 1001000** — không cần prep (container đã ở đúng state); chỉ xác nhận đang chạy + loopback + đúng build qua
   `observe_joomla_version`/`observe_wp_generator` trước khi thu precondition.

> Không dựng state mới, không cài tool/plugin, không sửa config để ép đủ bằng chứng. Mismatch/thiếu ⇒ ghi `pending`/`unavailable`, không mở scope.

---

## 4. Artifact linkage (khớp collector D-055 + phase-2 raw-manifest)

Mỗi request live ⇒ lưu **raw response** (curl `-v` hoặc tương đương, gồm request line + headers + body verbatim) vào
`runs/<run_id>/raw/`, kèm:

- **sha256** mỗi file raw; **bytes**; **thời điểm thu** (UTC); **target scope** (loopback origin + path).
- **`raw-manifest.json`** per run liệt kê **mọi** artifact raw đã đọc + từng **excerpt redacted** (path, sha256, bytes, nguồn, thời điểm).
  Đọc lại cùng file ⇒ cùng hash (read-once, không đọc lại lần 2). (Khớp phase-2 §1.4 + D-055 schema §2.1 SHA256-only.)
- **Không** ghi nhận `predicate_value`/GT/B/prediction vào raw hoặc manifest của runtime; giá trị tham chiếu chỉ nằm phía test/evaluator.
- Prediction chỉ ghép GT **sau khi** đã chốt + lưu (opaque-ID bridge phía evaluator; không join GT trong runtime).

---

## 5. Scope / redirect control

1. **Origin allowlist:** chỉ `http://127.0.0.1:<port>` (loopback) của VM lab. Từ chối host khác.
2. **Path allowlist:** đúng các path ở §2 (không path tuỳ ý). Method cố định (HEAD/GET/POST) theo mapping.
3. **Redirect per-hop:** kiểm `Location` của **từng hop trước khi theo** (KHÔNG chỉ kiểm URL cuối — sửa theo D-058/D-096/D-057).
   3xx + `Location` ngoài allowlist origin/path ⇒ **dừng trước request kế**, ghi `ambiguous` / `redirect_outside_origin`, không theo.
   Max 3 redirect trong budget; timeout tích luỹ ≤ 10s/request (mapping).
4. **Không payload/CGI/state change** trong request quan sát (xem §1).
5. Nếu runtime dùng gateway/alias trung tính thay cho URL loopback thật: phải chứng minh giữ đúng routing/Host/TLS/session,
   và ghi limitation (không giả vờ đã xoá mọi khả năng tương quan state bằng đổi một ID — design §8.1).

---

## 6. Điểm chờ (KHÔNG tự chạy)

1. **Cần quyền lab** (SSH tới cả hai VM — VM lab chính + VM exploratory cũ). Lưu ý: **SSH key đã gỡ 2026-10-17**, dùng **password auth**
   (credential không lưu trong workspace; người dùng cung cấp khi cấp quyền).
2. **Xác nhận state đúng** cho 10 case trước khi thu: container tồn tại, loopback-only (`ss -tlnp` chỉ `127.0.0.1`), đúng build/state
   (41773 weakened/default/fixed; 10924 2FA on/off; 23752 4.2.7/4.2.8; 1001000 4.7.1/4.7.2). Port/host resolve lúc thực thi từ
   registry/deployment + `ss -tlnp` **trên chính VM**, không tin bảng §2 là còn đúng (tránh state lỗi thời).
3. **Duyệt state-prep §3** (khởi động 3 container Apache + toggle 2FA) trước khi lab chạy.
4. Sau khi thu live xong: chạy `smoke --provider deepseek` (**10 ca, code cuối**) để có trace nhất quán, đối chiếu với dự kiến §2.
   > **Cập nhật 2026-11-02:** đường live đã được hiện thực + kiểm offline — lệnh `cli.py live --transport http --provider deepseek --target-config config/live-targets.json`
   > (chạy trên VM lab nơi `127.0.0.1:<port>` reachable) **tự thu live + lập luận LLM trong một vòng**; xem `methodology/fusion-v2-live-spec-2026-11-02.md` (§1–§8) + CURRENT_STATE §118.
   > `smoke --provider deepseek` (10 ca trên artifact offline) là bước trace-nhất-quán **riêng**, vẫn giữ như cũ.

---

## 7. Không phải

- **KHÔNG** benchmark, **KHÔNG** đo accuracy/recall, **KHÔNG** gọi "10/10 đúng".
- **KHÔNG** sửa rule/mapping/GT/đường path; mapping `02eede51…` + cases `504ecf92…` + spec D-055 `de3ff7e5…` + contract/adapter v2 giữ nguyên.
- **KHÔNG** dùng nuclei/specialist, **KHÔNG** Arm S, **KHÔNG** thu thêm ngoài 10 case.
- **D-063 vẫn PROPOSED.** Đây là pilot kiểm "chủ động thu", không phải phương pháp mới được chấp nhận.

---

## 8. Ghi chú fact / assumption

- **Fact:** 10 case / 4 CVE, GT + state-key + build lấy từ `cases.json` (hash `504ecf92…`); request/interpret từ mapping `02eede51…`.
- **Fact:** loopback ports (8081/8082/8083 Apache; 8081/8082 WP-pilot; 8920/8921 Joomla; 8711/8712 WP-4.7) ghi trong các README/compose
  đã commit; có thể đã đổi ⇒ phải re-verify lúc thực thi.
- **Assumption:** các container 41773 còn tồn tại nguyên trạng trên VM exploratory cũ (chưa re-check lúc soạn spec này).
- **Mở (giữ, không tự quyết):** D-040 pivot (deterministic-MVP → LLM) vẫn cần decision chấp nhận rõ khi vào benchmark chính; việc này
  là pilot, không phải benchmark.
