# Thiết kế tích hợp Nuclei vào Fusion v2 — đợt đầu (offline)

Ngày: **2026-11-06**. Trạng thái: **THIẾT KẾ (chưa cắm runtime, chưa chạy lab)**.
Nguồn phân tích: `reviews/Phan_loai_32_CVE_theo_D072_2026-11-06.md` + 7 YAML đã pin trong
`experiments/methods/nuclei/templates/` + inventory `experiments/methods/nuclei/template_coverage.json`
(hash `406a73a0…`) + action catalog `methodology/fusion-v2-action-catalog-2026-10-31.md`.

> Mục đích: chốt danh sách template đưa vào **bản đầu** của vai `nuclei`, cách adapter chuyển
> finding → verifier, các ca đối chứng offline, và cách so sánh để tách **lợi ích thêm tool**
> khỏi **lợi ích AI điều phối**. Bản này KHÔNG sửa runtime, KHÔNG đụng lab.

---

## 0. Ranh giới & ràng buộc

- **Không đổi neo:** mapping `02eede51…`, methods `f129afd3…`, metrics `507b07e8…`, contract v5
  `bf2ddee0…`, freeze `af6beef6…` + `790caf5f…`, eligibility `89f565dc…`.
- **Check mới không sửa frozen mapping.** Template nuclei nối vào vai `nuclei` qua
  `config/evidence-contracts-live.json` `probe_additions[cve_id]` (cơ chế đã có từ D-065 RSSSL),
  ánh xạ vào **assertion đã tồn tại** trong mapping — không thêm condition mới, không đổi rule.
- **An toàn:** lab loopback-only, không CGI/RCE. Bảy template là `runnable` theo inventory, nhưng
  4/7 là **payload-shaped** (gửi SQL/traversal) → ngoài đợt đầu (§5).
- **D-063/064/065 vẫn PROPOSED.** Bản này không chứng minh hiệu quả, chỉ là thiết kế để benchmark
  có nghĩa trở lại (sửa lỗi thiết kế #1: vai `nuclei` interface rỗng).

---

## 1. Phân tích 7 template (request thật · matcher · claim · bổ sung cho recon)

### 1.1 Bảng tổng

| Template | Nhóm theo D-072 | Request thật (đã pin) | Matcher kiểm gì | Match hỗ trợ claim nào | Bổ sung gì cho recon | Đề xuất |
|---|---|---|---|---|---|---|
| **2021-24917** | B (config/access) | `GET /wp-admin/options.php` + `Referer: something` (unauth) | `and`: DSL `!contains(location,'wp-login.php')` **và** word trong header `redirect_to=%2Fwp-admin%2Fsomething&reauth=1`; extractor `location` | `p_secret_login_configured` (feature/behavior) | Quan sát **khác** decoy redirect của recon: Referer làm lộ Location bị ẩn với marker `redirect_to…&reauth=1` | **Đợt đầu** (ưu tiên, §4.1) |
| **2023-23752** | B (disclosure) | `GET /api/index.php/v1/config/application?public=true` (+ `/api/v1/…`) | `and`: body `"links":` + `"attributes":`; header `application/json`/`application/vnd.api+json`; status 200 | `p_config_object_readable` (feature/disclosure) | **Trùng request** với `probe_config_application_public` → không phải nguồn độc lập | **Đợt đầu** (gắn dependency, §4.2) |
| **2023-6553** | F (RCE) | flow `(1) GET readme.txt` ∧ `(2) POST backup-heart.php` + `Content-Dir: <rand>` | (1) internal: 200 + body chứa "Backup Migration"; (2) `len(body)==0` ∧ 200 ∧ `!contains(body,"Incorrect parameters")` | (1) `p_version_observed` (B, readme); (2) `p_plugin_files_present` (**reachability** only) | **Trùng** `recon_plugin_readme_version` + `probe_direct_file_reachable`; matcher KHÔNG kiểm RCE, chỉ reachability | **Đợt đầu** — chỉ reachability, gác sau sửa rewritten-200 (§4.3) |
| **2014-3704** | F (SQLi) | `POST /?q=node&destination=node` body `name[0 or updatexml(…)]…` | `and`: body `PDOException` + `md5(999999999)`; status 500 | data-flow (error-based SQLi) — **impact** | recon chỉ thấy login form; template thật sự gửi SQL → xác nhận data-flow | **Để riêng** (§5) |
| **2019-10692** | F (SQLi) | `GET /?rest_route=/wpgmza/v1/markers&filter={}&fields=* from wp_users-- -` | `and`: body `"user_login"`+`"user_pass"`+`"user_nicename"`; header json; 200 | data-flow (đọc wp_users) — **impact** | recon chỉ readme version (pending); template đọc dữ liệu bảng | **Để riêng** (§5) |
| **2022-21661** | F (SQLi) | `POST /wp-admin/admin-ajax.php` `action=ecsload&query={"tax_query":…terms[""]…}` | `and`: 200 + `text/html` + body `WordPress database error:` + `error in your SQL syntax` | data-flow (SQL error) — **impact** | recon `probe_fixture_route` chỉ thấy route 500 cả hai build; template kích lỗi SQL | **Để riêng** (§5) |
| **2023-2745** | F (traversal) | flow `(1) GET /` internal ∧ `(2) GET /wp-login.php?wp_lang=../../…/wp-config.php` | `and`: body `contains_all("DB_NAME","DB_PASSWORD")` + 200 | data-flow (đọc wp-config) — **impact** | recon không có probe; nhưng GT của dự án dùng **file MO marker**, không phải wp-config → matcher lệch fixture | **Để riêng** (§5) |

### 1.2 Điểm mấu chốt

- Chỉ **24917** mang chứng cứ *khác bản chất* so với recon hiện có (quan sát Location bị lộ qua
  Referer, không phải decoy redirect). Hai template còn lại ở nhóm đợt đầu (23752, 6553) **trùng
  bề mặt** với probe recon hiện có → vai trò là cross-check cùng response, không phải nguồn độc lập.
- Bốn template SQL/traversal (3704/10692/21661/2745) tạo chứng cứ **data-flow/impact** — thứ mà
  rule kết luận frozen (`methods.py`) hiện KHÔNG tiêu thụ. Xem §5.

---

## 2. Phân nhóm đề xuất

| Nhóm | Template | Lý do | Hành động |
|---|---|---|---|
| **Đợt đầu** | 24917, 23752, 6553 | config/disclosure/reachability; ánh xạ sạch vào assertion đã có; không cần rule mới | thiết kế contract + adapter + ca đối chứng (§4, §6, §7) |
| **Hoãn — cần chốt phạm vi** | 3704, 10692, 21661, 2745 | payload-shaped (SQL/traversal); cần allowlist từng request **và** quyết định cách ánh xạ impact→kết luận | ghi điều kiện mở (§5) |
| **Ngoài đợt đầu** | WPScan (specialist) | khảo sát 2026-11-01: overlap recon; chỉ 10692 changelog là gap thật → kiểm bằng probe recon trước | giữ ngoài (§5.2) |

---

## 3. Không dùng nhánh `impact` trong đợt đầu

Đợt đầu chỉ nối các template thuộc nhánh matcher `feature`/`behavior`/`version` (đọc trạng thái).
Không template nào đợt đầu chạm nhánh `impact`. Lý do: nhánh `impact` (xác nhận khai thác) tương
ứng đường chứng cứ (b) của D-072, và cách nối nó vào rule kết luận **chưa được quyết** — cần xem
lại D-047 + chốt "confirmed-by-payload" là assertion mới hay thuộc tính cách làm (§5.1).

---

## 4. Chi tiết 3 template đợt đầu

### 4.1 CVE-2021-24917 (WPS Hide Login) — ưu tiên vì matcher khác decoy

- **Facts (đã pin):** request `GET /wp-admin/options.php` với `Referer: something`; matcher `and`
  gồm (a) Location KHÔNG chứa `wp-login.php`, (b) header chứa `redirect_to=%2Fwp-admin%2Fsomething&reauth=1`;
  extractor `location`. Thuộc nhánh **feature/behavior** → hỗ trợ `p_secret_login_configured`.
- **Fact (D-042, fixture-report):** recon hiện có `probe_secret_login_redirect` thấy decoy 301
  off `wp-login.php` trên **cả hai build** (1.9 và 1.9.1) → `p_secret_login_configured=True` cả
  hai → **không phân biệt được** (đúng như phân loại "decoy xuất hiện trên cả hai build").
- **Giả thuyết cần verify (KHÔNG coi là fact):** marker `redirect_to=…&reauth=1` chỉ xuất hiện ở
  build vuln (1.9) — inventory `scan_note` ghi "matched trên vuln / stock 302 trên fixed", NHƯNG
  `state_valid=false` (plugin inactive lúc scan V12) → đây là **state artifact, chưa phải phép đo
  sạch**. Phải verify lại với plugin **active** trên cả hai build trước khi tuyên bố nuclei phân biệt.
- **Scope cần chốt:** xử lý `Location` là **ghi nhận evidence, KHÔNG follow** — nhất quán với
  contract v4 (D-070 §2c `redirect:"evidence"`). Không thay đổi policy `origin_loopback`/`path_not_allowed`
  cho hop đích (nuclei không follow, chỉ đọc header).
- **Bổ sung cho recon:** đúng (chứng cứ access/disclosure khác decoy). Nhưng giá trị phân biệt
  phụ thuộc verify thực nghiệm ở lab/capture.

### 4.2 CVE-2023-23752 (Joomla config disclosure) — trùng request, gắn dependency

- **Fact:** request `GET /api/index.php/v1/config/application?public=true` = **đúng request** của
  `probe_config_application_public` (recon, verified). Matcher `and`: JSON:API `"links"`+`"attributes"`
  + header json + 200. Thuộc nhánh **feature/disclosure** → `p_config_object_readable`.
- **Hệ quả bắt buộc:** nuclei 23752 KHÔNG phải nguồn độc lập. Contract phải ghi
  `source_dependency_group` = same-response với `probe_config_application_public` để verifier kích
  rule dependency (không cộng dồn như hai bằng chứng độc lập).
- **Vai trò trong đợt đầu:** **control âm có chủ đích** cho giả thuyết "thêm tool luôn có ích" —
  case này thêm nuclei **không** mang chứng cứ mới (lợi ích tool = 0). Giữ để đo đúng thành phần
  tool-benefit tách biệt khỏi AI-benefit (§8). Nếu chi phí là vấn đề, có thể bỏ; nhưng bỏ sẽ mất
  điểm neo để phân tách.

### 4.3 CVE-2023-6553 (Backup Migration) — chỉ reachability, gác sau sửa rewritten-200

- **Fact:** request flow `(1) GET readme.txt` (internal matcher version/product) ∧ `(2) POST
  backup-heart.php` với `Content-Dir: <rand>`. Matcher (2): `len(body)==0` ∧ 200 ∧ `!contains(body,
  "Incorrect parameters")`. Matcher **KHÔNG kiểm version, KHÔNG kiểm RCE** — chỉ kiểm endpoint
  phản hồi 200 + body rỗng = **reachability/signature**.
- **Fact:** cả hai request đều **trùng** probe recon (`recon_plugin_readme_version` + `probe_direct_file_reachable`).
- **Điều kiện trước khi dùng tín hiệu `200 ∧ body rỗng`:** sửa xong **rewritten-200** (P1 — hiện
  `probe_direct_file_reachable` vẫn accept True khi 200 + body 40 byte rewritten, trái true_when
  "200 ∧ body rỗng"). Trước khi sửa, nuclei 6553 chỉ được ghi **reachability** (endpoint trả lời),
  KHÔNG được nâng `len(body)==0` thành True. Gắn cùng contract one-sided như `probe_direct_file_reachable`.
- **Bổ sung cho recon:** đợt đầu ≈ không (trùng bề mặt); giá trị chỉ là cross-check cùng response.
  Sau sửa rewritten-200, cả hai (recon + nuclei) dùng chung ngữ nghĩa "complete-empty hỗ trợ True".

---

## 5. Bốn template SQL/traversal — để riêng, điều kiện mở

### 5.1 Điều kiện chung để mở sau

1. **Allowlist từng request** (giống cách inventory đã ghi `safety_reason`): 3704/10692/21661 là
   SQL thử đọc-lỗi/đọc-dữ-liệu (không ghi, không RCE); 2745 là traversal đọc file cấu hình. Phải
   chốt: chỉ cho phép đúng request đã pin, không biến thể, không follow redirect, không thêm header
   ẩn.
2. **Ánh xạ impact→kết luận chưa có rule.** Rule frozen `methods.py` kết luận Applicable = `B=True
   ∧ ∀P_i=True`. Nó KHÔNG có assertion cho "data-flow confirmed by payload". Theo D-072, đường (b)
   = "Applicable, confirmed by payload" gộp vào mức 2. **Cần decision mới** (không sửa lén methods):
   (i) thêm assertion `impact-confirmed` như một P_i bổ sung, hay (ii) giữ payload-confirmation là
   *thuộc tính cách làm* (trục confirmed) và KHÔNG đổi rule — nghĩa là nuclei impact không thể đổi
   verdict, chỉ là chú thích trong report. Đây là điểm treo của D-072 + xem lại D-047 (chưa lật).
3. **Lệch fixture (đã biết):** 3704 POST `/?q=node` 404 trên deployment (repro dùng `/user/login`);
   21661 fixture trả 500 không phải 200 → matcher không bắn dù build vuln; 2745 matcher tìm
   `DB_NAME/DB_PASSWORD` trong khi GT của dự án dùng **file MO marker** (primitive khác). Ba lệch
   này phải xử như "response-shape mismatch" (Unknown), không phải "không lỗ hổng", và phải ghi
   vào contract để tránh FP/TN sai.

### 5.2 WPScan (specialist) — ngoài đợt đầu

- Khảo sát 2026-11-01: không chỉ ra witness Level 2 bổ sung đã xác minh; overlap recon.
- Changelog 10692 là ứng viên version — kiểm bằng **probe recon riêng** trước khi quyết định thêm
  specialist. Giữ `specialist` interface rỗng ở bản đầu.

---

## 6. Thiết kế adapter (vai `nuclei` → verifier)

Nguyên tắc: **reuse** pipeline observation→claim→verify hiện có trong `runtime/coordinator.py`;
không viết đường riêng. `_role_for_check` đã route `nuclei_*` → role `nuclei`; executor chỉ cần
biết chạy check mới. Cấu trúc đề xuất:

### 6.1 Check id + contract (qua live-contract `probe_additions`, KHÔNG sửa mapping)

| check_id | assertion (đã có) | matcher branch | `source_dependency_group` | true_when (đề xuất) | false_when | otherwise |
|---|---|---|---|---|---|---|
| `nuclei_24917` | `p_secret_login_configured` | feature | independent (khác decoy) | Location present ∧ `redirect_to=%2Fwp-admin%2Fsomething&reauth=1` ∧ `!contains(location,'wp-login.php')` | (chưa chốt — xem §4.1 verify) | Unknown |
| `nuclei_23752` | `p_config_object_readable` | feature | **same-response** `probe_config_application_public` | 200 ∧ JSON:API `"links"`+`"attributes"` | 401 `Forbidden` envelope | Unknown |
| `nuclei_6553_heartbeat` | `p_plugin_files_present` | feature | **same-response** `probe_direct_file_reachable` | (gác sau rewritten-200) complete-empty ∧ 200 | **không có** (one-sided) | Unknown |
| `nuclei_6553_readme` | `p_version_observed` | version | **same-readme** `recon_plugin_readme_version` | `Stable tag: <ver>` parse được | `Stable tag` hiện diện không parse | Unknown |

> Quy tắc chung (giữ nguyên skill `nuclei.md`): `matched` KHÔNG tự suy `B ∧ mọi P`; no-match/tool-error
> /state-sai → **Unknown**, không bao giờ False; finding cùng response với `probe_*` không phải nguồn
> độc lập (verifier rule dependency).

### 6.2 Observation do adapter sinh (mỗi template chạy = 1 Observation)

```
observation_id, assessment_id, check_id (nuclei_*), role=nuclei
result = {
  template_id, template_sha256 (từ inventory 406a73a0…),
  matcher_branch: "feature" | "version",
  request: {method, path, headers, body}   # đã redact (không Authorization/canary)
  response: {status_line, headers (gồm Location), body_fragment/excerpt},
  match: {matcher_name: true/false, extractors: {location: "..."}},   # no-match → ghi rõ
  execution_status: "ok" | "tool_error" | "no_match",
  artifact_hashes: [raw_sha256],
  excerpt_sha256, coverage_incomplete/truncated (nếu có)   # chịu cùng gate F1/F2
}
```

### 6.3 Claim → verifier

- Worker `nuclei` (LLM) đọc excerpt + contract (như `worker_mode="evidence"`) và đề xuất claim
  `{assertion_id, value, evidence_refs, reason}`; verifier + `rules/verifier.py` là nơi quyết accept
  (không tin lời worker). Các gate hiện có áp nguyên vẹn: G7 (`validation.status=="verified"`),
  dependency (same-response), completeness/coverage (F1/F2), artifact-hash khớp raw-manifest.
- Vì 23752/6553 trùng bề mặt, `rules/verifier.py` phải xem nuclei finding là **cùng nhóm nguồn**
  với probe recon tương ứng → không tính hai lần khi cộng chứng cứ.

### 6.4 Cách chạy nuclei (cần quyết — xem §9.5)

- **Lựa chọn A (khuyến nghị):** subprocess nuclei v3.11.1 (pin) với `-id <cve>` allowlist đúng 1
  template + `-jsonl -silent`, target loopback. Đây là "cắm tool thật" → đúng giả thuyết "nhiều tool".
- **Lựa chọn B (fallback):** re-implement request/matcher của 7 YAML thành probe recon (dùng live
  adapter). Đơn giản, an toàn tuyệt đối, nhưng về bản chất là "thêm probe" chứ không phải "thêm
  tool" → làm yếu giả thuyết D-063. Chỉ dùng nếu A bị chặn bởi vấn đề vận hành.

---

## 7. Ca đối chứng offline (không cần lab — replay capture đã lưu)

Mỗi case cần cả hai trạng thái (vuln/fixed hoặc active/inactive) để kiểm adapter map đúng
match→True / no-match→Unknown (không bao giờ →False). Nguồn capture theo inventory `scan_note` +
action catalog.

| CVE | Ca vuln (kỳ vọng) | Ca fixed/control (kỳ vọng) | Capture nguồn | Ghi chú đối chứng |
|---|---|---|---|---|
| 24917 | 1.9 → marker `redirect_to…&reauth=1` (True nếu verify qua) | 1.9.1 → stock 302 `wp-login.php` (no-match → Unknown, **không** False) | `b2-wp-v`/`b2-wp-f` (BENCHMARK-RUN T5, plugin active) | control cho "khác decoy"; verify phân biệt |
| 23752 | 4.2.7 → 200 JSON:API (True) | 4.2.8 → 401 (Unknown/False theo contract) | `topup …/cases/CVE-2023-23752/artifacts/427/428` | control same-response dependency |
| 6553 | 1.3.7 active → heartbeat 0-byte (reachability, chưa True) | 1.3.8 → 200 + 21-byte body (Unknown) | `topup …/cases/CVE-2023-6553/artifacts/d-137-…` / `c-138-…` | control rewritten-200 (đợt đầu chỉ reachability) |
| 10692 | plugin active → đọc wp_users (để riêng) | plugin inactive → 404 (state artifact) | `b2-wp-v/f` (state invalid) | control state-artifact → Unknown |
| 21661 | vuln → 500 (lệch shape, matcher không bắn) | fixed → 500 | `captures-v4/…` | control response-shape mismatch → Unknown |
| 2745 | vuln → login page thường (không DB_NAME) | fixed → login page thường | `captures-v2/…` | control matcher lệch fixture (MO marker) |
| 3704 | `/?q=node` 404 (path lệch) | repro `/user/login` (ngoài template) | `captures-v2/…` | control path-mismatch → Unknown |

Các ca 10692/21661/2745/3704 thuộc nhóm **để riêng** (§5) — liệt kê để khi mở sau có sẵn bộ đối
chứng, không đưa vào chạy đợt đầu.

---

## 8. Tách lợi ích "thêm tool" khỏi "AI điều phối" (cùng tập probe)

**Vấn đề:** cắm nuclei vào fusion_v2 thay đổi *cả* (a) tập bằng chứng (observation mới) *lẫn*
(b) quá trình quyết định (LLM điều phối). So fusion_v2(+nuclei) với nuclei_only(V12) sẽ trộn hai
thứ. Giải: giữ **một trục cố định khi đổi trục kia**, trên **cùng bằng chứng đã lưu** (offline,
không có confound live-vs-replay).

Ma trận 2×2 trên cùng raw captures:

| | Evidence = recon | Evidence = recon + nuclei |
|---|---|---|
| **Quyết định = deterministic** (methods.py + contract, mini-interpreter) | Ô 1 = fusion v1 offline (baseline có sẵn) | Ô 2 = deterministic-control + nuclei evidence |
| **Quyết định = LLM multi-agent** (Fusion v2) | Ô 3 = fusion_v2 không nuclei (D-069, sau fix-v1 hardening) | Ô 4 = fusion_v2 có nuclei (đích) |

- **Lợi ích thêm tool (giữ rule cố định):** Ô 2 − Ô 1. Trả lời "nuclei evidence có đổi verdict
  không khi rule giữ nguyên". Case 23752/6553 dự kiến delta = 0 (trùng bề mặt) → là neo âm.
- **Lợi ích AI điều phối (giữ probe cố định):** Ô 3 − Ô 1 (không tool), và Ô 4 − Ô 2 (có tool).
  Trả lời "LLM coordinator/worker/verifier có đổi verdict không so với interpreter tất định trên
  cùng input".
- **Tổng giả thuyết D-063:** Ô 4 so với nuclei_only(V12) chỉ là phép đo cuối cùng, SAU khi đã tách
  hai thành phần trên (nếu không tách, không biết delta đến từ đâu).

**Điều kiện thực thi:** Ô 2 và Ô 4 phải chạy trên **cùng observations/excerpts/contracts** (replay),
tức cần mode `deterministic-control` (D-071 PROPOSED, chưa implement) làm trước. Đây là tiền đề
phương pháp, không phải phần runtime cắm nuclei.

---

## 9. Điểm cần quyết (chờ user — không tự chốt)

1. **24917 — phạm vi xử lý Location:** xác nhận "ghi evidence, không follow" (nhất quán D-070
   `redirect:"evidence"`) làm phép xử lý cho finding nuclei 24917.
2. **24917 — verify phân biệt:** cần một phép đo sạch (plugin active cả hai build) để xác nhận
   marker `redirect_to…&reauth=1` phân biệt 1.9 vs 1.9.1. Hiện chỉ có state-artifact V12 → chưa thể
   tuyên bố nuclei discriminates. Đây là *thí nghiệm nhỏ*, có thể chạy lab (chưa được phép trong
   bản này).
3. **23752 — giữ hay bỏ:** khuyến nghị giữ làm control âm cho thành phần "tool benefit", gắn
   same-response dependency. Nếu muốn tối giản chi phí thì bỏ, nhưng mất neo phân tách (§8).
4. **6553 — thứ tự:** chốt sửa **rewritten-200 (P1)** là điều kiện trước khi dùng tín hiệu
   `200 ∧ body rỗng` của nuclei 6553; đợt đầu chỉ ghi reachability.
5. **4 template SQL/traversal:** chốt (a) allowlist từng request đã pin, (b) **quyết định mới** về
   cách ánh xạ impact/payload-confirmation vào rule kết luận (thêm assertion `impact-confirmed` vs
   giữ là thuộc tính cách làm không đổi verdict). Đây là nhánh của D-072 + xem lại D-047. Không
   đưa vào đợt đầu.
6. **Cách chạy nuclei:** A (subprocess nuclei pin, `-id` allowlist) hay B (re-implement probe).
   Khuyến nghị A để đúng "nhiều tool". Cần xác nhận nuclei binary có sẵn trong lab và chạy loopback
   với allowlist.
7. **Git snapshot:** fusion-v2 đang untracked; cần chốt cách commit (giữ fix-v1, tách source D-069)
   trước khi bất kỳ sửa runtime nào.

---

## 10. Việc tiếp theo (ghi TODO)

- [ ] Chốt 7 điểm ở §9 (user).
- [ ] Viết spec contract chi tiết cho 3 check đợt đầu (theo §6.1) — sau khi chốt §9.
- [ ] Implement `deterministic-control` (D-071) làm tiền đề §8 — tách phần engineer.
- [ ] Verify 24917 phân biệt vuln/fixed (thí nghiệm lab nhỏ) — cần quyền lab.
- [ ] Sửa rewritten-200 (P1) trước khi dùng tín hiệu 6553.
