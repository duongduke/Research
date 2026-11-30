# Nuclei 19-template FULL scope — classification cho D-091 (baseline + Fusion v2 tool)

Ngày 2026-11-15. Đây là **phân loại methodology** (researcher) cho bảng `template × case × request/flow × quyền ×
matcher branch × loại evidence × assertion × restore`. Exact request/flow/matcher lấy từ YAML pin (`experiments/methods/nuclei/templates/*.yaml`) — engineer xác minh và điền phần case-mapping. Ba trục tách riêng (D-091):
**(a) quyền chạy** (D-049/D-050 loopback) · **(b) runner hỗ trợ request** · **(c) quyền dùng evidence để kết luận** (D-072).

## Phân loại 19 template

| # | CVE | request (tóm tắt) | matcher branch | auth (D-067) | quyền chạy | loại evidence | assertion/đích | restore | trạng thái |
|---|---|---|---|---|---|---|---|---|---|
| 1 | 2014-3704 | POST `/?q=node&destination=node` body updatexml | `word` PDOException+md5 **AND** 500 | unauth | **deferred** (D-074 SQL) | impact (error-based SQLi → sink injectable) | cần quyết evidence-rule | — | defer, cần decision |
| 2 | 2018-7600 | POST multipart `passthru(cat /etc/passwd)` | `regex` root:.*:0:0: **AND** 200 | unauth | D-049 (RCE) | impact (RCE) | `impact_confirmed` (D-072 b) | — (read-only /etc/passwd) | run (cần contract) |
| 3 | 2018-7602 | 4 req + login + `passthru` | `word` CVE-2018-7602-POC | **auth** | — | impact | — | — | **block (D-067 unauth)** |
| 4 | 2019-10692 | GET `?rest_route=…/markers&fields=* from wp_users` | `word` user data + JSON + 200 | unauth | **deferred** (D-074 SQL) | impact (SQLi exfil) | cần quyết evidence-rule | — | defer, cần decision |
| 5 | 2019-6340 | POST `/node/1?_format=hal_json` gadget | `word` uid=/gid=/groups= + 200 | unauth | D-049/D-050 (RCE) | impact (RCE) | `impact_confirmed` | — | run (cần contract) |
| 6 | 2020-12641 | POST `/installer/index.php` ×2 `_im_convert_path=curl` | `word` + 200 | unauth | D-049 (cmd-inj) | impact | `impact_confirmed` | — (installer off → no-match) | run (ca cohort = config_off → dự kiến no-match) |
| 7 | 2020-25213 | POST `connector.minimal.php` multipart upload | `word` poc.txt/added + JSON + 200 | unauth | D-049 (upload) | impact (upload→RCE) | `impact_confirmed` | **xóa file upload** | run (cần restore file) |
| 8 | 2021-24917 | GET `/wp-admin/options.php` (Referer) | dsl !Location wp-login **AND** word redirect_to reauth | unauth | D-049/D-050 (disclosure) | **config** | `p_secret_login_configured` | — | **approved (hiện hành)** |
| 9 | 2021-41773 | GET `/icons/…etc/passwd` + POST `/cgi-bin/…/bin/sh` | `word` RCE **OR** `regex` LFI | unauth | D-049 (LFI+RCE) | impact | `impact_confirmed` (LFI); **CGI RCE cần quyền riêng** | — (read-only) | run LFI; CGI → gói xin quyền |
| 10 | 2021-42013 | GET `/icons/…etc/passwd` ×2 + POST `/cgi-bin/…/bin/sh` | `word` RCE **OR** `regex` LFI | unauth | D-049 | impact | — | — | **pending-equivalence (ngoài cohort)** |
| 11 | 2022-21661 | POST `admin-ajax.php` ecsload | dsl SQL error | unauth | **deferred** (D-074 SQL) | impact (SQLi error) | cần quyết evidence-rule | — | defer, cần decision |
| 12 | 2023-23752 | GET `/api/…/config/application?public=true` | `word` JSON + 200 | unauth | D-073 (control) | **config** (trùng recon) | `p_config_object_readable` | — | **run** (KHÔNG loại vì trùng recon) |
| 13 | 2023-2745 | GET `/?wp_lang=../../wp-config.php` | dsl DB_NAME/DB_PASSWORD + 200 | unauth | **deferred** (D-074 traversal) | impact (LFI đọc config) | cần quyết evidence-rule | — | defer, cần decision |
| 14 | 2023-28121 | POST `/` header X-WCPAY roles=administrator | `word` + 201 | unauth | D-049 (admin-creation) | impact (privesc) | `impact_confirmed` | **xóa admin tạo** | run (cần restore user) |
| 15 | 2023-32243 | 6 req + POST `admin-ajax` eael-resetpassword | `word` "success":true | unauth | D-049 (password-reset) | impact | `impact_confirmed` | **khôi phục password** | run (cần restore) |
| 16 | 2023-3460 | POST register (SQLi) | dsl logged-in cookie + 302 | unauth | D-049 (admin-creation) | impact | `impact_confirmed` | **xóa admin tạo** | run (cần restore user) |
| 17 | 2023-6553 | GET readme + POST `backup-heart.php` Content-Dir | dsl len(body)==0 + 200 + !Incorrect | unauth | D-049/D-050 (sink) | **sink reachability** (empty-body) | `p_sink_unsanitised_include` (observable:false) → cần quyết | — | cần decision mapping |
| 18 | 2024-10924 | GET wp-login + POST skip_onboarding + GET profile | `word` Personal Options + text/html | unauth | D-049 (auth-bypass) | impact | `impact_confirmed` | **session/admin** | run (cần restore) |
| 19 | 2024-28000 | GET readme (Stable tag) + POST/PUT users | dsl compare_versions + 201/200 | unauth | D-049 (privesc) | **version branch → B** + **privesc branch → impact** | tách branch: version→B, privesc→impact | — | run (tách branch) |

## Gộp theo nhóm quyết định

1. **Approved/hiện hành**: 24917 (config disclosure).
2. **Run ngay (D-049/D-050, unauth, read-only effect)**: 7600 (RCE đọc /etc/passwd), 6340 (RCE gadget), 41773-LFI (đọc /etc/passwd), 23752 (config, trùng recon nhưng baseline KHÔNG cắt).
3. **Run + cần restore (state-changing)**: 25213 (upload→xóa file), 28121 (admin→xóa), 32243 (password→khôi phục), 3460 (admin→xóa), 10924 (session→restore), 12641 (cmd-inj; ca cohort config_off → dự kiến no-match).
4. **Deferred (D-074, cần decision evidence-rule cho SQLi/traversal)**: 3704, 10692, 21661, 2745.
5. **Cần decision mapping riêng**: 6553 (sink observable:false), 28000 (tách version/privesc branch).
6. **Block (D-067 auth)**: 7602 (authenticated RCE).
7. **Pending-equivalence / ngoài cohort**: 42013.

## Quyền còn thiếu (gói xin quyết định — KHÔNG tự mở)
- **CGI RCE** (41773/42013 nhánh POST `/cgi-bin/…/bin/sh`): guardrail "never CGI" → cần decision riêng nếu muốn chạy nhánh RCE; nhánh LFI (GET /etc/passwd) chạy được.
- **Evidence-rule cho SQLi/traversal** (4 template deferred): "SQL error / đọc config / traversal" → `impact_confirmed` hay `Unknown`? Đây là D-072 path (b) operationalization, cần chốt contract `true_when` + assertion.
- **6553 sink**: empty-body 200 = sink reachable, nhưng sink ngoài `paths.all_of` → chốt map (reachability → assertion nào, hay Unknown).
- **28000 version branch**: readme `Stable tag` = version/B (KHÔNG phải impact), tách khỏi privesc branch.

## Điểm cần engineer xác minh (KHÔNG đoán)
- Exact request/flow/matcher từng YAML pin (multi-http-block, flow, số request).
- D-049 "12 template" membership chính xác (đọc scope V11).
- Case mapping từng template → 63 ca (template CVE nào apply ca nào).
- Runner hiện hỗ trợ gì (1-request gate? flow?), admission loopback hostname inconsistency.

## ĐÃ XÁC MINH (explore, 2026-11-15) — fact, dùng làm spec implementation

### D-049 "12 exploit templates" (đúng, `build_nuclei_scan_v11.py::EXPLOIT_RUNS` + `NOTE-d049-nuclei-v11-2026-10-28.md` §3)
`2018-7600, 2018-7602, 2019-6340, 2020-12641, 2020-25213, 2021-41773, 2021-42013, 2023-28121, 2023-32243, 2023-3460, 2024-10924, 2024-28000`.
**7 template KHÔNG thuộc D-049** (detection-only/read-only V10, `runnable:true`): `2014-3704, 2019-10692, 2021-24917, 2022-21661, 2023-23752, 2023-2745, 2023-6553`. Trong đó **4 deferred SQL/traversal** = `3704, 10692, 21661, 2745` (khớp bảng trên); `6553` là D-050/V12 (không phải D-049/V11).

### Runner/gate hiện trạng (fact, cần sửa)
- `nuclei_matchers.py::validate_http_artifact`: hard-gate **đúng 1 http block + 1 request**, từ chối `raw`/`flow`/`payloads`/`stop-at-first-match`/`redirects`; `READ_ONLY_METHODS=("GET","HEAD")` (chặn POST). `load_pinned_artifact` + `_pinned_artifact_check` (`nuclei_execution.py:162-224`) re-verify 1-block/1-request.
- **Hệ quả**: cả 11 multi-request + 4 `flow` template không qua được gate; POST template (3704/7600/6340/25213/21661/28121) chặn `READ_ONLY_METHODS`.
- **Matcher hỗ trợ**: `status/dsl/word/regex` + `matchers-condition and|or` CÓ. DSL subset KHÔNG có `compare_versions()` (28000 Block1), `body_N`/`header_N`/`status_code_N` (32243 `body_6`, 3460 `header_4`/`status_code_4`), `contains_all` (2745/28000). → cần mở rộng DSL.
- **Loopback inconsistency**: `gate_execution` (`nuclei_execution.py:310-324` `target_origin`), `native_scope_profile` (`nuclei_admission.py:114-115`), `_parse_loopback_target` (`nuclei_runner.py:725-728`) chỉ so `host in LOOPBACK_HOSTS=("127.0.0.1","localhost","::1")`, KHÔNG resolve DNS / không dùng ingress allowlist; shim `policy.py:499-501` đã dùng `_ingress_origin_allowed` (`.lab.test:18080`). → sửa 3 chỗ dùng chung ingress allowlist.
- **Mapping approved 24917 hard-code**: `nuclei_catalog.py::STATUS_APPROVED` hard-code `TEMPLATE_ID/TEMPLATE_SHA256/DEFAULT_TEMPLATE_PATH` (24917) → cần tổng quát per-CVE.
- **Đường impact**: `impact_confirmed` CHƯA tồn tại ở mapping/catalog/contract/conclusion; cần thêm ở `rules/conclusion.py` + `config/evidence-contracts-nuclei.json` + catalog (D-092), KHÔNG sửa mapping `02eede51…`.

## Kết quả Chunk 1 (runner/gate, 2026-11-15) — 15/19 qua pinned-stock gate, 4 từ chối

- Gate tách 2 đường: `DRAFT_GATE` (giữ nguyên: 1 block/1 GET-HEAD/không raw-flow) vs `PINNED_STOCK_GATE`
  (multi-block/multi-request/`flow`/POST-PUT cho template pin per-CVE; từ chối `unsafe`/attack/fuzzing/payloads(trừ 32243)/redirects/CGI/credential-header).
- DSL mở thêm `compare_versions`/`body_N`/`header_N`/`status_code_N`/`contains_all` (chỉ context pinned_stock).
- Loopback 3 chỗ dùng chung `is_allowed_native_origin` (loopback OR ingress `.lab.test:18080`).
- **15 pass / 4 từ chối**: 7602 (auth+redirects), 32243 (payloads+redirects), 42013 (unsafe+CGI), 41773 (CGI branch).
- pytest **756 pass / 3 fail** (3 fail = freeze-drift detector, chờ manifest mới ở chunk đo lại; không sửa ở đây).

### Disposition 4 template bị từ chối (chốt theo D-091/D-092)
- **7602**: block (auth D-067) — không chạy.
- **32243** (password-reset): `payloads: password: ["{{randstr}}"]` là bản chất password-reset (D-049). Cho phép **payloads đơn (1 field randstr) + redirect flags của riêng template này** (allowlist theo hash), không mở payload chung.
- **42013**: block (unsafe + pending-equivalence, ngoài cohort).
- **41773**: stock có LFI (GET /icons/.../etc/passwd) + CGI RCE (POST /cgi-bin/.../bin/sh). CGI bị chặn → **derived template LFI-only** (chỉ GET /icons/.../etc/passwd, matcher `root:.*:0:0:`, hash riêng); nhánh CGI RCE vẫn out (cần decision riêng nếu mở CGI).
