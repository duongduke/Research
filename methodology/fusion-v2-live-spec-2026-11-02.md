# Fusion v2 — Live execution path (Arm U, unauth) — spec cho engineer (đợt live-minimal)

Ngày: **02/11/2026**. Trạng thái: **PROPOSED** (D-063). Kế tiếp `methodology/fusion-v2-phase3-spec-2026-11-01.md`.
Đây là spec để **engineer** dựng **đường thực thi live tối thiểu** + kiểm **offline** bằng transport giả. Researcher chốt thiết kế dưới đây.

> **Ràng buộc cứng:**
> (1) KHÔNG SSH, KHÔNG API thật, KHÔNG truy cập target thật, KHÔNG sửa state — chỉ transport **giả** + provider **mock** trong lượt này.
> (2) Giữ `offline-replay` / `evidence-replay` / `smoke` (mock) làm **hồi quy riêng** — không đổi hành vi cũ.
> (3) Giữ mapping `02eede51…`, cases `504ecf92…`, spec D-055 `de3ff7e5…`, contract/adapter v2 `d4f691c4…`/`b85c5c00…` nguyên vẹn.
> (4) **Bằng chứng phải thuộc run hiện tại** — thiếu capture → `unavailable`/`tool_error`, **KHÔNG** lấy artifact lịch sử thay thế.
> (5) D-063 PROPOSED; không hard-code interpretation vào adapter (interpretation từ contract data).

Nguồn thiết kế: `methodology/fusion-v2-agent-system-2026-10-31.md` (§7 loop+stop, §8 biên quan sát), `methodology/fusion-v2-action-catalog-2026-10-31.md` (§1 check inventory, §6 pilot, §7 action list), `notes/arm-u-live-pilot-plan-2026-11-01.md` (pilot live Arm U).

---

## 1. Mục tiêu đợt này

Dựng luồng live tối thiểu cho Fusion v2: **coordinator chọn check → executor thực hiện request → lưu raw/hash → tạo excerpt → worker/verifier xử lý → cập nhật ledger → coordinator quyết định bước tiếp hoặc dừng**, chạy trên **transport giả** (không SSH/API). Đồng thời:

- Có CLI `live` + **cấu hình target rõ ràng**.
- **Cưỡng chế request theo từng check** (method, path, query, body, header được phép) + **redirect per-hop**.
- Trace chứng minh **task được chọn trước request** và **claim tham chiếu đúng raw vừa thu**.
- Báo **số request thực tế** (17 là danh nghĩa nếu thực hiện đủ bảng; coordinator có thể dừng sớm).

---

## 2. Module mới / sửa

### 2.1 `runtime/transport.py` (mới) — trừu tượng hoá transport

- `TransportResponse`: `status:int`, `reason:str`, `headers:dict` (key lowercase), `body:bytes`, `url:str` (URL cuối **không** theo redirect), `elapsed_ms:float`.
- `Transport.request(method:str, url:str, headers:dict, body:Optional[bytes], timeout:float) -> TransportResponse` — **thực hiện ĐÚNG MỘT request, KHÔNG auto-follow redirect** (redirect do adapter điều khiển per-hop).
- `FakeTransport(Transport)`: ánh xạ `{method:url -> TransportResponse}` (hoặc callback), **deterministic**, ghi `self.requests` = list `{index, method, url, headers, body, timestamp}` theo thứ tự gọi. Dùng cho test + kiểm trace.
- `HttpTransport(Transport)`: transport thật (stdlib `urllib.request`), **không auto-follow** (tự bật chặn redirect ở opener), `timeout`, đọc status/headers/body. Ghi metadata vị trí chạy:
  `transport_location` (vd `"on-vm-loopback"`) + `transport_host` (hostname nơi chạy) — **để run manifest ghi rõ transport chạy ở đâu và truy cập loopback bằng cách nào** (item 2 của user).
- Không socket nào trong `FakeTransport`; `HttpTransport` chỉ mở socket khi được gọi thật (không gọi trong test).

### 2.2 `runtime/policy.py` (sửa) — cưỡng chế request theo check

Thêm hàm thuần `validate_check_request(contract_request:dict, base_url:str, allowed_origins, allowed_paths) -> (ok, reason)`:

1. `method` phải ∈ `{HEAD, GET, POST}` và bằng `contract_request["method"]`.
2. `body` chỉ được khác rỗng khi method == POST; body gửi đi phải **bằng đúng** `contract_request["body"]` (nếu contract không có body → rỗng). Cấm body trên HEAD/GET.
3. `headers` gửi đi phải là **tập con** của `contract_request["headers"]`; cấm `Authorization`/`Cookie` (mọi trường hợp); cấm header ngoài contract.
4. `path + query` phải bằng đúng `contract_request["path"]` (gồm cả query string, vd `?rest_route=/…`, `?public=true`); không thêm/bớt query.
5. URL ghép = `base_url + path`; chạy `validate_request(...)` (origin + path + traversal, đã có) rồi mới cho phép.
- `reason` trả về: `method_not_allowed` / `body_not_allowed` / `header_not_allowed` / `query_mismatch` / `path_mismatch` / + các reason cũ.
- Giữ nguyên các hàm `validate_request`/`validate_redirect`/`validate_redirect_chain` hiện có (hồi quy).

### 2.3 `adapters/knowledge.py` (sửa nhỏ) — request thật (không sanitise)

- Thêm `KnowledgeAdapter.probe_request(cve_id, check_id) -> dict`: đọc `self.mapping[cve_id]["method"]["probes"][…]["request"]` **gốc** (chưa `_sanitise`) — đây là **hợp đồng request chuẩn** cho live. Trả `{}` nếu không có.
- Lý do: `interpretation_contracts.probes[].request` là bản `_sanitise` (dành cho model); live cần request **thật** để gửi + để đối chiếu cưỡng chế. Không sửa mapping.

### 2.4 `adapters/live.py` (mới) — `LiveAdapter`

- `acquisition_mode = "live"`, `is_live = True`, `tool_name = "live-http"`.
- `__init__(bridge, knowledge: KnowledgeAdapter, transport, target_config:dict, raw_dir:Path, raw_manifest, evidence_contracts, repo_root)`.
  - `target_config`: `{case_id: {"base_url": str, "transport_location": str|None}}` (evaluator-side; không vào model).
  - `raw_dir`: thư mục run hiện tại `runs/<run_id>/raw/` (raw **thuộc run này**).
- `case_for(assessment_id)`: label-free view qua bridge (như `EvidenceReplayAdapter`).
- `lookup(assessment_id, check_id)`:
  1. `case_id = bridge.real_case_id(assessment_id)`; không có → `{"status":"unavailable", reason:"assessment id not in the opaque map"}`.
  2. `tgt = target_config.get(case_id)`; không có → `unavailable` (reason `no target configured for this case`).
  3. `cve_id = case_view["cve_id"]`; `contract_req = knowledge.probe_request(cve_id, check_id)`; không có → `no_match` (reason `no probe contract for this check`).
  4. `ok, reason = validate_check_request(contract_req, tgt["base_url"], allowed_origins, allowed_paths)`; không ok → `unavailable` (reason `request contract rejected: <reason>`).
  5. **Redirect per-hop:** loop `for hop in 0..max_hops`:
     - `resp = transport.request(method, url, headers, body, timeout)`.
     - Nếu `resp.status ∈ {301,302,303,307,308}` và có `Location`:
       - `step = validate_redirect(url, location, allowed_origins, allowed_paths)`.
       - `step.ok == False` → **KHÔNG follow**; trả `unavailable` (reason `redirect_outside_origin` / `path_not_allowed` …), ghi hop bị chặn. (Kiểm **trước** mỗi hop, không chỉ URL cuối — D-058.)
       - `step.ok == True` → `url = step.next_url`, tiếp hop. Quá `max_hops` → `unavailable` (`too_many_hops`).
     - Ngược lại → break (đã có response cuối).
  6. **Lưu raw thuộc run hiện tại:** ghi file `raw_dir/<assessment_id>/<check_id>-<index>.txt` gồm: request line + request headers + (body nếu POST) + `--- response ---` + status line + response headers + body (verbatim). `index` tăng dần per (assessment, check) để tránh đè khi recheck. Ghi qua `raw_manifest.read_bytes(...)` để có **sha256 + bytes + timestamp + source="live"**.
  7. **Tạo excerpt** (đã redact + giới hạn): status line + headers + body (bounded `max_chars`, mặc định 8000), áp `redact()` + `public_text()`. Không đưa `predicate_value`/GT/B vào excerpt.
  8. Ghi `excerpt` qua `raw_manifest.record_excerpt(...)` → `excerpt_sha256`.
  9. Trả records **cùng shape** như `EvidenceReplayAdapter` (để executor dùng chung): mỗi record `{condition_id, probe_id:check_id, artifact_ref, artifact_sha256, excerpt, excerpt_sha256, source, evidence_mode:"live", validation_status}`. `condition_id` = `contract.maps_to` (hoặc từ `evidence_contracts[check_id].assertion`).
  10. Mọi lỗi transport/timeout → `unavailable` (reason rõ, redacted), **KHÔNG** `predicate_value`, **KHÔNG** fallback artifact lịch sử.
- `artifact_sha256(ref)`: qua `raw_manifest.sha256(ref, source="live")`. `verify_artifact(ref, expected)`: so hash.
- `provenance()`: ghi `acquisition_mode="live"`, transport tên/loại, `transport_location`, `target_config` (chỉ base_url origin, không case_id), số request đã gửi.
- `request_count()`: số request transport thực sự gửi (đếm từ `FakeTransport.requests`/`HttpTransport`).

### 2.5 `runtime/executor.py` (sửa) — mở live

- Cho phép `mode="live"` + `acquisition_mode="live"` (bỏ guard "only offline"). Kiểm nhất quán: `mode=="offline"` ⇒ adapter `replay|evidence_replay`; `mode=="live"` ⇒ adapter `live`.
- `_url(task)` giữ nguyên (base = `request.target_url`). Với live, `request.target_url` = base_url thật của case (loopback).
- Phần còn lại (policy check → adapter.lookup → observation) dùng chung, không đổi. `tool` = `adapter.tool_name`.

### 2.6 `cli.py` (sửa) — lệnh `live`

- Subcommand mới `live` (thay `assess` stub giữ nguyên như lịch sử; không xoá):
  - `--cases` (subset; mặc định 10 pilot case như `_resolve_cases`),
  - `--target-config <file>` (bắt buộc; JSON `{case_id:{base_url, transport_location?}}`),
  - `--transport {fake,http}` (mặc định `http`; `fake` cho test),
  - `--provider {mock,deepseek}` (mặc định `mock`; yêu cầu tường minh như `smoke`? — dùng mặc định `mock` cho offline),
  - `--run-id`, `--out`, `--config`, `--raw-dir` (mặc định `runs/<run_id>/raw/`).
- Luồng: mirror `_run_replay` nhưng adapter = `LiveAdapter`, `worker_mode="evidence"`, `b_deriver=b_from_version_claim`.
- `raw_manifest.write(out_dir)` + `manifest.json` ghi: `transport` (tên), `transport_location`, `transport_host`, `n_requests` (thực tế), `n_requests_nominal` (17 nếu đủ 10 case), `target_config_origins` (chỉ origin, không case_id).
- `decisions.json` + `ledger.jsonl` + `provenance.json` như evidence-replay.
- Báo `n_requests` thực tế trong output; ghi rõ "17 là danh nghĩa; coordinator có thể dừng sớm" (item 6).

### 2.7 `config/live-targets.example.json` (mới, commit) + `.gitignore`

- `.example` ghi schema + 10 case với `base_url` placeholder `http://127.0.0.1:<port>` (không chứa port thật, không chứa GT).
- `.gitignore` thêm `config/live-targets.json` (bản thật evaluator-side, chứa case→loopback-URL, có khả năng tương quan state → không commit).
- Doc trong `.example`: transport chạy **trên VM lab** nơi `127.0.0.1:<port>` reachable trực tiếp (qua SSH chạy CLI trên VM, hoặc SSH tunnel từ Kali) — ghi rõ cách truy cập loopback.

---

## 3. Trace phải chứng minh (item 4)

Test offline dùng `FakeTransport` + provider mock, kiểm **thứ tự + tham chiếu**:

1. **Task trước request:** trong `ledger.jsonl`, record `kind="task"` (check_id) xuất hiện **trước** record `kind="observation"` cùng `task_id`; và trong `FakeTransport.requests`, request được gửi **sau** khi task đã ghi (dùng `timestamp`/index đối chiếu).
2. **Claim tham chiếu raw vừa thu:** `observation.artifact_sha256` == sha256 của file `runs/<id>/raw/<assessment_id>/<check_id>-*.txt` (tính độc lập, không tin adapter tự ghi); claim `evidence_refs` chứa đúng `observation_id`; verifier accept chỉ khi hash khớp `raw-manifest.json`.
3. **Không dùng artifact lịch sử:** mọi `artifact_ref` của live observation nằm dưới `runs/<id>/raw/` (không phải `experiments/...`); thử trường hợp `target_config` thiếu case → `unavailable`, không có artifact nào đọc.
4. **Redirect per-hop:** `FakeTransport` trả 302 với `Location` ra ngoài origin → adapter chặn (không follow), status `unavailable`/`redirect_outside_origin`, `n_requests` đúng (không gửi hop kế).
5. **Cưỡng chế request:** task có method/path/query/body/header lệch contract → `validate_check_request` reject (test đơn vị + qua adapter).

---

## 4. Tests mới (không xoá test cũ)

1. `test_phase7_live_transport.py`: FakeTransport deterministic, ghi requests; HttpTransport không auto-follow (fake socket hoặc chỉ kiểm cấu trúc, KHÔNG mạng).
2. `test_phase7_live_policy.py`: `validate_check_request` — method sai, body trên GET, header ngoài contract, Authorization bị cấm, query lệch, path traversal.
3. `test_phase7_live_adapter.py`: lookup → raw lưu + hash + excerpt + record shape; thiếu target_config → unavailable; transport error → unavailable (không predicate_value).
4. `test_phase7_live_trace.py`: task-trước-request, claim-tham-chiếu-raw, artifact thuộc run hiện tại, redirect-outside-origin bị chặn.
5. `test_phase7_live_cli.py`: `cli.py live --transport fake --provider mock --target-config <fixture>` rc 0, `n_requests` thực tế đúng, `manifest.json` ghi transport/location.

---

## 5. Sửa spec pilot live (item 5 + 6) — do researcher làm riêng

- `notes/arm-u-live-pilot-plan-2026-11-01.md` §3.2: restore 10924 khôi phục **baseline ban đầu đã snapshot trước mọi thay đổi** trong `finally` (không mặc định luôn về ON). §2 ghi rõ 17 request là **danh nghĩa**.

---

## 6. Definition of Done

- `pytest tests/` xanh (128 test cũ + test phase-7 mới), **không** gọi mạng/SSH/API thật.
- `offline-replay` / `evidence-replay` / `smoke` (mock) **byte-identical** hành vi cũ (hồi quy).
- `cli.py live --transport fake --provider mock --target-config <fixture>` chạy được offline, trace đúng thứ tự + tham chiếu.
- Mapping `02eede51…`, cases `504ecf92…`, spec `de3ff7e5…`, contract/adapter v2 `d4f691c4…`/`b85c5c00…` không đổi (hash trước/sau).
- Không ghi file nào ngoài `experiments/fusion-v2/` (+ `methodology/fusion-v2-live-spec-2026-11-02.md` + sửa spec pilot) + `.gitignore`.

## 7. Điểm mở (giữ, không tự quyết)

- Lệnh live **thật** (`--transport http --provider deepseek`) chỉ chạy khi người dùng duyệt spec pilot + cấp quyền lab + điền key/model. Lượt này chỉ transport giả + mock.
- Executable contract (`evidence-contracts.json` `d4f691c4…`) đóng băng với định dạng artifact **summary** (vd `plugin asset ver -> ver=…`, `generator meta -> content=…`), KHÔNG khớp raw response của một số check WP. Với live thật, worker là **LLM** đọc prose contract + raw excerpt (format-agnostic); mock interpreter chỉ là stand-in offline. KHÔNG sửa contract đóng băng để ép khớp raw.

---

## 8. Addendum 2026-11-02 (researcher chốt) — prose note trong trường request

Mapping đóng băng có **2 chỗ** nhúng note prose vào trường request (không phải bug wire):

1. `CVE-2024-10924.probe_two_fa_route`: `body: "{}  # KHÔNG gửi nonce/user_id — chỉ dò sự tồn tại route"`.
   **Wire body = `{}`** (note `# ...` là chú thích, không phải body). Bằng chứng: capture D-033/D-034
   `experiments/methods/captures-v2/CVE-2024-10924/8081-2fa-on-POST-skip_onboarding.txt` ghi `-d "{}"` → 400 `rest_missing_callback_param`.
2. `CVE-2021-24917.probe_secret_login_redirect`: `headers: ["no Referer"]` (chỉ thị "không gửi Referer", không phải header).

**Quy tắc diễn giải runtime (KHÔNG sửa mapping):**
- `request.body`: phần trước dấu `#` đầu tiên, trim → wire body. So sánh cưỡng chế cũng dùng wire body.
- `request.headers`: entry không chứa `:` là chỉ thị/note → **không gửi, không so sánh**.
- Đây là diễn giải trung thực khớp capture đã đóng băng, **không** phải amendment mapping (hash `02eede51…` không đổi).

---

## 10. Fix đợt 2 (2026-11-02, user đối chiếu code + kiểm regex) — 4 điểm

### F1 — Contract live hỗ trợ raw HTML (version mới, giữ bản cũ cho replay)

- Tạo `config/evidence-contracts-live.json` (schema như `evidence-contracts.json`, `version: "fusion-v2/evidence-contracts-live-1"`):
  - `observe_plugin_asset_version.extract.patterns` = `["really-simple-ssl[^\"'\\s]*[?&]ver=([0-9][0-9A-Za-z.\\-]*)"]` (raw HTML asset RSS).
  - `observe_wp_generator.extract.patterns` = `["content=[\"']WordPress ([0-9][0-9A-Za-z.\\-]*)[\"']"]` (raw `<meta generator>`).
  - `observe_server_header` / `observe_joomla_version` / `probe_two_fa_route` / `probe_rest_root` / `probe_config_application_public`: giữ nguyên (đã khớp raw).
  - `probe_two_fa_route` thêm `"also_assertions": ["p_skip_onboarding_route"]` (F2).
- **Verifier giữ nguyên check** (line 375 "version assertion True but no token"): với contract live, extract khớp raw HTML → có version token → verifier accept.
- **Wire:** đường live dùng contract live; `evidence-contracts.json` (`d4f691c4…`) giữ nguyên cho replay/evidence-replay/smoke (hồi quy). Ghi sha256 contract live vào run manifest.

### F2 — 10924 hai assertion từ một response (R4/D-034)

- `probe_two_fa_route` phải sinh **2 record** (`p_2fa_enabled` + `p_skip_onboarding_route`) từ cùng một raw/response, chung provenance (`source-dependencies.json` đã có group `same-response:two_fa_skip_onboarding` ⇒ không tính độc lập), **1 request**.
- `LiveAdapter.lookup`: đọc `assertion` + `also_assertions` (từ contract live) → emit N record, mỗi record `condition_id` riêng, cùng `artifact_ref`/`artifact_sha256`/`excerpt`.
- `Coordinator._probe_contracts()` merge `also_maps_to` từ `evidence_contracts` (contract live `also_assertions`); `_has_probe_for` + `_candidate_tasks` xét `maps_to == cid OR cid ∈ also_maps_to`. Offline-replay/evidence-replay/smoke không có `also_assertions` ⇒ hồi quy.

### F3 — Chia batch theo state + 2 VM (KHÔNG chạy đồng loạt 10 ca)

- CLI `live` **bắt buộc `--cases`** (không mặc định 10 ca): `2fa_on`/`2fa_off` chung container, chạy liên tục sẽ đọc cùng state hai lần.
- Thứ tự batch (chạy **trên từng VM, loopback trực tiếp**; 2 VM có port trùng 8081 ⇒ tách target-config riêng):
  1. VM labtest, 2FA **ON** (đã verify baseline): `--cases CVE-2024-10924__9_1_1_1_2fa_on,CVE-2024-10924__9_1_2_2fa_on_fixed`.
  2. Lab toggle 2FA **OFF** (P-A theo D-056) → `--cases CVE-2024-10924__9_1_1_1_2fa_off`.
  3. Restore **baseline ban đầu** trong `finally` (không mặc định ON).
  4. VM labtest, không prep: `--cases CVE-2023-23752__4_2_7_default,CVE-2023-23752__4_2_8_default_fixed,CVE-2017-1001000__vuln,CVE-2017-1001000__fixed`.
  5. VM walkzz (sau khi start 3 container Apache + CGI-gate): `--cases CVE-2021-41773__weakened_249,CVE-2021-41773__default_249,CVE-2021-41773__fixed_251`; stop 3 container sau.
- Tài liệu lệnh batch: `experiments/fusion-v2/LIVE-RUN.md`.

### F4 — Policy: chặn URL ngoài loopback + redirect đổi query

- `validate_check_request`: thêm check **loopback** — `urlsplit(url).hostname` phải ∈ {`127.0.0.1`, `localhost`, `::1`}; ngược lại `origin_not_loopback`. (Config hiện nhận base_url bất kỳ.)
- `validate_redirect`: thêm check **query bảo toàn** — `urlsplit(next_url).query == urlsplit(current_url).query`; ngược lại `query_changed` (chặn "redirect đổi rest_route trên cùng /"). Giữ origin/path check cũ.
- Test offline (transport giả): base_url `http://192.168.1.10:8080` → bị chặn trước request; redirect 302 → `/?rest_route=/wp/v2/users` (khác query) → bị chặn trước hop kế.

---

## 11. Robustness output LLM (2026-11-02, sau live run 1 ca lỗi) — fix đợt 3

> Bối cảnh: run `live-b1-10924-2fa-on` → prediction Unknown kèm `run_status=error` vì worker LLM trả content không parse được
> (`... not valid JSON`) cho assertion thứ 2. Đây là **thất bại tích hợp** (output model không hợp lệ), KHÔNG phải abstention vì
> thiếu bằng chứng target. Không đủ bằng chứng quy lỗi cho redaction — cần ghi lỗi parse trước/sau. Không lấy `{...}` đầu tiên tuỳ tiện.

### R1 — Lưu đầy đủ content (redacted) + trạng thái parse trước/sau

Trong `provider/deepseek.py` (per-attempt, `api-attempts.jsonl`):
- `content_length`, `content_sha256` (hash content đầy đủ), `content_redacted` (toàn bộ content đã `redact` secrets/canary; trường `reason`/`note`/`cross_check` cắt ≤200 ký tự trong bản chẩn đoán — **không lưu prose dài**).
- `parse_before` = `{status: ok|error, error: <msg>, pos, lineno, colno}` (kết quả `json.loads` trên content sau khi strip fence).
- `parse_after` = `{status: ok|error}` (kết quả parse bản JSON đã serialize cuối cùng).
- **KHÔNG lưu API key**; KHÔNG lưu reasoning stream/CoT nếu response có field riêng.

### R2 — Parse trước → schema → redact cấu trúc → serialize

Thứ tự mới trong `complete()` (bỏ đường "redact trên raw string trước, fallback trả chuỗi đã redact"):
1. `content = strip_one_outer_fence(content)` (chỉ 1 fence ngoài).
2. `parsed = json.loads(content)` — fail → record `parse_before` + `content_redacted` → **RETRY** (cùng messages).
3. `isinstance(parsed, dict)` — sai → record schema error → **RETRY**.
4. `serialized = json.dumps(redact_obj(parsed, secrets=[key], drop_secret_fields=True), ensure_ascii=False)`.
5. `json.loads(serialized)` → record `parse_after` → return `serialized`.
- **KHÔNG lấy object `{...}` đầu tiên tuỳ tiện**; `json.loads` vốn reject trailing content / nhiều object (`Extra data`). Chỉ chấp nhận MỘT object hoàn chỉnh, không content thừa. Schema check giữ như cũ (coordinator).

### R3 — Fence (đúng một lớp)

`strip_one_outer_fence`: text (trim) bắt đầu ```` ``` ```` (có thể kèm `json`) và kết thúc ```` ``` ```` → bỏ đúng 1 fence. Không lặp, không xử lý fence lồng.

### R4 — Retry thống nhất (không lồng)

Gộp vào vòng retry hiện có (`max_attempts=2`): `finish_reason=length` → retry; content rỗng → retry; **JSON sai/schema sai → retry (mới)**. Cùng evidence, **không gửi lại request tới target**. Hết lượt → raise lỗi rõ, **phân biệt** HTTP 200 (output model không hợp lệ) với lỗi HTTP/transport. Không fallback mock.

### R5 — Persist diagnostics + report per-case vào bundle

`cli.py _run_live`: ghi `live-report.json` vào `runs/<run_id>/` gồm per-case: prediction/B/P_i/run_status/stop_reason/rounds/n_tasks/n_claims/n_verifications + `provider_errors` (event + reason đã redact) + `http_status`/`finish_reason` summary. Phân biệt lỗi HTTP/transport vs output model không hợp lệ.

### R6 — Tests offline (transport giả, không mạng)

- JSON hợp lệ chứa bracket/quote/nested (`{}`, `[]`, escaped `\"`) → parse OK.
- fence đúng 1 lớp → parse OK; fence lồng → chỉ bỏ 1 (phần còn lại fail theo luật).
- JSON lỗi → `parse_before=error` + retry 1 lần → lần 2 vẫn lỗi → raise + `content_redacted` lưu.
- Nhiều object / trailing content → reject (KHÔNG lấy object đầu).
- Redaction: content chứa `sk-...` / `Authorization` → bị che trong `content_redacted` + serialized.
- Retry hết lượt (2 lần đều lỗi) → error rõ, không fallback mock.

---

## 12. Hiệu chỉnh contract v2 (2026-11-02, D-064/D-065 PROPOSED) — Joomla Accept + 10924 readme

> Bối cảnh: checkpoint pilot 10 ca đã đóng (CURRENT_STATE §122). 2 finding: (1) 23752 config 406 vì transport không gửi `Accept`;
> (2) 10924 2fa_off mất version vì asset bị 2FA-gate. Sửa trong **live contract v2** (version/hash riêng), **KHÔNG đụng mapping `02eede51…`** và **KHÔNG đụng kết quả v1**.

### D-064 — Joomla `probe_config_application_public` effective request (Accept)

- Khảo sát lab xác nhận: urllib không gửi `Accept` → 406; `Accept: */*` và `Accept: application/vnd.api+json` đều → 200 (4.2.7) / 401 (4.2.8). Chọn **`Accept: */*`** (tối thiểu, parity với capture 2026-10-17 đã validate).
- Contract v2 thêm `request_overrides`: `probe_config_application_public` → `headers: ["Accept: */*"]`. Live adapter dùng request này (override mapping) cho cưỡng chế + gửi.

### D-065 — 10924 readme probe độc lập 2FA

- Khảo sát lab: `readme.txt` tồn tại (200 text/plain, static), `Stable tag: 9.1.1.1`/`9.1.2` parse được, **độc lập 2FA** (không qua plugin runtime). `Plugin Name:` KHÔNG có trong readme (dùng dòng `=== Really Simple Security ===`); identity do claim `p_version_observed` + product scope đảm nhiệm (E5).
- Contract v2 thêm `probe_additions.CVE-2024-10924.observe_plugin_readme_version`: `request: {GET /wp-content/plugins/really-simple-ssl/readme.txt}`, `maps_to: p_version_observed`, extract `Stable tag:\s*([0-9][0-9A-Za-z.\-]*)`, true_when version parse được, ambiguity 404/`Stable tag: trunk`.

### Wiring (đường live, không đổi replay)

- `adapters/live.py`: `effective_request(cve_id, check_id)` = contract v2 `request_overrides` → `probe_additions` → `knowledge.probe_request` (mapping). Dùng cho `validate_check_request` + transport.
- `runtime/coordinator.py`: `_probe_contracts()` merge `probe_additions[cve_id]` vào probe view (như `also_maps_to` ở F2); `_candidate_tasks`/`_has_probe_for` nhìn thấy readme probe.
- `provider/interpreter.py` + `rules/verifier.py`: dùng contract v2 `checks` (extract/true_when/false_when) cho `observe_plugin_readme_version`.
- Replay/evidence-replay/smoke mock không có `probe_additions`/`request_overrides` ⇒ hồi quy.

### Tests offline

- `request_overrides`: 23752 probe gửi `Accept: */*` (FakeTransport ghi header); mapping không đổi.
- `probe_additions`: 10924 readme probe xuất hiện trong `_candidate_tasks`; extract `9.1.1.1` từ readme; B=True.
- Delta dự kiến (đo, không hứa): 23752 4.2.7 Unknown→Applicable; 10924 2fa_off Unknown→NA-b. Nếu không cải thiện → báo nguyên trạng.

### Chạy lại (lab, sau engineer)

- Chỉ chạy lại 2 ca chịu ảnh hưởng: `CVE-2023-23752__4_2_7_default` + `CVE-2024-10924__9_1_1_1_2fa_off` (toggle 2FA OFF + restore như batch 3). KHÔNG lặp 10 ca. Báo delta vs checkpoint §122.


