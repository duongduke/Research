# Fusion v2 — Fix version (đợt sửa 1) — spec cho engineer (D-070)

Ngày: **2026-11-03**. Trạng thái: **phiên bản sửa riêng** sau campaign D-069. Campaign D-069
(`benchmark-freeze-manifest.json` `af6beef6…`, 3 replicate) **giữ nguyên byte-identical**; các sửa
dưới đây là version mới, không ghi đè raw/decisions/lịch sử. **D-063/D-064/D-065 vẫn PROPOSED.**

Nguồn chẩn đoán: `notes/fusion-v2-benchmark-results-2026-11-03.md` + trace `runs/bench-r1-*/ledger.jsonl` +
`raw-manifest.json` (đã xác nhận trực tiếp).

---

## 0. Attribution đã đính chính (làm trước khi sửa code)

Tách **sự cố campaign** khỏi **nguyên nhân chênh lệch recall vs v1**:

- **Chênh lệch recall (7 case delta) do 3 khuyết tật evidence-transport**, KHÔNG do planner:
  | case delta (×3 rep giống nhau) | B | nguyên nhân |
  |---|---|---|
  | `21661__vuln`, `21661__fixed` | Unknown | **excerpt truncation** — `observe_wp_generator` excerpt 7972 byte bị cắt trước token `WordPress 5.8.2/5.8.3` |
  | `2745__fixed` | Unknown | **excerpt truncation** — `observe_wp_generator` 7977 byte, mất `WordPress 6.2.1` |
  | `3460__vuln` | True | **excerpt truncation** — `probe_um_register_form` 8035 byte, mất marker `um-form`/`user_login-7`/`_wpnonce` (B đã có qua readme) |
  | `6553__1_3_7_active`, `__inactive` | True | **transport** — `probe_direct_file_reachable` `IncompleteRead(0 bytes read, 63 more expected)` (body 0-byte = tín hiệu success) |
  | `24917__vuln` | True | **redirect-as-evidence** — `probe_secret_login_redirect` 301 `/-/-/-/…` bị chặn `path_not_allowed` thay vì ghi 3xx+Location |
- **20 `planner-stop-error`** (6340/8942/29447/28121/5798) = sự cố campaign **riêng**, các case này **đã Unknown ở fusion v1** → KHÔNG góp vào chênh lệch recall. Chúng làm giảm chất lượng run_status, KHÔNG làm mất TP/TN so với v1.
- **21661 `invalid_model_output` (`finish_reason=length`, vai recon, max_tokens 2048)** ở r1/r2 của `21661__fixed` = sự cố thứ cấp (làm run_status=error, nhưng prediction đã Unknown do excerpt truncation).

## 1. Fix 1 — Evidence view (excerpt signal-preserving + traceable)

File: `adapters/live.py` (`_excerpt`) + `runtime/raw_manifest.py` (`record_excerpt`).

- **Vấn đề:** `_excerpt` nối status+headers+body rồi cắt đầu 8000 ký tự (`text[:max_chars]`), làm mất tín hiệu contract ở vị trí sau window. Excerpt không có offset/hash truy về raw.
- **Yêu cầu sửa:**
  1. Excerpt **truy được về raw**: mỗi entry ghi `raw_sha256` + `excerpt_offset` (byte offset trong raw) + `excerpt_length` + cờ `truncated` + `truncated_at`. (raw đã có `artifact_sha256`; thêm offset/length.)
  2. **Không mất tín hiệu theo contract**: thay cắt-đầu đơn thuần bằng **view giữ tín hiệu** — giữ nguyên status line + headers (luôn), và phần body theo cửa sổ: head đến `max_chars` **VÀ** (nếu contract `extract.patterns` khớp vượt quá head) một cửa sổ quanh match đầu tiên (M ký tự trước/sau), kèm offset. Chỉ dùng **pattern của contract + raw**; **KHÔNG** dùng GT/reference verdict để chọn bằng chứng.
  3. Nếu contract không có `extract.patterns` (prose-only), giữ head + ghi rõ `truncated`/offset (không tự bịa cửa sổ).
- **Chấp nhận:** test offline trên raw đã lưu (2745/21661/3460) chứng minh excerpt mới chứa token `WordPress 6.2.1`/`5.8.2`/marker UM; KHÔNG đổi kết quả các case không-truncated (hồi quy).

## 2. Fix 2 — 6553 transport (incomplete read = valid response)

File: `runtime/transport.py` (`HttpTransport.request`).

- **Vấn đề:** `response.read()` ném `http.client.IncompleteRead` (subclass `HTTPException`, KHÔNG nằm trong tuple catch hiện tại) → adapter coi là transport error → `unavailable`, mất body 0-byte.
- **Yêu cầu sửa:** bắt `http.client.IncompleteRead` (và `http.client.HTTPException` chung), đọc phần body đã nhận, trả `TransportResponse` **hợp lệ** với:
  - `status`, `reason`, `headers` (nguyên),
  - `declared_content_length` (từ header `content-length` nếu có),
  - `received_bytes` (số byte thực nhận),
  - `complete = False` (incomplete read),
  - body = phần đã nhận (có thể rỗng).
  KHÔNG coi là error; KHÔNG coi là "valid empty success" (complete=false khác empty-complete). Ghi các trường này vào raw manifest/observation.
- **Chấp nhận:** test offline với fake socket trả 0 byte nhưng declared 63 → transport trả response `complete=false, received_bytes=0`, không raise; probe 6553 giữ được body 0-byte như tín hiệu.

## 3. Fix 3 — 24917 redirect-as-evidence

File: `adapters/live.py` (`lookup`, khối 3xx) + `config/evidence-contracts-live.json`.

- **Vấn đề:** 3xx+Location → `validate_redirect` not-ok → `unavailable`, **bỏ** evidence 3xx.
- **Yêu cầu sửa:** thêm cờ per-check `redirect: "evidence" | "follow"` (mặc định `follow`) trong contract. Với `redirect: "evidence"`:
  - ghi 3xx response (status + `Location`) làm observation cuối (KHÔNG follow), ghi `redirect_target` (redacted) + `redirect_followed=false`;
  - **vẫn giữ kiểm soát scope** trên target redirect (chỉ để ghi nhận/không cho phép follow), nhưng **không** biến thành `unavailable` — 3xx chính là evidence.
  - Đặt `probe_secret_login_redirect` = `redirect: "evidence"` (true_when hiện tại đã là "3xx + Location ≠ /wp-login.php").
- **Chấp nhận:** test offline: fake 301 → `/login` → 24917 claim `p_secret_login_configured=True` (hoặc theo contract), không follow, origin vẫn loopback; case 41773/khác (follow) không đổi.

## 4. Fix 4 — output truncation + planner (theo trace)

- **recon `finish_reason=length`:** thêm `request_settings: {max_tokens: 8192}` cho vai `recon` trong `config/agents.example.yaml` (như coordinator/verifier). Chấp nhận: 21661_fixed không còn `invalid_model_output` trên raw đã lưu (mock/offline tái lập).
- **planner-stop-error (20×):** điều tra trace cụ thể (`planner-stop-error` liệt kê decisive untried checks). KHÔNG sửa rule để ép verdict; chỉ sửa nếu trace cho thấy skill/prompt/gate lệch thực tế. Báo rõ lỗi nào đã sửa, lỗi nào còn.

## 5. Kiểm offline + hồi quy (bắt buộc)

- Chạy `python3 -m pytest tests/ -q` (hiện 267) + test mới cho 4 fix; KHÔNG gọi mạng/DeepSeek thật (fake transport + mock).
- Chạy lại `offline-replay`/`evidence-replay`/`smoke --provider mock` → 10 ca pilot prediction KHÔNG đổi (hồi quy).
- Neo nguyên vẹn: mapping `02eede51…`, cases `504ecf92…`, methods `f129afd3…`, metrics `507b07e8…`, replay contract `d4f691c4…`, sources `b85c5c00…`. Live contract sẽ bump (v3 `53396058…` → v4 mới, hash mới; v3 giữ làm lịch sử) nếu Fix 3 thêm `redirect`.
- KHÔNG ép verdict theo GT; KHÔNG sửa `methods.py`/mapping/metrics; chỉ sửa evidence view/transport/contract-live/config.

## 6. Pilot xác minh (chưa chạy 3×65)

Chuẩn bị pilot phiên bản mới trên **subset** đã sửa: {21661×2, 2745_fixed, 3460_vuln, 6553×2, 24917_vuln} (7 case delta) + 1 control không đổi (10924__2fa_on). Dự kiến: 7 case delta lấy lại verdict (TP/TN), control giữ nguyên. Chạy **1 replicate** pilot, báo delta vs campaign D-069.

## 7. Đối chứng deterministic (đề xuất cho đo sau, chưa chạy)

Đề xuất một mode `deterministic-control`: chạy **cùng evidence/contract đã thu** qua mini-interpreter deterministic (không LLM) để đo riêng phần LLM đóng góp gì. Tránh so live (input khác) với replay lịch sử (input khác). Ghi rõ đây là đề xuất thiết kế, chưa implement.

## 8. Addendum F1–F3 (review 2026-11-03) — evidence integrity

Review `reviews/Danh_gia_Fusion_v2_fix_v1_2026-11-03.md` tái lập 3 lỗi offline (script `reviews/fusion-v2-fix-v1-audit-2026-11-03.py`). Sửa trước khi freeze/pilot.

**F1 (P1) — incomplete-empty vẫn accept claim True.** `rules/verifier.py:393–396` `continue` khi probe không có executable contract → cuối hàm `:458` trả `accepted` không qua gate body. `probe_direct_file_reachable` (không có contract live) + response `complete=false, received=0, declared=63` → claim `p_plugin_files_present=True` bị accept.
- **Sửa:** gate completeness trong verifier: claim determinate (True/False) từ observation có `response_complete=false` **chỉ** được accept khi contract/condition khai báo tín hiệu là header/status-only. Thêm cờ per-check (vd `body_required`, mặc định true; `false` cho header/status-only: observe_server_header, observe_php_version, observe_joomla_version, probe_two_fa_route, probe_rest_root…). Probe không có contract → mặc định `body_required=true` (bảo thủ). Mapping `probe_direct_file_reachable` đòi "HTTP 200 + body rỗng" = body-dependent. **Không** dùng GT/case ID; **không** cấm claim từ partial response khi tín hiệu đã nhận đủ (header/status).
- **Test:** complete-empty (200, complete, 0B) → True OK; incomplete-empty (complete=false, 0/63) → True bị downgrade Unknown; partial-nonempty → theo contract; rewritten-200 → theo contract.

**F2 (P1) — span gộp > MAX_WINDOW_BYTES bị bỏ toàn bộ.** `adapters/live.py:343–345` `break` khi `used+size > 12000` → UM excerpt windows=[] → true_match false / false_match true ("vắng mặt giả").
- **Sửa:** không bỏ toàn bộ merged span — tách thành cửa sổ nhỏ quanh từng anchor (mỗi cửa sổ ≤ giới hạn, giữ đúng witness). Khi giới hạn không giữ đủ, ghi cờ `coverage_incomplete=true` + offset; **verifier không dùng `false_when`/absence trong excerpt để hỗ trợ False/Unknown** khi view truncated/coverage-incomplete (absence trong view bị cắt ≠ absence thật). Không sửa frozen mapping/rule CVE.

**F3 (P2) — literal đầu trước match thật làm mất version.** `adapters/live.py:314–322` chỉ lấy literal đầu tiên sau head (`content="other"`@9000 trước `WordPress 5.8.2`@24000) → observe_wp_generator excerpt true_match=false.
- **Sửa:** chọn anchor = **match regex thật của contract** (`re.search(pattern, full)`), không phải literal đầu; literal chỉ là gợi ý tìm kiếm. Bảo toàn tín hiệu đối nghịch/ambiguity. Nếu giới hạn không bảo toàn đủ → không tuyên bố view giữ tín hiệu. Thêm phase14 test anchor lặp.

**Freeze mới:** sau khi sửa, tạo manifest **mới** (ID/path/timestamp riêng, KHÔNG ghi đè `benchmark-freeze-manifest.json` af6beef6…; builder hiện hard-code D-069/v3/time cũ → cần tham số hoá hoặc builder mới). Pin code/config/contract mới + model/request/retry + schedule.
