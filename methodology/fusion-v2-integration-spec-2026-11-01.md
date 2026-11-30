# Fusion v2 — Phase 2 spec: fixes + evidence-replay + DeepSeek wiring (chưa gọi API)

Ngày: **01/11/2026**. Trạng thái: **PROPOSED** (D-063). Kế tiếp `methodology/fusion-v2-skeleton-spec-2026-10-31.md` (phase 1 đã xong).
Đây là spec để **engineer** triển khai; researcher đã chốt các quyết định thiết kế.

> **Ràng buộc cứng:** (1) Giữ `offline-replay` phase-1 làm **mốc hồi quy** — không sửa hành vi cũ; thêm mode mới, không đổi mode cũ.
> (2) Chưa gọi DeepSeek API thật, chưa truy cập target, chưa sửa state. (3) Giữ mapping `02eede51…`, `cases.json`, snapshot, raw, GT, kết quả lịch sử.
> (4) KHÔNG hard-code interpretation vào adapter; interpretation từ contract (data). (5) D-063 PROPOSED. (6) Giữ 10 case pilot (§6 catalog); specialist chỉ giữ interface, chưa thêm tool.

Nguồn: `methodology/fusion-v2-agent-system-2026-10-31.md` (§5.4 conflict, §6 contract, §7 loop), `methodology/fusion-v2-action-catalog-2026-10-31.md` (§1 check inventory + interpretation contract, §6 pilot), `experiments/fusion-v2/` (phase 1).

---

## 1. Sửa trước khi gọi API thật

### 1.1 Conflict finalization (đối chiếu §5.4 tài liệu gốc)

- Ledger: assertion keyed duy nhất theo `(cve_id, condition_id)`. Khi một Claim mới **accepted** có `value` khác claim accepted hiện có trên **cùng assertion + cùng scope** → assertion chuyển `value=Unknown`, `conflict=true`; giữ cả hai claim trong `conflicts[]` (không ghi đè raw, giữ lineage).
- Khác scope (target/component/state/actor khác) → **không** phải conflict; lưu riêng theo scope.
- Finalization: assertion `conflict=true` → predicate đi vào `_conclude_level2` như **Unknown**, nhưng Decision phải ghi rõ đó là `conflict` (không gộp vào "missing evidence"). Conflict trên assertion **không nằm trong nhánh quyết định** (vd B đã False) thì **không** chặn finalize — kết luận vẫn được chốt, conflict ghi vào `unresolved_claims`/`conflicts`.

### 1.2 Shared condition giữa nhiều path

- Assertion keyed duy nhất theo `condition_id` (per CVE); các `path.all_of` **tham chiếu** cùng assertion object, không tạo bản sao per-path.
- Test cụ thể: CVE-2019-6340 có `p_link_field_fixture` + `p_auth_content_creation` nằm ở cả `path_rest` và `path_jsonapi` → đúng **một** assertion, hai path tham chiếu; giá trị nhất quán, không double-count, không conflict giả.

### 1.3 Verifier hoàn thiện (không còn stub canned)

- Component mới `rules/verifier.py` (hoặc `runtime/verifier.py`): nhận `Claim` + `CVEKnowledge` + `source_dependency_groups` → trả `acceptance ∈ {accepted, partial, rejected, pending}` + lý do.
- Kiểm bốn thứ: (a) evidence ref tồn tại + sha256 khớp `raw-manifest.json`; (b) scope khớp target/component/state/actor; (c) G7 — predicate True/False chỉ khi probe `validation.status == verified`, ngược lại chỉ Unknown; (d) source-dependency — hai claim dùng chung readme/range/response (same-readme/same-range/same-response) → **không** tính là nguồn độc lập, không tăng độ tin cậy.
- Phát hiện conflict (1.1) và báo về ledger.

### 1.4 raw-hash manifest

- Mỗi run: `runs/<run_id>/raw-manifest.json` — liệt kê **mọi** artifact raw được đọc (path, sha256, bytes, nguồn, thời điểm), kể cả từng excerpt trích ra. Replay/evidence adapter ghi manifest này; đọc lại cùng file → cùng hash, không đọc lại lần hai.

### 1.5 skill loading

- Nạp `skills/{common,<role>}.md` vào context (system prompt) của từng agent. Mock: nối văn bản. Real: gửi làm system message. `validate-config` **fail** nếu role được cấu hình mà thiếu skill tương ứng (không còn chỉ warn).

### 1.6 model/key wiring

- `DeepseekProvider`: resolve key per role (đã có) **và** `model` per role (config `model_env` hoặc explicit `model:`); ghi `model` + request settings thực tế vào run metadata. Chưa gọi API. Không fallback key/model sang role khác / `DEEPSEEK_API_KEY` / OpenAI / Codex-OpenCode.

### 1.7 redaction

- `redact()` áp cho **mọi** excerpt gửi vào provider + mọi log: bỏ `Authorization`, `*API_KEY*`, và **giá trị canary/secret** (`RQ-C1-CANARY-*`, credential). Ví dụ 23752: predicate `p_config_object_readable` chỉ cần sự hiện diện của key `dbprefix/sitename/host/user`, KHÔNG cần giá trị canary ⇒ excerpt cho model phải đã bỏ `"password":"RQ-C1-CANARY-..."`.
- Test: excerpt đưa cho model không chứa canary/secret/Authorization.

## 2. Evidence replay mode (mode mới `evidence-replay`)

Mục tiêu: model chỉ thấy **raw excerpt đã chọn lọc (redacted)** + **interpretation contract**; KHÔNG thấy predicate value / B / prediction đã có sẵn. B được tính từ evidence nhận trong ledger.

- Đầu vào model cho mỗi assertion cần giải: `{ excerpt: <redacted raw lines + nguồn>, contract: <true_when/false_when/ambiguity_when text từ mapping> }`.
- Worker (MockProvider phase này = **mini-interpreter deterministic**): áp contract (regex `true_when`/`false_when`) lên excerpt → đề xuất `Claim {assertion_id, value, reason trích dẫn excerpt}`. Đây là stand-in cho LLM; **chứng minh pipeline + rằng excerpt+contract đủ để ra claim**. Khi có key thật, LLM thay thế (cùng mode `evidence-replay`, provider khác).
- `rules/claims.py` validate claim (hash/scope/G7). **Giá trị tham chiếu** (`observations.json.predicate_value`, GT label, B/prediction dự kiến) **chỉ nằm phía test harness** để chấm đúng/sai — KHÔNG vào model input.
- B tính từ evidence nhận trong ledger: version claim → `methods.py` range match (precedence advisory > patch > cpe), **không** truyền B/prediction vào model.
- Output run: `decisions.json` + `raw-manifest.json` + provenance từng excerpt (assertion → excerpt → artifact).

## 3. Smoke test

- `cli.py smoke [--cases ...]`: chạy pipeline **planning (coordinator) → worker claim → verifier → conclusion** trên artifact offline (10 case pilot), provider = MockProvider (chạy được ngay) hoặc DeepSeek thật (sau khi user cấu hình key/model).
- Báo rõ: lỗi provider/key/model, và phần chưa thực hiện. **KHÔNG** gọi đây là benchmark hiệu quả.

## 4. Tests mới (thêm vào tests/, không xoá test phase 1)

1. conflict: hai claim trái dấu cùng assertion+scope → Unknown + `conflict=true` + hai claim giữ nguyên; conflict trên assertion không-quyết-định không chặn (B=False vẫn NA).
2. shared-condition: 6340 `p_link_field_fixture`/`p_auth_content_creation` = một assertion, hai path tham chiếu.
3. verifier: ref bịa / hash sai → `rejected`; same-readme hai claim → không độc lập (không tăng tin cậy).
4. raw-manifest: mọi file đọc có hash; đọc lại khớp.
5. skill: thiếu skill → `validate-config` fail; skill nạp vào prompt.
6. wiring: 5 role key/model riêng, không fallback, không in key.
7. redaction: excerpt không chứa canary/secret/Authorization.
8. evidence-replay: mini-interpreter ra claim khớp reference (test-side) cho 10 case; model input KHÔNG chứa predicate/B/prediction reference.

## 5. Definition of Done

- `offline-replay` (phase 1) **byte-identical** hành vi cũ (regression).
- `evidence-replay` chạy 10/10: claim khớp reference, B/prediction khớp phase-1.
- `validate-config` (skill bắt buộc) + `smoke` (mock) rc 0.
- Toàn bộ tests xanh (phase 1 + phase 2).
- Mapping `02eede51…`, raw, GT, kết quả lịch sử không đổi; không gọi API thật, không truy cập target, không sửa state.
