# Fusion v2 — Phase 3 spec: DeepSeek thật (offline artifact) + sửa wiring/verifier/redaction

Ngày: **01/11/2026**. Trạng thái: **PROPOSED** (D-063). Kế tiếp `methodology/fusion-v2-integration-spec-2026-11-01.md` (phase 2 đã xong).

> **Ràng buộc cứng:** (1) Chỉ chạy trên artifact offline — KHÔNG truy cập target, KHÔNG chạy scanner/SSH/VM, KHÔNG sửa state.
> (2) Giữ mock smoke làm **hồi quy riêng** — không đổi hành vi mock. (3) Khóa/model KHÔNG vào chat/repo, KHÔNG dùng cho agent nghiên cứu.
> (4) Mapping `02eede51…`, raw, GT, kết quả lịch sử không đổi. (5) Chưa gọi là benchmark hiệu quả.

## 1. HTTP provider thật + chọn mock/`deepseek` rõ ràng

- `DeepseekProvider` triển khai gọi HTTP thật: `POST {base_url}/chat/completions`, định dạng Chat Completions (OpenAI-compatible), hỗ trợ tool-calls + JSON mode; gửi `Authorization: Bearer <key>` (key không bao giờ vào body/log).
- **Endpoint cưỡng chế:** `base_url` phải là host DeepSeek (`https://api.deepseek.com`, cho phép alias `/v1`), scheme https. Từ chối host khác (không bao giờ route tới `api.openai.com`/provider khác). Ghi `base_url` + model + endpoint thực tế vào run metadata.
- **Chọn rõ ràng trong CLI:** tham số `--provider {mock,deepseek}`. Mặc định `mock` cho `offline-replay`/`evidence-replay` (hồi quy); `smoke` yêu cầu `--provider` tường minh.
- **Không fallback:** `--provider deepseek` mà thiếu key/model hoặc lệnh gọi lỗi (HTTP 4xx/5xx, network, timeout) → **báo lỗi rõ + rc≠0**, tuyệt đối không âm thầm chuyển sang mock.

## 2. model-env resolution + endpoint

- `model` per role resolve: `FUSION_V2_<ROLE>_MODEL` (biến môi trường) → rồi `config/agents.yaml` `model:` (explicit) → nếu cả hai thiếu thì **lỗi ở chế độ deepseek** (không default model ẩn). Khóa thì resolve `FUSION_V2_DEEPSEEK_<ROLE>_API_KEY`.
- **Các role ĐƯỢC dùng cùng model** (model không phải secret; không fallback *khóa* chéo role, nhưng cùng giá trị model là hợp lệ và được chấp nhận).
- 5 key riêng / 5 model ref: mỗi role một biến key riêng, mỗi role một biến model riêng (có thể trỏ cùng model).

## 3. Redaction object/log/exception

- `redact()` phải áp cho **ba tầng**: (a) **object** gửi cho model (toàn bộ message payload — loại mọi trường secret/credential/canary trước khi serialize); (b) **log** (mọi dòng log); (c) **exception** (thông điệp lỗi từ HTTP client/DeepSeek phản hồi — scrub trước khi in/ghi log; không bao giờ log Authorization header hay thân response chứa secret).
- Test: một lỗi HTTP giả chứa key/canary trong response → exception/log không chứa giá trị đó.

## 4. Verifier: evidence view + contract; bất đồng version cùng scope

- `rules/verifier.py` thêm **evidence view**: với mỗi Claim, verifier nhận view bằng chứng có cấu trúc (excerpt đã redact + artifact ref + sha256 + contract `true_when/false_when/ambiguity_when`) và kiểm Claim có **nhất quán với contract + excerpt** không (không chỉ kiểm hash/scope). Claim nói `True` nhưng excerpt khớp `false_when` → `rejected`/`partial` + lý do.
- **Bất đồng version cùng scope:** hai version claim (assertion `p_version_observed`) trên cùng `(component, scope)` với token version **khác nhau** → conflict (B/identity mâu thuẫn), giữ cả hai raw; đối chiếu cùng scope trước, khác scope lưu riêng (giữ §5.4 tài liệu gốc).

## 5. Shared-condition test bổ sung (path khác nhau)

- Thêm test: một condition dùng chung giữa **hai path có điều kiện còn lại khác nhau** (vd 6340: `p_link_field_fixture`+`p_auth_content_creation` chung, nhưng `path_rest` có `p_rest_module_on`, `path_jsonapi` có `p_jsonapi_route_on`). Kiểm: (a) một assertion, hai path tham chiếu; (b) `P_i` tính **riêng per-path** từ đúng tổ hợp; (c) chặn path này không kéo path kia (vd `p_rest_module_on=False` làm `path_rest=False` nhưng `path_jsonapi` vẫn đánh giá bình thường theo `p_jsonapi_route_on`).

## 6. Smoke thật (bắt đầu 1 ca, rồi 10)

- `cli.py smoke --provider deepseek --cases <ids>` chạy trace **coordinator(plan) → worker(claim) → verifier → conclusion** trên artifact offline. Bắt đầu **một** case (đề xuất `CVE-2024-10924__9_1_1_1_2fa_on` — có cả B + 2 precondition, đủ phân nhánh), kiểm trace đúng 4 bước, rồi mở rộng 10 ca.
- Run metadata ghi: provider thực tế (`deepseek`), model từng role, endpoint, request settings, và **lỗi thực tế** (nếu có). `smoke-report.json` đánh dấu rõ "not a benchmark".
- Lỗi provider/key/model/endpoint → rc≠0 + thông điệp rõ ràng; không fallback mock.

## 7. Tests mới

1. provider: `--provider deepseek` thiếu key/model → lỗi (không mock); gọi lỗi (mock HTTP 500) → lỗi rõ, không fallback; endpoint không phải DeepSeek → từ chối.
2. model-env: resolve đúng thứ tự (env > explicit > lỗi); hai role cùng model được chấp nhận; không fallback khóa chéo role.
3. redaction: object/log/exception đều scrub (giả response lỗi chứa key/canary).
4. verifier evidence view: claim True nhưng excerpt khớp false_when → rejected; bất đồng version cùng scope → conflict.
5. shared-condition: path khác điều kiện (6340) — P_i per-path đúng, chặn path này không ảnh hưởng path kia.
6. smoke mock hồi quy giữ nguyên (phase 1+2).

## 8. Definition of Done

- `offline-replay`/`evidence-replay` (mock) byte-identical phase 1/2 (hồi quy).
- `--provider deepseek` với config giả lập (mock HTTP transport, KHÔNG gọi mạng thật) chạy smoke 1 ca + 10 ca: trace đủ 4 bước, lỗi báo rõ, không fallback mock.
- `validate-config` + toàn bộ tests xanh; mapping `02eede51…` + raw/GT/history không đổi.
- Guide cấu hình local + lệnh smoke chính xác cho người dùng (do researcher/writer soạn, KHÔNG chứa khóa).
