# Smoke D-083 (kết quả) — model thật → draft → gate, admission→binary chưa đạt

> **Đính chính (2026-11-12, giữ nguyên artifact gốc):** dòng "model thật + binary thật" ở đầu báo cáo gốc cần đọc là
> **"model thật đã chạy; native target execution (binary nuclei) CHƯA xảy ra"**. Trong D-083, binary nuclei chỉ được kiểm
> hash/version ở preflight (`c49588…` v3.11.1), `nuclei_called=false`, không có `tools/`/`nuclei.jsonl`/`rr`. Nội dung §1–§4
> bên dưới giữ nguyên như đã ghi.

Ngày 2026-11-12. Smoke đầu tiên model thật + binary thật qua đường model-sinh template. KHÔNG benchmark N=63,
KHÔNG payload/CGI/RCE (model sinh GET read-only). Evidence `offline-review/D083-smoke-1001000/` (32 file, SHA256SUMS 32/32).

## 1. Điều ĐÃ chứng minh được

- **Model thật được gọi**: `draft_research.provider=deepseek`, `model=deepseek-flash`, `not_a_real_model=false`,
  `target_contacted=false`, `no_ground_truth_inputs=true`, nguồn chỉ public snapshot (advisory/NVD/CPE, có sha256).
  Ca `vrs` có 1 attempt timeout → retry thành công (attempt giữ).
- **Model sinh YAML read-only đúng hướng**: `GET {{BaseURL}}/` + status 200 + matcher generator version (q7r dsl, vrs
  regex body), không payload/POST.
- **Gate từ chối đúng**: model **bỏ khối contract `rq_c1`** (`check_id`/`assertion`/`match`) → gate `pending` với lý do
  `draft_error: draft has no rq_c1.check_id`. Không crash, giữ attempt. Đây là hành vi đúng (gate không tự điền contract).
- **Matcher native đúng** (kiểm offline riêng): nếu có contract, matcher của cả 2 template match fixture dương (4.7.1) /
  no-match đối chứng (4.7.2) ⇒ lỗi nằm ở **contract thiếu**, không phải matcher.

## 2. Điều CHƯA chứng minh được

- **admission → binary → verifier**: gate `pending` nên `admission=null`, `nuclei_called=false`, binary nuclei **không chạy**
  (không `tools/`, không nuclei.jsonl/rr). Chuỗi model-draft → native binary chưa đi hết.

## 3. Hai vấn đề cần quyết định (không tự sửa trong D-083)

1. **Drafter contract compliance**: model bỏ `rq_c1` dù prompt có `output_schema`. Hướng: (a) siết prompt (nêu rõ "bắt buộc
   trả `rq_c1` với đủ `check_id`/`assertion`/`match`"), (b) thêm 1 lần retry schema-feedback (gửi lại lỗi parse cho model
   sửa), (c) chấp nhận "model không tuân thủ" là một kết quả hợp lệ. Khuyến nghị (a)+(b).
2. **Synthetic URL+CVE identity**: case tổng hợp đặt `identity_family="public-snapshot"` ⇒ `e5()` không identify được ⇒
   **B luôn Unknown** khi không `--case-id`. Đây là lỗi implementation ở `_synthetic_case_view` (phải lấy identity từ CPE
   sản phẩm, không dùng placeholder). Không liên quan matcher/draft.

## 4. Kết luận + bước tiếp

Smoke chứng minh được **model thật → draft read-only → gate (từ chối đúng khi thiếu contract)**; chưa chứng minh
admission → binary. Cần: (i) sửa drafter (prompt + retry schema), (ii) sửa synthetic identity, rồi **chạy lại một lượt
smoke mới** (model thật + binary thật, không mock/hand-written). Sau khi admission→binary đi hết mới chốt manifest đo N=63.
