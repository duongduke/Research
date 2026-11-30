# D-085 re-smoke (kết quả) — model thật → draft đủ schema → gate giữ nguyên vẫn pending

Ngày 2026-11-12. Re-smoke D-085 §3 trên cặp read-only `CVE-2017-1001000` (`case-q7r` WP 4.7.1 /
`case-vrs` WP 4.7.2), profile D-083/D-085: GET/HEAD, unauth, origin loopback + allowlist ingress,
không payload/CGI/RCE/state-change. KHÔNG benchmark N=63; không đổi GT/mapping/methods/metrics/
template pin/catalog/freeze; không commit. Evidence: `D085-resmoke-1001000/` (183 file, `SHA256SUMS`).

## 1. Điều đã chứng minh được (fact)

- **Model thật được gọi**: `draft_research.provider=deepseek`, `model=deepseek-flash`,
  `not_a_real_model=false`, `target_contacted=false`, `no_ground_truth_inputs=true`; nguồn chỉ
  public snapshot (advisory/NVD/CPE, sha256 ghi trong `source_artifacts`).
- **D-085 §1 (schema trước fixture) hoạt động ở phần shape**: 9/12 lượt sau sync sinh draft parse
  được với **đủ 8 field `rq_c1`** (`yaml_schema=True`), **0 lượt cần schema-repair**
  (`schema_repairs=0`). Model không còn bỏ `rq_c1` như D-083.
- **D-085 §2 (synthetic identity) có tác dụng thật**: mọi lượt có `B=True`, `prediction=Applicable`
  trên q7r từ claim `p_version_observed=True` (4.7.1) + `p_rest_reachable=True`, không dùng
  metadata benchmark hay `identity_family="public-snapshot"`.
- **Gate giữ nguyên và từ chối đúng**: 9/9 draft parse được đều `pending` với lý do cụ thể (dialect
  `rq_c1.match`, `assertion_kind='build'`, `contract.true_when` thiếu `on`, option `http[0].redirects`,
  DSL `compare_versions(...)`). Không có draft nào bị sửa hộ; không hạ gate.
- **Model không vi phạm policy read-only**: không POST/body/credential/CGI/raw/sink ở bất kỳ lượt nào.
- **Attempt được giữ**: 8 lượt có timeout ở attempt drafter đầu (provider tự retry 1 lần); 3 lượt
  (gen5/8/10) fail cả 2 attempt; 1 lượt code cũ provider JSON lỗi (JSON + prose "Note: …"). Mọi
  raw/hash/prompt hash nằm trong report + `api-attempts.jsonl`.

## 2. Điều CHƯA chứng minh được

- **Không có draft nào qua gate** → `admission=null` → `binary_attempt.attempted=false` →
  `nuclei_called=false`; không có `tools/`, `nuclei.jsonl`, `rr`. **Binary chưa chạy trên cặp này.**
- **Không có candidate để pin** ⇒ không chạy cặp q7r/vrs (chạy vrs sẽ là generation độc lập, không
  cùng hash) và **không dùng scripted diagnostic** (không có candidate pin; không thay bằng draft viết tay).
- **Schema-repair chưa được chạy với model thật** (chỉ offline 14/14). Quan sát: (a) model luôn điền đủ
  8 field nên schema không kích hoạt; (b) khi output là JSON + prose, `provider.complete()` raise
  `DeepseekOutputError` trước `template_research` nên repair turn không gửi lại được output đó.
- `validate_draft_schema()` không kiểm block `contract` (`true_when.on`), nên lỗi shape kiểu gen7 chỉ
  lộ ở gate (sau fixture), không vào lượt repair. Không tự sửa (ranh giới schema/gate của D-085).

## 3. Số lượt / vì sao dừng

Tổng **13 run**: 1 lượt gen0 chạy trước khi sync runtime (code cũ — loại khỏi kết luận, giữ evidence)
+ **12 lượt** sau sync (9 draft parse được / 3 timeout). Không lượt nào qua gate. Dừng sau gen12 vì
kiểu lỗi lặp lại có hệ thống; tiếp tục rút mẫu chỉ để lấy một lượt "xanh" sẽ là chọn kết quả theo outcome,
không phải cơ chế repair của D-085. Mọi lượt giữ nguyên trong `generations/`.

## 4. Gợi ý bước tiếp (cần decision mới — KHÔNG thực hiện trong lượt này)

Một trong: (i) đưa đúng grammar DSL an toàn + field `on: extracted|excerpt` vào prompt drafter;
(ii) mở schema validation cho `contract` để lượt repair duy nhất bắt lỗi shape; (iii) chấp nhận
"model không tuân thủ contract" là kết quả đo và giữ pending. Không hạ gate, không sửa draft hộ model,
không dùng draft viết tay.

Chi tiết bảng 13 lượt + lý do gate từng lượt: `D085-resmoke-1001000/README.md` và
`D085-resmoke-1001000/summary/generations-summary.{json,md}`.
