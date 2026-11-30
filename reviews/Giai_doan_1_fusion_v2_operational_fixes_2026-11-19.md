# Giai đoạn 1 — Fusion v2: sửa lỗi vận hành + chẩn đoán ca lệch (2026-11-19)

> Mốc code: d097 `407b6868…` · Mốc kết quả: d095b N=63 · Offline only, không chạy lại benchmark.
> Không đổi N=63, GT, scorer, catalog, mapping, trạng thái 25213 `pending`. Không đụng neo.

## 1. Bảng theo ca

| Ca (token) | Artifact | Nguyên nhân đã xác minh | Bản sửa / còn thiếu | Tiêu chí nghiệm thu |
|---|---|---|---|---|
| **amh** (6553 vuln) | `phase2-v2/v2-on/runs/amh/api-attempts.jsonl`, `assess-report.json` | **verifier provider timeout 30s** (2 lần transport_error, 30203/30316 ms, content_length=0). Verifier KHÔNG được D-097 §6 bump (chỉ drafter). Riêng nuclei 6553 claim bị downgrade `partial/Unknown` vì `response_complete=None` (Content-Length 63 / nhận 0 bytes) — đây là **quyết định bằng chứng đúng**, không phải lỗi | KHÔNG sửa code lượt này (đổi timeout verifier = config → cần decision riêng, xem §4). 6553 complete-empty giữ nguyên (đúng gate, §205a) | (a) verifier timeout: config hiện = 30s (xác minh tĩnh + attempt lưu); (b) 6553: giữ Unknown trung thực |
| **m3s** (25213 fixed) · **kwf/ay4** (32243 vuln/fixed) · **3sd/xfw** (3460 vuln/fixed) · **8xm** (10924 vuln) | `v2-on/results/*.json` note + `nuclei_runner.py:2020`, `raw_manifest.py:172` | **adapter ValueError** `dict("body truncated …")`: `raw_manifest.record_excerpt` giả định mọi `coverage_gaps` là mapping; khi body >64 KiB bị cắt, runner ghi **string** → `dict(str)` nổ. Kích hoạt khi matcher đọc body (needs_body) ∧ body >65536 B (m3s 65971 · kwf/ay4 68125 · 3sd 135116 · xfw 135574 · 8xm 101401). 6 ca, cả 2 profile → lỗi đường nuclei **chung**, không phải generation | **ĐÃ SỬA**: `raw_manifest._coverage_gap_entry()` (string→`{"reason":…}`, mapping giữ nguyên); `nuclei_runner.run()` annotate `launched/returncode/stage/dump_errors` cho exception bất ngờ | test_phase42 (6 test) tái hiện ValueError cũ + xác nhận sửa → finding sạch, không bịa match; 6 ca replay → 5 no-match + 8xm match thật |
| **mvz** (5798 vuln) · **9j6/gc9** (6340, nogen) | `v2-on/runs/mvz/assess-report.json` diagnostics `planner_stop_error` | **planner stop-decision bug**: `_decisive_candidates` coi `probe_login_page` là decisive dù contract G7 (`validation.status=needs_control`, "login form không lộ role") **không bao giờ** quyết được True/False → planner bị ép dừng với nhãn sai `planner-stop-error`. Verdict `Unknown` **đã đúng**, không bịa bằng chứng | **ĐÃ SỬA**: `coordinator._probe_can_decide()` (chỉ decisive khi `validation_status=verified`); 4 call-site truyền contract; stop không còn decisive → `no-allowed-action` + diagnostic `planner_stop_accepted` | test_phase43 (6 test): mvz → `no-allowed-action`/`completed`, không `planner_stop_error`, identity không tự gán; verified-probe control vẫn `planner-stop-error` |
| **w44/ctq** (21661) | stock `CVE-2022-21661.yaml` vs d097 `request_pins`; raw `rr/http/*.txt` | **request mismatch, KHÔNG phải adapter bug**. Stock gửi `terms:[""]` + `tax_query` dạng object-key-"0" + `widget_id` int → HTTP 500; fixture pin gửi `terms:["1"]` + array + `widget_id` string. Hai artifact **không so trực tiếp được**. Thêm control: fixture pin trên w44 cũng trả 500 ⇒ 500 do deployment không phát tín hiệu DB-error (WP_DEBUG off), không phải do chênh lệch cấu trúc | KHÔNG sửa (chẩn đoán-only). Ghi nhận: tín hiệu GT 21661 là timing + MariaDB log, không phải HTTP response này | Đối chiếu cấu trúc + điều kiện đo; xác nhận recording đúng (impact Unknown, ctq NA đến từ kênh version B=False) |
| **5tm** (41773) | `rr/http/case_5tm...txt` | **400 từ nginx ingress** (Server nginx/1.26.3, body mặc định), không phải Apache, không phải adapter bug. v2 ghi `no_match`/Unknown đúng | KHÔNG sửa (giới hạn ingress đã ghi D-093 §D5). So sánh direct-origin = cấu hình đánh giá riêng | Xác minh nguồn 400; recording đúng |
| **4ta** (2745) | `CVE-2023-2745.yaml` + raw block1_exchange | **tool no-match thật qua flow short-circuit**: `flow http(1)&&http(2)`, block1 `GET /` internal matcher `contains(body,"/wp-content/plugins")` không khớp (homepage 6.2 thiếu chuỗi đó) → block2 (LFI) chưa dispatch. Không phải tool error / capture thiếu / adapter drop | KHÔNG sửa (chẩn đoán-only). Ghi nhận: mẫu template flow-gate khiến probe LFI thật không được gửi | Phân biệt 4 loại; xác nhận `launched=true, exit 0, parse_ok, stage=matcher, match=false` |

## 2. Tách kết quả

### 2.1 Offline test (đã chạy, WSL2 py3.13 / pytest 9)
- **Full suite: 931 test, 928 passed, 3 failed, 0 error** (909 s).
- 3 failed = đúng bộ pin-drift đã biết (`test_phase27`, `test_phase29::test_1d`, `test_phase29::test_2g`) — hash-pin so với manifest d097; do 3 file runtime đã sửa chưa được pin vào revision mới. **Không có test chức năng nào fail.**
- 18 test mới đều pass: `test_phase41_drafter_timeout` (6), `test_phase42_nuclei_adapter_valueerror` (6), `test_phase43_planner_stop_decidability` (6).

### 2.2 Online provider check (lab, neutral request)
- Model `deepseek-flash`; 3 probe trung tính: 813 / 704 / 1194 ms. Không lần nào >30s, không error/retry.
- **Cấu hình 120s hợp lệ tĩnh** (đã xác nhận chuỗi `drafter_request_settings → DeepseekProvider.timeout → urllib timeout=120`). Probe ~1s **không chạm ngưỡng** ⇒ bằng chứng trung tính, không chứng minh sự cần thiết của bump.
- **Flag**: deepseek-flash sinh reasoning tokens — max_tokens nhỏ ⇒ `content` rỗng dù finish_reason có thể `length` → tương tác nguy hiểm với nhánh `empty_content` của drafter (theo dõi).

### 2.3 Tác động benchmark dự kiến (KHÔNG chạy lại, chỉ dự kiến)
- **ValueError fix**: 6 ca (3sd/8xm/ay4/kwf/m3s/xfw) hết crash adapter → finding sạch. **Không đổi verdict/TP/recall/FP/TN**: 3 ca (8xm/3sd/xfw) đã đúng verdict qua kênh khác; 3 ca (m3s/kwf/ay4) vẫn Unknown (no-match thật). 8xm có thể thêm impact match (inferred→confirmed) nhưng vẫn là TP.
- **Planner fix**: mvz (+9j6/gc9 nogen) đổi nhãn `partial/planner-stop-error` → `completed/no-allowed-action`; prediction **không đổi**.
- **Verifier timeout (chưa áp)**: nếu áp chỉ giảm infrastructure error của amh; không tự đổi verdict 6553 (còn chặn impact reachability, cần decision 6553 `id` riêng).

## 3. Diff + đề xuất revision

### 3.1 Files đã đổi (3 runtime + 3 test mới)
| File | Thay đổi |
|---|---|
| `runtime/raw_manifest.py` | `_coverage_gap_entry()`: `coverage_gaps` không phải mapping → `{"reason":…}` (hết crash `dict(str)`) |
| `runtime/nuclei_runner.py` | `run()` annotate exception bất ngờ bằng `launched/returncode/stage/dump_errors` (chẩn đoán, không đổi verdict) |
| `runtime/coordinator.py` | `_probe_can_decide()` + `_decisive_candidates(contracts=…)`; 4 call-site truyền contract; stop không decisive → `no-allowed-action` + `planner_stop_accepted` |
| `tests/test_phase41_drafter_timeout.py` | mới (6 test) |
| `tests/test_phase42_nuclei_adapter_valueerror.py` | mới (6 test) |
| `tests/test_phase43_planner_stop_decidability.py` | mới (6 test) |

### 3.2 Đề xuất revision
- 3 fix là **bug fix vận hành** (không đổi conclusion semantics/mapping/scorer/GT/catalog) — cùng bản chất "fix revision" như D-095b, không cần decision methodology mới, **nhưng** đổi code được pin → cần **manifest revision mới** pin 3 file runtime + 3 test mới. Đề xuất **D-099 (PROPOSED)**: chấp nhận 3 fix → build revision mới (manifest), giữ d097 làm ancestor + `provenance_gap` hiện có.
- **KHÔNG áp**: verifier `timeout_seconds 30→120` (config `agents.example.yaml`) — đổi config được pin + đổi budget ⇒ cần **decision riêng**, không gộp vào D-099.

## 4. Việc còn mở (cần quyết định)
1. **Verifier timeout 30→120s** (Task E): diff 1 dòng trong `agents.example.yaml`. Cần decision (như D-097 §6 cho drafter). Online effect chưa đo.
2. **Provider-branch failure có nên đặt `partial` không** (Task C residual): hiện nuclei-branch drafter timeout trong mvz không tự đặt partial; nếu muốn thì là decision riêng.
3. **21661 / 2745**: đây là giới hạn template/flow (chẩn đoán xong, không phải bug). Muốn đo mức level-1 hơn v2 cần reconcile request (21661) và xem lại template flow (2745) — nằm ngoài phạm vi "sửa lỗi vận hành" lượt này.

## 5. Fact / evidence / assumption
- **Fact** (đã đo lại): 6 ca ValueError đúng 2 profile; 931/928/3 pytest; 3 probe online 813/704/1194 ms.
- **Evidence** (artifact): traceback `raw_manifest.py:172`; attempt amh 30203/30316 ms; raw 21661 HTTP 500; raw 41773 HTTP 400 nginx; raw 2745 chỉ block1.
- **Assumption** (chưa chứng minh): 41773 request không tới Apache upstream (suy từ identity trang 400); tác động benchmark §2.3 là dự kiến (chưa re-measure).
