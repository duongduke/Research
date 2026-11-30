# Fusion v2 — Phạm vi phương pháp/coverage + kế hoạch benchmark (bản review v2)

Ngày: **2026-11-02**. Trạng thái: **PROPOSED / để user review** — CHƯA chốt, CHƯA chạy benchmark.
Liên quan: **D-063 (Fusion v2, PROPOSED)**, **D-066 (planner sync + stop-validation, ACCEPTED)**, **D-067 (current scope unauth-only, ACCEPTED 2026-11-03)**.

> Quy ước: **[fact]** = đã ghi/đo; **[proposal]** = đề xuất để duyệt; **[open]** = câu hỏi cần user quyết. Không mục nào tự coi là đã chốt.

---

## 1. Mục đích

Chốt trước khi chạy đánh giá thật: (a) **phạm vi phương pháp** — `fusion_v2` là gì, khác gì 6 method v1, và **coverage** thực tế; (b) **kế hoạch benchmark** — chạy `fusion_v2` cùng cohort/GT/metric với 6 method v1, xuất dự đoán qua opaque-ID bridge → `metrics.py`. Pilot 10 ca (§122/§123) + re-run hiệu chỉnh (§125/§126) chỉ là tích hợp, KHÔNG phải benchmark.

## 2. Phạm vi phương pháp

**[fact]** Bộ so sánh = **7 method**: level-1 `cpe_only`/`advisory_only`/`patch_only`; level-2 `advisory_observed`/`fusion` (v1)/**`fusion_v2`**; scanner `nuclei_only` (baseline V12, D-051).

**[fact]** `fusion_v2` = pipeline LLM **DeepSeek-flash** (`coordinator` + `recon`/`nuclei`/`specialist`/`verifier`), **chủ động thu bằng chứng qua HTTP live** (khác `fusion` v1 replay artifact). Luật kết luận **REUSE `methods.py`** (`_conclude_level2`); B từ version claim qua range matcher (advisory > patch > cpe); P_i từ claim accepted; G7 gate.

**[fact — vai/tool đã chạy thật]** Đến nay đã chạy live (Arm U unauth loopback, DeepSeek-flash): **coordinator, recon, verifier**. Chưa chạy live / chưa kiểm đầy đủ: **nuclei** (interface; template exploit-shaped bị withhold, nuclei-only là baseline đóng băng V12 chạy ngoài vòng LLM) và **specialist** (interface rỗng — khảo sát WPScan §112 kết luận gần như overlap recon, giữ interface rỗng). **Phải mô tả đúng điều này**, không ngầm hiểu 4 vai đều đã vận hành live.

**[fact]** Đơn vị kết luận = `(target, component, state, CVE, access model, actor scope)`; output `Applicable / Not Applicable / Unknown`; `run_status` tách khỏi prediction.

**[scope confirmed — D-067]** Công việc và benchmark hiện tại chỉ làm **Arm U (HTTP, unauth)**: không credential/session của target. Không triển khai hay khảo sát nhánh authenticated, không giữ nó làm câu hỏi cần chốt hoặc hạng mục future work bắt buộc trong giai đoạn này. **Arm S (D-040) KHÔNG thuộc benchmark này.** Tính tương đương access/deployment với baseline vẫn phải kiểm theo §4.

Scope unauth không tự loại các case có điều kiện liên quan quyền/actor khỏi cohort. Đánh giá B/identity/path bằng bằng chứng được phép; không gán Unknown chỉ từ metadata vai attacker/victim. Quyền lab/evaluator để xác minh hoặc chuẩn bị state không trở thành quyền quan sát của phương pháp.

## 3. Coverage (mô tả theo case/nhánh + contract, không dùng "trần")

**[fact]** Action catalog (`methodology/fusion-v2-action-catalog-2026-10-31.md` §2) liệt kê theo CVE: nguồn B (advisory/CPE/patch — 32/32 có patch trace; ~5 CVE advisory-range null), nuclei (19/32 payload, 0 version-matcher), precondition (verified/pending/needs_control/`observable:false`).

**[proposal — thay các phát biểu cũ]** Không dùng "7 CVE U-decidable" hay "observability ceiling" làm nhận định đóng khung, vì hai lý do:
1. "U-decidable" chỉ là cận dưới của chế độ **replay thuần** (v2 nhận nguyên `observations.json`) — không phải đặc tính của v2 chủ động thu.
2. "ceiling" ngụ ý một giới hạn đã chứng minh, trong khi đây là quan sát chưa đo đầy đủ.

Thay vào đó, coverage được **đo theo case/nhánh + contract thực tế**: với mỗi case, ghi B có nguồn range nào + identity probe nào (contract), và từng path `all_of` có probe verified hay `observable:false`/pending. Báo kết quả theo nhóm nhánh (Applicable / NA-a / NA-b / Unknown) sau khi chạy — không hứa trước, không dùng coverage làm chỉ tiêu chọn case (không bỏ case khó).

**[open]** Bảng coverage theo case/nhánh + contract sẽ được sinh từ kết quả benchmark (cùng `live-report.json`), không phải tài liệu tĩnh.

## 4. Cohort + N

**[fact]** **32 CVE / 70 case / N=69** (1 Unresolved CVE-2019-6341 ngoài mẫu số). Nhãn `cases.json` (evaluator-side) không đổi.

**[proposal]** Cùng cohort + GT + metric cho cả 7 method. `fusion_v2` dùng opaque assessment ID; GT join sau khi prediction chốt.

**[fact — tương đương với lịch sử]** `fusion`/`advisory_observed`/`cpe_only`/`patch_only` (v1) và `nuclei_only` (V12) là **kết quả đóng băng** (V12/V13). Trước khi đối chiếu `fusion_v2` live mới với chúng, phải **kiểm tương đương deployment/access/state** (cùng build, cùng actor unauth, cùng điều kiện quan sát). Nếu đối chiếu đòi baseline cập nhật (vd state đổi, quan sát mới hợp lệ), **xuất baseline version mới** thay vì âm thầm so với V12/V13 cũ. V12/V13 giữ nguyên lịch sử.

## 5. Metric (D-026, giữ nguyên)

```
precision    = TP / (TP + FP)
recall       = TP / (TP + FN_def + U_A)      # U_A nằm trong mẫu số
F1           = 2*TP / (2*TP + FP + FN_def + U_A)
coverage     = (TP + FP + TN + FN_def) / N
unknown_rate = (U_A + U_N) / N
```
FP/FN báo riêng; Unresolved (6341) ngoài mẫu số. Zero-denominator theo code hiện hành. Không đổi metric để giảm ảnh hưởng Unknown.

## 6. Kế hoạch benchmark (các bước, theo thứ tự)

1. **Readiness table** (mục 7 Q1) — tiền đề cho live full cohort.
2. **Freeze-before-run**: đóng băng code + prompt + skill + model (`deepseek-flash`) + contract live v2 + mapping `02eede51…` (hash) TRƯỚC khi chạy. Không chọn lại prompt/model theo điểm test.
3. **Opaque-ID bridge**: `adapters/benchmark.py` xuất `fusion_v2` predictions → `experiments/methods/metrics.py` chấm điểm, cùng convention 6 method v1.
4. **Run protocol**: 3 lượt độc lập mỗi case (mục 7 Q2), ghi `n_requests`/settings/attempts/`retried`/errors; tách invalid-model-output (HTTP 200) / HTTP error / transport error khỏi **abstention trung thực**.
5. **Report**: bảng per-case (B, P_i, prediction, run_status, n_requests, retry/lỗi) + confusion + delta vs 6 method + **mức nhất quán verdict giữa các lượt**.

## 7. Hướng benchmark (chốt theo user, chưa chạy)

### Q1 — acquisition mode: **live toàn cohort** (mục tiêu)

**[proposal]** Mục tiêu là live toàn cohort (32 CVE/70 case) để đo đúng đóng góp "chủ động thu" của v2. **Trước mắt: lập readiness table** theo cột `case_id / CVE / state / actor+access / actions(checks) / restore / deployment status / readiness` — xác định case nào có state sẵn sàng (up + loopback + đúng build), case nào cần state-prep (vd 10924 2FA toggle), case nào `state_mismatch`/chưa deploy (nhiều case WP/Drupal/Roundcube hiện `state_mismatch`/`unavailable` theo Arm S collection §104/§106). **Chưa duyệt chạy toàn bộ.** Phần chưa chạy phải ghi **"chưa đo"** (not measured), KHÔNG tự chuyển thành `Unknown` (Unknown là kết luận của phương pháp, không phải nhãn "chưa đo").

### Q2 — LLM run count: **3 lượt độc lập mỗi case**

**[proposal]**
- 3 lượt độc lập, **định trước**, cùng cấu hình (code/prompt/skill/model/contract) và state tương đương (cùng build/state, restore giữa lượt), **ledger mới** mỗi lượt.
- Báo metric từng lượt + **mức nhất quán verdict** (vd 3/3 hay 2/3 khớp) riêng; KHÔNG chọn lượt tốt nhất, KHÔNG vote các lượt thành một đáp án. Non-determinism (LLM không seed) được báo như một kết quả đo, không che.

### Q3–Q5 (đã nêu, giữ nguyên)
- Q3 baselines v1 giữ nguyên frozen (V12/V13); chỉ xuất version mới nếu tương đương bị vỡ.
- Q4 Arm S KHÔNG thuộc benchmark này (D-040 riêng).
- Q5 6341 Unresolved ngoài N; 5631 resolved (D-041) thuộc cohort.

## 8. Chưa làm / chưa quyết (không tự chốt)

- Chưa lập readiness table (lab inventory); chưa duyệt chạy full cohort.
- Chưa xây export `fusion_v2` → `metrics.py` (bridge stub, `join_ground_truth` = NotImplementedError).
- Chưa đóng băng hash "code cuối" benchmark (sau khi chốt Q1/Q2).
- D-063/D-064/D-065 vẫn PROPOSED; D-066 ACCEPTED (planner sync + stop-validation, đã kiểm offline 232 test).

## 9. Finding F1 — đã sửa (D-066), chưa xác nhận live

**[fact]** Re-run `live-calib-10924-off-r3` cho thấy planner (LLM) bỏ probe identity `observe_plugin_readme_version` vì cho rằng `p_version_observed` "không còn quyết định" khi path đã đóng → B=Unknown → Unknown thay vì NA-b, dù nhánh-b chỉ cần `product_identified=True` (không cần exact version).

**[fact]** D-066 sửa: (1) payload plan thêm `conclusion_state` (prediction/B/product_identified/P_i/undecided); (2) skill v2 ghi rõ identity là gate cho mọi kết luận ≠ Unknown, NA-b cần identity không cần exact version; (3) stop-validation: planner dừng trong khi còn untried decisive check → feedback re-plan (bounded 1) → nếu vẫn dừng ghi `planner-stop-error`, giữ Unknown (không tự gán identity/verdict). Kiểm offline 232 test.

**[fact]** Xác nhận live đúng 1 ca `CVE-2024-10924__9_1_1_1_2fa_off` (run `live-calib-10924-off-r4`): **Not Applicable (nhánh b), B=True (readme `Stable tag: 9.1.1.1`), P_i=False, run_status=completed, stop_reason=enough-evidence, 0 lỗi, n_requests=3 (readme đã chạy), không `planner_stop_error`** — planner tự dùng `conclusion_state` và chọn readme làm identity gate, F1 không tái diễn. Đây là xác nhận tích hợp 1 ca, KHÔNG phải benchmark.

## 10. Protocol xử lý run_status trong 3 lượt (đề xuất, trước freeze)

**[proposal]** Nguyên tắc: (1) không âm thầm loại case lỗi; (2) không chọn lượt tốt nhất, không vote; (3) giữ nguyên công thức D-026; (4) `run_status`/`stop_reason` báo riêng, không gộp âm thầm vào metric.

Phân loại prediction theo `run_status` + `stop_reason`:

| run_status | stop_reason (ví dụ) | prediction | xử lý |
|---|---|---|---|
| completed | enough-evidence | Applicable / Not Applicable | TP / FP / TN / FN_def bình thường |
| completed | no-allowed-action / relevant-actions-exhausted | Unknown | U_A / U_N (abstention trung thực) |
| partial | planner-stop-error / no-progress / unresolved-conflict / coordinator-stop / tool failure | Unknown (thường) | U_A / U_N **và** gắn cờ `partial`+stop_reason riêng |
| error | provider-plan-invalid / executor-error / hard-iteration-guard / provider crash | Unknown (qua `_crashed_case_summary`) | U_A / U_N **và** gắn cờ `errored`+lý do |

Quy tắc:
1. Mọi case trong cohort (70; 69 vào N, 6341 ngoài mẫu số) đều được kê trong **mỗi** lượt — không case nào bị bỏ ngầm.
2. Metric **mỗi lượt** tính trên đủ N=69, dùng `prediction` đã ghi (kể cả Unknown do error/partial) — giữ D-026 đóng băng; KHÔNG loại case lỗi khỏi mẫu số, KHÔNG chọn lượt tốt nhất.
3. Báo riêng: `n_completed`/`n_partial`/`n_error` + breakdown theo `stop_reason` + danh sách case lỗi + lý do. `planner-stop-error` là lớp lỗi phương pháp đã biết (D-066): nếu tần suất cao trong benchmark → bug cần sửa **trước** khi chốt (không giấu).
4. **Nhất quán 3 lượt:** mỗi case báo 3 bộ `(prediction, run_status, stop_reason)`; báo mức đồng thuận (3/3, 2/3, lệch) + lượt nào error/partial. KHÔNG vote thành một đáp án.
5. **Đối chiếu v1:** fusion_v2 có 3 số (mỗi lượt một số); so với 6 method v1 (mỗi method 1 số đóng băng) — báo cả 3 + khoảng biến thiên, không lấy trung bình/không chọn.
6. **Contingency (mở, chỉ khi xảy ra):** nếu **cả một lượt** bị vô hiệu hoá bởi sự cố hạ tầng toàn lượt (vd DeepSeek API chết cho cả lượt — không phải quyết định per-case), báo "lượt bị vô hiệu hoá" + lý do; nếu muốn chạy lại thì chạy **một lượt mới** (ghi rõ, không thay thế lượt hỏng). Mặc định: báo đủ 3 lượt, không re-run.
