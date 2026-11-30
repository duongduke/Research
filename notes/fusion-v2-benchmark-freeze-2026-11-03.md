# Fusion v2 — Gói freeze cuối (để duyệt chạy chính thức)

Ngày: **2026-11-03**. Trạng thái: **PROPOSED — chờ user duyệt trước khi chạy 3 lượt benchmark chính thức.** Không mục nào tự coi là đã chạy.

> Quy ước: **[chốt]** = decision ACCEPTED; **[pending]** = còn mở; **[fact]** = đã ghi/đo.

---

## 1. Scope đã chốt

- **[chốt D-067]** Chỉ **unauth** (không credential/session target). Không nhánh authenticated.
- **[chốt D-068]** Cohort benchmark = **66 case** (loại 4 Roundcube config_on: `CVE-2020-12640/12641__config_on_vuln/fixed`), scored **N=65** (66 − 1 Unresolved 6341). GT sau loại: Applicable **30** / Not Applicable **35** (a 29 + b 6) / Unresolved 1.
- **[fact]** Eligibility manifest `experiments/fusion-v2/config/benchmark-eligibility.json` (sha `89f565dc…`): `n_total 70 / n_scored 65 / n_excluded 5`. Sinh từ `cases.json` `504ecf92…` + D-068.

## 2. Decision phương pháp/contract — trạng thái

| Mục | Trạng thái |
|---|---|
| D-063 (Fusion v2) | PROPOSED (phương pháp đang xây; benchmark là đánh giá của nó) |
| D-064/D-065 (contract v2) | PROPOSED (đã gộp vào live contract) |
| D-066 (planner sync + stop-validation) | **ACCEPTED**, xác nhận live r4 |
| D-067 (unauth) | **ACCEPTED** |
| D-068 (cohort N=65) | **ACCEPTED** |
| Live contract | v3 `53396058…` (13 check; 5 probe executable hoá) |
| Replay contract / mapping / methods.py / metrics.py | đóng băng (neo, không đổi) |

**[pending — giới hạn catalog/implementation, KHÔNG còn là blocker]** Các gap contract còn lại (Roundcube version, Drupal exact core version `p_core_version_lt_*`, nginx 23017, 10692 `Stable tag: trunk`, 28000 crawler C-07, `p_woocommerce_active`/`p_plugin_wfm_present`) là **giới hạn của catalog/probe/implementation hiện tại** (chưa có probe executable + capture control hợp lệ). **KHÔNG** khẳng định chúng đều không thể quan sát được unauth, và **KHÔNG** dự đoán chắc chắn các case đó sẽ Unknown: Unknown là kết quả đo theo luật B/identity/path **tại từng case** khi thiếu bằng chứng, không phải nhãn định trước. KHÔNG ép verdict, KHÔNG thêm probe giả. Đây là đặc tính của catalog hiện hành, không phải lỗi và không phải chứng minh bất khả quan sát. Readiness hiện ghi: `b_observable` 29/41, `identity_observable` 37/33, `path_observable` all 17/partial 2/none 51; `verdict_capability` NA-b khả dĩ **15 case** (sau sửa blocker từng path: 29447 +NA-b, 6553 −NA-b vì one-sided).

## 3. Cấu hình ba lượt (Q2 đã chốt)

- **3 replicate độc lập** [1,2,3], **định trước**, cùng cấu hình (code + prompt + skill + model + contract live v3 + mapping `02eede51…`) và state tương đương (cùng build/state, restore giữa lượt).
- Model = **`deepseek-flash`** cho mọi role (5 role, 5 key riêng); coordinator + verifier `max_tokens=8192`, còn lại 2048; retry transport 1 lần.
- Mỗi replicate: **ledger mới**; `score_benchmark.py --final` yêu cầu đủ **65 scored case**; thiếu rep/case → BLOCK (rc≠0), không tự điền Unknown.
- Báo **metric từng lượt** (D-026 đóng băng) + **mức nhất quán verdict** (3/3, 2/3, 0/3); KHÔNG chọn lượt, KHÔNG vote.

## 4. Protocol run_status (đã chốt §10 plan)

- `scored_prediction = Unknown` cho run `error`/`partial` (kể cả raw verdict xác định), giữ `raw_prediction` + `attribution` (run_status/stop_reason) riêng.
- `planner-stop-error` là lỗi phương pháp đã biết (D-066): nếu tần suất cao → bug cần sửa trước khi chốt, không giấu.
- Contingency cả-lượt-bị-vô-hiệu-hoá: báo + (nếu re-run) lượt mới ghi rõ, không thay thế lượt hỏng.

## 5. Controls cần thiết (trước mỗi lượt / mỗi prep)

1. **State verify**: đọc lại state thật (baseline sha: `rsssl_options` `1408acbc…`, `active_plugins` `db95efe4…`, 6553=1.3.8, 6340=`rest_on`, 13671 absent…) + timestamp; KHÔNG suy từ "container Up" (đã reboot 03-11).
2. **Loopback-only** (`ss -tlnp`, 0 port ngoài loopback) + **CGI-gate** (`httpd -M` → NO_CGI_MODULE) cho Apache.
3. **Freeze-before-run**: đóng băng hash code + prompt + skill + model + contract + eligibility manifest TRƯỚC khi chạy; không chọn lại prompt/model theo điểm.
4. **Restore exact** trong finally sau mỗi toggle/start (snapshot + rollback).
5. Không CGI/RCE/payload; chỉ HEAD/GET/POST theo contract; body `{}`; không Authorization/Cookie.

## 6. Tương đương baseline (V12/V13)

- **V12/V13 giữ nguyên lịch sử** (không chạy lại). Trước khi đối chiếu `fusion_v2` với 6 method v1, kiểm **tương đương deployment/access/state** (readiness `equiv_V12_V13`): V12 = `nuclei_scan_v12.json` **70 case record** ("11 scan/4 CVE" là delta D-050); các method v1 (cpe/advisory/patch/advisory_observed/fusion) là kết quả đóng băng trên cùng cohort/GT/metric, cùng N (nay **65** sau D-068 — cần tái chấm 6 method v1 trên N=65 bằng cách loại 4 case config_on khỏi predictions.json cũ, KHÔNG chạy lại method; nếu lệch thì xuất baseline version mới).

**[done — baseline N=65 đã lọc + tái chấm (2026-11-03)]** 6 method v1 có predictions trên 70 case/N=69. Sau D-068 (N=65), đối chiếu công bằng cần **filter 4 case config_on ra khỏi predictions v1** (cơ học, không đổi verdict) rồi tái tính metric trên 65 — **không chạy lại method**. Đã làm: `experiments/fusion-v2/build_baseline_n65.py` → `experiments/fusion-v2/baseline/baseline-v1-n65/` (`predictions.json` + `metrics.json` + `manifest.json`; verdict byte-identical V13, N=65; metric qua `metrics.py` D-026). **V12/V13 giữ nguyên.** Số N=65: cpe_only TP14/FP3/TN12/U_A16/U_N20 (rec .467/F1 .596); advisory_only 13/2/12/17/21 (.433/.578); patch_only 14/2/12/16/21 (.467/.609); advisory_observed 8/0/13/22/22 (.267/.421); fusion 8/0/14/22/21 (.267/.421); nuclei_only 11/0/0/19/35 (.367/.537).

## 7. Điều kiện còn thiếu trước khi CHẠY

1. **User duyệt gói freeze này** (scope, N=65, 3 lượt, protocol run_status, controls). → **DONE (2026-11-03, D-069 ACCEPTED).**
2. **Đóng băng hash "code cuối"** (git/artifact hash của `experiments/fusion-v2/` code + skill + contract + eligibility) — sau khi user duyệt, trước lượt 1. → **DONE:** freeze manifest `experiments/fusion-v2/benchmark-freeze-manifest.json` sha256 **`af6beef64c686ab935618293be9ab4e41992247a54b4c09c5c401d1d84f97eea`** (code_tree `87d5735d…`, live contract v3 `53396058…`, eligibility `89f565dc…`, baseline-v1-n65 tree `10ffa556…`, batch schedule + readiness pinned; không chứa secret, không đọc `.env`/`live-targets*.json`).
3. **Prep theo readiness** (đã phần lớn xong ở §134; còn 15 needs-toggle đã ghi state/restore plan; 4 config_on đã **excluded** khỏi cohort — KHÔNG nằm trong prep). Lịch batch đầy đủ (B0/T1–T9): `experiments/fusion-v2/BENCHMARK-RUN.md`.
4. **Xác nhận** 65 case đủ state để chạy (readiness `ready 51 / needs-toggle 15 / excluded 4` → trước lượt 1 phải đưa về state chuẩn từng batch; **không** coi mọi state sẵn sàng đồng thời). → gate chương trình trong `build_freeze_manifest.py` (65 scored case đều có hàng readiness, không case nào `excluded`).

## 8. KHÔNG làm trong gói này

- Không dựng lại 4 ca Roundcube config_on (D-068).
- Chưa gọi DeepSeek chạy 3 lượt; chưa đổi GT/metric/lịch sử; chưa commit git.
