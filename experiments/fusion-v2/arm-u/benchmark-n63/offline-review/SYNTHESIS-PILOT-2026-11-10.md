# D-080 rà soát offline — vì sao Fusion v2 gọi WPScan 0 / Nuclei 0 + kế hoạch pilot

Ngày 2026-11-10. READ-ONLY (không đổi trace/config/frozen). Kết quả đóng băng giữ nguyên.
Dữ liệu gốc: `offline-review/OFFLINE-REVIEW-tool-calls-2026-11-10.md` + `tool-trace-63.{json,tsv}`.

## 1. Ba nguyên nhân gốc (0 tool call)

| # | Nguyên nhân | Phạm vi | Bằng chứng |
|---|---|---|---|
| **RC-1** | **Contract coverage**: overlay tool chỉ khai báo `probe_additions` cho đúng 1 CVE; `coordinator._probe_additions` tra theo `cve_id` | 61/63 ca | `evidence-contracts-demo.json` (`wpscan_24917_version`) + `evidence-contracts-nuclei.json` (`nuclei_24917`); `coordinator.py:222-247` |
| **RC-2** | **Planner choice** (đúng luật, không phải lỗi): readme-first loại WPScan; `probe_secret_login_redirect` thắng `nuclei_24917` | 2/63 ca (`s7h`,`scm`) | `s7h/api-attempts.jsonl` ("nuclei non-match chỉ Unknown = kênh yếu hơn"); `scm` ("WPScan đọc cùng readme") |
| **RC-3** | **Tool scope bị freeze**: manifest pin nuclei template = `CVE-2021-24917`, WPScan passive | toàn bộ | `freeze-manifest-n63…json` → `tool_scope` |

**Loại trừ:** tool KHÔNG bị tắt (63/63 `tools.enabled` + `is_live` + `tool_flags=[ENABLE_NUCLEI, ENABLE_DEMO]`); 2 `error` là DeepSeek HTTP 500, không liên quan tool.

**WPScan "eligible 32" ≠ contract:** `wpscan_eligibility` là **trường báo cáo tĩnh** (`assess.py:123` hard-code `check_id="wpscan_24917_version"` cho mọi CVE), không phải cổng dispatch. `is_wordpress_plugin_product` khớp `"wordpress" in cpe` ⇒ **12/32 là WP core** (không phải plugin). Thực chất 32 eligible ↔ **2** ca có contract.

## 2. Nuclei V12 vs Fusion v2

- `nuclei_only` TP = **11 ca / 10 CVE** (vẫn 11 trên N=63; 42013 không thuộc TP). Con số "8" = tập **chỉ-V12** (3 TP chung + 8 chỉ-V12 + 2 chỉ-v2).
- **10/11 ca TP không có `nuclei_*` contract** trong Fusion v2 (chỉ `nuclei_24917` được nối) ⇒ 18/19 template trong `methods/nuclei/templates/` vắng khỏi contract inventory.
- Trạng thái 11 TP: 3 completed+Applicable (`s7h`,`jt4`,`8xm`) · 7 completed+Unknown (`5tm`,`bpv`,`w8p`,`285`,`2sv`,`584`,`amh`) · 1 error (`s8k`).
- **0/7 ca planner-stop-error là nuclei TP** ⇒ hai vấn đề (planner dừng sớm vs thiếu template) rời nhau.
- Bằng chứng nuclei **có thể đổi verdict ở 6/7** completed-Unknown (matcher chạm `precondition` trong `paths[].all_of`). **Ngoại lệ `584` (28000)**: matcher chỉ đọc version (`Stable tag ≤ 6.3.0.1`) = B, không chạm `p_nopriv_async_handler`/`p_crawler_config_on` ⇒ không làm `P_i=True`.

## 3. Redirect 24917: recon ≠ disclosure

| | recon (`GET /wp-login.php`) | nuclei (`GET /wp-admin/options.php` + Referer) |
|---|---|---|
| `true_when` | 3xx ∧ Location không trỏ `/wp-login.php` | + header chứa `redirect_to=%2Fwp-admin%2Fsomething&reauth=1` |
| `s7h` thực tế | `Location: …/-/-/-/-/-/-/-/-/-/-/` (**decoy, không chứa slug**) | `Location: …/?rqsecret&redirect_to=…&reauth=1` |

⇒ Recon chỉ chứng minh **login mặc định bị ẩn**; KHÔNG độc lập chứng minh disclosure slug. Nhưng: nuclei ở `s7h` không cải thiện (đã Applicable), ở `scm` no-match→Unknown cũng không đổi NA-a ⇒ **tool không tạo delta trên cặp 24917 ngay cả khi nối đúng**.

## 4. Trace thiếu dữ liệu (đánh dấu thật)

1. `candidate_tasks[]` không được persist (chỉ lưu output model) ⇒ cột `candidate` chỉ đạt `yes*`/`mention`/`ntd`.
2. `assess-report.json` không liệt kê danh sách check đã nạp (chỉ `merged_n_checks`).
3. `stop_reason=no-allowed-action` (32 ca) không phân biệt "không có candidate" vs "có candidate nhưng planner dừng".
4. So sánh §2 là hai cấu hình khác nhau (V12 direct-loopback trên fixture gốc vs v2 live hostname-ingress trên clone).

---

# Kế hoạch pilot (chờ duyệt trước khi chạy lab)

## Mục tiêu
Chứng minh tool (nuclei read-only detection) có thể tạo bằng chứng mới **vào đúng ca** và đổi verdict, để xác nhận "tool-benefit" là có thật khi contract được nối đúng.

## Quyết định scope cần duyệt (RC-3)
Mở rộng tool scope thêm **template read-only detection** (không exploit): tối thiểu **`CVE-2023-6553`** (reachability: backup file có mặt, `GET` đọc file — không upload/exec). Tùy chọn thêm `CVE-2023-23752` (config webservices). Đây là mở rộng ngoài pin `24917` hiện tại ⇒ **cần decision mới**.

## Ca chọn
| Vai trò | Ca | GT | Fusion v2 hiện tại | Kỳ vọng tool |
|---|---|---|---|---|
| **Tool-benefit** | `amh` (6553 1.3.7 active) | Applicable | Unknown (relevant-actions-exhausted) | nuclei 6553 reachability → match → **Applicable** (delta) |
| **Đối chứng** | `scm` (24917 fixed) | NA-a | NA-a | nuclei no-match → Unknown → **không đổi** (không có delta) |

## Ba cấu hình so sánh (cùng ca, cùng ingress, cùng state, cùng template scope)
1. `nuclei_only` (chạy nuclei trực tiếp lên URL ingress).
2. Fusion v2 `--tools off`.
3. Fusion v2 `--tools on` (với template 6553 + 24917 đã nối contract).

## Tiêu chí thành công (đo từng bước, từ trace)
1. **Candidate xuất hiện**: check `nuclei_6553` nằm trong danh sách ứng viên planner (cần log `candidate_tasks[]` — bổ sung persist trong đợt pilot).
2. **Tool thực sự được gọi**: ledger có task role=`nuclei` + observation `tool=nuclei` (đếm `nuclei_called=1`).
3. **Bằng chứng qua verifier**: claim từ nuclei được accept (không bị reject scope/hash/matcher).
4. **Tác động verdict**: `amh` Unknown → Applicable (P_i=True từ matcher reachability); `scm` giữ NA-a (no-match không đổi).

## Không phạm vi
Không chạy template exploit/SQL/traversal (3704/10692/21661/2745/41773/42013) — vẫn ngoài scope (D-008 no-exploitation).
