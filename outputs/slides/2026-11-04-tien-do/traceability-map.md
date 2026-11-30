# Traceability map — Báo cáo tiến độ RQ-C1 (04/11/2026)

Deck: `2026-11-04-tien-do.pptx` (10 slide) · PDF: `2026-11-04-tien-do.pdf` ·
Generator: `build-deck.js` · Outline: `outline.md` · QA grid: `tien-do-2026-11-04.jpg`

**Quy ước nhãn:** `CONFIRMED` = có artifact đo được trong workspace, đã chốt ·
`IN PROGRESS` = đang làm, chưa có kết quả cuối · `PROPOSED` = đề xuất/kế hoạch,
chưa chạy. Mọi con số dưới đây lấy nguyên từ file nguồn, không làm tròn lại.

---

## Slide 1 — Title

| Nội dung trên slide | Nguồn | Nhãn |
|---|---|---|
| "Báo cáo tiến độ · 2026-11-04" | ngày báo cáo; D-072 chốt cùng ngày | CONFIRMED |
| Dòng mô tả "…mức Applicable…" | `context/PROJECT.md` §7; `context/DECISIONS.md` D-072 | CONFIRMED |
| Danh sách 7 mục | ánh xạ trực tiếp slide 2–10 của deck này | — |
| "số liệu truy vết tới file nguồn" | chính file `traceability-map.md` này | CONFIRMED |

## Slide 2 — Bài toán

| Nội dung | Nguồn | Nhãn |
|---|---|---|
| "chỉ quan sát qua HTTP; SSH/cấu hình lab là ground truth, không phải input" | `context/PROJECT.md` §2, §4 (D-003) | CONFIRMED |
| (b) ba lý do so version chưa đủ: version bị ẩn / backport / phụ thuộc cấu hình | `context/PROJECT.md` §3 (ba bài toán phải tách); `notes/ket-luan-2-muc-2026-11-04.md` §1–§2 | CONFIRMED (khái niệm) |
| Ví dụ "WordPress 5.8" + CVE trong 5.8 | dạng lập luận, không phải ca đo; ca đo thật là dòng dưới | — |
| "cùng plugin 9.1.1.1: 2FA ON → Applicable; 2FA OFF → Not Applicable" | `context/CURRENT_STATE.md` §23 (Ca A: 9.1.1.1+2FA ON → 200 + cookie; 2FA OFF → `rest_no_route` 404); `experiments/pilot-3cve/artifacts/reproduce-ca-*.txt`; D-015 | CONFIRMED |
| (c) mục tiêu mức Applicable | D-072; `context/PROJECT.md` §7 | CONFIRMED |
| "Ngoài phạm vi: kiểm kê package Ubuntu, quét OpenSSH, khai thác làm phương pháp chính" | `context/PROJECT.md` §4 (out-of-scope boundaries) | CONFIRMED |

## Slide 3 — Bối cảnh công cụ (Nuclei)

| Nội dung | Nguồn | Nhãn |
|---|---|---|
| (a) template theo CVE, cập nhật nhanh | `reviews/Phan_loai_Nuclei_theo_muc_bang_chung_2026-10-28.md` §1 | CONFIRMED |
| (a) "có hỗ trợ AI khi viết template" | **Không có artifact trong workspace.** Công bố của ProjectDiscovery; trên slide ghi rõ "đề tài không đo hạng mục này" | **Vendor claim — KHÔNG phải kết quả của đề tài** |
| (b) bảng 3 nhánh matcher version / feature / impact | `reviews/Phan_loai_Nuclei_theo_muc_bang_chung_2026-10-28.md` §1–§2 (dẫn docs ProjectDiscovery: Matchers, `compare_versions`, CVE-2025-0282) | CONFIRMED (đọc template + docs, không thực thi) |
| (b) cột "Giới hạn": version chỉ lặp lại mức 1; feature không chứng minh tác động; impact cần quyền gửi payload, im lặng ≠ an toàn | cùng review §2–§3; D-072 (ý 1); `context/CURRENT_STATE.md` §72 (nuclei never Not Applicable) | CONFIRMED |
| (c) "19 template phủ 19/32 CVE; 12 khai thác + 7 detection/read-only" | `experiments/methods/NOTE-nuclei-coverage-2026-10-27.md`; `experiments/methods/nuclei/MANIFEST-2026-10-27.md` | CONFIRMED |
| Hộp "Hệ quả khi so sánh" | `reviews/Phan_loai_Nuclei_theo_muc_bang_chung_2026-10-28.md` §4 (không gán toàn bộ công cụ vào một mức) | CONFIRMED (diễn giải) |

## Slide 4 — Khung 2 mức

| Nội dung | Nguồn | Nhãn |
|---|---|---|
| Mức 1 = Affected (version ∈ dải) | `context/DECISIONS.md` D-072; `notes/ket-luan-2-muc-2026-11-04.md` §1; `context/PROJECT.md` §7 | CONFIRMED (D-072 ACCEPTED) |
| Mức 2 = Applicable, 2 con đường chứng cứ (state/config; payload tối thiểu) | như trên, §2 | CONFIRMED |
| "mức 3 cũ = Applicable xác nhận bằng payload" | như trên, §3 | CONFIRMED |
| Đầu ra 3 giá trị; Unknown = bỏ phiếu trắng, không phải an toàn | D-072; `PROJECT.md` §6–§7 | CONFIRMED |
| "inferred/confirmed là thuộc tính cách làm" | D-072; note §3 | CONFIRMED |
| "ba phương pháp cpe_only, advisory_only, patch_only dừng ở mức 1" | `context/DECISIONS.md` D-046 (bộ 6 method); `experiments/methods/methods.py` | CONFIRMED |

## Slide 5 — Đã làm

| Nội dung | Nguồn | Nhãn |
|---|---|---|
| "32 CVE / 70 case" | `experiments/methods/data/cases.json` (`n_unique_cves = 32`, `n_cases = 70`) | CONFIRMED |
| "WordPress (core + plugin), Drupal, Roundcube, Joomla, Apache, nginx" | `context/CURRENT_STATE.md` §59 (Appendix A báo cáo 19/10) + §53 (top-up Joomla) | CONFIRMED |
| "mỗi CVE có cặp đối chứng bản dính / bản đã vá; một số ca có biến thể cấu hình" | `context/CURRENT_STATE.md` §22–§35 (pilot + 26cve registry); `experiments/26cve/registry.md` | CONFIRMED |
| Bảng 6 phương pháp + nhóm level 1 / level 2 / scanner | `context/DECISIONS.md` D-046 (ACCEPTED); `experiments/methods/methods.py`; mô tả: `experiments/methods/README.md` | CONFIRMED |
| (c) Fusion v2 = coordinator + 4 worker | `methodology/fusion-v2-agent-system-2026-10-31.md`; `context/CURRENT_STATE.md` §138 | CONFIRMED (kiến trúc) / IN PROGRESS (tool) |
| "1 CVE (CVE-2019-6341) chưa chốt; 4 case cấu hình mô phỏng bị loại (D-068)" | `scoring-final.json` → `cohort.n_labels.Unresolved = 1`, `cohort.excluded_from_denominator` (4 case 12640/12641 `config_on`); `context/DECISIONS.md` D-068 | CONFIRMED |

## Slide 6 — Benchmark (slide trọng tâm)

Bảng, 6 dòng đầu — `experiments/fusion-v2/baseline/baseline-v1-n65/metrics.json`
(`metrics.methods.<name>.confusion` + `.scores`), unit = case, N = 65:

| method | TP | FP | TN | recall | F1 | precision |
|---|---|---|---|---|---|---|
| `cpe_only` | 14 | 3 | 12 | 0.4667 | 0.5957 | 0.8235 |
| `advisory_only` | 13 | 2 | 12 | 0.4333 | 0.5778 | 0.8667 |
| `patch_only` | 14 | 2 | 12 | 0.4667 | 0.6087 | 0.875 |
| `advisory_observed` | 8 | 0 | 13 | 0.2667 | 0.4211 | 1.0 |
| `fusion` (v1) | 8 | 0 | 14 | 0.2667 | 0.4211 | 1.0 |
| `nuclei_only` (V12) | 11 | 0 | 0 | 0.3667 | 0.5366 | 1.0 |

Dòng `fusion_v2` — `experiments/fusion-v2/results/benchmark-campaign-2026-11-03/scoring-final.json`
(`per_replicate.r1|r2|r3`, metrics byte-identical): TP 3 / FP 0 / TN 12 / U_A 27 /
U_N 23; precision 1.0, recall 0.1, F1 0.1818, coverage 0.2308, unknown 0.7692.
Nhãn **CONFIRMED** (`validation.ok = true`, 0 prediction override).

| Nội dung khác | Nguồn | Nhãn |
|---|---|---|
| "N = 65 = 70 − 4 excluded (D-068) − 1 Unresolved" | `config/benchmark-eligibility.json` (`89f565dc…`, 65 scored + 5 excluded); `scoring-final.json` → `cohort.excluded_*` | CONFIRMED |
| "nuclei TN = 0 vì không bao giờ kết luận Not Applicable" | `baseline-v1-n65/metrics.json` → `nuclei_only.case_ids.TN = []`; `context/CURRENT_STATE.md` §72 | CONFIRMED |
| "Recall = TP/(TP+U_A+FN)"; Unknown nằm trong mẫu số | `context/DECISIONS.md` D-026; `experiments/methods/metrics.py` (sha256 `507b07e8…` ghi trong `scoring-final.json` → `metric_source`) | CONFIRMED |
| "FP xuất hiện khi cấu hình tắt hoặc đã vá ngầm" | `baseline-v1-n65/metrics.json` → `cpe_only.case_ids.FP` = {41773__default_249, 10924__2fa_off, 1001000__fixed}; D-072 (hệ quả) | CONFIRMED |
| Chart bar recall | native `addChart` trong `build-deck.js`, dữ liệu = cột Recall của bảng | CONFIRMED |

**Ghi chú đọc bảng (không in trên slide, cần nói khi bị hỏi):**
1. `cpe_only` / `advisory_only` / `patch_only` là mức 1 — FP của chúng là "nhầm
   affected thành applicable" (D-072).
2. `fusion (v1)` là **offline replay** trên evidence đóng băng; `fusion_v2` là
   **live** 3 lượt trên VM lab. Hai dòng không cùng chế độ thực thi.
3. `nuclei_only` = V12, có dùng template exploit trong lab được phép
   (D-049/D-050/D-051); con số gắn với ranh giới an toàn của lần chạy.

## Slide 7 — Fusion v2: trạng thái thật

| Nội dung | Nguồn | Nhãn |
|---|---|---|
| (a) 1 coordinator + 4 worker | `methodology/fusion-v2-agent-system-2026-10-31.md` | CONFIRMED |
| (b) chỉ coordinator + recon + verifier chạy thật | `context/CURRENT_STATE.md` §138 (D-069: "vai vận hành = coordinator/recon/verifier, nuclei/specialist = interface"); D-072 ý 2 | CONFIRMED |
| (c) nuclei + specialist là interface rỗng, không được coordinator gọi | D-072 (ý 2); `context/CURRENT_STATE.md` §144 | CONFIRMED |
| (d) 12/19 template khai thác bị giữ ngoài; 7 template detection chưa nối | D-072 (ý 2); `context/CURRENT_STATE.md` §144 | CONFIRMED |
| (d) WPScan khảo sát gần như trùng recon | `methodology/fusion-v2-wpscan-survey-2026-11-01.md`; `context/CURRENT_STATE.md` §112 | CONFIRMED (khảo sát) / IN PROGRESS (tích hợp) |
| (e) "0.10 là kết quả của bản khuyết" | D-072 ý 2; `notes/fusion-v2-benchmark-results-2026-11-03.md` §4 | CONFIRMED (diễn giải có nguồn) |

## Slide 8 — Kết quả trung thực

| Nội dung | Nguồn | Nhãn |
|---|---|---|
| (a) recall 0.10 (3/30) vs 0.37 (11 TP); precision 1.0; coverage 0.23 | `scoring-final.json` (r1–r3); `baseline-v1-n65/metrics.json` (`nuclei_only`) | CONFIRMED |
| (b) lớp injection không xác nhận được nếu không payload | `notes/ket-luan-2-muc-2026-11-04.md` §2, §5.2 (định tính) | CONFIRMED (định tính) |
| (c) attribution 21 entry: 12 excerpt / 6 transport / 3 redirect | `experiments/fusion-v2/campaign-2026-11-03/attribution-7delta-2026-11-03.{json,md}`; `context/CURRENT_STATE.md` §140 | CONFIRMED |
| (c) "322 test offline pass" | `context/CURRENT_STATE.md` §141–§142 (`pytest tests/ -q` → 322 passed) | CONFIRMED (số engineer báo; reviewer chưa tái chạy — §143) |
| (d) probe file trực tiếp vẫn nhận rewritten-200 | `context/CURRENT_STATE.md` §143 (P1 còn lại) | CONFIRMED |
| (d) planner-stop 20 lần chưa sửa | `context/CURRENT_STATE.md` §140 | CONFIRMED |
| (d) 6553 chưa chứng minh end-to-end | `context/CURRENT_STATE.md` §141–§142 | CONFIRMED |
| Hộp "0.10 không phải trần, nhưng cũng chưa có bằng chứng sẽ vượt nuclei" | `notes/fusion-v2-benchmark-results-2026-11-03.md` §4 | CONFIRMED (diễn giải) |

## Slide 9 — Đóng góp và giới hạn

| Nội dung | Nguồn | Nhãn |
|---|---|---|
| (a) 32 CVE / 70 case, metric + hash đóng băng | `experiments/methods/data/cases.json`; `notes/evidence-provenance-2026-10-28.md`; `benchmark-freeze-manifest*.json` | CONFIRMED |
| (b) ghi kết quả âm, không chọn lượt đẹp nhất | `notes/fusion-v2-benchmark-results-2026-11-03.md` §4; D-069 (discipline "không chọn lượt tốt nhất") | CONFIRMED |
| (c) Unknown nằm trong mẫu số recall | `context/DECISIONS.md` D-026; `experiments/methods/metrics.py` | CONFIRMED |
| (d) 3 TP của fusion v2 thuộc lớp config-observable | `scoring-final.json` TP = {10924__2fa_on, 1001000__vuln, 23752__4_2_7}; `notes/ket-luan-2-muc-2026-11-04.md` §4 | CONFIRMED |
| Giới hạn 1: chưa phân loại định lượng 32 CVE | `context/DECISIONS.md` D-072 (mục **Open**); `context/TODO.md` | **PROPOSED/TODO — chưa đo** |
| Giới hạn 2: 322 test là số engineer báo; GT một người chốt | `context/CURRENT_STATE.md` §143; D-011 (single-researcher GT) | CONFIRMED (tự khai) |
| Giới hạn 3: chưa tách hoàn toàn tập phát triển / đánh giá | `context/CURRENT_STATE.md` §49, §58 ("not entirely held-out"); `context/TODO.md` (R3 dev/eval grouping) | CONFIRMED (tự khai) |
| "KHÔNG tuyên bố quét tốt hơn nuclei" | `context/CURRENT_STATE.md` §77–§78 (fusion non-exploit .25 vs nuclei exploit .34) | CONFIRMED (không có bằng chứng) |

## Slide 10 — Bước tới

| Nội dung | Nguồn | Nhãn |
|---|---|---|
| (1) cắm 7 template detection/read-only + chốt vai specialist | `context/DECISIONS.md` D-072 (ý 2 + Open); `context/TODO.md` | PROPOSED |
| (2) phân loại 32 CVE: config-observable vs injection | D-072 (Open); `context/TODO.md`; `notes/ket-luan-2-muc-2026-11-04.md` §6 | PROPOSED |
| (3) chạy lại benchmark sau khi đủ tool | hệ quả của (1)+(2); chưa có quyết định/chiến dịch mới | PROPOSED |
| "Chưa có kết quả mới từ ba việc này" | không có artifact benchmark nào sau 2026-11-03 | CONFIRMED (phủ định có kiểm chứng) |

---

## Gap / cảnh báo đã ghi nhận (không che trong deck)

1. **"AI hỗ trợ sinh template"** — không có artifact nội bộ; trên slide ghi ngay
   trong câu "(…) đây là công bố của nhà phát triển, đề tài không đo hạng mục này".
2. **Định lượng "phần lớn là injection"** — hiện là nhận định định tính từ note
   D-072; phân loại 32 CVE **chưa làm**, và slide 9 ghi rõ đây là giới hạn.
3. **`fusion (v1)` offline vs `fusion_v2` live** — khác chế độ thực thi; ghi trong
   speaker notes slide 6 và mục "Ghi chú đọc bảng" ở trên.
4. **`nuclei_only` = V12 (có template exploit)** — con số gắn với ranh giới an toàn
   của lần chạy; đã ghi chú TN = 0 ngay trên slide.
5. **322 test** là số engineer báo; reviewer chưa tái chạy local vì thiếu pytest
   (`context/CURRENT_STATE.md` §143). Slide chỉ nói "322 test pass", và slide 9 ghi
   rõ đây là số tự báo.
6. **Không có số liệu nào bị làm tròn lại**: bảng in 3 chữ số thập phân (`.467`,
   `.100`…), khớp `metrics.json` / `scoring-final.json`.
