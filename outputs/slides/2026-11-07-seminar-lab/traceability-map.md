# Traceability map — Seminar lab RQ-C1 (07/11/2026)

Deck: `rq-c1-seminar-2026-11-07.pptx` (10 slide) · PDF: `rq-c1-seminar-2026-11-07.pdf`
Generator: `build-deck.js` · Outline: `outline.md` · QA: `slide-01.jpg … slide-10.jpg`

**Quy ước:** `CONFIRMED` = có artifact đo được / đã chốt trong workspace ·
`PROPOSED` = đề xuất, chưa chạy · `—` = dạng lập luận, không phải số đo.

Mọi con số lấy nguyên từ file nguồn, không làm tròn lại.

---

## Slide 1 — Bài toán thực tế

| Nội dung trên slide | Nguồn | Nhãn |
|---|---|---|
| "Security chỉ có URL + mã CVE, đánh giá qua HTTP" | `context/PROJECT.md` §2 (quan sát HTTP-only); `context/DECISIONS.md` D-003 | CONFIRMED (phạm vi) |
| "System chưa cấp quyền vào server; không SSH, không đọc config" | `context/PROJECT.md` §4 (privileged inspection ngoài phạm vi) | CONFIRMED (phạm vi) |
| Câu hỏi 2FA (plugin affected, 2FA tắt) | dạng hook sư phạm; ca thật ở slide 6 (`notes/ra-offline-10924-2fa-2026-11-06.md`) | — (hook) |
| Deck title / ngày / thời lượng | yêu cầu seminar; `outline.md` §nhịp thời gian | — |

## Slide 2 — Phiên bản bị ảnh hưởng vs khả năng áp dụng

| Nội dung | Nguồn | Nhãn |
|---|---|---|
| Mức 1 = affected version; mức 2 = Applicable | `context/PROJECT.md` §7; `context/DECISIONS.md` D-072; `notes/ket-luan-2-muc-2026-11-04.md` | CONFIRMED |
| "Unknown là abstention, không phải an toàn" | `context/PROJECT.md` §7; `notes/ground-truth-protocol.md` | CONFIRMED |
| Ví dụ `9.1.1.1 ∈ 9.0.0 – 9.1.1.1` | `notes/ra-offline-10924-2fa-2026-11-06.md` §1, §3 ("∈ affected 9.0.0–9.1.1.1") | CONFIRMED |
| "2FA tắt → route bypass không tồn tại" | cùng note §1–§2; `experiments/methods/captures-v2/CVE-2024-10924/8081-2fa-off-POST-skip_onboarding.txt` (404 `rest_no_route`) | CONFIRMED |

## Slide 3 — Cách làm thí nghiệm trong lab

| Nội dung | Nguồn | Nhãn |
|---|---|---|
| 1 CVE → nhiều ca (khác build / cấu hình) | `notes/ground-truth-protocol.md` (CVE-vs-case counting); `context/CURRENT_STATE.md` §156 | CONFIRMED |
| Scanner chỉ HTTP; GT từ config/repro, chấm riêng | `notes/ground-truth-protocol.md`; D-011 (PROVISIONAL) — cách vận hành đã dùng trong lab | CONFIRMED (thực tế lab) |
| Loopback-only | `context/CURRENT_STATE.md` §22, §35, §156; D-005 | CONFIRMED |
| "70 ca lab · 32 CVE · 65 ca vào mẫu số" | `python3 experiments/methods/harness.py load` → `n_cases: 70`, `n_unique_cves: 32`; `experiments/fusion-v2/baseline/baseline-v1-n65/metrics.json` → `n_cases: 66`, `N: 65` (loại 1 Unresolved) | CONFIRMED |

## Slide 4 — Năm cách đối chiếu

| Nội dung | Nguồn | Nhãn |
|---|---|---|
| 5 baseline: CPE / advisory / patch / advisory+observed / nuclei | `context/DECISIONS.md` D-016; `context/HANDOFF-NEXT-PHASE-2026-11-07.md` §2; `experiments/methods/methods.py` | CONFIRMED |
| CPE đọc NVD; advisory đọc bản tin; patch đọc bản vá | `notes/collector-mapping-30cve.md` (`decision_inputs: E1_cpe, E1_nvd, E2, E3, E5, E6`); `notes/fusion-design-2026-10-10.md` | CONFIRMED |
| Nuclei chạy template CVE đã pin | `context/HANDOFF-NEXT-PHASE-2026-11-07.md` §4 (nuclei template `28425602…`); `reviews/Phan_loai_Nuclei_theo_muc_bang_chung_2026-10-28.md` | CONFIRMED |
| Link NVD / Wordfence / ProjectDiscovery | xem `README.md` §3; Wordfence primary trả HTTP 202 — `data/public-snapshot/manifest.md` dòng 56 | CONFIRMED (link + trạng thái fetch) |

## Slide 5 — Fusion v1

| Nội dung | Nguồn | Nhãn |
|---|---|---|
| B = build trong dải affected; P = điều kiện triển khai | `notes/fusion-design-2026-10-10.md` §4.5 (canonical B/P_i); `context/DECISIONS.md` D-019 | CONFIRMED |
| Kết luận cần B=True và ∃P_i=True | `experiments/methods/methods.py` (`fusion`); `reviews/Review_buoc4_interpretation_2026-10-15.md` | CONFIRMED |
| "advisory + quan sát cũng kiểm P; Fusion v1 thêm nguồn build" | so sánh `advisory_observed` vs `fusion` trong `experiments/methods/methods.py`; `metrics.json` (TN 13 vs 14) | CONFIRMED |

## Slide 6 — Demo một ca

| Nội dung | Nguồn | Nhãn |
|---|---|---|
| CVE-2024-10924, RSS 9.1.1.1, 2FA tắt, GT = NA-b | `notes/ra-offline-10924-2fa-2026-11-06.md` §1 bảng 3 ca | CONFIRMED |
| 6 dự đoán của ca `CVE-2024-10924__9_1_1_1_2fa_off` | `experiments/fusion-v2/baseline/baseline-v1-n65/predictions.json` (`cpe_only`/`advisory_only`/`patch_only` = Applicable; `advisory_observed`/`fusion` = Not Applicable; `nuclei_only` = Unknown) | CONFIRMED |
| `Stable tag: 9.1.1.1` | `experiments/fusion-v2/arm-u/verify-phase2/wp_plugin/8xm/plugin-readme.txt` dòng 9 | CONFIRMED (capture) |
| `404 rest_no_route` | `experiments/methods/captures-v2/CVE-2024-10924/8081-2fa-off-POST-skip_onboarding.txt` | CONFIRMED |
| GT `login_protection_enabled=0` chỉ để chấm | header của capture trên ("ground truth (wp-cli, not a method input)") | CONFIRMED |
| "chạy lại trên capture đã lưu, không tấn công live" | `harness.py load` chỉ kiểm hash, không gửi request — đã chạy thử `rc=0` | CONFIRMED |

## Slide 7 — Kết quả benchmark

| Nội dung | Nguồn | Nhãn |
|---|---|---|
| 65 ca / 30 Applicable / 35 Not Applicable / 32 CVE | `metrics.json`: `N: 65`, `n_labels {30,35,1}`, `n_unique_cves: 32` | CONFIRMED |
| CPE 14/3/36 · Advisory 13/2/38 · Patch 14/2/37 | `metrics.json` → `confusion {TP,FP}`; `Unknown = U_A+U_N` = 16+20, 17+21, 16+21 | CONFIRMED |
| Advisory+quan sát 8/0/44 · Fusion v1 8/0/43 · Nuclei V12 11/0/54 | `metrics.json` → `advisory_observed` 8/0 (22+22); `fusion` 8/0 (22+21); `nuclei_only` 11/0 (19+35) | CONFIRMED |
| "3 → 0 báo nhầm" | CPE FP 3 → Fusion v1 FP 0 | CONFIRMED (suy ra trực tiếp) |
| "14 → 8 đúng dương; Unknown 36 → 43" | CPE TP 14 / U 36 → Fusion v1 TP 8 / U 43 | CONFIRMED (suy ra trực tiếp) |
| "Fusion v1 hơn advisory + quan sát 1 ca loại trừ (TN 14 vs 13)" | `metrics.json` TN: `fusion` 14, `advisory_observed` 13 | CONFIRMED |
| "bộ số lịch sử, giữ riêng khỏi lượt ingress" | `metrics.json` (`source`: benchmark-v13 + D-068 cohort); `context/HANDOFF-NEXT-PHASE-2026-11-07.md` §5 (campaign gate D-074 chưa chạy) | CONFIRMED |

## Slide 8 — Ưu điểm & giới hạn

| Nội dung | Nguồn | Nhãn |
|---|---|---|
| CPE/advisory/patch nhầm affected → applicable | `metrics.json` FP list (41773 default, 10924 2fa_off, 1001000 fixed) | CONFIRMED |
| Patch không thấy backport | `context/CURRENT_STATE.md` §31 (CVE-2021-23017: header không phân biệt bản vá; mọi method Unknown) | CONFIRMED |
| Advisory + quan sát chỉ thấy gì HTTP để lộ | `metrics.json` U_A/U_N; `notes/ground-truth-protocol.md` (HTTP evidence boundary) | CONFIRMED |
| Fusion v1: thêm 1 loại trừ đúng; 8 dương; 0 báo nhầm | `metrics.json` (`fusion` TP 8, FP 0, TN 14 vs 13) | CONFIRMED |
| Fusion v1 chỉ áp luật lên bằng chứng đã thu | `experiments/methods/methods.py` (rule-based, không có vòng chọn probe); `context/HANDOFF-NEXT-PHASE-2026-11-07.md` §5 | CONFIRMED |
| Nuclei chỉ kết luận 11/65 | `metrics.json` `nuclei_only` n_determined 11 | CONFIRMED |

## Slide 9 — Fusion v2 (đề xuất)

| Nội dung | Nguồn | Nhãn |
|---|---|---|
| Luồng coordinator → recon/nuclei → verifier → kho → chọn check → verdict | `methodology/fusion-v2-agentic-flow-2026-11-06.md` §1–§2 | **PROPOSED** (D-075) |
| Unknown bắt buộc có `missing[]` | cùng file §4 (hợp đồng đầu ra) | PROPOSED |
| Nhánh thiếu template + kiểm duyệt trước khi chạy | cùng file §3; D-075 | PROPOSED |
| "đã có lệnh assess chạy vòng coordinator, chưa benchmark toàn cohort" | `context/HANDOFF-NEXT-PHASE-2026-11-07.md` §5 (pilot 2 ca × 7 method, 13/13 đúng) | CONFIRMED (pilot), PROPOSED (benchmark) |

## Slide 10 — Kết

| Nội dung | Nguồn | Nhãn |
|---|---|---|
| 70 ca lab / 32 CVE; 65 ca mẫu số | `harness.py load`; `metrics.json` | CONFIRMED |
| 6 phương pháp (5 baseline + Fusion v1) | `context/HANDOFF-NEXT-PHASE-2026-11-07.md` §2 | CONFIRMED |
| 8 đúng / 0 báo nhầm / 43 Unknown (Fusion v1) | `metrics.json` | CONFIRMED |
| RQ v2 | yêu cầu seminar; `methodology/fusion-v2-agentic-flow-2026-11-06.md` §5 | PROPOSED |

---

## Chỗ có thể bị hỏi — trả lời bằng artifact

| Câu hỏi | Trả lời | Artifact |
|---|---|---|
| Vì sao 70 ca mà bảng chỉ 65? | 4 ca `12640/12641__config_on` loại theo D-068; 1 ca `6341` Unresolved (D-024) | `experiments/fusion-v2/config/benchmark-eligibility.json`; `metrics.json` `excluded_unresolved` |
| Unknown gồm những gì? | `U_A` (bỏ phiếu trắng trên ca Applicable) + `U_N` (trên ca Not Applicable) | `metrics.json` `case_ids.U_A/U_N` |
| Vì sao Nuclei TN = 0? | Template không match → Unknown, không bao giờ kết luận Not Applicable | `metrics.json` `nuclei_only`; `reviews/Phan_loai_Nuclei_theo_muc_bang_chung_2026-10-28.md` |
| Fusion v1 có phải kết quả cuối? | Không — là baseline đã đo; Fusion v2 mới là hướng đề xuất | `context/HANDOFF-NEXT-PHASE-2026-11-07.md` §5 |
| Demo có phải tấn công thật? | Không — replay trên capture đã lưu; `harness.py load` chỉ kiểm hash | `notes/ra-offline-10924-2fa-2026-11-06.md`; `experiments/methods/harness.py` |
