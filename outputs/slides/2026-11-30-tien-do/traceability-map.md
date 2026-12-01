# Traceability map — deck 2026-11-30-tien-do

Mỗi khẳng định/số trên slide → file nguồn trong workspace. Không có số nào được
suy ra ngoài các artifact dưới đây.

## Slide 1 — Tiêu đề

| Nội dung | Nguồn |
|---|---|
| Tên đề tài, phạm vi "hệ thống web" | `context/PROJECT.md` §2–§3; `context/HANDOFF-NEXT-PHASE-2026-11-28.md` §0 |
| Ngày báo cáo 30/11/2026 | ngày chạy phiên (hôm nay) — không phải mốc đo |
| "63 ca đo đầy đủ, ngày 26/11/2026" | `experiments/fusion-v2/arm-u/benchmark-n63/offline-review/RUN-REPORT-D103-2026-11-26.md` (scope + §2–§4) |
| "23/11 → 29/11" | `context/CURRENT_STATE.md` §226–§255 (mốc ngày của các đợt việc) |
| 3 mục nội dung | cấu trúc deck này (slide 2, 3, 5) |

## Slide 2 — Benchmark (CONFIRMED)

Nguồn chính: `experiments/fusion-v2/arm-u/benchmark-n63/offline-review/RUN-REPORT-D103-2026-11-26.md`
(artifact `n63-final-d103-2026-11-26/`, manifest `d030875a…`).

| Số trên slide | Giá trị gốc | Vị trí |
|---|---|---|
| 63 ca; 29 ca dính | N = 63; Applicable = 29 | RUN-REPORT §4 (mẫu số recall), §2 |
| Công cụ quét riêng 34,5% (10/29), 0 sai | `nuclei_only`: TP 10 / FP 0 / TN 0 / U_A 19 / U_N 34; recall 0.3448 | RUN-REPORT §2, §4 dòng 6 |
| Hợp nhất — không dùng công cụ 27,6% (8/29), 0 sai | `v2-off`: TP 8 / FP 0 / TN 14; recall 0.2759 | RUN-REPORT §4 dòng 7 |
| Hợp nhất — có công cụ 51,7% (15/29), 0 sai | `v2-on` (và `v2-on-nogen`): TP 15 / FP 0 / TN 14 / U_A 14 / U_N 20; precision 1.0; recall 0.5172 | RUN-REPORT §4 dòng 8–9 |
| F1 ≈ 0,68 | F1 0.6818 | RUN-REPORT §4 |
| Bao phủ 46% | coverage 0.4603 | RUN-REPORT §4 |
| Tăng từ 37,9% (11 ca) | d100: TP 11 / 29 = 0.3793 | RUN-REPORT §4 "Delta d100 → d103" |
| +4 ca phát hiện đúng, +1 ca loại đúng | 4 TP + 1 TN; U_A 18→14, U_N 21→20 | RUN-REPORT §4–§5 |
| 5 ca đổi verdict | qv8 (29447), zm4 (7602), 8wr (7602 fixed), 7fq (6340 REST), dnw (6340 JSON:API) | RUN-REPORT §5 |
| "công cụ quét chạy không tài khoản; hai dòng hợp nhất dùng tài khoản lab" | Credential chỉ cấp cho 2 profile v2 (§1.2); Phase 1 chạy template stock không credential (§2). D-110 là arm authenticated, báo paired riêng, không ghi đè neo unauth .3793 | RUN-REPORT §1.2, §2, §8.1; `context/HANDOFF-NEXT-PHASE-2026-11-28.md` §2; `context/CURRENT_STATE.md` §250 |

**Ghi chú trung thực:** 37,9% là mốc **trước** khi mở quan sát có xác thực; 51,7% là
arm có xác thực. Đây là hai arm, không phải một chuỗi cải tiến thuần thuật toán —
slide ghi rõ "nhờ quan sát có xác thực" và ghi chú khác biệt quyền truy cập.

## Slide 3 — Việc đã làm (CONFIRMED)

| Nội dung | Nguồn |
|---|---|
| 4 trường hợp cần quyền: 29447, 6340 REST, 6340 JSON:API, 7602 | `context/CURRENT_STATE.md` §236–§250; `RUN-REPORT-D103-2026-11-26.md` §1.2, §3; `offline-review/TARGETED-MEASURE-GD4-D103-2026-11-26.md` (5/5 ca) |
| Kiểm tra quyền thật của tác nhân, đăng xuất, khôi phục trạng thái | RUN-REPORT §1.2 (credential), §7 (restore 189/189 `restore_ok`, logout, 0 port ngoài loopback) |
| LLM chẩn đoán đúng 2/2 ca chưa từng thấy | `offline-review/NOTE-d115-skill-and-capability-check-2026-11-27.md`; `context/CURRENT_STATE.md` §252 (3/3 chẩn đoán, held-out 2/2 = 2745, 41773) |
| Tự sửa một lượt: 0/2 | `offline-review/TARGETED-D115-B3LITE-2026-11-27.md`; `context/CURRENT_STATE.md` §254 |
| Công cụ chạy độc lập (`fusion-v2`, demo offline) | `experiments/fusion-v2/TOOL-README.md` §1–§2; `experiments/fusion-v2/pyproject.toml` (`[project.scripts] fusion-v2`) |
| GitHub công khai, bản phương pháp mới nhất | `git log` HEAD `c19cfa4` (2026-11-30, "Add fusion-v2 evidence-fusion method, GĐ4 auth arm, agentic diagnosis"), `main` đồng bộ `origin/main`; repo `https://github.com/duongduke/Research` (`context/CURRENT_STATE.md` §63) |

**Caveat đã ghi trong speaker notes:** các file đóng gói (`pyproject.toml`,
`fusion_v2/`, `packaging/`, `TOOL-README.md`) đang **untracked** — chưa nằm trong
commit đã đẩy. Slide chỉ nói kho mã đã cập nhật bản phương pháp mới nhất.

## Slide 4 — Phát hiện (CONFIRMED)

| Nội dung | Nguồn |
|---|---|
| "Một phần độ tăng đến từ mẫu quét do người viết tay" | `context/HANDOFF-NEXT-PHASE-2026-11-28.md` §3 (derived template/probe của engineer = confound; thêm sau khi xem kết quả benchmark) |
| 2 trong 4 ca mới nhờ mẫu viết tay (6340 REST + JSON:API) | RUN-REPORT §5 (7fq/dnw di chuyển ở profile tools-on; 8wr/zm4/qv8 do auth probe, không do template); §8.10 (HAL + JSON:API là derived template) |
| Các đợt trước thêm mẫu cho 6553 và 41773 | RUN-REPORT §8.10; `context/HANDOFF-NEXT-PHASE-2026-11-28.md` §3 |
| "51,7% là hệ thống + công sức viết mẫu" | HANDOFF §3 (phát biểu nguyên văn về confound) |
| Tự sửa một lượt: 0/2 | `offline-review/TARGETED-D115-B3LITE-2026-11-27.md`; `context/CURRENT_STATE.md` §254–§255 |

## Slide 5 — Dự định (PROPOSED)

| Nội dung | Nguồn / trạng thái |
|---|---|
| Viết quyển ĐATN (mở đầu, tổng quan, phương pháp) | `context/CURRENT_STATE.md` §250 mục (2) "P6 scientific write-up"; `context/TODO.md` |
| Mở rộng 60+ CVE | `context/TODO.md` dòng "nâng data >60 CVE (handoff §5.2)"; `context/HANDOFF-NEXT-PHASE-2026-11-24.md` §5.2 |
| Node.js / Java / Python, CVE 2024–2026 | **chỉ đạo của người dùng cho deck này** — chưa có artifact kế hoạch trong workspace; ghi là dự định, không phải kết quả |
| Tự động hoá sinh mẫu có kiểm soát | `context/HANDOFF-NEXT-PHASE-2026-11-28.md` §4–§5 (fix = lab loop; D-116 controlled exploit generation, PROPOSED); `context/CURRENT_STATE.md` §255 |
| "Nhãn chuẩn không đổi; số mới phải đo lại; Unknown hợp lệ" | nguyên tắc trong `context/HANDOFF-NEXT-PHASE-2026-11-28.md` §8; `context/PROJECT.md` §7 |

## Đối chiếu với deck cũ (2026-11-04)

1. **N khác nhau:** deck 04/11 báo N = 65 (30 Applicable); deck này N = 63
   (29 Applicable) — cohort đánh điểm đã đổi sau đợt 03/11 (xem
   `context/CURRENT_STATE.md` §250, `README.md` của `arm-u/benchmark-n63`).
   Vì vậy không đặt cạnh nhau trong một bảng: `cpe_only` .467 (14/30) ở deck cũ
   so với .4483 (13/29) ở d103; `nuclei_only` 11 TP/.367 so với 10 TP/.3448.
   **Không phải mâu thuẫn số học — khác mẫu số và khác cohort.**
2. **fusion_v2 3 TP/.100 (deck 04/11) vs 15 TP/.5172 (deck này):** khác arm
   (unauth 03/11 vs auth 26/11), khác revision và khác cohort, cộng thêm derived
   template. Không được trích như một chuỗi "cải thiện" đơn thuần; slide 4 nêu
   đúng phần confound.
3. **Thuật ngữ:** deck 04/11 dùng "Fusion v2 (LLM)" và "fusion (v1)"; deck này
   dùng "hợp nhất bằng chứng — có/không dùng công cụ" để tránh mã nội bộ và
   tránh gợi ý hai phiên bản là hai phương pháp khác nhau.
4. **Mã nội bộ:** deck 04/11 có "(D-072...)" trong tiêu đề slide 4; deck này
   không dùng mã nào trên mặt slide (chỉ trong speaker notes/traceability).
5. **"Nuclei TN = 0"** vẫn đúng ở d103 (TN 0) — không mâu thuẫn.

## Việc còn mở (không giấu)

- 8942 giữ `Unknown` (fail-closed) — không tính là phát hiện đúng.
- 189/189 assessment `completed`, 0 lỗi, 0 rò rỉ credential — nhưng đây là
  **một lượt đo** mỗi ca, không lặp 3 lượt như chiến dịch 03/11.
- Generation (sinh mẫu tự động) vẫn đóng góp **0** verdict trong d103
  (`missing → insufficient_sources → 0 call`); "có công cụ" nghĩa là công cụ
  quét được nối vào profile, không phải generation đã chạy.
- Chưa commit phần đóng gói công cụ (xem caveat slide 3).
