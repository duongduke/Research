# Outline — Seminar lab RQ-C1 (07/11/2026)

**Deck:** `rq-c1-seminar-2026-11-07.pptx` — 10 slide, 16:9 (13.33 × 7.5 in)
**Khán giả:** sinh viên năm dưới, chưa biết CVE / CPE / Nuclei.
**Thời lượng:** 15–18 phút, gồm ~3 phút demo (slide 6) và thảo luận kết quả (slide 7–8).
**Ngôn ngữ:** tiếng Việt; giữ nguyên thuật ngữ CVE, CPE, Nuclei, Applicable, Not Applicable, Unknown, ground truth.
**Phong cách:** nền trắng, chữ lớn, mỗi slide một ý; sơ đồ khối + mũi tên; tối đa 5–7 dòng chữ/slide.
Chi tiết kỹ thuật và nguồn nằm trong speaker notes, không đưa lên mặt slide.

| # | Tiêu đề | Ý chính duy nhất | Dạng | Nhãn |
|---|---|---|---|---|
| 1 | Bài toán thực tế (mở bằng câu hỏi 2FA) | Có URL + mã CVE, phải đánh giá qua HTTP | Câu hỏi lớn + 3 mẩu bối cảnh | — |
| 2 | Phiên bản bị ảnh hưởng vs khả năng áp dụng | Hai câu hỏi khác nhau; Unknown ≠ an toàn | 2 cột + 3 chip kết luận | CONFIRMED |
| 3 | Cách làm thí nghiệm trong lab | 1 CVE → nhiều ca; scanner chỉ HTTP, GT chấm riêng | Sơ đồ 4 khối + 3 dòng | CONFIRMED |
| 4 | Năm cách đối chiếu từ thực tế | Mỗi baseline chỉ dùng một nguồn | Danh sách 5 dòng có số | CONFIRMED |
| 5 | Đề xuất Fusion v1 | Gộp nguồn build (B) với bằng chứng HTTP (P) | Sơ đồ khối + callout so sánh | CONFIRMED |
| 6 | Demo 6 phương pháp trên một ca | Cùng một ca, ba cách nói sai, hai cách nói đúng, một cách Unknown | Bảng 6 dòng + 2 thẻ bằng chứng | CONFIRMED |
| 7 | Kết quả benchmark 6 phương pháp | Càng cẩn thận: báo nhầm ít, Unknown nhiều | Bảng 3 cột + 2 stat | CONFIRMED |
| 8 | Ưu điểm & giới hạn từng phương pháp | Mỗi cách giỏi/yếu đúng theo loại bằng chứng | Bảng 6 dòng | CONFIRMED |
| 9 | Đề xuất Fusion v2 và cách vận hành | Chủ động chọn phép kiểm còn thiếu | Sơ đồ luồng + vòng lặp | PROPOSED |
| 10 | Kết | 3 việc đã làm + câu hỏi nghiên cứu v2 | 3 dòng số lớn + quote | CONFIRMED / PROPOSED |

## Nhịp thời gian

| Slide | Phút | Ghi chú |
|---|---|---|
| 1 | 0:45 | Mở bằng câu hỏi, mời đoán |
| 2 | 1:30 | Định nghĩa 3 kết quả |
| 3 | 1:15 | Cách tạo ground truth |
| 4 | 1:45 | 5 baseline + chuyển ý (a) |
| 5 | 1:30 | Fusion v1 |
| 6 | 3:00 | Demo (replay offline) + backup tĩnh |
| 7 | 2:00 | Bảng kết quả + chuyển ý (b) |
| 8 | 2:00 | Thảo luận ưu/giới hạn |
| 9 | 1:30 | Fusion v2 = hướng đề xuất |
| 10 | 1:00 | Chốt + RQ v2 |

## Hai câu chuyển ý (bắt buộc, ghi nguyên văn trong notes)

- **(a) slide 4 → 5:** "Năm cách trên đều chỉ dùng MỘT nguồn. Fusion v1 là câu hỏi: nếu gộp nhiều nguồn — vừa đối chiếu build, vừa kiểm điều kiện triển khai qua HTTP — thì có giảm được báo nhầm không?"
- **(b) slide 7 → 8/9:** "Nhìn bảng, cách càng cẩn thận thì báo nhầm càng ít nhưng Unknown càng nhiều. Câu hỏi tiếp theo: làm sao để chủ động lấp những ca Unknown đó mà không báo nhầm?"

## Ghi chú thiết kế

- Font: tiêu đề **Cambria Bold** 30–34pt; thân **Calibri** 13–16pt. Cả hai nằm trong
  safe-list, có font thay thế metric-compatible (Caladea/Carlito) nên QA overflow đáng tin.
- Màu: `0E1F33` (ink), `1C3A5E` (navy), `2A3746` (body), `68727F` (muted),
  `B45309` (accent duy nhất), `D9DEE4` (viền). Màu chức năng cho kết luận:
  `A32A22` (Applicable), `1E6B50` (Not Applicable), `7B8592` (Unknown).
- Không dùng vạch màu dưới tiêu đề, không sidebar, không stripe trên card.
- Mỗi paragraph chỉ **một run** (tránh lỗi pptxgenjs 4.0.1 sinh `<a:pPr>` thứ hai).
- Footer mọi slide: `RQ-C1 · seminar lab · 2026-11-07` + số slide.
- Slide 1 và 10 nền tối; 2–9 nền trắng.
