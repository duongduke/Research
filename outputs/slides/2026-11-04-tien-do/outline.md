# Outline — Báo cáo tiến độ RQ-C1 (04/11/2026)

- **Đối tượng:** giảng viên, báo cáo 1-1 (không phải bảo vệ hội đồng) — cần đủ nội
  dung để đọc lại sau, không cần hiệu ứng.
- **Thời lượng:** 15–20 phút, 10 slide.
- **Ngôn ngữ:** tiếng Việt; giữ thuật ngữ tiếng Anh (CVE, scanner, precision/recall,
  Applicable, Unknown, Nuclei, TP/FP/TN, ground truth).
- **Phong cách (bản 2, theo feedback):** nền trắng, chữ gần đen, một màu nhấn xanh
  đậm cho tiêu đề + header bảng; thân là bullet câu đầy đủ; bảng và hộp viền mảnh
  thay cho card/chip/màu. Mật độ ~255 từ/slide (bản trước ~60–90 từ/slide).
- **Nhãn trạng thái:** CONFIRMED (có artifact, đã đo/đã chốt) · IN PROGRESS (đang
  làm) · PROPOSED (đề xuất, chưa chạy). Ghi ở góc phải tiêu đề.

## Cấu trúc

| # | Tiêu đề | Nội dung chính | Dạng trình bày | Nhãn |
|---|---|---|---|---|
| 1 | Đánh giá CVE cho web-facing target (RQ-C1) | Ngày báo cáo, một dòng mô tả mục tiêu, 7 mục nội dung, ghi chú traceability | Title + danh sách mục | — |
| 2 | Bài toán: CVE có thực sự ảnh hưởng hệ thống này? | Phạm vi HTTP-only; (a) câu hỏi trung tâm; (b) ba lý do so version chưa đủ; ví dụ WordPress 5.8 + 2FA; (c) mục tiêu mức Applicable; ngoài phạm vi | Đoạn dẫn + bullet + hộp ví dụ | — |
| 3 | Bối cảnh: Nuclei — không chỉ “so version” | (a) template, cập nhật nhanh, AI hỗ trợ (công bố ngoài); (b) bảng 3 nhánh matcher version/feature/impact + giới hạn từng nhánh; (c) nhóm chỉ-so-version là tầng cơ bản; hệ quả khi so sánh | Bullet + bảng + hộp | — |
| 4 | Khung kết luận 2 mức (D-072, chốt 04/11/2026) | Mức 1 Affected; Mức 2 Applicable với 2 con đường chứng cứ; đầu ra 3 giá trị; Unknown là bỏ phiếu trắng; trục inferred/confirmed; hệ quả cho so sánh | 2 hộp viền mảnh + bullet | CONFIRMED |
| 5 | Đã làm: sandbox ground truth 32 CVE / 70 case | (a) sandbox + cặp đối chứng; (b) bảng 6 phương pháp cơ sở (nhóm + cách hoạt động); (c) Fusion v2 = LLM đa agent; ghi chú nhãn chuẩn | Bullet + bảng + bullet | CONFIRMED · IN PROGRESS |
| 6 | Kết quả benchmark N = 65 — 7 phương pháp | Bảng 7 dòng + chart recall; cách đọc: recall/FP/Unknown/nuclei TN=0 | Bảng + chart native + 2 cột bullet | CONFIRMED |
| 7 | Fusion v2: khung đã dựng, tool chưa cắm | (a) 1 coordinator + 4 worker (sơ đồ hộp viền, 2 hộp nét đứt); (b) 3 vai chạy thật; (c) 2 vai interface rỗng; (d) vì sao (12/19 template khai thác, 7 detection chưa nối, WPScan trùng recon); (e) hệ quả | Bullet + 4 hộp viền | IN PROGRESS |
| 8 | Đọc kết quả một cách trung thực | (a) recall 0.10 vs 0.37; (b) lý do lớp injection; (c) 3 lỗi thu thập bằng chứng 12/6/3 + 322 test; (d) còn tồn tại; hộp “cách đọc 0.10” | Bullet lồng + hộp | CONFIRMED · IN PROGRESS |
| 9 | Đóng góp và giới hạn | 4 đóng góp; 3 giới hạn đã biết; hộp “KHÔNG tuyên bố” | Bullet + hộp | CONFIRMED |
| 10 | Bước tiếp theo | 3 việc, mỗi việc 2 câu; chưa có kết quả mới | Danh sách đánh số + hộp | PROPOSED |

## Điểm nhấn

1. Đề tài hỏi **mức Applicable** (lỗ hổng thực sự hiện diện), không dừng ở
   affected version.
2. Khung 2 mức tách *câu hỏi* khỏi *độ mạnh chứng cứ*; “mức 3” cũ = “Applicable,
   xác nhận bằng payload”.
3. N=65: baseline version-only recall .43–.47 nhưng có 2–3 FP; fusion v1 precision
   1.0 / recall .267; nuclei V12 recall .367 nhưng TN=0; fusion_v2 hiện .100.
4. Fusion v2 **chưa cắm nuclei/specialist** → benchmark đo bản khuyết.
5. Đóng góp là **bộ đánh giá + cách đo trung thực**, chưa phải “quét tốt hơn”.

## Ghi chú thiết kế (bản phẳng)

- Màu: `1A1A1A` (chữ), `595959` (phụ đề), `1F3864` (nhấn duy nhất), `BFBFBF`
  (viền). Không dùng nền khối màu, không chip, không callout màu, không icon.
- Font: tiêu đề **Cambria Bold 25pt** (30pt ở slide 1), thân **Calibri 10–13pt**.
  Cả hai nằm trong safe-list nên QA overflow đáng tin.
- Hộp viền mảnh (1pt, nền trắng) chỉ dùng để nhóm: ví dụ (s2), 2 mức (s4),
  hệ quả (s3), 2 vai rỗng (s7, nét đứt), chốt ý (s8/s9/s10).
- Chart là chart native của PowerPoint (`addChart`), một series, hai cột nhấn màu
  `1F3864` cho nuclei và fusion_v2, còn lại xám `C8C8C8`.
- **Lỗi kỹ thuật đã gặp và tránh:** pptxgenjs 4.0.1 ghi thêm `<a:pPr>` thứ hai khi
  một paragraph có nhiều run (inline bold) → pPr thứ hai đè bullet và làm OOXML
  sai. Vì vậy mỗi paragraph dùng **đúng một run**; nhấn mạnh bằng paragraph in đậm
  riêng, không bằng run lồng.
- Speaker notes cho từng slide, có nguồn file.
