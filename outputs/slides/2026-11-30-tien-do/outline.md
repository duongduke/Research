# Outline — Báo cáo kết quả & dự định (30/11/2026)

**Deck:** `2026-11-30-tien-do.pptx` — 5 slide, 16:9 (13,33 × 7,5 in)
**Khán giả:** giảng viên hướng dẫn, báo cáo 1-1, ~8–10 phút.
**Ngôn ngữ:** tiếng Việt; giữ thuật ngữ kỹ thuật đã quen (CVE, REST, JSON:API, F1).
Thuật ngữ dùng theo yêu cầu: *hợp nhất bằng chứng* (fusion), *công cụ quét* (Nuclei),
*tỷ lệ phát hiện đúng* (recall), *kết quả sai* (false positive), *quan sát có xác thực* (auth).

**Phong cách (theo deck 04/11):** nền trắng, chữ gần đen `1A1A1A`, xám `595959`,
một màu nhấn navy `1F3864`, viền `BFBFBF`. Font **Cambria Bold** (tiêu đề) + **Calibri**
(thân). Hộp viền mảnh thay card; không nền khối màu, không chip, không icon, không
vạch màu dưới tiêu đề. Nhãn trạng thái ở góc phải tiêu đề. Mỗi paragraph đúng **một run**
(lỗi pptxgenjs 4.0.1 với nhiều run).
**Không dùng mã nội bộ** (D-0xx, R1–R5) trên mặt slide; mã chỉ xuất hiện trong tên file
nguồn ở speaker notes.

## Cấu trúc

| # | Tiêu đề | Ý chính duy nhất | Dạng | Nhãn |
|---|---|---|---|---|
| 1 | Đánh giá khả năng áp dụng CVE đối với hệ thống web | Đề tài + kỳ báo cáo 30/11/2026 + 3 mục nội dung | Tiêu đề lớn + 3 hộp viền mảnh đánh số | — |
| 2 | Kết quả benchmark mới nhất — 63 ca, đo 26/11/2026 | Hợp nhất bằng chứng có công cụ: 51,7% (15/29), 0 kết quả sai; tăng 13,8 điểm % nhờ quan sát có xác thực | Bảng 3 dòng + số lớn + 2 dòng ghi chú | CONFIRMED |
| 3 | Đã làm gần đây — 23/11 → 29/11 | 3 việc: quan sát có xác thực cho 4 lỗ hổng cần quyền; mô hình tự chẩn đoán mẫu quét (2/2 ca lạ); đóng gói công cụ + GitHub | 3 hàng đánh số, đường kẻ mảnh | CONFIRMED |
| 4 | Phát hiện quan trọng — đọc trung thực | Một phần độ tăng đến từ mẫu quét viết tay; so sánh chỉ công bằng khi tự động hoá sinh mẫu | 1 hộp trích dẫn lớn + 2 cột giải thích + 1 dòng thử nghiệm | CONFIRMED |
| 5 | Dự định tiếp theo | 3 việc: viết quyển ĐATN; mở rộng 60+ CVE (Node.js/Java/Python, 2024–2026); tự động hoá sinh mẫu có kiểm soát | Danh sách đánh số + hộp chốt điều kiện | PROPOSED |

## Nội dung chi tiết

### Slide 2 — bảng

| Cách làm | Phát hiện đúng | Kết quả sai |
|---|---|---|
| Công cụ quét riêng | 34,5% (10/29) | 0 |
| Hợp nhất bằng chứng — không dùng công cụ | 27,6% (8/29) | 0 |
| **Hợp nhất bằng chứng — có công cụ** | **51,7% (15/29)** | **0** |

Ghi chú: `F1 ≈ 0,68 · bao phủ 46% · 0 kết quả sai`
và: "tăng từ 37,9% (11 ca) lên 51,7% nhờ quan sát có xác thực
(+4 ca phát hiện đúng, +1 ca loại đúng, 0 ca sai)."

### Slide 3 — ba việc

1. Triển khai quan sát có xác thực cho 4 trường hợp lỗ hổng cần quyền: XXE WordPress
   (CVE-2021-29447), RCE Drupal (CVE-2019-6340) qua hai đường REST và JSON:API,
   Drupalgeddon3 (CVE-2018-7602).
2. Thử để mô hình ngôn ngữ tự chẩn đoán mẫu quét bị lỗi — đúng 2/2 ca chưa từng thấy;
   thử tự sửa mẫu trong một lượt: 0/2.
3. Đóng gói thành công cụ chạy độc lập + đưa mã nguồn lên GitHub.
### Slide 4 — phát hiện

Trích dẫn lớn: "Một phần độ tăng đến từ mẫu quét do người viết tay — cần tự động hoá
việc sinh mẫu để so sánh công bằng với công cụ quét gốc."
Giải thích: 2 trong 4 ca mới nhờ mẫu viết tay (Drupal 6340 REST + JSON:API); các đợt
trước đã thêm mẫu cho 6553 và 41773. Hệ quả: 51,7% là "hệ thống + công sức viết mẫu",
chưa phải năng lực thuần. Đã thử tự sửa một lượt: 0/2.

### Slide 5 — dự định

1. Viết quyển ĐATN: mở đầu, tổng quan, phương pháp.
2. Mở rộng bộ dữ liệu 60+ CVE trên nhiều nền tảng (Node.js / Java / Python,
   CVE 2024–2026).
3. Tự động hoá sinh mẫu quét (hướng khai thác, có kiểm soát an toàn).

## Ghi chú thiết kế

- Lưới: lề trái 0,9 in; vùng nội dung rộng 11,53 in; footer cách đáy 0,44 in.
- Tiêu đề 25 pt (slide 1: 30 pt); thân 10–14,5 pt; ghi chú 9–11 pt.
- Bảng: header nền navy chữ trắng; hàng thường nền trắng, viền 0,75 pt; hàng nhấn in đậm
  navy, không tô nền.
- Footer mọi slide: `Đánh giá CVE cho hệ thống web · 2026-11-30` + số slide.
- Speaker notes mỗi slide: 2–4 câu nói + danh sách file nguồn (đường dẫn workspace).
