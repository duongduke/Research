# Cập nhật tiến độ — nội dung đề xuất (Book1.xlsx)

> Ngày: **2026-11-30**. Toàn bộ 7 tuần đã được viết lại cho **liền mạch + thống nhất ngôn ngữ**
> (bỏ mã nội bộ, viết tiếng Việt dễ đọc cho thầy). File xlsx **không bị sửa** — bạn đọc rồi tự điền.

---

## Mục II — Lộ trình: "% hoàn thành" + "Ngày HT thực tế"

| # | Mốc | % cũ | **% mới** | Trạng thái (tự động) | Ngày HT thực tế |
|---|---|---|---|---|---|
| 3 | Phân tích yêu cầu, thiết kế hệ thống | 0.85 | **1.0** | Hoàn thành | `12/11/2026` |
| 4 | Hiện thực hệ thống | 0.85 | **0.95** | Đang thực hiện | *(để trống)* |
| 5 | Thực nghiệm, đánh giá | 0.7 | **0.85** | Đang thực hiện | *(để trống)* |
| 6 | Viết quyển ĐATN | 0 | **0.10** | Đang thực hiện | *(để trống)* |
| 7 | Hoàn thiện, nộp quyển, bảo vệ | 0 | **0** | Chưa bắt đầu | *(để trống)* |

- Tổng % hoàn thành (tự động) sẽ tăng từ **0.6375** → khoảng **0.73**.

---

## Mục IV — Báo cáo tiến độ hàng tuần (7 tuần, thống nhất)

> Thuật ngữ dùng thống nhất: **hợp nhất bằng chứng** = kết hợp nhiều nguồn (CPE / NVD / advisory /
> quan sát HTTP) để kết luận; **công cụ quét** = Nuclei; **bảng ánh xạ** = ánh xạ lỗ hổng → điều kiện
> cần quan sát; **nhãn chuẩn** = ground truth (được xây từ tái hiện trong sandbox, độc lập với phương pháp).

### Tuần 1 — 12/10 → 18/10/2026 (Đăng ký đề tài, đề cương)

- **Công việc:** Hoàn thiện đề cương ĐATN, được GVHD duyệt; chốt hướng nghiên cứu: đánh giá khả năng
  áp dụng CVE cho hệ thống web bằng cách **kết hợp nhiều nguồn bằng chứng** (CPE / NVD / advisory /
  quan sát HTTP), kết luận ở **mức 2 (Applicable)**; lập danh sách 30 CVE ban đầu.
- **Kết quả:** Đề cương đã duyệt (link SharePoint).
- **Kế hoạch:** Khảo sát tài liệu liên quan.

### Tuần 2 — 19/10 → 25/10/2026 (Tổng quan, khảo sát nghiên cứu liên quan)

- **Công việc:** Đọc + ghi chú các bài báo liên quan (VAVI, Vuln2Action…); khảo sát các hướng kết hợp
  bằng chứng; xác định **đóng góp của đồ án**: xử lý dư thừa giữa các nguồn + đánh giá độ tin cậy của
  từng nguồn; dự thảo quy trình gán nhãn chuẩn.
- **Kết quả:** ≥ 10 tài liệu tham khảo + ghi chú chi tiết; xác định được đóng góp/điểm mới.
- **Kế hoạch:** Dựng nền tảng đánh giá (công cụ quét + bảng ánh xạ).

### Tuần 3 — 26/10 → 01/11/2026 (Xây dựng nền tảng đánh giá)

- **Công việc:** Dựng phương pháp **quét riêng bằng công cụ Nuclei**; đo benchmark các phiên bản
  V10–V12; khảo sát hướng thu thập thông tin phía máy chủ; dự thảo **bảng ánh xạ** lỗ hổng → điều kiện
  cần quan sát.
- **Kết quả:** Công cụ quét riêng chạy được + đo benchmark đầu tiên; bảng ánh xạ (bản nháp).
- **Kế hoạch:** Chốt luật kết luận + bộ chỉ số đánh giá.

### Tuần 4 — 02/11 → 08/11/2026 (Thiết kế hệ thống hợp nhất bằng chứng)

- **Công việc:** Chốt **luật kết luận 2 mức** — (1) phiên bản bị ảnh hưởng, (2) điều kiện tiên quyết
  thỏa mãn → Applicable; thứ tự ưu tiên nguồn (advisory > NVD > CPE); chốt bộ chỉ số đánh giá
  (precision / recall / F1, độ bao phủ).
- **Kết quả:** Tài liệu thiết kế + luật kết luận + bộ chỉ số; kế hoạch thực nghiệm.
- **Kế hoạch:** Hiện thực hệ thống hợp nhất bằng chứng.

### Tuần 5 — 09/11 → 15/11/2026 (Hiện thực: tích hợp công cụ quét)

- **Công việc:** Mở rộng bộ mẫu quét lên 19 mẫu; bổ sung khả năng **xác nhận tác động** của lỗ hổng
  (chạy payload an toàn trong sandbox); đo lại công cụ quét riêng trên toàn bộ 63 ca.
- **Kết quả:** Công cụ quét riêng đạt tỷ lệ phát hiện đúng 34,5% (10/29 ca), không có kết quả sai;
  đóng băng cấu hình đo.
- **Kế hoạch:** Đóng băng bản hệ thống; đo 3 cấu hình hợp nhất bằng chứng.

### Tuần 6 — 16/11 → 22/11/2026 (Hiện thực: hợp nhất + chạy song song)

- **Công việc:** Cho phép thu thập và quét **chạy song song**; đóng băng bản hệ thống chuẩn; bổ sung
  nhận diện cho một lỗ hổng mới; hoàn thiện quy tắc đánh giá điều kiện tiên quyết.
- **Kết quả:** Đo đầy đủ 63 ca: tỷ lệ phát hiện đúng tăng lên 37,9% (11/29 ca); đóng băng bảng ánh xạ
  và nhãn chuẩn.
- **Kế hoạch:** Mở rộng quan sát có xác thực (đăng nhập) cho các ca cần quyền truy cập.

### Tuần 7 — 23/11 → 29/11/2026 (Quan sát có xác thực + đóng gói)

- **Công việc:** Triển khai quan sát **có xác thực** cho 4 lỗ hổng (XXE, 2 RCE trên Drupal, RCE khác);
  thử nghiệm cho mô hình ngôn ngữ lớn (LLM) tự chẩn đoán lỗi trong mẫu quét.
- **Kết quả:** Đo đầy đủ 63 ca: tỷ lệ phát hiện đúng đạt **51,7% (15/29 ca)**, không có kết quả sai,
  không rò rỉ dữ liệu; đóng gói hệ thống thành công cụ chạy độc lập; đưa mã nguồn lên GitHub.
- **Kế hoạch:** Bắt đầu viết quyển ĐATN; mở rộng bộ dữ liệu 60+ CVE đa nền tảng.
- **Khó khăn:** Một phần độ tăng đến từ mẫu quét do người viết tay — cần tự động hoá việc sinh mẫu để
  so sánh công bằng với công cụ quét gốc.

---

## Số liệu chính để báo cáo (nếu cần)

- **Kết quả benchmark đầy đủ (63 ca, 26/11/2026):** hệ thống hợp nhất bằng chứng đạt tỷ lệ phát hiện
  đúng **51,7% (15/29 ca lỗ hổng)** với **không có kết quả sai** (độ chính xác 100%); công cụ quét
  riêng 34,5%; bản không dùng công cụ 27,6%.
- Tăng từ 37,9% lên 51,7% nhờ quan sát có xác thực (thêm 4 ca phát hiện đúng + 1 ca loại đúng, 0 ca sai).
- Toàn bộ mã nguồn, kết quả đo và nhãn chuẩn đã đưa lên GitHub (`duongduke/Research`).
- Còn lại: viết quyển, mở rộng dữ liệu đa nền tảng, tự động hoá sinh mẫu quét, bảo vệ.
