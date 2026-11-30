# Khung kết luận 2 mức (D-072) — thay khung 3 mức cũ

Ngày: **2026-11-04**. Trạng thái: **ACCEPTED (D-072)** — định nghĩa khái niệm, thay khung 3 mức
(affected / applicable / successfully-exploitable) của D-008. Nguồn: trao đổi với giảng viên.

> Mục đích: làm cho **tư duy về "mức kết luận" sạch hơn** — tách *câu hỏi* (kết luận cái gì) khỏi
> *độ mạnh chứng cứ* (chắc chắn tới đâu).

---

## 1. Hai mức kết luận (theo chiều sâu)

| Mức | Kết luận | Nghĩa | Chứng cứ điển hình |
|---|---|---|---|
| **1 — Affected** | Version nằm trong dải affected | "Phiên bản có dính theo công bố" — thuần so version, chưa nói gì về deployment cụ thể | CPE / advisory / patch range |
| **2 — Applicable** | Lỗ hổng **thực sự hiện diện** trên deployment này | Một kết luận duy nhất, đạt bằng **2 con đường chứng cứ** (xem §2) | cấu hình/state **hoặc** payload tối thiểu |

**Đầu ra vẫn 3 giá trị**: `Applicable / Not Applicable / Unknown`.
`Unknown` **không phải một mức** — là *bỏ phiếu trắng* (chưa đủ chứng cứ để chốt).

## 2. Mức 2 (Applicable) — hai con đường chứng cứ, không phải hai mức

| Lớp lỗ hổng | Điều kiện then chốt | Cách xác nhận "Applicable" |
|---|---|---|
| **Config/state-observable** (missing auth, misconfig, tính năng bật/tắt, file/endpoint lộ, đã vá ngầm…) | Một **trạng thái cấu hình** | Đọc trạng thái (route 200 không auth, config lộ, installer public…) — **không cần payload** |
| **Data-flow/injection** (XSS, SSTI, SQLi, deserialization…) | **Input chạm sink mà không được xử lý** — một tính chất *luồng dữ liệu* | Phải **gửi dữ liệu thử** (payload tối thiểu) và quan sát hiệu ứng (phản xạ / thực thi / timing / marker) |

→ Với lớp injection, **"xác nhận applicable" chính là gửi payload**. Không có "applicable không-payload" cho XSS/SSTI/SQLi.
→ Với lớp config, mức 2 (đọc state) và mức 3 cũ (xác nhận) **gộp làm một**.

## 3. Mức 3 cũ trở thành gì

Mức 3 cũ ("successfully exploitable") **không phải một mức kết luận riêng** — nó là **"Applicable, được xác nhận bằng payload"**.
Trục phân biệt thật sự là **trục chứng cứ** (không phải trục kết luận):

| Trục chứng cứ (thuộc tính của *cách làm*) | Nghĩa |
|---|---|
| **inferred** (suy luận) | Không gửi payload; kết luận từ version + cấu hình/state. Độ tin thấp hơn; an toàn tuyệt đối. |
| **confirmed** (xác nhận) | Gửi payload tối thiểu, quan sát hiệu ứng. Độ tin cao hơn; có rủi ro nhỏ nhưng không phá hủy. |

Cả hai **cùng cho ra nhãn "Applicable"** — khác nhau ở ranh giới an toàn và độ tin, không khác nhau về mức kết luận.

## 4. Vị trí từng phương pháp (cùng nhắm mức 2, khác con đường)

| Phương pháp | Con đường chứng cứ | Phủ được lớp nào |
|---|---|---|
| CPE / advisory / patch (level-1 cũ) | chỉ version | chỉ mức 1 — **nhầm affected → applicable** (→ FP khi config tắt / đã vá ngầm) |
| Fusion / Fusion v2 (không payload) | suy luận từ version + cấu hình/state | **config-observable** có thể chốt; **injection → Unknown** trung thực |
| Nuclei (nhánh `impact`) | payload tối thiểu + khớp hiệu ứng | **injection** xác nhận được; im lặng ≠ an toàn |

## 5. Hệ quả cho đề tài

1. Đề tài nhắm **mức 2 (Applicable)**; đóng góp "không-payload" chỉ **có nghĩa cho lớp config-observable**.
2. Recall thấp hiện tại phần lớn vì 32 CVE chứa nhiều **injection**, vốn không thể chốt "Applicable" nếu không gửi payload → kết quả đúng nhất ở đường "inferred" là `Unknown`.
3. D-047 (biên mức 2 = "deployment-side only", bỏ victim/browser/attacker) chỉ nhất quán cho lớp config; với lớp injection, "điều kiện deployment" chính là luồng dữ liệu → **cần xem lại D-047** (mở, chưa lật).
4. So sánh Fusion vs Nuclei giờ đúng nghĩa: **"suy luận không-payload" vs "xác nhận có-payload"** — không phải "mức 2 vs mức 3".

## 6. Việc cần làm tiếp (mở)

- Phân loại lại **32 CVE hiện có** thành `config-observable` vs `injection` → đo xem đường "inferred" (mức 2 không-payload) thực sự phủ được bao nhiêu case.
- Xem lại D-047 dưới khung 2 mức (biên deployment-side cho lớp injection).
