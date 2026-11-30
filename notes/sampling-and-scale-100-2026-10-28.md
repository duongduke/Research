# Tính khách quan & mở rộng mẫu lên ~100 CVE — ghi chú phương pháp

> Ngày: 2026-10-28. Ghi nhớ cho việc viết luận (chương Phương pháp / Giới hạn / bàn luận về
> tính khách quan của số liệu). Trạng thái: **quan điểm chốt + hướng đi**, CHƯA phải quyết định
> phương pháp (khung lấy mẫu cụ thể phải soạn + duyệt = decision mới sau).

## 1. Vấn đề

Bộ **32 CVE** hiện tại (30 resolved + 6341 Unresolved + 23752/6553 top-up) **không phải mẫu
ngẫu nhiên** — là selection có chủ đích (D-009 ưu tiên CMS/framework + feasibility "chọn CVE tái
hiện được"). Hệ quả:

- **n quá nhỏ**: false-mapping rate đo trên **n=1** (đúng ca 1001000); tỷ lệ lệch CPE-vs-advisory
  thật **không ước lượng được**.
- **Selection bị bào mòn có chọn lọc**: các ca feasibility-fail (Kaswara 24284, WP Automatic
  27956, Contact Form 7 35489) bị loại; nếu không ghi rõ population + lý do loại, mẫu còn lại là
  "cái gì sống sót được", không đại diện.
- Cảm giác "có sắp xếp" (do người dùng nêu) là **có cơ sở**: với 32 CVE, kết luận kiểu
  "false-mapping = X%" hay "fusion hơn nuclei Y%" **không có ý nghĩa thống kê** — chỉ là quan sát
  trên tập nhỏ.

## 2. "Khách quan" cần 2 thứ (không chỉ con số)

1. **Scale (n ~ 100)** — để sự kiện hiếm (false-mapping, wrong-CPE, backport) có đủ mẫu: 100 CVE
   → cỡ 5–10 ca lệch, có ý nghĩa hơn n=1.
2. **Sampling protocol (quy tắc lấy mẫu)** — quyết định "khách quan", quan trọng hơn con số:
   phải có **khung lấy mẫu (population) + quy tắc chọn + ghi rõ case bị loại**. Nếu chỉ "chọn thêm
   CVE dễ reproduce" thì 100 vẫn "sắp xếp", không khách quan hơn.

## 3. Tension thật (phải nói rõ, không lấp liếm)

Reproduce **bắt buộc feasibility** (deploy được + tái hiện được) → không thể lấy mẫu ngẫu nhiên
thuần tuý (sẽ nhiều ca không reproduce được). Giải pháp chuẩn = **stratified systematic sampling
+ documented exclusions**:

- **Population (khung mẫu):** ví dụ *"mọi CVE của WordPress plugin/core, Drupal, Roundcube,
  Joomla, Apache, nginx trong khoảng 2019–2024, có advisory công khai + version deploy được"*.
- **Selection rule (quy tắc):** chọn **hệ thống** (vd mọi CVE thứ k theo thứ tự ID), KHÔNG chọn
  theo "dễ làm".
- **Documented exclusions:** mỗi ca loại (không deploy được / không có PoC / source 404) phải
  **ghi lại** trong selection-log → người đọc thấy mẫu không bị "bào mòn có chọn lọc".

Đây chính là mục TODO đang treo *"non-cherry-picked selection log"* — giờ trở thành **điều kiện
tiên quyết** cho mở rộng, không phải việc phụ.

## 4. Đường đi tới 100

1. **Trước hết: viết khung lấy mẫu + quy tắc chọn + exclusion log** (việc researcher, không cần
   lab) — đây là cái làm cho 100 CVE "khách quan". → cần **decision mới** khi soạn xong.
2. **Batched lab build** (bottleneck = lab): 32 → 60 → 90 → 100, mỗi đợt ~30, mỗi CVE đủ quy trình
   (verify → deploy → reproduce → map → capture → benchmark). Đã có trong plan (D-040 §5 "staged
   expansion"; TODO "Tool MVP + luận + expansion 60→90→100").
3. **Additive re-run + regression diff** sau mỗi đợt; metrics tính lại; **KHÔNG ép số lượng làm
   giảm chất lượng nhãn/mapping**.

## 5. Liên hệ với kết luận nghiên cứu

Điều này **đặt giới hạn rõ** cho các phát hiện hiện tại: mọi con số trong
`notes/research-conclusion-2026-10-28.md` (false-mapping n=1, recall 0.25/0.34…) đều là **trên tập
32 CVE, chưa có ý nghĩa thống kê**. Phải ghi thẳng: *"kết quả hiện tại là quan sát trên mẫu 32;
tính khái quát cần mở rộng ~100 CVE với khung lấy mẫu + quy tắc chọn được công bố."*

## 6. Trạng thái

- **Đã chốt (quan điểm):** nâng lên ~100 CVE + cần khung lấy mẫu + selection log để "khách quan".
- **Chưa làm:** soạn khung lấy mẫu (population + rule + exclusions) → đưa đi duyệt = decision mới.
- **Chưa làm:** batched lab build 32→60→90→100 (bottleneck lab).
- Ghi nhớ: **"khách quan = quy tắc lấy mẫu + scale", không phải chỉ scale.**
