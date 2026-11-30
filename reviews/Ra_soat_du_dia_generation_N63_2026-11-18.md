# Rà dư địa của generation trên N=63 — 2026-11-18

Rà offline từ kết quả d095b `v2-on`. Lấy 21 case ID thuộc `U_A` trong
`phase2-v2/metrics-v2-on.json`, ghép theo token với `v2-on/runs/<token>/assess-report.json`
để đọc `B` và `P_i`, rồi tra trạng thái CVE trong catalog `f65ffba5…`.

| Trong 21 ca Applicable được chấm Unknown | Catalog missing | Catalog approved | Catalog out_of_scope | Tổng |
|---|---:|---:|---:|---:|
| `B=Unknown` | 6 | 5 | 1 | 12 |
| `B=True`, `P_i=Unknown` | 3 | 6 | 0 | 9 |
| Tổng | 9 | 11 | 1 | 21 |

Generation hiện chỉ được xét khi catalog ghi `missing`. Ba ca missing đã có `B=True`
là 3440, 8942 và 29447. Các điều kiện chưa rõ lần lượt gồm cột dữ liệu phía server,
quyền author/cấu hình triển khai phía server và quyền upload của author. Thêm một
quan sát version sẽ không cung cấp các điều kiện đó. Với sáu ca missing có `B=Unknown`,
vòng rà ở §214 chưa xác lập được nguồn version bổ sung đủ điều kiện. Kết quả này chưa
loại trừ khả năng có dữ liệu phù hợp trong một tập đánh giá độc lập.

Đề nghị giữ N=63 làm kết quả đã đo và ghi rõ hai nhóm thiếu bằng chứng. Nếu nhánh
sinh template là đóng góp cần kiểm, chuẩn bị một pilot hold-out nhỏ theo D-098 đang
PROPOSED. Chọn ca theo tiêu chí trước khi sinh template; dùng metadata identity/version
công khai đã lưu, control độc lập với dữ liệu đánh giá, và so với recon cùng revision.
Thêm đối chứng parser phiên bản đơn giản đọc cùng dữ liệu để đo phần tăng thêm từ
generation sau khi đã cung cấp cùng nguồn thông tin cho hai phương pháp.

Tách kết quả trích fact đúng, bổ sung fact và đổi verdict đúng. Pilot thành công
về version chỉ chứng minh ích lợi thu thập fact cho các ca đã thử. So sánh trên
N=63 hoặc khẳng định tăng recall cần dữ liệu tương ứng. Lượt rà này không sửa code,
mapping, GT hay manifest và không phát sinh kết quả pilot/benchmark mới.
