# Rà hướng sinh template cho điều kiện triển khai — 2026-11-19

## Kết quả kiểm offline

- Đối chiếu report từng ca d095b v2-on với catalog `f65ffba5…`. Các ví dụ
  `p_rest_module_on` và `p_jsonapi_route_on` (6340), `p_eael_nonce_unauth` (32243)
  và `p_login_form_reachable` (3704) đều thuộc CVE có `catalog.status=approved`.
  Đường chọn trong `runtime/nuclei_catalog.py:519,572` tách template đã duyệt và nhánh thiếu template.
  Enum `condition` trong D-097 chưa tạo đường sinh bổ sung assertion cho CVE đã có template.
- Cả bốn ca 6340 có `B=Unknown`, hai đường `P_i=Unknown` và verdict `Unknown` ở d095b.
  Các report liệt kê cả điều kiện khác ngoài `p_rest_module_on`. Một quan sát đúng về REST
  chỉ bổ sung một fact. Dữ liệu hiện tại chưa cho căn cứ coi fact đó đủ để đổi verdict sang Applicable.
  Số 4 lấy từ trường `missing` của report, khác đơn vị đếm riêng `G7-pending`.
- Oracle state tại `runtime/template_draft.py:671–684` yêu cầu nhận đối chứng dương và
  không gán True cho đối chứng âm. Hợp đồng và entry được tạo ở `:1156` và `:1187`
  đặt `false_when=None`, giữ `otherwise=Unknown`. Qua đối chứng âm chứng minh template
  không báo dương nhầm; chưa chứng minh runtime có thể ghi fact `False`. Thiếu match
  vẫn có thể do thiếu tín hiệu hay lỗi đọc, nên phép thử giữ `Unknown` ở các tình huống này.

## Phạm vi kết luận

Sinh template theo condition là giả thuyết đáng thử. Cần đo riêng fact mới đúng, fact
ảnh hưởng kết luận và verdict đổi đúng. Ước tính TP trong handoff là kịch bản chưa đo.
Việc bổ sung nguồn và đối chứng kiểm định có thể gỡ điều kiện đầu vào trên ứng viên
đủ scope. Các thay đổi đó chưa chứng minh template sẽ được sinh, qua kiểm định, hoặc
tạo verdict đúng. Timeout drafter 120 giây cũng chưa có số đo online.

D-098 hiện là đề xuất identity/version. Đề nghị đầu tiên là rà offline khả năng quan
sát một trạng thái tính năng công khai, giả lập trên dữ liệu trơ. So tri thức thu được
với recon và quy tắc cố định trên cùng dữ liệu. Kiểm riêng `True`, `False`, `Unknown`,
và phép tính kết luận khi chỉ thay đổi một fact. Nếu muốn mở generation cho CVE đã có
template hoặc thay đổi cách biểu diễn bằng chứng âm, ghi thành đề xuất riêng có phạm vi
rõ rồi mới triển khai. Lượt rà này giữ nguyên code, quyết định và kết quả N=63.
