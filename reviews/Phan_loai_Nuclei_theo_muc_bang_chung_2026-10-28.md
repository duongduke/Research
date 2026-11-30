# Nuclei và ba mức bằng chứng đánh giá CVE

Ngày: 28/10/2026. Rà soát khái niệm theo câu hỏi của người dùng; không chạy Nuclei/lab, sửa template, đổi quy tắc chấm hoặc thay kết quả đã lưu. Đọc các quyết định đến D-049; giữ nguyên quyền thử nghiệm và các phương pháp đã chấp nhận.

## 1. Kết luận khái niệm

Nuclei là công cụ quét lỗ hổng dựa trên template. Không thể suy ra mọi kết quả Nuclei đều là mức 3. Phân loại theo yêu cầu thực tế và điều kiện khớp của từng template, thậm chí theo nhánh matcher đã khớp nếu một template có nhiều nhánh.

| Mức của đồ án | Bằng chứng/kết luận |
|---|---|
| 1 | Nhận diện sản phẩm/phiên bản và đối chiếu dải bị ảnh hưởng. Chưa xác minh điều kiện triển khai. |
| 2 | Bản triển khai thuộc phạm vi bị ảnh hưởng và thỏa các điều kiện triển khai cần thiết trong phạm vi đánh giá: cấu hình, tính năng, thành phần, quyền/vai trò liên quan. Không đồng nhất với chỉ một tùy chọn bật. |
| 3 | Thử đường tác động và quan sát bằng chứng cụ thể của tác động: đọc dữ liệu vượt quyền, thay đổi trái phép hoặc đầu ra thực thi được kiểm chứng. Gửi payload hoặc nhận HTTP 200 riêng lẻ chưa đủ. |

Các mức là độ sâu của bằng chứng, không phải quy định mọi mức cao hơn đều phải đọc riêng chuỗi phiên bản. Một thử nghiệm xác nhận tác động có thể thành công mà không biết phiên bản chính xác. Thành công chỉ chứng minh đường tác động đã được quan sát trong điều kiện đó, không mặc định chứng minh toàn bộ chuỗi chiếm quyền/RCE.

Nguồn chính thức: [Nuclei overview](https://docs.projectdiscovery.io/opensource/nuclei/overview), [Matchers](https://docs.projectdiscovery.io/templates/reference/matchers), [Helper functions — compare_versions](https://docs.projectdiscovery.io/templates/reference/helper-functions).

## 2. Nuclei có thể dùng bằng chứng phiên bản

Ngoài nhóm 32 CVE của dự án, template công khai [CVE-2025-0282](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2025/CVE-2025-0282.yaml) đọc các trang của Ivanti, nhận diện sản phẩm, trích phiên bản và dùng `compare_versions`. Nó không gửi chuỗi khai thác tràn bộ đệm. Đây là ví dụ phản bác việc gắn toàn bộ Nuclei vào mức 3, không phải đề xuất thêm CVE này vào benchmark.

Hướng dẫn chính thức cũng phân biệt nhận diện sản phẩm, kiểm tra cấu hình và các matcher dựa trên kết quả/phiên bản: [How to Write Unique Matchers](https://github.com/projectdiscovery/nuclei-templates/wiki/How-to-Write-Unique-Matchers-in-Nuclei-Templates).

Vì vậy, số liệu “19 template payload / 0 version-matcher” trong ghi chú coverage chỉ áp dụng cho các template liên quan đến 32 CVE được chọn ở snapshot `ecfecad2…`. Không suy rộng thành Nuclei nói chung không có khả năng đối chiếu phiên bản, hoặc mọi CVE template đều khai thác. Không đổi số đếm corpus đã khóa.

## 3. Các ví dụ trong corpus đã khóa của dự án

| Template | Điều kiện khớp đáng chú ý | Giới hạn diễn giải |
|---|---|---|
| CVE-2023-6553 | Nhận diện readme của Backup Migration, điểm truy cập trả 200/body rỗng/không thông báo lỗi quy định | Tên ghi RCE nhưng không kiểm phiên bản và không xác minh thực thi mã. Không được dùng một match để nói RCE thành công. |
| CVE-2023-23752 | API cấu hình trả JSON 200 có `links`/`attributes` | Là kiểm tra một đường disclosure, nhưng matcher không yêu cầu password/secret/canary. Match và bằng chứng đã đọc được một giá trị bí mật cụ thể là hai mức khẳng định khác nhau. |
| CVE-2021-41773 | Có nhánh đọc tệp và nhánh thực thi lệnh; matcher LFI/RCE nối OR, dừng khi đã khớp | Positive chung không mặc định là RCE; phải xem matcher và bằng chứng phản hồi thực tế. |

Nguồn nội bộ: `experiments/methods/nuclei/templates/CVE-2023-6553.yaml:39`, `CVE-2023-23752.yaml:39`, `CVE-2021-41773.yaml:42`; ghi chú `experiments/methods/NOTE-nuclei-coverage-2026-10-27.md`. Chỉ đọc template, không thực thi chúng.

Một kiểm tra chỉ đọc vẫn có thể khai thác lỗ hổng làm lộ thông tin. Vì vậy “không thực thi lệnh/không ghi tệp/không đổi tài khoản” và “không khai thác” là hai giới hạn khác nhau. Từ `detection-only` trong mô tả V10 cần được hiểu theo nhóm thao tác được phép của lần chạy, không phải chứng minh mọi template của nhóm không thể quan sát tác động.

## 4. Cách diễn giải trong so sánh

- Giữ Nuclei như phương pháp đối chiếu thực tế theo D-046. Nhánh thử các template khai thác trong lab đã có quyền theo D-049; quyền này không khiến mọi template/match tự mang bằng chứng mức 3.
- Để mô tả một cấu hình là đối chiếu mức 3, cần chỉ rõ template/nhánh nào thử khai thác và bằng chứng nào xác nhận tác động. Ghi phiên bản engine, snapshot template, quyền truy cập và giới hạn lần chạy. Nhóm lẫn nhiều cơ chế được gọi là kiểm tra động theo template, kèm phân tích mức bằng chứng.
- `No match`, thiếu template, lỗi chạy hoặc trạng thái mục tiêu không hợp lệ không chứng minh Not Applicable; giữ hợp đồng quy đổi hiện hành. Không lọc lại các positive theo nhãn chuẩn để làm đẹp kết quả hoặc âm thầm thay luật `matched → Applicable` đã khóa.
- Phân loại này giúp diễn giải kết quả; không thay D-008/D-046/D-049 hay đóng băng lại phương pháp. Nếu sau này đổi tập template, giới hạn thao tác, bộ nhãn đầu ra hoặc luật quy đổi, cần quyết định và phiên bản thí nghiệm riêng.

Không lấy kết quả V10 dưới giới hạn thao tác cụ thể làm đánh giá năng lực Nuclei nói chung. Không dự phóng V11 trước khi có artifact; việc chạy V11 không thuộc yêu cầu giải thích trong lượt này.
