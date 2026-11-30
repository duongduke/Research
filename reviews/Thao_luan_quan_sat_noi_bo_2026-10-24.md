# Thảo luận: quan sát từ bên trong hệ thống

Ngày: 24/10/2026. Đây là phân tích một phương án người dùng vừa nêu, chưa phải quyết định chuyển hướng. Đề xuất được ghi tại D-039 PROVISIONAL; không sửa D-003 hay các hợp đồng thu thập đã khóa.

## 1. Thay đổi quyền quan sát, có thể giữ mục tiêu ứng dụng web

Đặt máy quét trong cùng mạng chưa đồng nghĩa với đọc được trạng thái của ứng dụng. Phương án có ý nghĩa ở đây là người quản trị cấp quyền thu thập chỉ đọc: qua công cụ chạy tại máy đích, SSH hoặc API quản trị, với danh sách dữ liệu và quyền cụ thể. Không nhất thiết phải có quyền root hoặc đọc mã nguồn toàn bộ, nên không mặc định gọi mọi phương án là white-box đầy đủ.

Mục tiêu vẫn có thể là CVE applicability cho CMS/webmail/framework cụ thể theo D-007/D-008/D-009, không tự động trở lại bài toán tổng kiểm kê CVE hệ điều hành đã loại ở D-001. Tuy nhiên, phương án này trực tiếp khác giới hạn HTTP-only của D-003, vì vậy chỉ có thể áp dụng sau một quyết định mới.

Quyền của bộ thu thập và quyền của người tấn công là hai biến khác nhau. Ví dụ, người quản trị có thể đọc cấu hình để đánh giá một CVE có đường tác động không xác thực; quyền quản trị của bộ thu thập không trở thành giả định rằng người tấn công có quyền quản trị.

## 2. Những bằng chứng có thể bổ sung

Các ví dụ là khả năng cần kiểm chứng bằng bộ thu thập, không phải kết quả đã đo:

| Ví dụ trong dự án | Dữ liệu nội bộ có thể thu | Giới hạn |
|---|---|---|
| Drupal/Roundcube ẩn phiên bản | Manifest/metadata của bản triển khai và phiên bản thực sự đang chạy | Cần gắn đúng instance/build, không chỉ đọc tên thư mục hoặc nhãn container |
| CVE-2021-41773 / CVE-2021-42013 | Cấu hình Apache có hiệu lực, các tệp include và quyền truy cập liên quan | Đọc một dòng cấu hình riêng lẻ chưa chứng minh toàn bộ đường tác động |
| CVE-2015-3440 | Kiểu cột comment_content trong schema DB; trạng thái mở bình luận | Cần quyền đọc metadata DB; chưa phải bằng chứng thực thi JavaScript |
| CVE-2024-28000 | Cấu hình crawler/role simulation trong LiteSpeed Cache | Không đọc hoặc dùng hash bí mật như bằng chứng thay thế cho việc xác minh đường khai thác |
| CVE-2024-10924 | Phiên bản plugin, cấu hình 2FA và trạng thái đăng ký route | V3 đã có tín hiệu HTTP cho điều kiện này; thu nội bộ không mặc định tăng TP ở đây |
| CVE-2021-23017 | Revision gói nginx, nguồn gói và thông tin bản vá của đúng nhà phân phối | Phiên bản upstream đơn thuần chưa chứng minh có bản vá được đưa ngược về nhánh cũ |

Nguồn dự án: `notes/collector-mapping-30cve.md`, các block CVE tương ứng; D-021/D-031 và dữ liệu trường hợp nginx. Đặc biệt, D-036 đã đo Backup Migration inactive vẫn Applicable: không được biến trạng thái plugin tắt thành quy tắc phủ định chung.

Nhiều điều kiện đang bị chặn bởi phiên bản ẩn/cấu hình nội bộ vì thế có khả năng trở nên quan sát được. Không suy ra số TP mới hoặc recall mới từ việc đọc mapping. Vẫn cần kiểm tra quyền đọc, tính mới của dữ liệu, cấu hình có hiệu lực, đường HTTP từ phía người tấn công và các giả định về vai trò/tương tác. Việc người dùng thực sự nhấp hoặc trình duyệt chạy payload thuộc vấn đề ngữ nghĩa D-038; truy cập nội bộ không tự giải quyết sự trộn lẫn mức 2 và mức 3.

## 3. Cách đánh giá để biết lợi ích đến từ đâu

- Giữ nguyên V3 như kết quả quan sát HTTP. Có thể đề xuất một nhánh thí nghiệm bổ sung dùng HTTP kết hợp dữ liệu nội bộ chỉ đọc; không ghép đầu vào mới vào kết quả cũ rồi gọi đó là cùng một chế độ.
- Trong nhánh mới, cần baseline đối chiếu phiên bản từ inventory nội bộ và phương pháp kết hợp phiên bản, nguồn CVE, cấu hình/điều kiện. Nguồn quan sát được cấp như nhau theo hợp đồng của từng phương pháp. Baseline cũng sẽ được lợi từ phiên bản rõ hơn, nên chưa thể hứa Fusion sẽ vượt baseline.
- Giữ tên `HTTP version-string-only` cho phương pháp chỉ dùng phiên bản suy ra qua HTTP. Nếu thêm baseline phiên bản nội bộ, đặt tên và định nghĩa riêng; không âm thầm thay nghĩa phương pháp đã khóa trong D-016.
- Tách hai câu hỏi: thêm dữ liệu nội bộ có giúp giảm Unknown không; với cùng dữ liệu nội bộ, kết hợp cấu hình và nguồn CVE có giúp hơn chỉ đối chiếu phiên bản không. Có thể bổ sung nhánh chỉ dùng nội bộ để phân tích nếu cần, chưa coi ba chế độ quan sát là yêu cầu đã chốt.
- Giữ nhãn và quy tắc chấm hiện tại khi hợp lệ; nếu rà D-038 dẫn đến đổi nhãn/phạm vi thì phiên bản hóa rõ và đánh giá lại trên cùng tập. Không thêm riêng các trường hợp có lợi sau khi nhìn kết quả để chứng minh ưu thế.
- Đầu vào là sự kiện quan sát được (phiên bản, revision, cấu hình, quyền, thành phần). Không đưa nhãn Applicable/Not Applicable, tên ca chứa vuln/fixed, kết quả PoC, marker/canary hoặc suy luận từ tên container vào bộ suy luận. Cấu hình và phiên bản có thể cùng được dùng trong quy trình thiết lập ground truth khi quyền quan sát mới đã cho phép; sự trùng loại dữ liệu tự nó không phải rò rỉ nhãn. Tách quy trình thu thập và quy trình xác lập/kiểm tra nhãn, giữ nguồn và thời điểm thu.

## 4. Khuyến nghị

Đây là phương án đáng cân nhắc nếu đối tượng sử dụng là người quản trị cần biết CVE nào áp dụng cho ứng dụng web mình vận hành. Hướng kết hợp quan sát HTTP và dữ liệu nội bộ chỉ đọc phù hợp với mục tiêu kiểm tra điều kiện triển khai hơn việc tiếp tục yêu cầu mọi điều kiện đều suy ra được qua HTTP. Nếu yêu cầu đề tài bắt buộc là quan sát ngoài không được cấp quyền, nên giữ phương án này ở phần mở rộng và phân tích giới hạn, không trình bày như kết quả của cùng bài toán HTTP-only.

Đóng góp cần kiểm chứng nằm ở suy luận applicability từ nhiều nguồn và điều kiện triển khai; bản thân việc đăng nhập để thu thập thông tin không phải điểm mới. Tài liệu chính thức Greenbone mô tả authenticated scans sử dụng tài khoản hợp lệ để thực hiện local security checks, truy cập phiên bản/mức bản vá, với kết quả phụ thuộc quyền của tài khoản: https://docs.greenbone.net/GSM-Manual/gos-25.0/en/scanning.html (§9.4–9.4.1; truy cập 24/10/2026). Nguồn này chứng minh mô hình thu thập đã có trong thực tế, không chứng minh hiệu quả trên benchmark của dự án.

Không chạy SSH, đọc cấu hình trực tiếp từ lab, triển khai bộ thu thập, chạy benchmark hoặc sửa báo cáo trong lượt thảo luận này.
