# Khuyến nghị chuyển sang Arm S đợt 1

Ngày: 29/10/2026. Theo câu hỏi người dùng sau cuộc trao đổi về recall, Nuclei và đóng góp của Fusion. Đã đọc phần trao đổi được đính kèm và đối chiếu D-026/D-040/D-046/D-051/D-055, protocol đợt 1, dữ liệu ca và kết quả V12. Đây là **khuyến nghị ưu tiên triển khai**, không phải lệnh mở VM/thu thập hay thay phương pháp.

## 1. Kết luận

**Nên chuyển sang triển khai Arm S ngay bằng một preflight có giới hạn, rồi đánh giá trên benchmark hiện có.** Các vòng rà vừa qua đã đủ làm nền cho bước thu đầu tiên. Những vấn đề đang pending không cần chặn mọi contract rõ, nhưng không được tự cấp True hoặc giả vờ đã giải quyết chúng.

Mục tiêu là trả lời hai câu hỏi thực nghiệm còn thiếu: quyền quan sát nội bộ giúp lấy được những facts nào, và với cùng thông tin đó các phương pháp suy luận thay đổi ra sao. Không coi Arm S là cách bảo đảm Fusion thắng, nâng recall tới cận trên, hoặc là phép thử duy nhất quyết định toàn bộ giá trị đồ án.

D-055 đã đóng băng protocol/schema, chưa đóng băng đầu vào đã đo và chưa cấp quyền thu. Khoảng thiếu để bắt đầu là danh sách lệnh cụ thể, bảng instance/state và phạm vi chuẩn bị/phục hồi; đây là việc triển khai tiếp theo, không cần mở lại toàn bộ tranh luận thuật ngữ.

## 2. Những nhận định trong cuộc trao đổi cần giới hạn lại

- Nuclei V12 không phải nhánh khai thác mức 3 thuần nhất; không giải thích recall bằng “né config nhờ kích hoạt lỗ hổng”. Khung này vừa được sửa theo D-051.
- 11 quyết định trên 69 ca chấm nghĩa là **58 Unknown**, trong đó **21 trên ca Applicable**, không phải “32/69 ca im lặng”. Coverage thấp và recall thấp là hai đại lượng khác nhau.
- Không đổi primary metric sau khi thấy Fusion yếu. D-026 đã giữ Unknown dương trong mẫu số recall. Nếu công ty ưu tiên recall, cách chấm này chính là một áp lực cần giữ. Phân tích ở cùng coverage chỉ có thể bổ sung theo thiết kế riêng; không thay thế câu hỏi bỏ sót bao nhiêu ca.
- Rule-based không tự chứng minh không có novelty; ngược lại benchmark có tái hiện cũng không tự chứng minh chưa ai có thứ tương tự. Hai khẳng định này cần đối chiếu tài liệu, không được quyết từ kiến trúc code hoặc cảm giác về điểm số.
- Hai divergence nguồn hiện có chưa chứng minh CPE sai có hệ thống trên một quần thể. Bộ 32 CVE có chọn lọc; không dùng kết quả này để kết luận sản phẩm nào tốt hơn nói chung.
- Không tự đổi đề tài thành triage/precision-only nếu mục tiêu đang quan tâm là tìm đủ applicability. Arm S có thể được dùng kiểm mục tiêu hiện tại, sau đó mới thu hẹp/định vị đóng góp dựa trên kết quả.

Quan sát nội bộ có tài khoản đã là mô hình công cụ thực tế, ví dụ [Greenbone authenticated local security checks](https://docs.greenbone.net/GSM-Manual/gos-25.0/en/scanning.html). Do đó riêng việc thêm quyền đọc server chưa phải bằng chứng về tính mới của phương pháp.

## 3. Preflight đề xuất: sáu ca ở một VM

Chọn theo dạng state để kiểm bộ thu, không chọn theo điểm dự kiến; không dùng sáu ca làm mẫu đánh giá hiệu quả phương pháp.

| CVE | Ca | Mục tiêu kỹ thuật |
|---|---|---|
| 10924 | `CVE-2024-10924__9_1_1_1_2fa_on` | Version/plugin đúng cây, cấu hình bật, giữ nguồn HTTP/server riêng |
| 10924 | `CVE-2024-10924__9_1_1_1_2fa_off` | Cùng phiên bản, đổi config; không lấy giá trị từ hậu tố tên ca |
| 10924 | `CVE-2024-10924__9_1_2_2fa_on_fixed` | Bản vá với cấu hình bật |
| 12640 | `CVE-2020-12640__config_on_vuln` | Version ẩn qua HTTP, installer còn bật/public theo contract |
| 12640 | `CVE-2020-12640__config_off` | Cùng bản bị ảnh hưởng, installer bị chặn/tắt; phân biệt âm hợp lệ với lỗi thu |
| 12640 | `CVE-2020-12640__config_on_fixed` | Bản vá, cùng loại cấu hình bật |

Hai nhóm đều ở labtest theo hồ sơ, không cần walkzz/Kali cho đợt mở đầu. Vị trí/state thực tế vẫn phải xác minh; không suy live status từ hồ sơ cũ.

Đợt này ưu tiên phiên bản thành phần đúng cây đang phục vụ, cấu hình cần thiết và quan sát HTTP được phép. Không chạy PoC, reset mật khẩu, upload payload, CGI hay lệnh khai thác. Chuẩn bị state theo ca nếu cần là pha riêng có danh sách thay đổi/phục hồi được duyệt, không gọi đó là thao tác chỉ đọc của collector. Không chạy nguyên script reproduce/scan dưới tên bộ thu.

Tiêu chí preflight đạt:

1. Định danh được đúng instance/component/tree/state, không dựa vào tên ca để cung cấp fact.
2. Mỗi giá trị truy được về bản gốc và phép chuẩn hóa; tách measured/declared và HTTP/server.
3. Phân biệt False thật, unavailable/ambiguous, state mismatch; không có lỗi thu bị tính thành an toàn.
4. Kiểm tác dụng phụ theo protocol, bảo đảm phục hồi được state đã chạm.
5. Ghi rõ điều gì quan sát được và phần nào vẫn Unknown.

**Không đặt gate phải tăng TP, recall hay giữ FP0.** Nếu có lỗi kỹ thuật thì sửa bộ thu có phiên bản và kiểm lại đúng lỗi; không thay luật/mapping theo score pilot.

## 4. Sau preflight: đánh giá câu hỏi nào, đối chứng nào

Giữ bộ ca hiện tại: 70 ca inventory, 69 ca chấm, 6341 Unresolved vẫn ngoài mẫu chấm. Không bỏ các ca khó/pending khỏi mẫu số vì đợt 1 chưa thu được facts; chúng giữ Unknown với lý do và được báo cáo như giới hạn coverage đầu vào.

Trước benchmark: hoàn tất amendment/phạm vi D-047 được duyệt, kiểm Arm U dưới cùng mapping dùng cho S, đóng băng rules/inputs. Tách ảnh hưởng sửa mapping, giả định actor và thêm quan sát. Không ghi đè Arm U V12.

| So sánh | Câu hỏi được kiểm |
|---|---|
| Cùng method U→S, cùng mapping/contract | Thêm quyền quan sát thay đổi kết quả bao nhiêu? |
| Ba version baselines vs advisory_observed/fusion, cùng quan sát nội bộ | Quan sát điều kiện giảm FP config-blocked thế nào, với mức recall/Unknown nào? |
| Fusion vs advisory_observed, cùng phiên bản/config/facts | Đa nguồn mang lại gì ngoài một nguồn cộng cùng điều kiện? |

**Đối chứng advisory_observed là bắt buộc.** Ở U hiện nó cùng8TP với Fusion, Fusion chỉ hơn1TN. Nếu S làm cả hai tăng giống nhau, kết quả hỗ trợ lợi ích quan sát điều kiện; chưa chứng minh đóng góp riêng của nhiều nguồn. Nếu Fusion có delta riêng, phải chỉ ra ca và bằng chứng cụ thể, không chỉ một con số tổng.

Ba phương pháp so phiên bản cùng nhận phiên bản nội bộ; hai phương pháp điều kiện cùng nhận facts theo hợp đồng. Nuclei V12 giữ tham chiếu HTTP đã đo. Không dùng Fusion-S > Nuclei-U để khẳng định engine/phương pháp vượt trội vì quyền quan sát khác nhau.

Đúng có sáu ca NA-b trong dữ liệu: 41773-default,6340-both-off,10924-2FA-off,12640-config-off,12641-config-off,13671-config-off. Dải patch/advisory tương ứng bao phủ phiên bản affected (10924 qua CNA fallback đã chấp nhận). Nhưng “sáu FP của baseline và Fusion loại hết” vẫn phụ thuộc version/identity/scope/điều kiện được quan sát, chưa phải phép đo mới hoặc cam kết kết quả.

## 5. Mốc quyết định sau phép đo

- Nếu thu facts hiệu quả và các phương pháp điều kiện giữ recall cạnh tranh trong khi giảm FP trên cùng dữ liệu, có căn cứ bảo vệ lợi ích condition-aware assessment trong phạm vi đã đo.
- Nếu Fusion không hơn advisory_observed, giới hạn đúng đóng góp đa nguồn; không gọi lợi ích chung của E6 là ưu thế riêng của Fusion.
- Nếu thu nội bộ vẫn khó hoặc còn nhiều Unknown, báo cáo giới hạn/công sức thu thực tế. Không kết luận cả engine Nuclei tốt hơn/kém hơn hoặc thuật toán không có giá trị chỉ từ một arm.
- Nếu kết quả không hỗ trợ mục tiêu, điều chỉnh trọng tâm với mentor/TA bằng kết quả cụ thể. Không kéo dài bằng cách đổi metric, cấp giả định có lợi hoặc chỉ mở rộng các ca dễ để tìm điểm đẹp.

Khuyến nghị ưu tiên: hoàn thành Arm S trên tập hiện có trước khi đầu tư lớn mở lên100CVE hoặc làm tool MVP. Việc lấy mẫu mở rộng vẫn cần protocol riêng; đây là sắp xếp thứ tự công việc, không hủy các mục đó.

Lượt tư vấn này chỉ đọc tài liệu/artifact và ghi review/context. Không bật VM, SSH, chạy collector, sửa mapping/input/nhãn/code/template hay benchmark. Kế hoạch sáu ca là đề xuất preflight có thể giao chuẩn bị command/state matrix; chưa phải scope thu đã được duyệt.
