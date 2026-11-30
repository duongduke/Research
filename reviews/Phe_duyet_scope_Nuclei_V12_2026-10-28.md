# Phạm vi Nuclei V12 được duyệt để bàn giao lab

Ngày: 28/10/2026. Người dùng đề nghị duyệt/điều chỉnh kế hoạch trước khi giao lab agent. Quyết định phạm vi: **D-050**. Đây là duyệt kế hoạch; không có thao tác lab, triển khai, quét hoặc benchmark nào được thực hiện trong lượt duyệt này.

## 1. Mục tiêu và thay đổi so với đề xuất

Duyệt sửa các lượt sai trạng thái/chưa chạy của V11. Chốt **11 lượt quét của 4 CVE**, gồm **8 lượt sửa/bổ sung + 3 đối chứng chạy lại cùng đợt**. Thêm đối chứng giúp so sánh trên trạng thái vừa được kiểm tra, không phụ thuộc việc suy đoán deployment còn giống lần trước.

Bỏ câu định trước “6340 vẫn trả 406 do thiếu auth/href”. REST-off hoặc cấu hình khác có thể trả phản hồi khác. Ghi đúng HTTP, nội dung, lỗi engine và matcher thực đo; chỉ nêu nguyên nhân đã có bằng chứng, giữ phần chưa tách biệt là nhận định có điều kiện.

## 2. Danh sách khóa trước khi chạy

| Nhóm | Case ID | Vai trò |
|---|---|---|
| 10692 | `CVE-2019-10692__vuln` | Sửa trạng thái plugin, quét lại |
| 10692 | `CVE-2019-10692__fixed` | Sửa trạng thái plugin, đối chứng cùng cặp |
| 24917 | `CVE-2021-24917__vuln` | Sửa trạng thái plugin, quét lại |
| 24917 | `CVE-2021-24917__fixed` | Sửa trạng thái plugin, đối chứng cùng cặp |
| 6553 | `CVE-2023-6553__1_3_7_active` | Triển khai đúng ca hiện có và quét |
| 6553 | `CVE-2023-6553__1_3_7_inactive` | Triển khai đúng ca hiện có và quét; giữ tệp plugin |
| 6553 | `CVE-2023-6553__1_3_8_active_fixed` | **Đối chứng chạy lại bổ sung** |
| 6340 | `CVE-2019-6340__rest_off_jsonapi_on_869` | Khôi phục đúng trạng thái còn thiếu và quét |
| 6340 | `CVE-2019-6340__both_off_869` | Khôi phục đúng trạng thái còn thiếu và quét |
| 6340 | `CVE-2019-6340__rest_on_869` | **Đối chứng đường REST chạy lại bổ sung** |
| 6340 | `CVE-2019-6340__rest_on_8610_fixed` | **Đối chứng đã vá chạy lại bổ sung** |

Không thêm CVE hoặc trường hợp mới. Các nhãn hiện có chỉ dùng cho đánh giá, không cấp cho phương pháp. Không sửa nhãn để khớp kết quả scanner. Nếu không phục hồi được đúng một ca, ghi rõ không chạy/trạng thái không hợp lệ và giữ Unknown theo hợp đồng; không thay bằng deployment gần giống.

## 3. Giới hạn triển khai và đầu vào

- Chỉ khôi phục phiên bản, cấu hình, module/plugin, fixture và quyền của **ca đã có**. Đặc biệt 6553 inactive giữ tệp nhưng không tự bật plugin để ép khớp. Các trạng thái 6340 phải đúng REST/JSON:API và core version của ID tương ứng.
- Kiểm tra và lưu trạng thái thực tế **trước từng lượt**, nhất là các container dùng chung hoặc các ca phải chuyển cấu hình tuần tự. Không gắn `state_valid:true` chỉ vì container đã khởi động hoặc URL trả 200.
- Giữ nguyên Nuclei v3.11.1 và snapshot template `ecfecad2…`, hash và nội dung template, quy tắc matcher, ngân sách và các cờ quét đã đóng băng. Chỉ URL/port được đổi khi cần để trỏ đúng trường hợp và phải ghi ánh xạ.
- Không sửa nonce, href, đường dẫn, payload, header, điều kiện khớp; không thêm credential/session hay thông tin nội bộ vào scanner. Những việc đó thuộc biến thể phương pháp khác, ngoài V12 này.
- Chỉ container lab của dự án trên loopback; không mở cổng ra mạng, không bật CGI, không nới quyền/cấu hình ngoài trạng thái benchmark đã được chấp nhận. Kế thừa phạm vi thử nghiệm lab và quy tắc khôi phục của D-049.
- Chụp trạng thái ban đầu và khôi phục sau chạy: plugin/module/config, dữ liệu/tệp/tài khoản phát sinh và trạng thái chạy/dừng của container. Tách bằng chứng kiểm tra trạng thái đặc quyền khỏi đầu vào Nuclei.

## 4. Bằng chứng và dữ liệu đầu ra

Lưu riêng artifact thô cho cả match và no-match: lệnh thực tế, binary/template hash, ánh xạ case→target, trạng thái trước/sau, request/response, kết quả JSONL, nhật ký và mã thoát. Có thể bổ sung ghi log để lưu bằng chứng nếu không đổi request hoặc hành vi kiểm tra; công bố khác biệt ghi log.

Tạo `experiments/methods/data/nuclei_scan_v12.json` từ V11: thay/cập nhật đúng **11 case ID đã khóa**, kế thừa các trường hợp còn lại và ghi nguồn. Nếu vẫn có ca không thực hiện được thì ghi trung thực; không dự phóng thành match hoặc Not Applicable. Ghim hash bản quét V12 trước đánh giá.

Không tự đổi quy tắc `matched → Applicable`, còn lại → `Unknown`; không dùng `state_valid` hoặc kết quả đối chứng để loại hậu nghiệm những FP không mong muốn. Trạng thái không hợp lệ là lỗi phép đo cần báo rõ, không phải bằng chứng CVE an toàn.

## 5. Tích hợp, kiểm tra và tiêu chí hoàn tất

Cho phép bổ sung đường nạp/builder V12 theo cơ chế hiện có (`--scan-version v12` nếu giữ tên giao diện đó). Không đổi mặc định hiện hành, không sửa thuật toán hay các nguồn quan sát của năm phương pháp còn lại.

1. Kiểm tra dữ liệu/loader và các kiểm tra liên quan trước khi benchmark; không nới kiểm tra để che lỗi.
2. Giữ 32 CVE / 70 trường hợp, chấm 69: Applicable 32, Not Applicable 37, Unresolved 1. Giữ mapping, nguồn CVE, quan sát của các phương pháp khác và nhãn hiện tại.
3. Chạy benchmark **một lần sau khi dữ liệu đã khóa**, vào `experiments/methods/output/benchmark-v12/`. Không ghi đè V10/V11 và không tinh chỉnh theo điểm rồi ghi lại cùng phiên bản.
4. Đối chiếu V11→V12: năm phương pháp khác có **0/350 ô dự đoán thay đổi**; Nuclei ngoài 11 ca trong phạm vi không đổi dự đoán. Mọi thay đổi trong 11 ca, kể cả FP mới, phải giải thích bằng artifact. Không đặt mục tiêu bắt buộc TP tăng hay FP bằng 0.
5. Kiểm tra hash đầu vào/output V10/V11 trước và sau để xác nhận được bảo toàn. Phân biệt số lượt mới trong đợt với số trường hợp đã quét duy nhất trong dữ liệu hợp nhất; không cộng lại các lượt chạy lại thành coverage mới.
6. Báo metric toàn tập theo hợp đồng và số ca hợp lệ/chưa chạy/sai trạng thái riêng; không loại các ca khó khỏi mẫu số recall để cải thiện điểm.

Tên kết quả: **Nuclei với template nguyên bản, đã khắc phục thiếu sót về trạng thái triển khai**. Không gọi V12 là trần engine, không coi mọi match là khai thác thành công, không sửa template trong nhánh này.

Việc chọn V10/V11/V12 làm baseline chính vẫn là quyết định báo cáo sau khi có kết quả và kiểm tra hoàn tất; không tự đổi mặc định chỉ vì có V12. Nếu cần sửa/viết template hoặc thay mô hình quyền thì lập quyết định và vòng đánh giá riêng.
