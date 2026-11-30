# Kiểm chứng nhận định về số template và giới hạn Nuclei V11

Ngày: 28/10/2026. Người dùng đưa lại báo cáo của một agent và hỏi ý kiến. Đây là kiểm tra dữ liệu và diễn giải, không chạy scanner, SSH, benchmark hay sửa kết quả/nhãn/phương pháp đã khóa. Quyền thử nghiệm hiện có ở D-049 không được dùng để tự khởi chạy một thí nghiệm mới trong lượt này.

## 1. Kết luận

Nhận định **chưa chứng minh được mức tối đa của Nuclei** hợp lý. Nhưng không dùng nguyên văn báo cáo được trích cho luận: sai mẫu số của trần recall, sai tổng plugin WordPress, gộp các lượt sai/chưa đủ trạng thái thành no-match sạch, diễn giải mạnh hơn bằng chứng về template tự sửa và Fusion, và khẳng định sai rằng cả 32 CVE đều đã tái hiện.

## 2. Số liệu đếm lại trực tiếp

Nguồn đếm: `experiments/methods/data/cases.json`, `data/nuclei_scan_v11.json`, `nuclei/template_coverage.json`, hai thư mục raw `nuclei/scans/`, `nuclei/scans-v11/`, và `output/benchmark-v11/{metrics,predictions}.json`. Script chỉ đọc và kết quả kiểm tra nằm ở `tmp/nuclei-v11-review-2026-10-28/{audit_counts.py,counts.json}`; nguồn thí nghiệm không bị sửa.

| Đại lượng | Kết quả đúng | Ý nghĩa |
|---|---|---|
| ID CVE | 32 | Không phải số trường hợp được chấm |
| Trường hợp | 70; chấm 69 | 32 Applicable, 37 Not Applicable, 1 Unresolved |
| ID CVE có ít nhất một Applicable | 30 | nginx chỉ có đối chứng đã vá; 6341 chưa xác lập nhãn |
| Template nguyên bản liên quan | 19 cho 19 ID CVE | Snapshot `ecfecad2dec6d5d0ea506b8a3329f0e5a0f792f5`; không mô tả mọi template Nuclei |
| Plugin WordPress được phủ | **9/10** | Không phải 9/9; thiếu CVE-2023-5798 (Assistant) |
| Lượt quét | **40 = 13 + 27** | Mỗi lượt là một template trên một trường hợp; 13 kế thừa V10, 27 mới V11 |
| Match | 7 lượt, 7 template, 7 ID CVE | Trong lần này trùng với 7 trường hợp TP |
| Recall đã đo | **7/32 = 21,875%** | Mẫu số là 32 trường hợp Applicable, không phải 32 ID CVE |
| Coverage kết luận trên tập chấm | **7/69 = 10,145%** | Theo hợp đồng hiện tại, Nuclei không phát Not Applicable |
| Độ phủ template theo ID | **19/32 = 59,375%** | Không phải trần recall theo trường hợp |
| Giới hạn chỉ do thiếu template, theo metric case | **21/32 = 65,625%**, có điều kiện | 19 ID được phủ chứa 21 trường hợp Applicable; giả sử cả 21 đều khớp. Không phải kết quả đo hoặc trần engine |

Giới hạn 21/32 chỉ áp dụng khi giữ tập template gắn với đúng ID và hợp đồng quy đổi đã chọn. Không suy ra bộ máy Nuclei hay mọi cấu hình/custom template đều bị chặn ở mức đó.

Các tỷ lệ theo nhóm còn lại trong báo cáo được trích phù hợp: Apache 2/2, Joomla 1/1, Drupal core 4/6, WordPress core 2/6, Roundcube 1/6, nginx 0/1. Chỉ mục plugin WordPress phải sửa thành 9/10.

## 3. Không phải mọi no-match đều là phép thử hợp lệ, đầy đủ

- Bốn lượt kế thừa từ V10 có `state_valid:false`: bản ảnh hưởng và bản đối chứng của 10692 và 24917, do plugin không bật đúng trạng thái dự kiến. Đây là giới hạn thiết lập, không đủ căn cứ kết luận detector bất lực ở đúng deployment cần đo.
- Hai ca 1.3.7 của 6553 chưa được quét; ca đã quét là 1.3.8. Hai trạng thái của 6340 cũng chưa được triển khai/quét. Vì vậy “đã chạy 19 template” chỉ có nghĩa mỗi template được gọi trên ít nhất một trường hợp, không phải mọi trạng thái đều đã được kiểm tra.
- Phân rã **32 trường hợp Applicable** từ input đã lưu: **7 match + 9 đã quét ở trạng thái được đánh dấu hợp lệ nhưng không khớp + 3 chưa quét + 2 đã quét sai trạng thái + 11 không có template = 32**. Các nhóm này giải thích U_A=25 hiện tại; không bỏ chúng khỏi mẫu số để tăng recall.
- 12641: “không có installer” chỉ áp dụng config-off. Ở config-on, ghi chú V11 xác nhận đã dựng lại installer/bật tùy chọn; bước lưu cấu hình thất bại, được quy cho DB-host. Template chỉ kiểm việc lưu thành công, không xác minh thực thi lệnh.

## 4. Những diễn giải vượt bằng chứng

### 4.1. “Hai template đã được chứng minh sửa là bắt được”

32243 có đối chứng thủ công dùng nonce đúng được NOTE V11 ghi nhận thành công. 42013 có nhãn/marker ground truth và ghi nhận đường tấn công của template bị lệch độ sâu. Các dữ kiện này hỗ trợ chẩn đoán ứng viên khắc phục; **chưa phải kết quả một template Nuclei đã sửa được chạy đối chứng và khớp thành công**.

Raw no-match JSONL/log hiện lưu kết quả engine, không đủ toàn bộ HTTP và các đối chứng chẩn đoán để thẩm định lại từng kết luận nhân quả. Không trình bày một ghi chú diễn giải như toàn bộ bằng chứng thô đã được lưu. Với 6340, thiếu auth và href hardcode là sự thật trong template, nhưng 406 chưa tách riêng được đóng góp của từng nguyên nhân.

### 4.2. “Cả 32 CVE đã tái hiện; custom có thể gần 32”

Sai điểm xuất phát: **CVE-2019-6341 còn Unresolved**, nginx 23017 chỉ kiểm chứng bản đã vá, một số đường lab chỉ xác nhận thành phần tác động thay vì toàn bộ RCE. Các PoC có thể cần quyền đăng nhập, fixture, trình duyệt hay cấu hình mô phỏng. Khả năng chuyển từng PoC thành một template dùng được và tổng quát hóa phải được đo; chưa có cơ sở định lượng “gần 32”.

Template tự viết hoặc chỉnh theo lab cần được tách khỏi baseline nguyên bản và công khai dữ liệu đã dùng để phát triển. Không cần coi viết đủ template mới là điều kiện để có một baseline nguyên bản hợp lệ; điều cần thiết là trạng thái/đầu vào/quyền và phạm vi đánh giá được khai báo và vận hành đúng.

### 4.3. “7 match là 7 xác nhận khai thác mức 3”

Không đúng. Raw 28000 khớp `readme.txt` theo phiên bản, không chạy leo quyền. 41773 khớp matcher **LFI**, không phải RCE; 25213 khớp tải lên tệp `poc.txt`, không chứng minh thực thi mã. Match vẫn được chấm theo hợp đồng đã khóa; phân tích mức bằng chứng riêng, không tự sửa luật hoặc loại positive sau khi nhìn nhãn.

### 4.4. “Fusion xử lý được nhóm lệch deployment”

Đây là giả thuyết theo cơ chế, không phải kết luận tổng quát từ kết quả. V11 Fusion còn Unknown ở 12641 và 6340; có trường hợp đã xử lý được như 3460 hoặc nhánh cấu hình 10924, nhưng không tự biết nonce/path/cấu hình khi chưa có quan sát được kiểm chứng.

Đếm từ predictions V11: Fusion có **8 TP**, Nuclei **7 TP**, chỉ **2 TP chung** (23752, 10924). Nuclei có 5 TP riêng; Fusion có 6 TP riêng, gồm hai trạng thái của 6553 và ca 24917 mà lượt Nuclei bị sai trạng thái. Vì vậy không kết luận Fusion thay thế hay giải quyết toàn bộ giới hạn Nuclei từ chênh lệch 8 với 7.

## 5. Cách dùng kết quả hiện có

Giữ V11 nguyên trạng như kết quả **bộ template và cấu hình chạy đã lưu**, báo rõ trạng thái không hợp lệ/chưa quét, quyền và thiếu template. Không gọi 7/32 hay 19/32 là trần năng lực Nuclei.

Ưu tiên làm sạch phép so sánh trước khi bảo vệ baseline: xác nhận/khôi phục các trạng thái đã khai báo, cung cấp đầu vào trong đúng mô hình quyền của từng trường hợp, ghi đủ lỗi và các trường hợp chưa chạy. Nếu có đánh giá tiếp, lưu thành phiên bản mới, không ghi đè V10/V11. Đây là khuyến nghị kiểm tra chất lượng phép đo; không có lượt chạy nào được khởi động ở đây.

Nếu sau này thay template, thêm thông tin/quyền hoặc viết template riêng, đó là thay đổi phương pháp cần quyết định mới, ghim phiên bản và tách nhánh kết quả. Không cộng các khả năng chưa đo vào TP hay dùng dự phóng để khẳng định thắng/thua.

## 6. Các câu trong ghi chú nguồn cũng cần rà trước khi dùng cho luận

- NOTE-d049 dòng 92: “Two of the six” nhưng chỉ nêu một ca 28000 — lỗi chữ.
- Dòng 177 gọi 7/32 CVE là recall/ceiling — sai đơn vị và khẳng định quá mức.
- Dòng 243 gọi FP=0 là “by construction” — không đúng: không phát Not Applicable khiến TN/FN_def bằng 0; vẫn có thể dự đoán Applicable sai và tạo FP. FP=0 hiện tại là quan sát trên tập đã chạy, không phải bảo đảm của luật.
- Ghi chú coverage ghi plugin WordPress 9/9 và suy rộng không có version matching cho mọi CVE template — phải thu hẹp phạm vi corpus như nhận xét trước ở `Phan_loai_Nuclei_theo_muc_bang_chung_2026-10-28.md`.

Các ghi chú nguồn và artifact thí nghiệm được giữ nguyên trong lượt kiểm chứng này; không âm thầm chỉnh lịch sử. Kết quả đếm và hash nguồn đầy đủ nằm trong `counts.json`.
