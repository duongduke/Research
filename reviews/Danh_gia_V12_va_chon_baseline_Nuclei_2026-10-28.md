# Đánh giá V12 và chọn baseline Nuclei chính

Ngày: 28/10/2026. Người dùng thông báo V12 đã hoàn tất, đề xuất diễn giải ba tầng và để việc chốt baseline cho người rà soát. Quyết định báo cáo: **D-051**. Lượt này chỉ đọc artifact và cập nhật diễn giải/quyết định; không chạy lab, scanner hoặc benchmark, không sửa đầu vào/nhãn/thuật toán.

## 1. Số liệu xác nhận và lựa chọn baseline

Đối chiếu trực tiếp `output/benchmark-v11/predictions.json` với V12, metrics V12, `nuclei_scan_v12.json`, template coverage và ghi chú/capture V12:

- Đúng bốn thay đổi dự đoán, đều Nuclei Unknown → Applicable: 10692 affected, 24917 affected và hai ca 6553 1.3.7. Các block kết quả của năm phương pháp khác bằng V11.
- Nuclei V12: **11 TP thuộc 10 CVE, 0 FP**, recall **0.34375**, F1 **0.5116279**, coverage **11/69=0.1594203**.
- Fusion: **8 TP, 0 FP, 14 TN**, recall **0.25**, F1 **0.4**, coverage **22/69=0.3188406**.
- `advisory_observed`: **8 TP, 0 FP, 13 TN**, recall **0.25**, F1 **0.4**. Tập TP giống Fusion; khác đúng một quyết định âm ở ca 8942 fixed.
- Tập TP Nuclei/Fusion V12 giao nhau trên **5 trường hợp**. Không còn dùng số giao 2 của V11 cho V12.

**Chọn V12 làm baseline Nuclei chính trong báo cáo**, vì trạng thái đã được sửa/kiểm tra, bổ sung các ca thiếu và giữ engine/template/nhãn/quy tắc đầu ra đã khóa. Tiêu chí lựa chọn là độ hợp lệ phép đo, không phải điểm cao hơn. V10/V11 giữ làm lịch sử chính sách và chất lượng thu thập, không làm hai đối chứng sạch với V12.

Không đổi mặc định CLI hay ghi lại output cũ trong lượt này. Dùng tham số phiên bản V12 rõ ràng khi tái lập kết quả chính.

## 2. “Fusion duy nhất đánh giá applicability không khai thác” không được chấp nhận

Ngay trong D-046 đã có `advisory_observed`, cùng kiểm B∧P_i với bằng chứng điều kiện E6. Nó đạt cùng TP/precision/recall/F1 với Fusion. Vì vậy không nhận toàn bộ lợi ích kiểm điều kiện áp dụng là độc quyền của Fusion.

Chênh lệch đa nguồn hiện quan sát được giữa hai phương pháp là thêm **một TN** ở 8942 fixed, không phải cải thiện recall hay F1. Không mở rộng nhận định thành tính duy nhất trong toàn bộ tài liệu nghiên cứu nếu chưa có khảo sát chứng minh.

## 3. V12 là cấu hình cho phép thao tác khai thác, không phải bằng chứng “phải khai thác mới đạt 0.34”

V12 gồm các matcher có cơ chế khác nhau. 28000 khớp phiên bản; hai ca 6553 khớp body rỗng sau include thất bại; 10692 quan sát đọc dữ liệu SQLi; 24917 quan sát URL đăng nhập bị lộ; các ca kế thừa có thực thi lệnh, tải tệp, tạo tài khoản hoặc bỏ qua xác thực. Không gán cùng một mức tác động cho toàn bộ 11 TP.

Bốn TP mới đều đến từ nhóm template vốn đã được phép ở V10, tăng sau sửa trạng thái/triển khai, không phải sau cấp thêm quyền khai thác. So sánh V10 và V12 thay đổi cả phạm vi thao tác lẫn chất lượng/trạng thái các lượt chạy; không dùng nó để tách riêng tác dụng của quyền khai thác.

Đếm bổ sung từ kết quả V12 đã lưu, chỉ giữ các match của **bảy template thuộc nhóm được phép chạy V10**: **5 TP/32=0.15625** (10692, 24917, 23752, 6553 active/inactive). Đây là phép đếm phân nhóm, **không phải một benchmark hay lượt quét mới**, cũng không gọi là nhánh “không khai thác” vì nhóm có đọc SQLi và disclosure.

Việc Nuclei V12 đạt recall cao hơn Fusion là kết quả đúng. Kết luận rằng mọi cách đạt mức recall đó đều bắt buộc khai thác, hoặc 11 TP đều là xác nhận khai thác mức 3, không được phép đo hiện tại chứng minh.

## 4. Biên “không khai thác” của Fusion cũng cần diễn đạt nhất quán

Mapping 23752 cho Fusion dùng `GET /api/index.php/v1/config/application?public=true`, trùng đường kiểm tra disclosure của Nuclei. `observations.json` xác nhận object cấu hình được đọc không xác thực; mapping còn ghi “impact đã quan sát được”. Không đòi giá trị canary chỉ thay tiêu chí nhận dạng phản hồi, không làm yêu cầu đọc cấu hình đó thành một loại thao tác khác.

Vì vậy, chưa mô tả toàn bộ Fusion là hoàn toàn không khai thác trong khi gọi cùng request là exploit khi do Nuclei thực hiện. Nên công bố phạm vi thao tác cụ thể và phân loại bằng chứng theo từng đầu dò. Giới hạn không thực thi lệnh tùy ý/không thay đổi dữ liệu khác với không bao giờ kích hoạt tác động của lỗ hổng. Đây là vấn đề cần rà diễn giải/biên thao tác; không tự loại đầu dò, đổi nhãn hoặc sửa phương pháp đã khóa trong lượt này.

Nguồn trực tiếp: `notes/collector-mapping-30cve.md:2335`, `:2338`, `:2377`; `experiments/methods/data/observations.json:2058`; `nuclei/templates/CVE-2023-23752.yaml:41`.

## 5. Drupal 6340: giữ đúng giới hạn kết luận nhân quả

Capture V12 cho thấy POST của template trả 406 ở cả bốn trạng thái. Probe trên REST-on cho thấy GET hal_json được 200; POST với body rỗng và các header đã thử vẫn trả 406. Kết quả phù hợp với lỗi chọn định dạng/tuyến cho POST và cho thấy hardcoded href không cần xuất hiện để tạo phản hồi lỗi này.

Tất cả probe vẫn không có credentials. Không có đối chứng auth+ / auth−, nên chưa loại trừ vai trò của auth hay chứng minh đầy đủ thứ tự các bước xử lý nội bộ. Không suy từ một mã HTTP ra nguyên nhân duy nhất, và không đổi thành tuyên bố “không phải auth/href” tuyệt đối.

Nguồn: `nuclei/scans-v12/_6340-negotiation-probes-after-restore.txt`, bốn capture `rr/http/` và NOTE-d050 §3.4.

## 6. Diễn giải kết quả được duyệt

Trên bộ dữ liệu hiện tại, Nuclei với bộ template cố định và các trạng thái triển khai đã được kiểm tra đạt recall 0.34375, cao hơn Fusion 0.25; cả hai chưa ghi nhận FP. Fusion đưa ra 14 kết luận Not Applicable đúng, trong khi Nuclei trả Unknown cho các ca không khớp theo hợp đồng hiện tại. Các phương pháp khác nhau về cơ chế suy luận, phạm vi thao tác và mức bằng chứng; kết quả không chứng minh tính duy nhất của Fusion hay một yêu cầu tất yếu phải khai thác để đạt một ngưỡng recall.

Bảng phương pháp nên giữ sáu phương pháp theo D-046: ba đối chiếu phiên bản, hai suy luận với điều kiện triển khai, và một scanner thực tế theo template. Nếu dùng hình ba tầng để giải thích khái niệm, không gán nguyên bộ Nuclei V12 thành nhóm có bằng chứng mức 3 thuần nhất, không gọi V10 là đối chứng sạch không khai thác.

## 7. Bằng chứng và phạm vi công việc

Các phép đếm, delta, tập TP và hash nguồn được lưu ở `tmp/nuclei-v12-review-2026-10-28/{audit.py,audit.json}`. Không sửa metrics, predictions, raw capture, mapping, observations hay nhãn. Không chạy lại benchmark; không chuyển mặc định runtime. Việc bổ sung một nhánh hạn chế thao tác được vận hành công bằng hoặc đổi biên đầu dò cần kế hoạch/quyết định riêng, chưa được suy ra từ việc chọn baseline chính.
