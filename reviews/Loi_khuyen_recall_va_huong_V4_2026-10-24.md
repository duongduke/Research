# Nhận xét recall và lời khuyên trước V4

Ngày: 24/10/2026. Phạm vi: tư vấn từ kết quả đã lưu; không chạy lab, collector, benchmark hay sửa phương pháp. Các đề xuất được ghi PROVISIONAL tại D-038, chưa được chấp nhận hoặc áp dụng.

## 1. Số liệu và phép tính cần phân biệt

V3 có 31 trường hợp Applicable: Fusion TP=6, U_A=25, FN_def=0; precision=1, recall=6/31=0,19355, F1=0,32432. Ba phương pháp CPE-only, NVD-only và HTTP version-string-only cho cùng kết quả: TP=13, FP=3, recall=13/31=0,41935. Nguồn: `experiments/methods/output/benchmark-v3/metrics.json`.

- Thêm đúng năm TP vào Fusion sẽ là **11 TP**, không phải 10; recall=11/31=0,35484. Con số này bằng 84,6% recall baseline V3, thấp hơn 6,45 điểm phần trăm. Mức hiện tại 0,19355 mới thấp hơn một nửa baseline 0,41935.
- 25 trường hợp bị mất trong recall hiện là Unknown, không phải 25 kết luận Not Applicable sai. Việc giữ chúng trong mẫu số recall là đúng theo D-026; có quyền từ chối kết luận vẫn phải chịu chi phí bỏ sót.
- Dự phóng 11/31 phụ thuộc vào cả năm trường hợp bổ sung đủ bằng chứng và cho kết luận đúng. Đây không phải kết quả V4 đã đo, cũng không phải giới hạn đã chứng minh của toàn bộ hướng nghiên cứu.

## 2. Baseline V4 cũng phải dùng bằng chứng phiên bản mới

Đối chiếu năm trường hợp từ `notes/u_a-breakdown-2026-10-19.md` với dự đoán V3 và các dải phiên bản đã lưu:

| CVE | Baseline V3 | Phiên bản dự kiến kiểm chứng qua HTTP | Hệ quả có điều kiện cho bộ ba baseline |
|---|---|---|---|
| CVE-2019-10692 | Unknown | 7.11.17 | Thuộc dải <7.11.18: thêm TP |
| CVE-2021-24917 | Unknown | 1.9 | Thuộc dải <1.9.1: thêm TP |
| CVE-2022-21661 | TP | 5.8.2 đã có | Giữ TP; Fusion còn thiếu tín hiệu điều kiện |
| CVE-2023-28121 | Unknown | 5.6.1 | Thuộc nhánh 5.6.0–<5.6.2: thêm TP |
| CVE-2023-32243 | Unknown | 5.7.1 | CPE/NVD configurations lưu endExcluding=5.7.1: thành Not Applicable, tức FN_def theo nhãn hiện tại |

Nếu cả năm trở thành TP của Fusion, các quan sát mới được cung cấp đúng hợp đồng cho mọi phương pháp, và các ô khác không đổi, dự phóng là **Fusion 11/31=0,35484; bộ ba baseline 16/31=0,51613**. Nếu chỉ ba trường hợp đã có đầu dò hoàn tất, dự phóng tương ứng là 9/31 và 15/31. Các phép tính này chưa phải benchmark hay cam kết về kết quả thu thập.

Vì vậy không dùng 0,419 của baseline V3 như mốc cố định để đánh giá Fusion sau bổ sung dữ liệu. Phải chấm lại cả năm phương pháp trên cùng phiên bản quan sát mới, trong giới hạn nguồn và quyền quan sát của từng phương pháp.

Nguồn: `experiments/methods/output/benchmark-v3/predictions.json`; `notes/collector-mapping-30cve.md`; `data/public-snapshot/CVE-2023-32243/cpe.json` (versionEndExcluding); `nvd.json` cùng thư mục; `experiments/methods/data/advisory_ranges.json`; `experiments/methods/methods.py`. Xung đột 32243 là dữ kiện của snapshot hiện có, không sửa baseline bằng nhãn lab.

## 3. Vấn đề thiết kế cần ưu tiên rà

### 3.1. Điều kiện áp dụng và bằng chứng tác động đang có chỗ trộn nhau

D-008 chọn mức 2. Tuy nhiên, CVE-2020-12625 đưa `p_browser_executes`, mô tả nguyên văn là browser chạy script (impact), vào `paths.all_of`; CVE-2024-37383 yêu cầu một cú nhấp thực tế. Cần tách thuộc tính triển khai và mô hình tương tác khỏi sự kiện khai thác đã diễn ra. Đây là vấn đề ngữ nghĩa của luật hiện tại, chưa thể kết luận chỉ là thiếu capture.

Cấu trúc này đã được D-030 G5 chấp nhận. Mọi điều chỉnh phải thành quyết định mới, có nguồn chứng minh; không tự xóa điều kiện để tăng recall. Nguồn: `notes/collector-mapping-30cve.md`, các block 12625/37383; D-008, D-030.

### 3.2. Một số điều kiện thuộc đường PoC/fixture cần rà theo cùng tiêu chí

Ví dụ: host nhận DTD của người thử ở 29447; tệp .mo đã đặt ở 2745; quyền ghi PHP cục bộ ở 12640. Một số điều kiện có thể thực sự cần cho đường đang xét, nên không mặc định loại bỏ. Cần phân loại nhất quán thành: thuộc tính triển khai; khả năng giả định của người tấn công/người dùng; fixture của phòng thí nghiệm; bằng chứng tác động.

Phán quyết top-up 6553 đã loại điều kiện PHP filter-wrapper khỏi đường mức 2 vì coi nó thuộc gadget khai thác/mức 3. Sự khác nhau này là căn cứ để kiểm tra tính nhất quán trên toàn bộ tập, không phải bằng chứng mọi điều kiện khó đều sai. Nguồn: mapping 29447/2745/12640; `reviews/Review_mapping_topup_phanquyet_2026-10-17.md`, điểm 6.

### 3.3. Phân loại “20 structural” phụ thuộc bảng tín hiệu đang dùng

Ghi chú U_A thừa nhận chưa có rà soát độc lập về khả năng quan sát. Cụ thể, 6340 ghi trường link nằm ngoài quyền quan sát không đăng nhập, trong khi hợp đồng ngay sau đó là `auth(content-creation)`. Cần kiểm tra trước khi gọi đây là bất khả quan sát; sửa điểm này cũng chưa bảo đảm giải quyết trường hợp vì nhận diện phiên bản còn thiếu.

Nguồn: `notes/u_a-breakdown-2026-10-19.md`, mục 7 và 9; mapping block 6340.

## 4. Khuyến nghị

Ưu tiên một lượt rà ngữ nghĩa điều kiện và quyền quan sát trước khi coi V4 thu thêm năm ca là giải pháp chính. Bắt đầu với **bảy trường hợp baseline TP nhưng Fusion Unknown**: 3440, 8942, 29447, 41773, 42013, 21661, 2745; sau đó áp dụng cùng tiêu chí rà cho toàn bộ bảng để tránh sửa riêng theo nhãn đã thấy. Tập bảy trường hợp được tính trực tiếp từ hai tập TP trong metrics V3; mọi TP của Fusion hiện cũng là TP của baseline.

Sau khi thống nhất cách diễn đạt mức 2, ghi mọi sửa đổi có lý do, khóa một phiên bản mới rồi mới thu thập/chấm V4. Báo cả năm phương pháp trên cùng tập và cùng phiên bản bằng chứng; giữ V3 nguyên trạng. Dữ liệu đã dùng rà luật/đầu dò là dữ liệu phát triển, không được coi là kiểm tra độc lập.

Nếu phương pháp tiếp tục được định vị là lớp xác minh có thể trả Unknown, có thể đề xuất bổ sung đánh giá sai số ở mức coverage tương đương và phân tích sự đánh đổi giữa số cảnh báo đúng, cảnh báo sai và số trường hợp cần người kiểm tra. Đây là đánh giá bổ sung: vẫn giữ recall/F1 toàn tập và chi phí Unknown theo D-026. Muốn đổi mục tiêu thành công hoặc cấu trúc đầu ra phải ghi đề xuất mới và trao đổi với giảng viên; precision=1 từ sáu TP chưa chứng minh ưu thế.

Cơ sở tham khảo cho cách đánh giá có quyền từ chối kết luận: Yonatan Geifman và Ran El-Yaniv, *Selective Classification for Deep Neural Networks*, NeurIPS 2017, [trang công bố gốc](https://proceedings.neurips.cc/paper/2017/hash/4a8423d5e91fda00bb7e46540e2b0cf1-Abstract.html), đã mở kiểm tra ngày 24/10/2026. Chỉ tham khảo khái niệm đánh đổi giữa sai số và coverage; đây là nghiên cứu về mạng nơ-ron, không phải bằng chứng phương pháp CVE của dự án có bảo đảm tương tự và không phải đề xuất phải dùng học máy.

Không sửa báo cáo 19/10, nhãn, snapshot, mapping, mã phương pháp hoặc kết quả V1–V3 trong phiên tư vấn này; không có lần chạy mới.
