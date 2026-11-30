# Rà soát D-075 native và bước tiếp theo

Ngày rà 2026-11-11. Chỉ đọc workspace, không truy cập lab, không chạy benchmark hoặc thay đổi quyết định đã chấp nhận.

## Kết quả đã kiểm

- Đối chiếu độc lập 49/49 checksum trong `experiments/fusion-v2/arm-u/benchmark-n63/offline-review/D075-native-24917/` và 17/17 file source/config trong pilot freeze. Các tên dump có dấu hai chấm được đối chiếu theo tên portable của Windows.
- Report và ledger của `s7h` ghi DeepSeek chọn `observe_plugin_readme_version` rồi `nuclei_24917`, runner `subprocess-nuclei`, claim True được chấp nhận và verdict Applicable. `scm` chỉ chạy readme rồi kết luận NA-a từ B=False. Không trộn kết quả standalone vào verdict.
- Hai gate đã được sửa trong source: draft qua gate offline chỉ tạo action ở transport fake, và trace phân biệt fixture/draft HTTP với runner native. Con số 501 test là kết quả do agent triển khai báo; reviewer không chạy lại pytest trong môi trường Windows này.
- No-match trên `scm` đã có raw native ở lượt standalone và kiểm đường claim Unknown trên fixture. Chưa có lượt native no-match xuyên suốt assess. Có thể bổ sung replay raw native qua adapter/worker/verifier/ledger; không cần thêm chế độ CLI ép planner chỉ để đóng điểm này.

## Giới hạn cần giữ rõ

- Catalog có một template approved là 24917. Nhánh missing dùng `find_draft` đọc YAML có sẵn, không có bước model nghiên cứu nguồn rồi sinh ứng viên. Draft hợp lệ vẫn fixture-only và chạy qua HTTP adapter, không phải native Nuclei.
- Coordinator vẫn dispatch tuần tự một task mỗi vòng. D-075 mô tả hai nhánh ban đầu độc lập; đây còn là khoảng cách thiết kế/triển khai, không phải lỗi của kết quả pilot.
- `cli.py::_assess_case_id` vẫn chọn metadata từ bộ case; không có case-id thì lấy case đầu theo thứ tự. Pilot có case-id tường minh và dùng view lọc nhãn. Chưa chứng minh đường sản phẩm nhận URL+CVE bất kỳ độc lập dữ liệu đánh giá.
- README native §4 công khai hai attempt lỗi harness đã bị xóa. Không phủ nhận hai kết quả hiện có, nhưng không thể tuyên bố còn đầy đủ raw mọi attempt. Các lượt tới phải giữ lỗi và lượt thử lại dưới ID riêng.
- `s7h` có verifier timeout rồi retry thành công. Completed không có nghĩa chưa từng lỗi.
- Pilot freeze chỉ pin 17 file. Một benchmark mới cần manifest bao phủ runtime/adapters/rules/skills/model config, catalog, request scope và state/cohort.

## Khuyến nghị, chưa phải quyết định mới

Chấp nhận mốc native 24917 đã đạt. Không ép ca vá gọi Nuclei trong lượt planner tự do. Không coi gate H chưa bật, việc chưa đo recall, hoặc việc chưa có native draft là các blocker chung cho mọi đánh giá: có thể đánh giá phiên bản hiện tại với phạm vi khai báo và manifest mới.

Tuy nhiên, nếu mục tiêu là đánh giá đầy đủ D-075, chưa nên chạy thêm cả N=63 chỉ để đo lại catalog một template. Ưu tiên hoàn thiện nhánh nghiên cứu/sinh template và admission native dưới profile được phép, kiểm qua capture và đối chứng, đồng thời ghi rõ phần scheduler/specialist còn thiếu. Không yêu cầu một ứng viên phải tăng recall mới được coi là triển khai đúng. Ca version-check 1001000 chỉ chứng minh cơ chế, không chứng minh bằng chứng bổ sung.

Tách hai thí nghiệm sau này: frozen approved-template để đo bản có tool so với cùng bản tắt tool; nhánh sinh template để đo riêng khả năng tạo và sử dụng ứng viên. Nếu so sáu baseline qua ingress, phải thu lại quan sát theo protocol tương ứng. Kết quả lịch sử chấm lại vẫn là lịch sử; nguồn CPE/advisory/patch không tự phát request target, nên cần ghi rõ public snapshot và nguồn identity/version dùng cho từng phương pháp.

Giữ D-069/D-080, mapping, GT, metrics và policy payload đã chấp nhận. Hoàn thiện chương trình không tự cấp quyền cho request hoặc suy luận ngoài phạm vi.
