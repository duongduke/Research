# Rà soát và dự thảo lộ trình cải tiến Fusion v2 — 2026-11-19

## Mốc để đánh giá

- **d095b là lượt N=63 đã đo.** Trên cùng 29 ca `Applicable`, `nuclei_only` có 10 TP, recall 0.3448 và coverage 0.1587. `v2-on` có 8 TP, recall 0.2759, 13 TN và coverage 0.3333. Cả hai có 0 FP ở lượt này. CPE-only và patch-only có recall 0.4483 từ lượt được reuse, `v2-off` là historical.
- **d097 là revision kỹ thuật hiện hành.** D-072 tách affected range (`B`) và điều kiện áp dụng (`P_i`). D-093 cho recon và Nuclei chạy song song, D-091/D-095 khôi phục scope 17 template, D-092/D-094 ràng chất lượng bằng chứng impact. D-097 cải thiện luồng sinh, gate và validation theo loại claim. Loader `public_doc` và provenance phát hành đã kiểm offline. Các cải tiến offline sau d095b chưa có kết quả N=63 mới.
- **Dư địa nằm ở cả ca đã có template.** Trong 42 verdict `Unknown` của `v2-on`, 32 có `B=Unknown` và 10 có `B=True`. Riêng 21 ca dương trả `Unknown`, 12 thiếu `B` và 9 có `B=True` nhưng còn thiếu `P_i`. Theo catalog, 11 ca đã có template `approved`, 9 thuộc `missing` và 1 `out_of_scope`.
- **Các ước lượng 11/13/16 TP là kịch bản.** Một ca có thể vướng nhiều chỗ và một số đề xuất đổi điều kiện đo. Lượt d095b cũng chỉ có một lần chạy cho mỗi profile. Từng lợi ích cần được đo và gán nguyên nhân trước khi cộng dồn.

Nguồn nội bộ: [rà số đo và TP sets](Ra_soat_d095b_ket_qua_va_dien_giai_2026-11-18.md), [phân rã `B`/`P_i`](Ra_soat_du_dia_generation_N63_2026-11-18.md), [mốc phát hành và handoff](../context/CURRENT_STATE.md), [quyết định và scope](../context/DECISIONS.md).

## Từng nhóm cải tiến nhằm giải quyết gì

| Nhóm | Mục tiêu và việc cần kiểm trước |
|---|---|
| **Robustness của đánh giá** | Khôi phục khả năng đi đến verdict hợp lệ khi provider, planner, verifier hoặc adapter gặp lỗi. Ở `v2-on`, lỗi 6553 active là verifier timeout. Một số partial có dấu vết planner, số khác cần đọc trace sâu hơn. `finish_reason=length` được ghi ở 6553 fixed của `v2-on-nogen`. Các lỗi 30 giây của drafter thuộc một luồng khác. Kiểm riêng trạng thái ca và trạng thái từng tool để phát hiện lỗi ẩn sau `completed`. |
| **Ba ca 21661, 41773, 2745** | Rà evidence đã lưu để tìm tầng mất tín hiệu. 21661 có khác biệt giữa request stock và fixture cần phân loại. 41773 có response 400 qua ingress, cần giữ thông tin môi trường khi diễn giải. 2745 cần xác định `no-match` là kết quả của tool hay của tầng ghi/diễn giải kết quả. Mỗi ca là một giả thuyết chẩn đoán, chưa có số TP thu hồi. |
| **6553 và chất lượng bằng chứng** | Tách lỗi verifier/capture completeness khỏi ý nghĩa của tín hiệu reachability. Reachability version-invariant chỉ xác nhận đường tiếp cận. Rà các artifact đã lưu để biết chính xác chúng chứng minh được gì. Đề xuất dùng một lệnh phía đích là thử RCE và nằm ngoài công việc chẩn đoán offline này. |
| **G7 và các probe pending** | Thu hồi giá trị từ các probe có tín hiệu phân biệt được qua đối chứng độc lập. Ưu tiên theo từng predicate và số ca thực sự có thể đóng `B` hoặc `P_i`. Phân biệt tín hiệu âm rõ ràng và thiếu quan sát. Việc đổi `validation_status` hoặc refreeze mapping cần quyết định mới. Khi đầu vào thay đổi, ghi rõ phương pháp nào được dùng fact mới. |
| **28000** | Xác định precondition đủ để kết luận. Trace đã ghi `B=True` từ version. Việc còn mở là bằng chứng cho `P_i` và cách biểu diễn trạng thái mơ hồ. |
| **WPScan** | Tìm nguyên nhân 0 call và đánh giá liệu metadata công khai từ specialist có bổ sung fact ngoài recon. Chỉ tăng số call chưa chứng minh giá trị. Một phép so sánh cần ghi fact thêm được, chi phí và điều kiện dùng dữ liệu. |
| **Generation** | Làm rõ ba tầng: đến được draft, đến được admission và có fact bổ sung. d095b có 23 lượt gọi trên 12 CVE thiếu template trong cohort, gồm 7 YAML thật bị gate chặn, 11 pending không YAML và 5 timeout. D-097 đã pin timeout drafter 120 giây offline. Một pilot cần nguồn đủ rõ, đối chứng độc lập, và so cùng input với recon, `v2-on-nogen` và extractor đơn giản khi thích hợp. |
| **Generation theo condition** | Kiểm khả năng điền vào `P_i` mà recon đang để pending. Ví dụ 6340/32243/3704 thuộc `approved`, trong khi nhánh hiện tại chỉ xét `missing`. Riêng 6340 còn thiếu `B`. Cần kiểm đường đi đến goal, semantically valid True/False/Unknown và mức độ đủ để đổi verdict. Pilot condition sẽ cần quyết định riêng nếu mở rộng phạm vi D-098 hoặc trigger hiện hành. |
| **Authenticated và các thay đổi môi trường** | Đánh giá câu hỏi riêng về hiệu quả khi điều kiện truy cập khác D-067. Kết quả authenticated hoặc thay đổi đường ingress thuộc cấu hình đánh giá riêng. Giữ N=63 unauth làm mốc chính của phép so sánh hiện hành. |

## Thứ tự đề xuất

| Giai đoạn | Công việc | Kết quả cần có để đi tiếp |
|---|---|---|
| **0. Chốt mốc và bản đồ lỗi** | Dùng d095b để đọc verdict, evidence và lỗi theo ca. Dùng d097 làm mốc code. Ghi theo từng tầng: vận hành, tool/capture/tích hợp, `B`, `P_i`, chất lượng witness và giới hạn access. | Một bảng ca có dẫn chứng, giả thuyết và mức chắc chắn. Giữ nguyên GT, cohort, metrics và lịch sử các lượt đo. |
| **1. Ổn định luồng hiện có** | Chẩn đoán 1 error và 4 partial của `v2-on`, dùng `nogen` để đối chiếu. Rà offline 21661/41773/2745, 6553 và 28000. Tách các lỗi code đã chứng minh khỏi khoảng trống bằng chứng. | Backlog sửa nhỏ, mỗi mục có nguyên nhân, test offline phù hợp và tiêu chí xử lý lỗi. Đo số lỗi/partial và chất lượng trace trước khi bàn đến TP. |
| **2. Cải thiện dữ kiện trong phạm vi hiện tại** | Ưu tiên G7 theo predicate và mức tác động, rà missing `B`/`P_i` của các ca đã approved, xác định khả năng đóng góp của metadata từ WPScan. Dùng đối chứng độc lập với bảng chấm. | Danh sách fact có thể kiểm chứng cùng nguồn, quan sát âm/dương và tác động tiềm năng. Mỗi thay đổi mapping hoặc input đánh giá có đề xuất decision trước khi áp dụng. |
| **3. Kiểm đóng góp của template tự sinh** | Rà cơ chế trên dữ liệu trơ hoặc metadata đã lưu. Một pilot version có thể kiểm khả năng trích xuất. Kiểm fact bổ sung bằng hold-out đã chốt tiêu chí trước. Rà condition theo `P_i` và phạm vi trigger. Giai đoạn này có thể chuẩn bị song song với giai đoạn 2. | Báo riêng `draft thật → admit → thực thi → fact đúng → fact bổ sung → delta B/P_i → delta verdict`, cùng chi phí. Ghi rõ nếu chưa có ứng viên hay đối chứng phù hợp. Chỉ đưa generation vào phép đo đóng góp khi có căn cứ từ pilot. |
| **4. Đánh giá tổng hợp trên N=63** | Sau khi chốt revision và các sửa đổi đủ điều kiện, chuẩn bị so sánh ghép cặp cho toàn bộ cohort trong scope unauth, gồm cả nhóm đã có và chưa có template. Các câu hỏi hold-out/auth có phép đo riêng. | Báo TP/FP/TN, recall, F1, coverage, Unknown và error/partial theo profile. Đối chiếu từng ca đổi verdict, theo `B`/`P_i` và nguồn fact. So `on` với `nogen` cùng bản để xác định phần đóng góp của generation nếu đủ điều kiện. |

Phép đo N=63 của các sửa đổi đã kiểm có thể được chuẩn bị độc lập với pilot generation. Nếu pilot còn thiếu dữ liệu, vẫn có thể đánh giá các thay đổi vận hành hoặc evidence đủ điều kiện và ghi rõ phạm vi kết luận. Dự thảo này là thứ tự nghiên cứu. Các quyết định về validation, access, scope và giao thức benchmark vẫn ở trạng thái hiện hành.
