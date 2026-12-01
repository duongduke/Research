# Rà tính hợp lý của Fusion v2 ở d103 — 2026-11-30

Lượt rà dựa trên context, quyết định, code tạo prompt, skill và artifact đã lưu. Các nhận xét dưới đây là kết quả review và đề xuất cho người nghiên cứu xem xét. Chưa sửa phương pháp, runtime hoặc kết quả lịch sử.

Số liệu d103 đã được đối chiếu trong lượt đọc trước và reviewer kiểm lại từ dự đoán theo ca. Hai profile tools-on có 15 TP, 14 TN, 0 FP, 14 U_A, 20 U_N, recall 0.5172, F1 0.6818 và coverage 0.4603. Cả 63 ca của từng profile đều completed. Mối quan tâm lớn nằm ở việc điểm số hỗ trợ được kết luận khoa học nào. [Bảng d103](D:/ADMIN/Documents/do_an_tot_nghiep/experiments/fusion-v2/arm-u/benchmark-n63/n63-final-d103-2026-11-26/metrics-9rows-d103.md)

**1. Ưu tiên cao — N=63 đã được dùng để phát triển và xác minh các cải tiến.**

D-097 đã ghi N63 là development/diagnostic data. Sau các lần đo, nhóm bổ sung probe và template nhắm vào ca Unknown. D-104 dùng chính amh/s8k/24w để xác minh check trước khi chấm lại những ca đó. Đây là bằng chứng về cải tiến trên tập phát triển. Việc tách nhãn khỏi scanner giúp bảo vệ đầu vào, còn các lựa chọn phương pháp sau khi xem kết quả vẫn tạo quan hệ phụ thuộc với tập đánh giá. [D-097](D:/ADMIN/Documents/do_an_tot_nghiep/context/DECISIONS.md:2011) · [D-104](D:/ADMIN/Documents/do_an_tot_nghiep/context/DECISIONS.md:2220)

Đề xuất ghi N63 là tập phát triển và hồi quy trong báo cáo cuối. Khi mở rộng dữ liệu, chọn tập đánh giá độc lập trước khi chỉnh skill, probe, matcher hoặc ngân sách. Các bản lỗi, bản vá và cấu hình của cùng CVE cần nằm cùng phía của phép chia, đồng thời ghi quan hệ nguồn giữa các clone. Số CVE tăng chỉ giúp đánh giá tổng quát hóa khi vai trò phát triển và đánh giá được định nghĩa từ đầu.

**2. Hiệu chỉnh theo trao đổi người dùng — Đánh giá toàn phương pháp bao gồm cách phương pháp lựa chọn dữ liệu.**

Người dùng làm rõ rằng các phương pháp được tiếp cận dữ liệu đầy đủ, còn từng phương pháp quyết định nguồn nào tham gia kết luận theo thiết kế của nó. CPE-only dùng CPE, advisory-only dùng advisory, Fusion v2 chủ động phối hợp thêm bằng chứng. Khai thác được nhiều thông tin hợp lệ hơn là một lợi ích của toàn phương pháp. Mức dữ liệu thực sự sử dụng khác nhau tự nó chưa xác lập bất công bằng. Review trước đã diễn giải sự khác biệt đó quá rộng. Tài liệu phương pháp cũng đã cho phép v2 chủ động thu thêm evidence trong quyền được cấp. [Thiết kế benchmark](D:/ADMIN/Documents/do_an_tot_nghiep/methodology/fusion-v2-agent-system-2026-10-31.md:326)

Phép so sánh toàn phương pháp cần mô tả quyền truy cập và điều kiện cung cấp dữ liệu cho các bên. D103 là authenticated arm theo D-110, còn neo unauth là 11 TP. Những phạm vi đó cần hiện rõ trong bảng. Với template và probe do engineer bổ sung sau khi xem N63, vấn đề phát triển trên tập đánh giá được ghi ở mục 1 vẫn cần xử lý. Template do người viết có thể là thành phần hợp lệ khi được xây dựng trên dữ liệu phát triển và đóng băng trước đánh giá độc lập. Tương tự, chuyển thao tác sửa sang LLM lúc chạy vẫn cần kiểm nguồn few-shot, control và phản hồi evaluator. [D-110](D:/ADMIN/Documents/do_an_tot_nghiep/context/DECISIONS.md:2348) · [Cách diễn giải trong D-115](D:/ADMIN/Documents/do_an_tot_nghiep/context/DECISIONS.md:2485)

Nếu luận văn muốn lượng hóa lợi ích riêng của LLM, số agent hoặc bộ kết luận, một phép đối chiếu cùng evidence có thể hỗ trợ attribution. Đó là câu hỏi thành phần bổ sung cho so sánh toàn pipeline. Replay cùng evidence chỉ đánh giá diễn giải có điều kiện theo trace đã có, nên phần giá trị của planner cần một thiết kế khác. D-071 đã có đề xuất liên quan. [D-071](D:/ADMIN/Documents/do_an_tot_nghiep/context/DECISIONS.md:1278)

**3. Ưu tiên cao — Phép thử D-115 để lộ trạng thái ca và có lời gợi ý sát đáp án.**

Runner định nghĩa case_id có hậu tố `__vuln` rồi đưa case_id đó vào prompt. Trong tác vụ phân biệt target-safe, template-insufficient và environment, hậu tố này tiết lộ thông tin về trạng thái mục tiêu. Trường expected_mode được giữ evaluator-side vẫn chưa làm prompt thành một phép thử mù. Đây là phát hiện ở bài thử D-115 riêng. Chưa có căn cứ từ phát hiện này để kết luận scanner d103 nhận GT. [Runner](D:/ADMIN/Documents/do_an_tot_nghiep/experiments/fusion-v2/arm-u/benchmark-n63/d115-capability-2026-11-27/run_d115_capability.py:133)

21661 có trong few-shot. Với 41773, mô tả template đầu vào đã nêu chính chẩn đoán ingress cần tìm. Do đó, cụm “held-out 2/2” chỉ có nghĩa hai ca vắng khỏi danh sách few-shot, và còn yếu khi dùng làm bằng chứng cho chẩn đoán độc lập trên CVE chưa gặp. Đây cũng là bài thử standalone sau d103, chưa được wire vào runtime d103. [Giới hạn được ghi trong NOTE](D:/ADMIN/Documents/do_an_tot_nghiep/experiments/fusion-v2/arm-u/benchmark-n63/offline-review/NOTE-d115-skill-and-capability-check-2026-11-27.md:115)

Đề xuất dùng định danh trung tính ở cả prompt và tên artifact, kiểm lời gợi ý gắn với riêng môi trường đánh giá và chốt bộ câu hỏi cùng đáp án trước khi thử. Trong luận văn, mô tả D-115 như một capability check nhỏ trên saved responses, ghi đầy đủ nguồn trợ giúp đầu vào.

**4. Ưu tiên vừa — Skill D-115 có ví dụ dạy một kết quả chưa được đo xác nhận.**

Ví dụ 21661 khẳng định việc thay tham số rồi giữ các matcher còn lại làm xuất hiện signature stock. B3-lite sau đó cho 500/no-match ở cả hai trạng thái và ghi việc giữ matcher là lý do fix không đủ. Vì skill đã chứa lời khẳng định đó, thất bại cần được xem xét ở cả chất lượng ví dụ hướng dẫn và khả năng của model. [Skill](D:/ADMIN/Documents/do_an_tot_nghiep/experiments/fusion-v2/skills/template-diagnosis.md:125) · [Kết quả B3-lite](D:/ADMIN/Documents/do_an_tot_nghiep/experiments/fusion-v2/arm-u/benchmark-n63/offline-review/TARGETED-D115-B3LITE-2026-11-27.md:69)

Đề xuất ghi erratum cho ví dụ và đáp án tham chiếu trước khi dùng skill ở một revision mới. Kết quả 0/2 xác nhận hai đề xuất cụ thể đã thất bại trong phép thử này. Những câu như “fix one-shot không chuyển được” hoặc “chỉ có thể biết tín hiệu qua GT” mạnh hơn bằng chứng từ hai ca.

**5. Ưu tiên vừa — Có chỗ đánh đồng kiểm định precondition với phân biệt bản lỗi và bản vá.**

D-097 quy định condition được kiểm theo trạng thái của condition. D-105 lại loại `p_eael_nonce_unauth` vì nonce xuất hiện trên cả affected và fixed. Mapping định nghĩa predicate này là khả năng lấy nonce khi chưa xác thực. Hai phiên bản cùng thỏa điều kiện đó vẫn phù hợp với ngữ nghĩa predicate. Phần khác biệt về bản vá nằm ở `B` hoặc ở điều kiện khác. [D-097](D:/ADMIN/Documents/do_an_tot_nghiep/context/DECISIONS.md:2034) · [D-105](D:/ADMIN/Documents/do_an_tot_nghiep/context/DECISIONS.md:2244) · [Mapping](D:/ADMIN/Documents/do_an_tot_nghiep/notes/collector-mapping-30cve.md:1980)

Đề xuất rà lại yêu cầu đối chứng theo từng claim. Identity cần đúng/sai product, version cần giá trị trích đúng trên cả hai release, condition cần trạng thái điều kiện có/vắng với truth độc lập, và effect cần witness phù hợp. Predicate nonce vẫn pending cho tới khi có bộ đối chứng và quyền quan sát thích hợp. Việc một precondition đúng cũng chưa đủ để suy Applicable.

**6. Ưu tiên cao về claim — Điểm 15 TP chưa cung cấp bằng chứng lợi ích cho generation hoặc chẩn đoán D-115 trong runtime.**

D103 có 23 ca missing kết thúc insufficient_sources và model_called=0. V2-on và v2-on-nogen có cùng kết quả. Skill D-115 được thêm sau freeze và bài thử của nó không sửa runtime d103. Các thành phần đã triển khai khác vẫn sử dụng LLM, nhưng lợi ích riêng của LLM hoặc số agent cần được tách khỏi công cụ và rule bằng một đối chứng thích hợp. [Funnel và bảng số](D:/ADMIN/Documents/do_an_tot_nghiep/experiments/fusion-v2/arm-u/benchmark-n63/n63-final-d103-2026-11-26/RUN-REPORT-D103-2026-11-26.md:115) · [Trạng thái D-115](D:/ADMIN/Documents/do_an_tot_nghiep/experiments/fusion-v2/arm-u/benchmark-n63/offline-review/NOTE-d115-skill-and-capability-check-2026-11-27.md:139)

Đề xuất phát biểu riêng kết quả hệ thống d103, khả năng chẩn đoán offline và câu hỏi generation còn mở. D-116 đang PROPOSED. Phép đánh giá generation trong tương lai cần kiểm vai trò của control và tập đánh giá trước khi thực thi, để quyền truy cập nhãn của validator được kiểm soát rõ.

**7. Ưu tiên vừa — Chưa đủ cơ sở cho khái quát hóa hoặc tuyên bố độ chính xác hoàn hảo.**

D103 đo một lần mỗi ca với provider có biến thiên. N63 gồm 30 CVE và nhiều trạng thái chung product/CVE. Kết quả 0 FP được quan sát ở cohort này, còn 34/63 ca trả Unknown, gồm 14 ca dương. Precision 1.0 cần đi kèm số lượng dự đoán, recall và coverage. `FN_def=0` chỉ đếm nhãn âm sai xác định, trong khi 14 ca dương chưa được phát hiện nằm ở U_A. Code metrics đã giữ U_A trong mẫu số recall và F1. [Định nghĩa metric](D:/ADMIN/Documents/do_an_tot_nghiep/experiments/methods/metrics.py:17) · [Giới hạn số đo](D:/ADMIN/Documents/do_an_tot_nghiep/experiments/fusion-v2/arm-u/benchmark-n63/n63-final-d103-2026-11-26/RUN-REPORT-D103-2026-11-26.md:246)

Đề xuất báo số tuyệt đối cùng metric, mô tả cấu trúc nhóm theo CVE và giới hạn độ ổn định của một lượt đo. Số lần lặp và cách tính bất định cần được chọn trước phép đánh giá mới, phù hợp với đơn vị độc lập.

**Những điểm tài liệu và custody cần khép khi viết báo cáo.**

- RUN-REPORT nói v2 “remain below” nhóm level-1 dù các số .5172/.6818 cao hơn .4483/.5909. Bảng số và JSON nhất quán, câu diễn giải cần erratum. [Đoạn mô tả](D:/ADMIN/Documents/do_an_tot_nghiep/experiments/fusion-v2/arm-u/benchmark-n63/n63-final-d103-2026-11-26/RUN-REPORT-D103-2026-11-26.md:150)
- Báo cáo ghi state snapshot của profile sau ghi đè raw của profile trước. Ledger còn lại vẫn có giá trị, nhưng khả năng kiểm lại riêng từng restore bị giới hạn bởi bytes đã mất. Phép đo mới cần đường dẫn state theo profile và attempt. [Giới hạn custody](D:/ADMIN/Documents/do_an_tot_nghiep/experiments/fusion-v2/arm-u/benchmark-n63/n63-final-d103-2026-11-26/RUN-REPORT-D103-2026-11-26.md:262)
- PROJECT.md còn ghi mục tiêu chưa được chọn và phương pháp khai thác chưa được thống nhất từ tháng 9. Khi viết luận văn cần đối chiếu RQ, access model và phạm vi hiện hành với D-072, D-110 và các quyết định sau đó. [PROJECT](D:/ADMIN/Documents/do_an_tot_nghiep/context/PROJECT.md:5)

Ưu tiên xử lý là hiệu chỉnh claim và các ví dụ hướng dẫn, định nghĩa đối chứng cho attribution, rồi chốt tập đánh giá độc lập trước vòng mở rộng. Thêm CVE và tăng TP sẽ có ý nghĩa khoa học rõ hơn khi những điều kiện này được xác lập.
