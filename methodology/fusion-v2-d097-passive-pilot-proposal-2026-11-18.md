# Đề xuất pilot thu thập identity và version sau D-097

**Trạng thái PROPOSED (D-098, 2026-11-18).** Nghiệm thu offline d096 là mốc kỹ thuật.
Pilot đề xuất chỉ kiểm tra khả năng thu thập identity và version từ metadata HTTP công khai.
Condition và effect nằm ở các giai đoạn nghiên cứu riêng.

## 1. Các điều kiện phải kiểm trước khi thu controls

1. **Nguồn mới phải đi được qua đường nạp thực tế.** `runtime/template_research.py:481–567`
   hiện tạo allowlist từ các artifact đã nạp (advisory, NVD, CPE và README nếu bật).
   `runtime/observation_goal.py:164–171` dùng chính allowlist đó. Chỉ chép tài liệu mới vào
   thư mục CVE rồi tham chiếu từ surface JSON sẽ không đủ. Đề xuất thêm loại artifact
   public documentation riêng vào packet có pin SHA256, với kiểm thử source hợp lệ, sai
   CVE, sai digest và quote thiếu. Giữ vai trò tài liệu tách biệt với advisory xác định range.
   Hàm hiện tại tính SHA256 của artifact để ghi provenance. Đường nạp mới cần đối chiếu bytes
   với SHA256 kỳ vọng trong inventory đã pin, kể cả khi file đổi nhưng đoạn trích vẫn nguyên.
2. **Chốt tiêu chí cho channel B.** `rules/conclusion.py:383–406` chỉ duyệt
   `knowledge.conditions` theo mẫu assertion legacy. `test_phase39_d097_generated_path.py:590–643`
   kiểm B ở CVE có version predicate, còn nhánh `gen_version_observed` chỉ tới kiểm assertion
   ở gate. Vì vậy chọn một CVE với `p_version_observed` đã observable để kiểm cơ chế đợt đầu.
   Nếu muốn đánh giá lợi ích channel mới ở CVE thiếu predicate, cần scope và regression
   riêng từ claim được nhận tới B, có thử product binding và version conflict.
3. **Kiểm trước sự khác biệt với recon.** Đối chiếu ngay một surface với request, trường
   response và fact mà recon đã thu. Cùng fact từ cùng nguồn đánh dấu `duplicate`.
   Thiếu surface đúng scope ghi `not_documented_in_packet` hoặc `outside_access_scope` theo
   lý do có chứng cứ. Một packet thiếu tài liệu chưa đủ kết luận product không thể quan sát.

## 2. Nguồn và địa điểm đề xuất

| Hạng mục | Nguồn | Ghi nhận |
|---|---|---|
| Mô tả surface | Tài liệu vendor/API hoặc mã nguồn upstream của release có liên quan | Product, release, URL/revision, SHA256, đoạn chứng minh trang công khai và trường metadata. Chỉ chọn request đã nằm trong scope cho phép. |
| Hai version controls | Hai capture HTTP đầy đủ từ development instances riêng có build được xác nhận độc lập. Ưu tiên capture đã có đủ provenance. Nếu thiếu, evaluator đề xuất một lần đọc metadata công khai đã duyệt trên từng dev instance. | `affected` và `fixed` có version kỳ vọng riêng, lấy từ sổ build hoặc gói release. Hai response có thể đều chứa metadata hợp lệ. Phân loại affected/fixed dựa trên dải đã pin. |
| Identity controls, nếu kiểm identity | Một development response có metadata của đúng product, một development response của product khác | Hai giá trị kỳ vọng từ inventory evaluator. Kiểm nhận đúng product và từ chối product khác. |
| Kiểm nhánh thiếu field, response dở dang hoặc dummy error page | Response tổng hợp, kiểm offline | `regression-only`. Tách khỏi bộ capture thực dùng để chứng minh độ đúng trên sản phẩm. |
| Đánh giá giá trị bổ sung | Capture thụ động của các instance khác với bộ controls, giữ riêng trước khi chọn candidate | Cùng đầu vào HTTP cho comparator recon và nhánh thử nghiệm, thu thập nhận định chênh lệch theo từng fact. |

Evaluator giữ capture, sổ build và expected values trong kho riêng. Model nhận public packet,
goal và các fact HTTP được phép. Mỗi control lưu request hiệu dụng (method, path, query,
headers, body), response gốc, bằng chứng đầy đủ, nguồn, thời điểm UTC, cách xác lập expected
value độc lập và SHA256. Khi request thực tế khác request của capture, ghi `controls_unavailable`
hoặc mismatch đúng loại. Không sửa metadata của capture để làm chúng khớp.

Danh sách control/development ghi instance ID và chứng cứ độc lập với benchmark.
`q7r`, `vrs` và các capture từ target đã chấm chỉ thuộc lịch sử hoặc chẩn đoán. Dữ liệu giữ
lại để đánh giá không đi vào lời nhắc, repair hoặc lựa chọn matcher. Dữ liệu tổng hợp không
được gắn `kind: capture`.

## 3. Một ứng viên cụ thể để kiểm cơ chế

**CVE-2015-3440, WordPress core, goal `component_version`.** Mapping đang có
`p_version_observed` observable và probe generator trên trang chủ. Tài liệu WordPress cho
thấy `wp_generator()` gắn với `wp_head`, còn `get_the_generator()` có thể trả tên sản phẩm
và version trong metadata HTML/XHTML. Cần pin tài liệu phù hợp release và xác minh metadata
thực xuất hiện trong response dev vì theme và filter ảnh hưởng output.
[Tài liệu `wp_generator()`](https://developer.wordpress.org/reference/functions/wp_generator/)
và [tài liệu `get_the_generator()`](https://developer.wordpress.org/reference/functions/get_the_generator/).

Ứng viên này được chọn vì đã có bản nháp trước đó, có goal và surface dễ kiểm tra.
Mapping cho thấy recon đã đọc cùng generator. Chỉ dùng ca này để đối chiếu cơ chế
(`notes/collector-mapping-30cve.md:173–216`).
Rà lineage cho thấy `b3-wp-3440-vuln` và `b3-wp-3440-fixed` là nguồn trực tiếp của hai clone
đã chấm (`experiments/fusion-v2/arm-u/phase2/plan-phase2.md:49–50`). Nếu dùng dữ liệu cặp này
để chẩn đoán thì ghi rõ cùng lineage. Cần cặp phát triển độc lập cho kiểm định D-098.
`4.2-src` là token HTTP mơ hồ theo mapping frozen, dù hồ sơ build ghi 4.2.0.
Để đánh giá giá trị bổ sung, cần tiếp tục rà nguồn có trích dẫn để chọn trước một surface
công khai, đã được cho phép, có fact mà recon chưa quan sát được. Danh sách 12 CVE ở d095b
là danh sách rà nguồn, chưa phải tập đủ tiêu chuẩn. Nếu chưa tìm được surface như vậy,
báo kết quả rà và để kết luận về đóng góp mở.

## 4. Trình tự và đầu ra bàn giao

1. **Rà nguồn và inventory.** Bàn giao bảng `CVE / goal / surface / nguồn / allowlist /
   recon trùng hay không / control hiện có / thiếu gì`. Điền một ứng viên kiểm cơ chế và tối
   đa một ứng viên đo giá trị bổ sung, nếu có bằng chứng đủ điều kiện. Ghi lý do loại.
2. **Kiểm nạp offline.** Qua đường nạp packet thực tế, cho thấy surface được nhận từ đúng
   tài liệu đã pin và các trường hợp sai bị từ chối. Kiểm tuyên bố về B theo channel sử dụng.
   Đóng băng danh sách controls và dữ liệu đánh giá trước khi thử candidate.
3. **Đối chiếu trên dữ liệu lưu.** Dùng metadata HTTP thụ động trong bộ controls đã chuẩn bị.
   Với version, chứng minh đúng giá trị từng release và đúng product. Với dữ liệu đánh giá,
   báo ba mức riêng là trích đúng fact, fact bổ sung so với recon và B có thay đổi hay không.
   Nếu version rõ hơn nhưng vẫn thiếu precondition thì vẫn có thể là Unknown.

Thời gian 120 giây đang được pin, còn hiệu quả online chưa có số đo. Nếu có phép đo
transport riêng sau này, theo dõi số timeout, latency và retry theo cùng protocol, tách khỏi
số fact tăng thêm. Pilot cơ chế trên một ca chỉ cho bằng chứng về đường dữ liệu của ca đó.

Đề xuất này giao một thiết kế thu và kiểm metadata thụ động. Đợt soạn thảo chỉ dựa trên
kiểm tĩnh, chưa thu capture mới hoặc phát sinh kết quả pilot.
