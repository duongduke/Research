# Rà soát lại vai trò Nuclei: engine, template và mức bằng chứng

Ngày: 29/10/2026. Theo yêu cầu người dùng xem lại việc gọi Nuclei là tool khai thác mức 3. Kết luận: **không gán mức 3 cho toàn bộ Nuclei**. Các review ngày 28/10 và D-051 đã nêu đúng nhưng khung kết luận/handoff/README vẫn tái tạo cách gọi sai; lượt này sửa các tài liệu tổng hợp đang được dùng. Không chạy scanner, sửa template hay đổi cách chấm.

## 1. Ba đối tượng phải phân biệt

| Đối tượng | Nội dung |
|---|---|
| Engine Nuclei | Thực thi kiểm tra theo template: request, trích xuất dữ liệu, điều kiện matcher và flow. Tên công cụ không quyết định độ sâu bằng chứng. |
| Template | Quy định phép kiểm và tiêu chí khớp. Có thể nhận diện phiên bản, kiểm cấu hình/điều kiện, quan sát tác động hoặc kết hợp nhiều nhánh. Template có thể thực hiện khai thác; dùng YAML không làm thao tác đó trở thành không khai thác. |
| Một lượt chạy/match | Chỉ chứng minh điều kiện thực sự được kiểm và khớp trong lượt đó. Phải đọc nhánh đã chạy và raw response; tên RCE/priv-esc, tag exploit hoặc quyền được phép chạy không chứng minh tác động đã xảy ra. |

Nguồn chính thức: [Nuclei overview](https://docs.projectdiscovery.io/opensource/nuclei/overview), [Matchers](https://docs.projectdiscovery.io/templates/reference/matchers), [Helper functions](https://docs.projectdiscovery.io/templates/reference/helper-functions). Tài liệu mô tả scanner dựa trên template, các phép so phản hồi và helper `compare_versions`; không cung cấp phép đồng nhất engine với mức 3 của đồ án.

## 2. Mức 1–3 áp vào bằng chứng cụ thể

- Mức 1: đối chiếu sản phẩm/phiên bản với dải bị ảnh hưởng.
- Mức 2: đủ bằng chứng cho affected build và các điều kiện triển khai trong phạm vi applicability đã định nghĩa. Chỉ một option bật hoặc một route có mặt chưa mặc định đủ.
- Mức 3: quan sát được tác động của đường khai thác cụ thể. Có thể là disclosure/LFI hoặc thay đổi dữ liệu; không bắt buộc là RCE. Gửi payload hay match HTTP200/body pattern riêng lẻ không đủ xác nhận mọi tác động trong tên CVE.

Mức 3 không bắt buộc phải trích được exact version riêng nếu tác động đã được xác nhận trực tiếp. Ngược lại, template được cho phép gửi payload khai thác nhưng khớp nhánh version thì kết quả đó vẫn là bằng chứng phiên bản. Một số signature động chưa đủ để xếp chắc vào mức 2/3; không ép mọi match vào ba nhóm như thể đã audit đầy đủ.

## 3. Đối chiếu template và raw record đã pin

| CVE | Điều đã xác minh trong corpus/run | Mức khẳng định được phép |
|---|---|---|
| 28000 | Template dòng 36 là flow OR; nhánh đầu đọc readme và compare_versions. Raw V11 được kế thừa V12 khớp GET readme, trích 6.3.0.1. | Bằng chứng phiên bản; không xác nhận leo quyền/tạo tài khoản. |
| 6553 | Hai raw V12 khớp heartbeat; matcher yêu cầu body rỗng/200/không có chuỗi lỗi quy định. | Signature động; không kiểm chứng thực thi mã. Không tự gọi đầy đủ mức 2 hoặc mức 3. |
| 41773 | Raw V11 kế thừa V12 ghi matcher-name LFI, đọc nội dung tệp; template có các nhánh tác động khác nhau. | File disclosure/LFI trong lượt đó; không phải xác nhận RCE. Đây là ví dụ tác động có thể thuộc mức 3 mà không thực thi lệnh. |
| 25213 | Raw ghi POST connector và phản hồi chấp nhận upload `poc.txt`. | Phản hồi chấp nhận upload; không suy thực thi PHP/RCE từ tên template. |
| 23752 | GET config API, matcher JSON200 có cấu trúc links/attributes; không đòi canary/secret cụ thể. | Kiểm đường disclosure, không mặc định chứng minh một secret cụ thể. Fusion dùng cùng request nên phải mô tả thao tác nhất quán. |

Nguồn templates: `experiments/methods/nuclei/templates/CVE-{2024-28000,2023-6553,2021-41773,2020-25213,2023-23752}.yaml`. Raw lần lượt tại `scans-v11/CVE-2024-28000__vuln/nuclei.jsonl`, `scans-v12/CVE-2023-6553__1_3_7_{active,inactive}/nuclei.jsonl`, `scans-v11/CVE-2021-41773__weakened_249/nuclei.jsonl`, `scans-v11/CVE-2020-25213__vuln/nuclei.jsonl`, `scans/CVE-2023-23752__4_2_7_default/nuclei.jsonl` (cùng gốc nuclei).

V12 vẫn là **11 match/TP cases thuộc 10 CVE ID**, recall .34375, FP0 quan sát. Không đổi `matched→Applicable / còn lại→Unknown`. Các số đo so nhãn benchmark không tự chứng nhận bằng chứng khai thác của matcher. Không có phép đếm mới “bao nhiêu match đạt từng mức” trong lượt này.

## 4. Hệ quả cho cách so sánh và diễn giải đóng góp

Giữ bộ sáu phương pháp: **ba đối chiếu phiên bản + hai suy luận điều kiện + một scanner theo template**. Nuclei là baseline riêng với bằng chứng hỗn hợp, không phải đại diện tự động cho nấc 3.

So sánh cần công bố cùng ca, template snapshot, trạng thái triển khai, thông tin/credential được cấp, thao tác được phép, request đã chạy và matcher. Không dùng đối lập “Fusion không khai thác còn Nuclei phải khai thác” để giải thích R .25 và .34375. D-051 đã loại suy luận nhân quả đó: các gain V12 nằm trong nhóm template vốn được phép ở V10.

“Nuclei là prober nên không ăn facts / Arm S không giúp nó” cũng quá rộng. **Hàm nuclei_only hiện tại chỉ đọc scan record đã lưu**, nên thêm server facts vào harness không đổi cột này. Đó là hợp đồng triển khai benchmark, không phải giới hạn lý thuyết của engine. Tài liệu chính thức cho phép template logic/trích xuất/biến và các phép so phiên bản; không có căn cứ tuyên bố Nuclei không thể kiểm version+config hoặc biểu đạt phép kiểm tương đương trong một cấu hình khác.

Đóng góp phải được đánh giá ở mô hình điều kiện, nguồn bằng chứng, xử lý Unknown, provenance và kết quả đối chứng. Không dựa vào việc dùng Python thay vì engine template hoặc tự nhận Fusion là phương pháp mức 2 duy nhất. Nếu viết/sửa template hay cấp server facts/credential cho scanner để so sánh mới, đó là cấu hình riêng cần quyết định và đóng băng trước đánh giá; chưa làm trong lượt này.

## 5. Những tài liệu đã sửa và các neo giữ nguyên

- `notes/research-conclusion-2026-10-28.md`: đính chính có ngày; bỏ hàng “nấc3=khai thác=Nuclei”, bỏ đối lập exploitation/applicability và giới hạn engine giả định. Tách cơ chế khỏi mô hình truy cập; giữ Arm S chưa đo và không hứa recall tăng.
- `notes/method-set-provenance-2026-10-27.md`: gọi baseline template/mức hỗn hợp, cập nhật hàng nguồn V12 và ghi rõ V10/V11 lịch sử.
- `context/HANDOFF-NEXT-PHASE-2026-10-28.md`: đính chính các nhãn level-3/exploit-scanner/ceiling còn sót, không đổi quyền D-049.
- `experiments/methods/README.md`: phân biệt lịch sử V10/V11 và baseline V12 theo D-051; ghi giới hạn của harness thay vì gán cho engine. Không đổi default runtime/code.

D-049 và run-note cũ giữ lịch sử; D-051 reporting qualification tiếp tục có hiệu lực. Metadata như exploit-shaped/scanned_exploit/template_type phản ánh phân nhóm thao tác/quyền thử nghiệm lịch sử, không phải chứng nhận bằng chứng mức 3 của từng hit. Không sửa chúng trong input đã đóng băng.

Hash mapping, cases, V12 metrics/predictions và spec collector D-055 được kiểm trước/sau và giữ nguyên. Không sửa `legacy/` hoặc `context/CODEX_HANDOFF.md`. Không thay số liệu, labels, rule, observation, template hay protocol đã đóng băng; không chạy thí nghiệm.
