# Khuyến nghị về nguồn dữ liệu và cách triển khai Arm S

Ngày: 28/10/2026. Phạm vi: trả lời câu hỏi “nên như nào?” sau khi người dùng gửi lập luận Arm S chỉ dùng registry, không cần VM. Đây là **đề xuất thảo luận**, không phải phê duyệt thu thập, sửa phương pháp hay chạy benchmark. Ghi tại D-052 PROPOSED; D-040/D-047/D-051 và các artifact đã đóng băng giữ nguyên.

## 1. Khuyến nghị

Với mục tiêu quan sát từ phía server, nên dùng chuỗi **thu thập chỉ đọc từ đúng triển khai → lưu bằng chứng gốc → đóng băng → đánh giá offline**. Chỉ cần bộ thu thập phục vụ lab và những điều kiện được phép, không cần xây thêm một sản phẩm quét server tổng quát. Tool MVP vẫn theo mô hình user-mode của D-040.

Bằng chứng nội bộ đã lưu có thể tái sử dụng nếu truy được nguồn, trạng thái và instance. Chỉ bật VM để thu phần còn thiếu sau khi phạm vi được duyệt; không cần giữ VM chạy mỗi lần đánh giá. Nếu chỉ cấp thông tin đúng từ định nghĩa ca, phải mô tả đó là đối chứng giả định biết phiên bản/cấu hình, không phải phép đo khả năng thu thập từ server.

## 2. Những điểm cần sửa trong lập luận được gửi

- **D-040 không quy định Arm S tuyệt đối không cần VM.** Nó quy định loại bằng chứng được phép: phiên bản/cấu hình, không phải nhãn hay kết quả tái hiện. TODO và handoff có hướng lấy dữ liệu từ registry; đây là một cách cụ thể hóa, không phải định nghĩa duy nhất của quan sát phía server.
- **Thu thập thật không làm mất tính tái lập.** Có thể lưu đầu ra chỉ đọc cùng trạng thái triển khai và hash trước khi đánh giá. Nếu live state đã lệch khỏi ca, cần khôi phục/xác minh đúng trạng thái khi được phép hoặc dùng capture lịch sử phù hợp; không được coi trạng thái hiện tại và trạng thái benchmark là một.
- **Cấu hình quyết định được nhãn không tự động là rò rỉ nhãn.** Ví dụ đọc được `login_protection_enabled=0` từ ứng dụng là bằng chứng hợp lệ trong mô hình quyền đã cho phép. Suy ra giá trị đó từ nhãn Not Applicable, tên ca `2fa_off`, hoặc kết quả PoC là vòng tròn. D-039 và review ngày 24/10 đã nêu phân biệt này.
- **Không bảo đảm mọi prediction Arm S trùng Arm U ở những ca đã có HTTP evidence.** Bằng chứng mới có thể bổ sung hoặc mâu thuẫn. Điều cần giữ nguyên là kết quả Arm U khi chạy lại với cùng đầu vào/quy tắc; các thay đổi U→S cần giải thích bằng nguồn bằng chứng, không ép bằng nhau.

## 3. Kiểm tra artifact hiện có

- `experiments/methods/data/cases.json` là metadata ca có nhãn, nhánh nhãn, affected/fixed builds, cấu hình mô tả và ghi chú tái hiện; không phải kênh quan sát nội bộ sẵn dùng. Không đưa nguyên file này vào bộ suy luận. `harness.py::case_view` đang giới hạn các trường method-visible; `Context.cases_meta` vẫn lưu thêm metadata nhưng các phương pháp hiện tại chưa dùng nó làm server facts.
- Có bằng chứng nội bộ gốc có thể dùng lại: `experiments/pilot-3cve/artifacts/reproduce-ca-A.txt` ghi phiên bản plugin và `login_protection_enabled` trước các bước tái hiện; `experiments/pilot-3cve/scripts/11-wp-2fa.sh` có truy vấn đọc cấu hình. Cần trích riêng sự kiện quan sát, không đưa cả transcript chứa kết quả khai thác vào đầu vào. Chưa kiểm chứng đủ bằng chứng tương đương cho toàn bộ 70 ca.
- `methods.py::Context.e5` hiện lấy phiên bản từ HTTP; `Context.accepted_predicates` lấy điều kiện từ probe đã xác minh. Chưa có kênh server-facts được triển khai.
- `methods.py::nuclei_only` chỉ đọc kết quả quét đã lưu. Nuclei V12 không tự dùng thêm server facts khi chạy lại harness. Có thể giữ cột này làm tham chiếu HTTP chung; không gọi đó là một lần đo Nuclei có quan sát nội bộ.

## 4. Phạm vi đề xuất để làm tiếp, chưa được thực hiện

1. Xác định danh sách trường được phép và nguồn đọc cho từng loại ứng dụng: phiên bản của đúng instance, thành phần đang được tải, cấu hình có hiệu lực và điều kiện triển khai cần thiết. Không mở rộng thành kiểm kê CVE hệ điều hành. Không mặc định plugin inactive đồng nghĩa an toàn; Backup Migration là phản ví dụ đã ghi tại D-036.
2. Rà bằng chứng gốc đã lưu trước. Trường nào đủ nguồn thì dùng lại; trường thiếu thì lập kế hoạch thu chỉ đọc ở lab, có phiên bản/trạng thái/quyền/thời điểm và đầu ra gốc. Không đọc được thì giữ Unknown. Registry dùng để điều phối và đối chiếu trạng thái, không thay bằng chứng thực đo.
3. Tạo đầu vào server-facts riêng, có danh sách trường cho phép. ID chỉ phục vụ ghép ca, không suy luận từ các hậu tố `vuln/fixed/config-on`. Không đọc nhãn, kết quả PoC, marker/canary, ghi chú verdict, hay cột liệt kê cả bản vulnerable và fixed làm phiên bản quan sát.
4. Cho ba phương pháp so phiên bản cùng nhận phiên bản nội bộ; hai phương pháp mức 2 cùng được cấp điều kiện nội bộ theo hợp đồng. Giữ nguyên luật suy luận/nguồn dải. Báo cáo riêng phần tăng do quyền quan sát và phần khác biệt giữa phương pháp trên cùng quyền quan sát. Không dự báo Fusion sẽ thắng hoặc precision sẽ giữ 1.0.
5. Giữ Nuclei V12 làm tham chiếu hiện có. Đổi template/credential hoặc đo scanner có quyền nội bộ là nhánh riêng cần quyết định riêng.
6. D-047 đã định hướng sửa biên điều kiện deployment-side; khi thực hiện cần phân biệt hiệu ứng sửa mapping với hiệu ứng thêm dữ liệu: Arm U cũ → Arm U với mapping sửa → Arm S với cùng mapping sửa. Kiểm chứng dự kiến prediction-neutral của bước mapping ở Arm U; không quy mọi delta cho quyền truy cập.

Chỉ sau khi chốt thiết kế và phạm vi quyền mới triển khai. D-040 vẫn chờ TA xác nhận cách đóng khung; biên thao tác Fusion tại 23752 theo D-051 vẫn mở, không tự giải quyết trong đề xuất này. Nếu cần kết quả offline nhanh từ registry, có thể làm đối chứng giả định biết facts, nhưng phải ghi đúng giới hạn và không gọi là năng lực bộ thu thập đã đo.

## 5. Nguồn và giới hạn

- `context/DECISIONS.md`: D-039/D-040/D-046/D-047/D-051.
- `context/TODO.md`; `context/HANDOFF-NEXT-PHASE-2026-10-25.md`; `context/HANDOFF-NEXT-PHASE-2026-10-28.md`.
- `reviews/Thao_luan_quan_sat_noi_bo_2026-10-24.md`.
- `experiments/methods/{harness.py,methods.py,build_inputs.py,data/cases.json}`; transcript/script pilot nêu trên.
- Đối chiếu khái niệm: tài liệu chính thức [OpenSCAP — SCAP Components](https://www.open-scap.org/features/scap-components/) tách OVAL Definitions, System Characteristics và Results. Điều này hỗ trợ việc phân biệt dữ liệu hệ thống với quy tắc và kết quả đánh giá; không chứng minh khả năng hay recall của bộ thu thập dự án.

Lượt này chỉ đọc artifact và tư vấn thiết kế. Không truy cập VM/SSH/Docker, không thu cấu hình mới, không đổi code/mapping/nhãn/template, không chạy lại thí nghiệm.
