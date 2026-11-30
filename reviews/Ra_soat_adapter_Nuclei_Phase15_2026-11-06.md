# Review adapter Nuclei 24917 Phase 15

**Giữ overlay riêng. Ưu tiên hardening runner và tính toàn vẹn evidence trước lab.** Hash live v5, freeze fix-v1 và manifest trước tích hợp khớp các mốc đã ghi. Overlay mới có hash `27029d9e…`. Nên pin overlay, cấu hình nhóm nguồn, binary, YAML và phạm vi ca trong manifest mới cho lượt thực thi.

## Lỗi cần xử lý trước khi nối đường chạy thật

| Mức | Phát hiện | Kiểm chấp nhận |
|---|---|---|
| P1 | `check_argv_policy` lấy hostname bằng cắt chuỗi trước dấu hai chấm. Kiểm tra thuần Python cho thấy URL có userinfo bắt đầu bằng loopback vẫn qua gate dù hostname thực là `example.invalid`. | Parse URL chuẩn và so scheme/host/port với đúng origin lab đã cấp. Từ chối userinfo và input URL mơ hồ trước subprocess. Kiểm redirect và cô lập proxy/config/egress cho native runner. |
| P1 | Native runner dùng lại thư mục theo hash target, đọc artifact dù subprocess thất bại và lấy raw/JSONL đầu tiên độc lập. Stub lần 1 trả match, lần 2 exit 2 không tạo artifact. Lần 2 vẫn trả match và raw hash của lần 1. | Thư mục riêng theo run/assessment/attempt, kể cả retry. Tách timeout, lỗi tiến trình, parse lỗi, output thiếu và no-match hợp lệ. Bind JSONL với raw exchange của đúng request/template/target/attempt trước khi cho verifier dùng. |
| P1 | Fixture runner trả danh sách rỗng khi JSONL thiếu hoặc không đọc được. Một kiểm tra production path dùng raw dương V12 và danh sách JSONL rỗng cho `observation ok / matcher_status=False` nhưng `claim True / accepted`. | Phân biệt thiếu artifact với scan thành công có kết quả rỗng. Mismatch raw/JSONL phải được lưu rõ là bất nhất và chặn claim quyết định. No-match có thể giữ raw ref để audit. Nếu sau này muốn dùng raw witness độc lập với finding, cần xác định contract cho kênh đó. |

Các vị trí chính ở `runtime/nuclei_runner.py:275,360,502,608–648` và `adapters/nuclei.py:487`. Runner chuẩn bị chạy thật còn gắn `response_complete=True` mặc định và chưa đăng ký excerpt/hash theo manifest như fixture runner. Khi bổ sung native path, chỉ ghi trạng thái hoàn chỉnh nếu capture chứng minh được. Kiểm sha từ runner trước khi executor gắn sha của file thực. Gắn check ID của provenance và dependency từ task/observation đã resolve.

## Điều kiện bàn giao

- **Overlay.** Giữ `evidence-contracts-nuclei.json` làm cấu hình riêng. Flag OFF nên giữ cả hành vi quyết định lẫn nguồn provenance cũ. `source-dependencies.json` hiện thêm group cho probe recon 24917 và được CLI đọc cả khi OFF. Test OFF hiện so signature gồm một số trường, chưa chứng minh ledger byte-identical. Gate phần metadata mới theo cùng feature flag hoặc giới hạn claim kiểm thử vào những trường thực sự được so.
- **Snapshot.** File `snapshot-fix-v1-pre-nuclei-2026-11-06.json` là manifest hash. Đối chiếu thấy năm tệp runtime/config đã sửa khác hash trước tích hợp như dự kiến. Khôi phục bản trước sửa cần các byte gốc từ archive hoặc Git tree khớp manifest. Chưa thấy archive đi kèm khi tìm theo tên fix-v1 trong workspace.
- **Test.** Số 348 pass do engineer/researcher báo. Python local thiếu pytest. Hai kiểm tra native nêu trên được tái lập với stub/thuần Python. Test native stub ở dòng 883 dùng tên dump chứa dấu hai chấm ASCII, còn fixture Windows dùng U+F03A. Tìm file từ thư mục fixture và copy bằng tên đích portable.
- **Trước lab.** Bổ sung đường gọi chính thức có mode tường minh. `NucleiReplayAdapter` hiện là replay adapter và truyền `target_url=None`. Freeze bản mới và kiểm offline từng failure path, sau đó mới đưa scope lab cụ thể cho 24917 ra duyệt. 6553 rewritten-200, bốn template SQL/traversal và WPScan là các việc riêng.

## Thứ tự đánh giá

Review kỹ thuật Phase 15 trước. D-071 deterministic-control cần cho bốn ô trên cùng case/capture, cùng rule và hai tập evidence đã định trước. Đó là phép đo diễn giải với đường thu đã cố định. Một lượt kiểm runner hoặc probe trên lab cần scope thao tác riêng và có thể được chuẩn bị độc lập với ma trận.

D-073 giữ PROPOSED. Review này chỉ bổ sung phát hiện và điều kiện kỹ thuật cho bước kế tiếp.
