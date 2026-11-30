# Rà loader public_doc và pin d096 — 2026-11-18

## Kết luận rà soát

Giữ schema `fusion-v2/public-docs-1` cho bước chuẩn bị pilot. Manifest riêng theo CVE,
danh sách file rõ ràng, SHA256 bắt buộc và chỉ đưa quote đã kiểm vào prompt là thiết kế phù hợp.
`public_doc` có vai trò mô tả chỗ lấy metadata và không thoả điều kiện advisory/range.
Khi dùng tài liệu thật, metadata nguồn cần đủ để người đọc mở đúng tài liệu hoặc repository
tại revision đã ghi. Code hiện cho `cve_id` mặc định theo thư mục khi bỏ trống và kiểm
containment sau khi resolve path. Symlink nội bộ có thể qua kiểm nếu vẫn nằm trong thư mục CVE.

Trước khi freeze revision mới, khép điều kiện toàn vẹn cho **bytes được dùng thực tế**.
`_load_public_docs` hash bytes lần đọc đầu (`template_research.py:568`) rồi `_read_artifact`
đọc lại (`template_research.py:344–345,580`). `_verify_evidence` đọc lại cho quote và hash
trong provenance (`observation_goal.py:179–187`). Hiện test thay file trước khi gọi loader đã có.
Review tĩnh thấy một khoảng trống khi file thay đổi giữa các lần đọc. Dùng bytes đã xác minh
cho provenance và quote hoặc đối chiếu pin trên chính buffer dùng để kiểm quote. Thêm một
regression offline với dữ liệu tổng hợp cho trường hợp nguồn thay đổi trong lúc xử lý.

## Drift và điểm cần đối chiếu

| Mốc | SHA256 của `runtime/template_research.py` | Chứng cứ |
|---|---|---|
| Pin d096 | `980a7332606aa16dac6dbb9aaccf1128d559d13771f7b49d97b4af17ca84f955` | `code.files` trong manifest d096 |
| Working tree trước D-098 | `0a3d6681893336126710779d64e5944ba27a49262de789978242f23abf063ed8` | Đảo toàn bộ diff §3 của NOTE-d098 trong bộ nhớ, hash bytes LF trùng |
| Working tree hiện tại | `de199f76a7142b7054b057a5e7d80ce73030f4c4b9caf9865b9677356cdf004c` | Hash file trực tiếp |

Đối chiếu toàn bộ danh sách cũ trong d096: **1/67 code pin lệch** và **71/71 test file pin khớp**.
Danh sách `tests_files` của d096 có trước test phase40. Khi xét tái lập builder, phân biệt
file test mới của D-098 với file cũ bị đổi. Manifest d096 vẫn có SHA256 `301ab29b…`.

Hai hash `980a…` và `0a3d…` khác nhau, còn patch D-098 nối được `0a3d…` tới `de199…`.
Điều đó xác nhận chênh lệch có trước loader mới. Hash và thời điểm các mục context trùng
không đủ để xác định người hoặc tiến trình sửa file. Chưa tìm thấy bytes `980a…` trong
7.821 Git blobs và 2.245 file workspace có kích thước ứng viên. Bản `0a3d…` tái lập được;
đổi riêng LF/CRLF, BOM hay newline cuối không khôi phục hash d096. Review lần này không tái
chạy pytest. 13 passed, 94 passed và full 906/3 là số liệu trong NOTE-d098.

**Thứ tự tiếp theo:** tìm bản có bytes khớp đầy đủ `980a…` từ archive hoặc bản lưu phiên làm việc,
hash trước khi diff. Phân loại thay đổi trước D-098 theo hành vi, rồi xem patch loader riêng.
Nếu không tìm được bản gốc, ghi rõ chưa tái lập được d096 với working tree hiện tại. Việc
đổi pin sau review có thể mô tả một mốc mới, nhưng không xác nhận lịch sử của bytes thất lạc.
Đề xuất revision mới trỏ d096 qua `previous_revision`, lưu diff và kết quả kiểm pins/builder.
Giữ D-098 ở PROPOSED. Lượt này là rà offline, chưa sửa runtime, chạy lab hoặc rebuild manifest.
