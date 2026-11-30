# Phê duyệt có giới hạn: preflight Arm S sáu ca

Ngày: 29/10/2026. Người dùng trình kế hoạch để chốt G1 và duyệt trước khi giao lab agent. Quyết định scope: **D-056**. Phụ lục này có hiệu lực ưu tiên đối với các dòng mâu thuẫn trong `notes/arm-s-preflight-6case-plan-2026-10-29.md` bản DRAFT đã review (hash trước review `4ff4842d78cdaae8947bc45fcba048ce54f967cae9e48efd6d2fc5736e9fb649`). Không duyệt chạy nguyên trạng các lệnh prep/restore cũ.

## 1. G1 và phạm vi thu được duyệt

**O1 là CORE cho cả ba ca 10924**, không phải tuỳ chọn. “Reuse-eligible/không cần lệnh mới” cho phép tận dụng bằng chứng, không cấm kiểm chứng một phép đọc bổ sung. Không cần sửa spec đã đóng băng D-055 vì đây là phạm vi kiểm bộ thu, chưa thay đầu vào/rule benchmark.

O1 và H1 lưu hai record khác kênh. O1 đọc giá trị thật và scope site/network thích hợp; H1 là quan sát HTTP. Không tự coi chúng là hai nguồn độc lập về mặt thống kê, không biến bất đồng thành hai phiếu bầu, không tự nâng probe G7 hoặc cấp True cho benchmark. S1 route-table read **ngoài scope đợt này**, không cần thực hiện để hoàn thành preflight.

Sáu ca giữ nguyên như kế hoạch: 10924 affected 2FA-on/off và fixed-on; 12640 config-off/config-on-vuln/config-on-fixed. Chỉ labtest, loopback, ứng dụng/phiên bản đã định nghĩa. Không thêm CVE, PoC, payload, CGI, reset mật khẩu, benchmark hoặc sửa tài liệu/dữ liệu đã đóng băng. Không có gate bắt buộc ra đúng response/TP/recall.

O1 ×3 đưa danh sách đọc fact danh nghĩa thành **42 lệnh: 36 server-read + 6 HTTP**. Discovery/verify/source-scope/restore có thể phát sinh phép đọc cần thiết; ghi số thực thi, không xem các tổng 17/14/3 cũ là tổng bất biến hoặc là bằng chứng đã chạy.

## 2. Discovery được xử lý theo gate, không hỏi lại từng placeholder

Cho phép đọc để xác định container/port, binary điều khiển, cấu hình được nạp/vhost/Host, docroot/realpath/mount, component/version file, tool image/digest, scope option, nguồn installer và cổng loopback trống trong phạm vi hai nhóm ca. Chọn một stack 12640, ghi rõ clone ↔ gốc ↔ ca, không trộn các stack có cùng image.

`apache2ctl -S` là bước định vị vhost/config, **không phải nguồn duy nhất xác nhận docroot**. Đọc tiếp các file config/include/vhost liên quan đến Host/port, DocumentRoot và alias, rồi mới realpath. [Apache xác nhận -S chủ yếu hiển thị virtualhost settings](https://httpd.apache.org/docs/2.4/programs/httpd.html). Không restart/reload Apache chỉ để discovery.

Không persist toàn bộ Config.Env. B0-1 ghi ID/image/mount/port; chỉ ghi các trường env cần cho định vị theo allowlist, che giá trị password/token/DSN nhạy cảm trước khi lưu record. Giá trị cấu hình bí mật không vào derived facts. Không cài thêm tool hoặc kéo image latest nếu thiếu; tool/helper image phải được định danh/pin, không có thì unavailable.

H1/R8 phải thực sự có timeout 10 giây trong argv, lưu headers/body và mọi hop; thực hiện redirect policy có giới hạn chỉ trong origin loopback đã cho phép. Redirect ra ngoài target/origin hoặc quá budget thì ambiguous/stop, không tự theo sang mục tiêu khác. Không dùng HTTP status đơn độc làm điều kiện đúng/sai.

## 3. State verification phải độc lập với response mong muốn

Xác nhận state bằng phiên bản/component và cấu hình thực tế; **không dùng H1/R8 phải giống kỳ vọng làm điều kiện được phép ghi quan sát**, hoặc lặp prep đến khi response đẹp.

Với 10924: O1 đọc option/scope là nguồn kiểm cấu hình cần tạo; H1 ghi response thực tế, kể cả khác dự kiến. Config khớp mà H1 khác dự kiến thì giữ cả hai, đánh dấu bất đồng/ambiguous và điều tra sau, không tự sửa config để ép 400/404.

Với 12640: xác nhận phiên bản/cây, installer presence/config của snapshot; R8 ghi giao diện/response thực. Nếu installer có mặt bất ngờ ở gốc config-off, **giữ nguyên gốc**, ghi mismatch; không xoá để tạo một ca âm. Nếu thiếu state phù hợp, skip ca đó với lý do hoặc dùng clone cô lập theo §5, không giảm số ca đã định trong mẫu chấm về sau.

O1 phải kiểm scope single-site/network và các khoá đã xác định từ đúng version. Hai khoá tồn tại trong source 9.1.1.1 và 9.1.2, nhưng raw option chưa tự là toàn bộ effective configuration. Đợt prep P-A dưới đây chỉ cho pilot single-site đã xác minh; nếu network-wide/multisite/override không rõ thì dừng prep ca đó.

## 4. P-A được duyệt với target và restore chính xác

Trước bất kỳ thay đổi: lưu baseline đầy đủ của `rsssl_options` bằng option API, presence/type/value của hai khoá, canonical typed JSON/hash, site scope và response H1 baseline (response không dùng để cấp fact). Baseline không đọc/khôi phục được thì không prep.

**Target là kịch bản được duyệt**, không phải fact quan sát: ON đặt `login_protection_enabled=1`, `two_fa_enabled_roles_email=['administrator']`; OFF đặt 0 và array rỗng. Chỉ áp khi source/shape/single-site phù hợp; setter plugin đã xác minh tồn tại. Chỉ sửa hai khoá này, ghi before → target và diff; không sửa chuỗi serialized thủ công, không dùng tên ca làm giá trị thu được.

Sau prep: đọc lại option/version để xác minh target; thu O1/H1 độc lập. Nếu response khác kỳ vọng vẫn ghi lại, không tune state tiếp theo response.

**Restore về đúng baseline ban đầu**, kể cả ban đầu là OFF hoặc có roles/type khác; không ép ON, không ép H1=400. Dùng option API phục hồi snapshot đầy đủ nếu cần, không sửa tay serialization. [WP-CLI option update](https://developer.wordpress.org/cli/commands/option/update/) hỗ trợ giá trị JSON từ STDIN; chọn đúng scope/API đã xác minh. Không đưa snapshot vào shell command string hoặc log lộ dữ liệu. Nếu option/shape ban đầu không hỗ trợ restore chính xác bằng API hiện có, không prep.

Khôi phục và verify trong cleanup/finally cả khi collector fail. So typed value/presence và các trường ngoài target với baseline; ghi chênh lệch thật. H1 sau restore là quan sát kiểm phụ, không là phép thay baseline. Restore fail thì dừng các thao tác đổi state tiếp theo, bảo toàn artifact và báo cần phục hồi; không chạy tiếp cho đủ sáu ca.

## 5. P-B chỉ được chạy trên clone thật sự cô lập

Cho phép tối đa hai app clone theo đúng image phiên bản 1.4.3/1.4.4, ưu tiên tuần tự, đặt tên/label riêng theo run_id và lưu resource IDs. **Không mirror env/credential/DSN của DB gốc; không dùng chung DB hoặc writable mount với instance gốc.** Dùng writable tree/storage riêng và network cô lập, publish chỉ loopback. Kiểm mount/connection/config trước khi khởi động clone để bảo đảm không chạm dữ liệu gốc.

Scope này **không cho phép tạo/thay một DB service mới hoặc thay schema/DB gốc**. Chỉ dùng recipe image đã có thể phục vụ installer mà không chạm DB gốc, hoặc bản clone/DB snapshot cô lập đã có recipe được duyệt. Nếu entrypoint/installer cần DB mà chưa có recipe riêng: ghi pending/unavailable cho các ca 12640 tương ứng, không tự nối lại DB gốc để hoàn tất preflight. Việc dựng thêm DB snapshot/helper là scope riêng.

Nguồn `INSTALLER_SOURCE` phải nối được với đúng release/cây của từng clone, có file/hash nguồn; không lấy installer phiên bản khác hoặc latest. Dò không được nguồn đúng thì dừng ca, không tự thay fixture. Trước copy, kiểm clone path/parent/realpath và xác nhận không trỏ tới writable mount gốc; nếu installer đã có thì không overwrite mù.

Conditional `enable_installer=true` chỉ trong config của clone, sau backup nguyên byte+hash, chỉ sửa đúng key và ghi diff. Không sửa traversal plugins, không plant PHP/marker, không gửi POST setup để tạo config mới qua UI. GET UI chỉ để đọc bằng chứng endpoint theo scope.

Không có fallback in-place trong đợt này. Không xoá installer hoặc sửa config ở instance gốc, kể cả để làm khớp config-off. Trước/sau clone phải kiểm các trạng thái liên quan của gốc không bị đổi.

Teardown chỉ được xoá container/network/volume **do run này tạo**, có ID và ownership/label trong manifest; không resource prune, không volume gốc, không rm-rf đường dẫn tính từ placeholder. Không xoá resource khi ownership/target chưa xác định. Ghi cleanup thật, không chỉ “docker ps không thấy” vì container stopped vẫn còn. Không thay trạng thái gốc bằng một trạng thái mong muốn rồi gọi đó là restore.

## 6. Chỉnh gate và cách xử lý trường hợp thiếu

- R7 grep không thấy `enable_installer` chỉ chứng minh key không có trong **file đó**; defaults/includes/override vẫn có thể quyết effective state. Không biến thành installer-off hay CVE âm.
- `ls`/hash/test trả lỗi phải phân biệt vắng với permission/tool failure. Đặc biệt R6 rc1 không tự chứng minh index.php vắng. Key không match/thiếu file nguồn cũng không tự chứng minh public=False.
- Installer UI hợp lệ qua HTTP là bằng chứng riêng; lưu response và giới hạn cấu hình chưa biết thay vì lấp bằng một giá trị default chưa đọc. Không dùng presence để thay public.
- Không nâng metadata/HTTP config inference thành input benchmark trong preflight. Mọi sự bất đồng có thể là kết quả preflight hợp lệ; không xoá hoặc thay số đo vì khác nhãn kỳ vọng.

## 7. Phạm vi quyết định và điều kiện kết thúc

Được giao lab agent làm discovery → baseline → P-A theo §4 / P-B khi đạt §5 → đọc facts → restore/cleanup → báo cáo kỹ thuật. Nếu gate không đạt, báo đúng ca chưa chạy/không thu được; không tự mở S1, DB setup, in-place mutation hoặc contract pending.

Các placeholder là tham số discovery có gate và dừng, không là quyền tuỳ ý đổi deployment. Source/state record và số lệnh thực thi là đầu ra, không đặt score/response bắt buộc. Sau preflight báo từng ca: instance, state trước/sau, evidence/derived, bất đồng, lỗi và khả năng phục hồi. Không chạy benchmark, không đổi nhãn/mapping/metrics/default/template.

Lượt phê duyệt này chỉ đọc/sửa tài liệu scope; chưa gọi lab agent bên ngoài, chưa SSH/VM/Docker, chưa thu hoặc đổi state. Spec D-055 giữ nguyên. D-056 phê duyệt giới hạn cho handoff theo phụ lục này, không khẳng định runtime đã đạt.
