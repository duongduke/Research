# Hướng hoàn thiện spec Arm S và kết quả điều tra offline

Ngày: 29/10/2026. Đối tượng: audit v3, triage 13 mục và `notes/arm-s-collector-spec-draft-2026-10-29.md`. Đây là review/hướng sửa draft theo D-054, **không phê duyệt thực thi collector, mở VM, sửa mapping hoặc chạy benchmark**. Đã thực hiện phần đọc source/artifact và thiết kế đối chứng của câu #5/#8 trong lượt này; không đo đối chứng mới.

## 1. Khuyến nghị chốt các câu hỏi của spec

| # | Hướng chốt cho draft tiếp theo |
|---|---|
| 1 — V-c | **Có đối với suy luận inventory→deployment**: phải kiểm chuỗi thành phần/artifact/cây đang phục vụ và các thay đổi/mount/lớp ghi có thể làm lệch. Không diễn đạt thành “cấm bind mount”, và không bắt mọi phép đọc trực tiếp trong docroot đã xác định phải chứng minh toàn bộ lịch sử không-update như một inventory exception. `mtime` hoặc không-mount riêng lẻ không đủ. |
| 2 — Roundcube | Đọc `RCMAIL_VERSION` trong **docroot thực sự được phục vụ** là lựa chọn mặc định. `/usr/src/.../CHANGELOG` chỉ được dùng nếu nối được cây đó với triển khai đang đánh giá; không tự đủ chỉ vì nằm trong container. Dùng lại phép đọc lịch sử đạt chuỗi nguồn được, không mặc định mọi ca đều cần thu mới. |
| 3 — JSON:API | Module-list chỉ là bằng chứng thành phần. Với fact route-on, xác minh route đăng ký của đúng endpoint/resource, methods và yêu cầu liên quan trong đúng state. Route-table không tự chứng minh actor truy cập được; giữ HTTP/access/config là các dữ kiện riêng. Không cấp True từ module bật. API/lệnh ví dụ phải kiểm theo đúng Drupal 8.6/contrib đã pin trước khi đóng băng. |
| 4 — Installer public | Là installer còn bật và có thể tới được theo vị trí/quyền actor của kịch bản. Lưu **headers và body**, xác minh đúng giao diện/flow installer; status đơn độc không đủ (generic200, redirect, login, WAF). Tệp/thư mục/config là bằng chứng bổ sung. Ghép cùng snapshot/state hợp lệ, không bắt hai kênh đo đúng một instant tuyệt đối và không trộn qua thay đổi state. |
| 5 — Crawler | Đã đọc source chính thức v6.3.0.1; xem §2. C-07 **chưa được đóng băng true_when** chỉ từ một boolean hoặc hash. |
| 6 — Actor/capability | **Collector được dùng quyền quản trị để đọc cấu hình quyền của đúng actor**. Cấm lấy quyền collector làm đáp án, không cấm dùng collector privilege cao hơn. Actor identity có thể lấy qua bảng điều phối allowlist trích từ hợp đồng/setup ở registry/README; không lấy nhãn/verdict/toàn văn README vào bộ suy luận, không suy actor có session từ account tồn tại. Giữ D-015 và các contract đã chốt; phần giả định mới/chưa rõ giữ riêng và Unknown. |
| 7 — 23752 | Giữ interpretation-unresolved theo D-051; không chặn facts rõ khác, không thay disclosure-readable bằng config-present. |
| 8 — 21661 | Đã đọc source/captures và lập thiết kế đối chứng ở §3. Không có phép đo mới và không tự đổi probe status/giá trị. |
| 9 — 42013 | Giữ H/pending. Có thể ghi rõ kế hoạch đọc/copy effective config trong đợt lab được duyệt sau; chưa SSH/copy, chưa thêm predicate vì bất đối xứng với 41773. |
| 10 — 36 fact §5.4 | Giữ ngoài **phạm vi thu thực thi đợt này**. Có thể mô tả trong backlog/spec như phần dự kiến, không coi là được giao chạy. Không cần mở rộng để chốt những contract rõ hiện có. |

109/183 là **độ phủ draft contract**, không phải 109 fact đã có bằng chứng hoặc đã đủ kết luận. Tương tự 0/48 inventory_eligible hiện có nghĩa chưa chứng minh đầy đủ chuỗi inventory, không có nghĩa mọi pin đều sai. Không đưa ra số lệnh hoặc điểm số mới.

## 2. Điều tra #5: LiteSpeed crawler không phải một trạng thái duy nhất

Archive LiteSpeed đúng phiên bản không có sẵn trong workspace (ghi chú release nói nằm trên VM). Đã đọc repo **chính thức theo tag v6.3.0.1**, không dùng master để thay phiên bản vulnerable.

- [Base constants/defaults](https://github.com/litespeedtech/lscache_wp/blob/v6.3.0.1/src/base.cls.php#L224): `O_CRAWLER='crawler'`, `O_CRAWLER_ROLES='crawler-roles'`, mặc định lần lượt false và mảng rỗng.
- [Task::init](https://github.com/litespeedtech/lscache_wp/blob/v6.3.0.1/src/task.cls.php#L43) kiểm crawler setting và `Router::can_crawl()` trước khi đăng ký cron. Đó là gate của crawler theo lịch.
- [Task async dispatch](https://github.com/litespeedtech/lscache_wp/blob/v6.3.0.1/src/task.cls.php#L73) và [Crawler::async_handler/start](https://github.com/litespeedtech/lscache_wp/blob/v6.3.0.1/src/crawler.cls.php#L226) là đường khác; gate nhìn thấy tại start là `can_crawl()`, không phải cùng phép kiểm boolean của cron.
- [Router::is_role_simulation](https://github.com/litespeedtech/lscache_wp/blob/v6.3.0.1/src/router.cls.php#L224) kiểm ngữ cảnh admin, cookie và hash đã lưu, rồi thiết lập current user. **Trong hàm này không kiểm boolean crawler**. `get_hash()` tái dùng hash hoặc tạo hash sáu ký tự; hash tồn tại không chứng minh cron crawler đang bật/chạy.
- [Conf::load_options](https://github.com/litespeedtech/lscache_wp/blob/v6.3.0.1/src/conf.cls.php#L153) ép kiểu và có cơ chế cấu hình/override; raw DB option không tự là effective setting.

Đây là phân tích tĩnh có phạm vi, chưa là chứng minh toàn bộ hook/callsite hay runtime deployment. Chưa hoàn tất so sánh 6.4. Tên WP option đầy đủ của crawler/roles **chưa được xác minh từ Root đúng tag**, vì vậy không đóng băng `litespeed.conf.crawler` chỉ theo suy đoán prefix hoặc source master.

**Hệ quả:** trước khi gán `p_crawler_config_on`, cần chỉ rõ predicate đang nói crawler theo lịch, quyền server cho phép crawler, hay đường role simulation. Chưa được coi crawler boolean hoặc hash là đại diện thay thế. Đưa phát hiện này vào triage #11 như vấn đề cần phân xử semantics trước khi đóng băng C-07; không tự đổi mapping/nhãn hiện tại.

Không truy cập site đích, không đọc hash thực hoặc thử giả mạo user. Không chạy plugin/source đã đọc.

## 3. Điều tra #8: HTTP500 của ecsload và thiết kế đối chứng

Nguồn local đã kiểm:

- `experiments/methods/captures-v4/CVE-2022-21661-{vuln-582,fixed-583}-POST-admin-ajax-ecsload.txt`: response500 với body lỗi WordPress chung (178B), không tự đích danh callback.
- `_ground-truth-state-2026-10-25.txt` trong cùng gốc captures-v4, dòng 47 trở đi: stack trace vào `wp_ajax_nopriv_ecsload`/`ECS_Ajax_Load`, fatal tại `Elementor\Plugin`. Đó là bằng chứng nội bộ validation, không phải fingerprint HTTP của Arm U.
- Archive `experiments/26cve/_batch0-stack/releases/ele-custom-skin.3.1.3.zip`, member `ele-custom-skin/includes/ajax-pagination.php`: constructor dòng 11–25 chỉ đăng ký khi có `ecs_ajax_settings` và chưa vượt giới hạn trang; dòng 37–38 đăng ký cả action auth/nopriv. Callback dòng 442/448 đi tới query/Elementor, phù hợp trace đã lưu.

[WordPress hook reference](https://developer.wordpress.org/reference/hooks/wp_ajax_nopriv__requestaction/) mô tả dispatch theo action cho user chưa đăng nhập. Đối chứng phải là **có/không có handler của action trên cùng admin-ajax endpoint**, không phải “500 route vs404 no-route”. Mapping hiện tại dòng 1627 đã dùng400/body0 làm kỳ vọng action không đăng ký; đây chưa phải kết quả đối chứng mới. Chưa lấy được source core chính xác qua web để bổ sung kiểm dòng dispatch.

Ma trận tối thiểu để đề xuất cho đợt lab được duyệt sau:

| Kiểm | Request/state | Mục đích |
|---|---|---|
| A | Request benign ecsload như V4, không cookie/auth, giữ settings/query hợp lệ | Đo tín hiệu hiện tại |
| B | Cùng endpoint và body/settings/query, chỉ đổi action sang tên chắc chắn chưa đăng ký | Phân biệt lỗi callback với lỗi bootstrap chung; ghi thực tế, không ép400 |
| C | Request A trên state fixture không được tải, nếu scope thay state/restore được duyệt | Kiểm tính đặc hiệu khi handler vắng |
| D | Cùng admin-ajax không có action | Baseline lỗi endpoint/bootstrap |

A/B nên kiểm cả 5.8.2 và 5.8.3. Nếu B/D cũng ra cùng500 chung,500 không hỗ trợ route. Nếu A500/B400 thì mới chứng minh phân biệt trên fixture/phạm vi đã kiểm, chưa thể dùng mọi500 trên target bất kỳ làm True. Nếu không có fingerprint đủ riêng thì giữ Unknown hoặc tìm phép quan sát khác sau quyết định phù hợp.

Do registration phụ thuộc request settings, `has_action()` qua WP-CLI với ngữ cảnh rỗng cũng có thể âm giả. Không sửa probe bằng cách chỉ kiểm plugin active hoặc bảng hook thiếu ngữ cảnh. Không chạy đối chứng nào trong lượt này; C là thay đổi state, không được gọi là công việc read-only/no-VM đã thực hiện.

## 4. Các sửa draft cần làm trước khi biến thành collector chạy được

1. **§1.9/C-09:** sửa câu cấm quyền collector mạnh hơn actor thành phân biệt collector privilege và capability của actor đang được kiểm.
2. **C-05:** lưu body/headers, không chỉ HTTP status rồi bỏ response; bổ sung dấu hiệu đúng installer và trạng thái chưa đủ/ambiguous.
3. **C-01 Joomla:** không lấy hàng cuối `_schemas` theo extension_id vì có thể là extension khác. Lọc/join đúng core component hoặc dùng tệp version core đã nối đúng docroot.
4. **C-10:** `msgfmt` nhận nguồn PO, không phải công cụ đọc compiled MO; dùng parser MO hoặc `msgunfmt`. Không dùng mtime để tự kết luận ai plant file. Nguồn tham khảo: [GNU msgunfmt](https://www.gnu.org/software/gettext/manual/html_node/msgunfmt-Invocation.html).
5. **C-08:** lệnh md5sum và trường binary_sha256 không khớp; thống nhất SHA256. Ownership trong package DB chưa đủ chứng minh binary bytes không bị thay; linkage phải nêu chính xác phần được chứng minh.
6. **C-02:** kiểm API route provider đúng phiên bản Drupal trước khi freeze; ví dụ `getRouteNames()` chưa được xác minh. WP-CLI/Drush bootstrap có thể chạy application hooks; chỉ nhãn get/eval không bảo đảm không đổi state. Không dùng skip-plugins rồi kết luận plugin route vắng.
7. **Gate exit code:** phân biệt kết quả âm hợp lệ với lỗi thu. Ví dụ `test -d` trả1 khi thư mục vắng; không mặc định mọi rc khác0 đều là unavailable. Đồng thời không biến permission-denied/lệnh sai thành False. Quy ước parse/status phải cụ thể cho từng phép đọc.

Đây là sửa tính đúng của draft/read contract, không phải lý do đổi frozen mapping hoặc các kết quả trước. Không viết/chạy test collector hay thử trên VM trong lượt này.

## 5. Bước tiếp theo có giới hạn

Researcher/engineer có thể hoàn thiện draft theo các lựa chọn #1–4/#6/#10 và phát hiện offline trên, chưa cần chờ giải quyết 23752/42013/36 fact ngoài scope. C-07 giữ unresolved trước khi phân xử crawler setting với role-simulation; 21661 chỉ có thiết kế đối chứng, phép đo là bước lab riêng. Sau khi danh sách lệnh và gate được rà đúng, mới chốt phạm vi thu và state matrix cho đợt chạy riêng.

Lượt này chỉ đọc artifact và nguồn chính thức, ghi review/context; không triển khai code, sửa input/nhãn/mapping/template, cấp credential, khởi động VM hay quét/khai thác mục tiêu.
