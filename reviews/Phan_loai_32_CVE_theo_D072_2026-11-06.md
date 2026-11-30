# Đường chứng cứ cho 32 CVE theo D-072

Phân loại offline trên corpus đã khóa. Theo tiêu chí làm việc dưới đây, **1 CVE có đường suy luận từ state đủ rõ trong fixture, 25 cần chứng cứ về luồng dữ liệu hoặc tác động để chốt dương, 6 cần làm rõ phạm vi kết luận hoặc thao tác**. Phân nhóm mô tả chứng cứ cho `Applicable` trên các ca đang xét. Đây là cách đọc lại corpus để chuẩn bị tích hợp tool, còn nhãn và điểm D-069 được dùng nguyên giá trị đã ghi.

## Cách đọc

- **S — state/config.** Version/build gắn được với deployment và quan sát trực tiếp đúng điều kiện kích hoạt cho phép suy luận `Applicable` trong fixture. Quan sát này có thể đủ cho phạm vi suy luận dù chưa thử hiệu ứng ở runtime.
- **F — flow/impact.** Bằng chứng hiện có về version, route, cấu hình hoặc actor mới hỗ trợ điều kiện cần. Kết luận dương theo D-072 cần chứng cứ cho input đi qua đường lỗi, quyền bị vượt, hoặc hiệu ứng đúng với claim. Nhóm này gồm cả traversal, SSRF, upload và bypass dùng input đặc thù.
- **B — ranh giới/mixed.** Phải chốt phạm vi claim hoặc phép quan sát trước khi xếp đường dương. Nhóm gồm cả nginx chỉ có ca âm backport trong mẫu. Không cộng cả nhóm B vào số có thể chốt qua state.

Phân loại đường dương không quyết định verdict của mọi case. Bản vá có linkage đáng tin vẫn có thể hỗ trợ NA-a. Một blocker có bằng chứng và đúng scope có thể hỗ trợ NA-b. Theo D-067, quyền của actor trong kịch bản và quyền của collector unauth là hai dữ kiện riêng. Theo D-047, các điều kiện triển khai đã chấp nhận vẫn được giữ trong phép đọc lịch sử. Việc dùng witness về luồng dữ liệu trong phương pháp mới cần chốt riêng.

| Nhóm | CVE | Ca trong inventory | Ca scored D-068 | GT Applicable | Trong GT Applicable có cờ `Applicable` theo catalog cũ | D-069 TP / FP / TN / Unknown |
|---|---:|---:|---:|---:|---:|---:|
| S | 1 | 3 | 3 | 1 | 1 | 1 / 0 / 2 / 0 |
| F | 25 | 54 | 51 | 25 | 4 | 0 / 0 / 7 / 44 |
| B | 6 | 13 | 11 | 4 | 3 | 2 / 0 / 3 / 6 |
| Tổng | 32 | 70 | 65 | 30 | 8 | 3 / 0 / 12 / 50 |

**Độ phủ cần dùng cho quyết định.** Nhóm S có 1/30 ca GT dương tính, là 10924 với 2FA bật. Đây là số ca có đường suy luận state rõ theo tiêu chí này trên mẫu đã xét. Ba ca dương được D-069 ghi nhận gồm ca đó và hai ca B là 1001000, 23752. Cờ catalog cho phép `Applicable` trên 8/30 ca GT dương tính theo mapping cũ. Bốn ca trong số đó thuộc F, gồm 21661, 3460 và hai state 6553. Cờ này phản ánh khả năng lấp điều kiện theo catalog, không xác nhận data flow và không dự báo recall. Catalog cũ cho phép ít nhất một kết luận xác định trên 29/65 ca, kể cả NA-a/NA-b.

Mẫu số 65 loại 6341 `Unresolved` và bốn ca Roundcube `config_on` chưa tương đương fixture cũ của 12640/12641. Hai ca `config_off` vẫn có trong mẫu. 5631 đã có nhãn theo D-041. Kết quả D-069 trong bảng đọc từ case table, áp quy ước error/partial thành Unknown và kiểm tra ba lượt cho cùng verdict từng case scored. Không diễn giải recall 0,10 như giới hạn của Fusion hoặc quy toàn bộ khoảng cách cho tỷ lệ ca F.

## Bảng 32 CVE

`N / A / C` lần lượt là số ca scored, số ca GT Applicable, và số ca trong A có cờ `Applicable` trong readiness cũ. `M` là số dòng trong [mapping đã khóa](../notes/collector-mapping-30cve.md). Bằng chứng GT và thông tin nội bộ dùng để hiểu cơ chế và đối chứng, tách khỏi input của method.

| CVE | Nhóm | N / A / C | Cơ chế và bằng chứng trong phạm vi ca | Neo |
|---|---|---:|---|---|
| CVE-2014-3704 | F | 2 / 1 / 0 | Khóa mảng trong form Drupal đi vào SQL. Header family và form chưa đủ định build hay chứng minh SQL thay đổi. | M:117,146,159 |
| CVE-2015-3440 | F | 2 / 1 / 0 | Bình luận dài bị cắt khi lưu rồi render thành XSS. Có generator, với lưu ý token `4.2-src`. Form còn pending và kiểu cột không lộ qua HTTP. | M:193,220,233 |
| CVE-2017-1001000 | B | 2 / 1 / 1 | Version và REST index đã có bằng chứng. Index hiện diện ở cả hai build. Claim bypass quyền ghi cần witness riêng về thao tác ghi, như đối chứng nội dung đã lưu trong GT. | M:266,304 |
| CVE-2018-7600 | F | 2 / 1 / 0 | Render array từ input kích hoạt callback. Header family và form đăng ký chỉ hỗ trợ nhận dạng và tiếp cận. GT dùng hiệu ứng callback. | M:338,368,380 |
| CVE-2018-7602 | F | 2 / 1 / 0 | Input `destination` vào render array trong luồng hủy tài khoản. Ca D-023 là Drupal 7.58/7.59. Trang login không chứng minh phiên và quyền dùng luồng hủy. | M:412,441 |
| CVE-2019-10692 | F | 2 / 1 / 0 | Tham số `fields` vào SQL của REST markers. V12 có capture route và match từ SQL thử. Readme `trunk` không phân biệt bản vá, probe mapping còn pending. | M:488,516,529, D-050 |
| CVE-2019-6340 | F | 4 / 2 / 0 | Deserialization qua REST HAL/JSON:API và field trong fixture. Route GET hỗ trợ module/route state. Nó không chứng minh quyền tạo nội dung hoặc đường field đến gadget của ca D-015. | M:561,597, D-015 |
| CVE-2019-6341 | F | 0 / 0 / 0 | Tên file không hợp lệ làm thay đổi kết quả lưu file. Drupal family và khác biệt upload chưa đủ chứng minh browser thực thi. GT vẫn Unresolved. | M:657,668,701, D-024 |
| CVE-2019-8942 | F | 2 / 1 / 0 | Chuỗi author upload, crop/path và include. Generator hỗ trợ build. Login page chưa chứng minh quyền author, file ghi được hay hiệu ứng cuối. | M:736,764,777 |
| CVE-2020-12625 | F | 2 / 1 / 0 | CDATA trong HTML mail qua sanitizer rồi tới browser. Login page pending, version ẩn và collector unauth không thấy phiên đọc thư. | M:811,822,843 |
| CVE-2020-12640 | B | 1 / 0 / 0 | Installer public là một gate. Capture C-05 thấy UI. LFI lịch sử dùng cấu hình traversal và file do lab đặt. Chỉ config-off được chấm ở đây. | M:884, D-068, C-05 |
| CVE-2020-12641 | F | 1 / 0 / 0 | Giá trị `im_convert_path` đi vào shell khi resize thumbnail. Installer UI chỉ cho thấy phần tiếp cận. Ca config-on dùng config mô phỏng đã bị loại. | M:967, D-068 |
| CVE-2020-13671 | B | 3 / 1 / 0 | Field cho phép đuôi không an toàn và quyền upload là gates. Drush xác nhận khác biệt sanitizer trên fixture. Phạm vi upload qua HTTP hoặc chạy file là claim khác. Arm U mới thấy Drupal family. | M:1038, README ca |
| CVE-2020-25213 | F | 2 / 1 / 0 | Connector elFinder cho phép upload. Reachability chưa chứng minh ghi file và thực thi PHP. GT thử cả hai. Match Nuclei lưu cho biết phản hồi chấp nhận upload. | M:1102, review Nuclei |
| CVE-2021-23017 | B | 1 / 0 / 0 | Chỉ có ca âm backport. Banner HTTP không gắn được revision gói đã vá. Cơ chế dương nằm ở xử lý DNS resolver, ngoài probe HTTP hiện tại. | M:1179, D-019/E4 |
| CVE-2021-24917 | B | 2 / 1 / 1 | Version và redirect decoy thấy được. Decoy xuất hiện trên cả hai build và chỉ hỗ trợ gate ẩn login. Nuclei dùng request có Referer để kiểm Location bị lộ, một phép quan sát khác. | M:1280, D-042, D-050 |
| CVE-2021-29447 | F | 2 / 1 / 0 | WAV/iXML đi vào parser có external entity. Version và PHP 8 quan sát được, quyền upload thì chưa. DTD fetch và marker mới phân biệt đường XXE trong fixture. | M:1322, README ca |
| CVE-2021-41773 | F | 3 / 1 / 0 | HEAD thấy version. Đọc marker ngoài docroot qua path mã hóa là witness traversal, kể cả khi phép kiểm chỉ đọc và CGI tắt. Root ACL và marker riêng thuộc fixture. | M:1402, README lab |
| CVE-2021-42013 | F | 2 / 1 / 0 | Double encoding qua bản sửa chưa đủ. HEAD phân biệt build, còn positive trong fixture dựa trên traversal đọc marker dưới cấu hình đã định. | M:1472, README ca |
| CVE-2021-44026 | F | 2 / 1 / 0 | Tham số sort/search đi tới SQL khi export contacts. Login page pending. Cần phiên, fixture contacts và witness SQL tương ứng. | M:1530, README ca |
| CVE-2022-21661 | F | 2 / 1 / 1 | ECS fixture dẫn tới `WP_Query`. Version và asset có capture. POST benign 500 xuất hiện ở cả hai build, còn specificity của proxy route đang mở. SQLi dựa trên witness riêng. | M:1647, D-042 |
| CVE-2023-2745 | F | 2 / 1 / 0 | `wp_lang` dẫn tới nạp file dịch từ path ngoài dự kiến. Generator có capture, file MO đặt trước là fixture. Marker dịch xác nhận primitive, không tự suy ra XSS. | M:1683, README ca |
| CVE-2023-28121 | F | 2 / 1 / 0 | WooPayments tin header định danh do client gửi. Active dependency và ID là gates. Readme/users pending, cần witness vượt quyền theo claim. | M:1737,1778 |
| CVE-2023-32243 | F | 2 / 1 / 0 | Handler reset bỏ kiểm tra reset key. Elementor, nonce và username hỗ trợ tiếp cận. Probe unauth pending, GT có hiệu ứng reset/login. | M:1811,1868 |
| CVE-2023-3460 | F | 2 / 1 / 1 | Metadata đăng ký đi qua bộ lọc rồi cấp quyền. Readme và form có capture trên cả hai build. Form/nonce xác nhận gate, còn bypass cần witness riêng. | M:1900,1946 |
| CVE-2023-5631 | F | 2 / 1 / 0 | SVG trong mail qua sanitizer rồi chạy trong browser. Version ẩn, phiên đọc thư ngoài Arm U. D-041 đã xác nhận với client lab và gắn scope theo client. | M:1975, D-041 |
| CVE-2023-5798 | F | 2 / 1 / 0 | Proxy Editor+ phải thực sự gửi request đích. Homepage capture thiếu version không nói gì về quyền Editor hay SSRF. | M:2041,2083 |
| CVE-2024-10924 | S | 3 / 1 / 1 | Build bị ảnh hưởng kết hợp với witness 2FA và route đã được đối chứng trong fixture. Cùng mã route có thể xuất hiện ở bản vá khi bật 2FA, nên phải có version. Suy luận này chỉ chốt theo state, còn bypass phiên là phép xác nhận riêng. | M:2115,2175, D-034/D-065 |
| CVE-2024-28000 | F | 2 / 1 / 0 | Cần witness role simulation dẫn tới thao tác đặc quyền. Handler/readme pending và semantics crawler mở. Match Nuclei lưu thuộc nhánh version. | M:2204,2249, review Nuclei |
| CVE-2024-37383 | F | 2 / 1 / 0 | SVG trong mail sống qua sanitizer rồi click dẫn tới JS. Login probe pending, version và luồng mail chưa quan sát được từ Arm U. | M:2279,2311 |
| CVE-2023-23752 | B | 2 / 1 / 1 | Request `public=true` trả JConfig trực tiếp, với đối chứng 401. Fusion và Nuclei dùng cùng request. Phạm vi cho phép đọc dữ liệu qua access-check lỗi còn mở theo D-051. | M:2344,2403, D-051 |
| CVE-2023-6553 | F | 3 / 2 / 2 | Readme và heartbeat hỗ trợ version/reachability. Benign 200 body rỗng cũng có ở control 1.3.8. Hiệu ứng include/RCE trong GT có marker riêng, còn verifier v5 có lỗi rewrite-200. | M:2435,2510, review 04/11 |

## Hệ quả cho bước cắm tool

Bảy template `runnable` là tập từng được phép ở V10 theo ranh giới thao tác lịch sử. Đã kiểm SHA-256 của cả bảy YAML với inventory. Xếp phép kiểm theo request và matcher cho ba nhóm:

| Template | Thao tác trong bản đã pin | Chứng cứ cần hạch toán khi thiết kế adapter |
|---|---|---|
| 2014-3704 | POST SQL thử và kiểm chuỗi lỗi | Data flow qua dấu hiệu lỗi SQL. |
| 2019-10692 | GET có SQL thử đọc dữ liệu bảng người dùng | Data flow/đọc dữ liệu, khác GET markers bình thường. |
| 2022-21661 | POST query được tạo để kích lỗi SQL | Data flow nếu khớp matcher có tính đặc hiệu. |
| 2023-2745 | GET traversal nhắm file cấu hình | Kiểm disclosure/LFI qua input path. Witness khác GT file MO của dự án. |
| 2021-24917 | GET admin có Referer rồi kiểm Location | Quan sát access/disclosure. Khác probe redirect decoy hiện có, cần chốt phạm vi xử lý Location. |
| 2023-23752 | GET config API với `public=true` | Quan sát disclosure trực tiếp. Cùng request với Fusion, tránh tính thành hai nguồn độc lập. |
| 2023-6553 | GET readme rồi POST heartbeat | Signature reachability. Matcher không kiểm version hoặc xác nhận RCE. Áp dụng ngữ nghĩa complete-empty ở phần chuẩn hóa evidence. |

Từ V12 lưu, tập bảy có **5 match trên 30 ca GT dương tính đủ điều kiện D-068** ở 10692, 24917, 23752 và hai state 6553. Đây là phép lọc kết quả cũ theo template và cohort, với các phép kiểm ở trên thuộc nhiều loại chứng cứ. Bốn template SQL/traversal vẫn có input tác động vào đường lỗi dù lịch sử xếp là runnable. Với bước thiết kế integration, cần một allowlist từng request/matcher và ghi bằng chứng nào bổ sung cho recon. Đặc biệt, 24917 có thể thêm witness khác decoy, 23752 dùng chung bề mặt và 6553 cần xử lý rewrite/completeness. Đếm hit lịch sử chỉ dùng để chọn ca kiểm đối chứng.

Khảo sát WPScan hiện có cho 16 CVE WordPress chưa chỉ ra witness Level 2 bổ sung đã xác minh. Changelog của 10692 là ứng viên cho nhận diện version, có thể kiểm bằng probe recon riêng trước khi quyết định thêm specialist. Câu hỏi cho thiết kế đánh giá tiếp theo là lợi ích đến từ thêm probe hay từ phối hợp bằng AI khi giữ chung tập probe. D-069 ghi nhận bản Fusion v2 chưa cắm Nuclei, còn V12 ghi nhận scanner với scope thao tác riêng.

## Nguồn số và giới hạn

- Inventory/GT đọc theo `case_id` và `cve_id` từ [cases.json](../experiments/methods/data/cases.json), hash `504ecf92…`, và [eligibility](../experiments/fusion-v2/config/benchmark-eligibility.json), hash `89f565dc…`.
- Cờ C đọc `verdict_capability` của [readiness](../experiments/fusion-v2/readiness/readiness.json), hash `f64cd9a4…`. Cộng C chỉ trên ca scored có GT Applicable. Dữ liệu đo đọc từ [case table](../experiments/fusion-v2/campaign-2026-11-03/case-table.csv) và đối chiếu [scoring-final](../experiments/fusion-v2/results/benchmark-campaign-2026-11-03/scoring-final.json).
- Template đọc từ [inventory đã pin](../experiments/methods/nuclei/template_coverage.json), hash `406a73a0…`, và [V12](../experiments/methods/data/nuclei_scan_v12.json). Giới hạn diễn giải theo [review vai trò Nuclei](Ra_soat_lai_vai_tro_Nuclei_2026-10-29.md), [D-051](../context/DECISIONS.md#d-051--select-v12-as-the-primary-reported-nuclei-baseline-qualify-evidence-level-claims) và [khảo sát WPScan](../methodology/fusion-v2-wpscan-survey-2026-11-01.md).
- Phân nhóm hồi cứu phục vụ quyết định thiết kế. Các nhóm là nhận định theo scope và witness hiện có, có thể thay đổi khi làm rõ claim hoặc có đối chứng mới. Chưa đo độ phủ của một cấu hình tool tích hợp.
