# Rà soát audit Arm S v2 và khuyến nghị cho spec bộ thu

Ngày: 29/10/2026. Đối tượng: `notes/arm-s-facts-audit-v2-2026-10-29.md` và phần tổng hợp researcher gửi người dùng. Review chỉ đọc artifact; không SSH/Docker/VM, không sửa mapping/code/nhãn/template và không chạy thí nghiệm. D-054 ghi **PROPOSED**, không cấp quyền thực thi.

## 1. Kết luận chính

Giữ số **183 là inventory theo projection D-047**, nhưng chưa chấp nhận “chỉ 4 raw, 52 còn lại chỉ là khai báo” và chưa chốt “135 fact phải thu”. V2 đã sửa các lỗi thực sự của v1 nhưng tiếp tục phân loại sai một số đầu ra máy đo thành ghi chép thủ công. Không cần thu lại một phép đọc chỉ vì kết quả nằm cạnh PoC, có header định dạng hoặc command/provenance nằm ở file khác.

Chọn **review chất lượng mapping riêng có triage**, không coi 13 mục là 13 lỗi đã xác nhận, không sửa tất cả theo danh sách. Spec bộ thu có thể tiếp tục được soạn cho các fact có nghĩa rõ; những mục chưa rõ không được tự cấp True.

## 2. Phản ví dụ cho cách đếm 4/52

| Fact | Nguồn phép đọc | Artifact kết quả | Kết luận giới hạn |
|---|---|---|---|
| 24917 option `whl_page` | `experiments/methods/nuclei/v12-b2.sh:37` chuyển stdout của `option get whl_page` thẳng vào file | `scans-v12/_b2-v-whl_page-before.txt` (cùng gốc nuclei) | Có output lệnh gốc; không phải chỉ lời khai trong README. Vẫn phải nối đúng state/phase khi sử dụng. |
| 10692 version | `v12-b2.sh:54` đọc `got_ver` bằng WP-CLI; dòng 64 in giá trị đo và declared riêng | `scans-v12/CVE-2019-10692__vuln/_state-before.txt:3` | Quan sát được script ghi có định dạng. Lấy phần đo, không lấy expected/STATE_VALID làm fact phiên bản. |
| 6553 version/file hash | `v12-6553.sh:52` trở đi đọc plugin metadata và sha256 trong container | `scans-v12/CVE-2023-6553__1_3_7_active/_state-before.txt` và các state tương ứng | Có chuỗi phép đọc → giá trị lưu; không phải khai báo thủ công chỉ vì có nhãn “declared”. |
| 6340 version/config | `v12-6340.sh:53,55` chạy drush status/config:get; snapshot append stdout | `scans-v12/_6340-pre-before.txt` chứa version và YAML cấu hình | Có output được thu thật. Không lấy module-list ban đầu áp cho cả bốn case; dùng state-specific artifact khi cần. |
| 10924 version/2FA | `experiments/pilot-3cve/scripts/repro/40-ca-A.sh:38,40` đọc WP-CLI/option | `experiments/pilot-3cve/artifacts/reproduce-ca-A.txt:5` và các khối trạng thái tiếp theo | Phép đọc máy được ghi trước PoC; transcript trộn nội dung không biến nó thành lời khai. Cần trích riêng phần đo và lưu liên kết nguồn. |

Các tên file ở cột 2/3 không có gốc đầy đủ đều nằm dưới `experiments/methods/nuclei/`. Không chạy lại các script: chúng chứa cả thao tác đổi state/quét và không phải collector chỉ đọc.

Đây là phản ví dụ đủ bác bỏ cách diễn đạt “chỉ 4 raw / 52 không có output gốc”, **không phải đếm lại đầy đủ 52 mục** hoặc chứng nhận tất cả đều dùng được. Cũng chưa chứng nhận toàn bộ nhóm valid_server_read 56. Có output vẫn có thể sai state, thiếu type/bundle hoặc không đủ hỗ trợ predicate.

Nên tách độc lập:

1. Dạng artifact: output lệnh gốc / output máy được chuẩn hóa có phép biến đổi truy ngược / ghi chép thủ công.
2. Instance/component và snapshot có khớp ca không.
3. Nội dung có hỗ trợ đúng fact không.
4. Fact đã đủ quyết predicate hay còn thiếu vế/giả định.

Provenance có thể là chuỗi artifact–hoạt động sinh dữ liệu–phép biến đổi, không cần mọi thông tin nằm trong một file. Khái niệm này phù hợp với [W3C PROV Overview](https://www.w3.org/TR/prov-overview/); đó là cơ sở phân biệt nguồn/derivation, không phải chứng nhận riêng cho các artifact dự án. Không tự bổ sung thông tin nguồn/thời điểm còn thiếu như thể đã quan sát.

## 3. Khuyến nghị cụ thể cho bốn câu hỏi

### 1 — Tái dùng hay thu lại 52 recorded

**Cho tái dùng quan sát đã lưu nếu nối được phép đọc, giá trị, đúng state và phép trích xuất.** Tách những mục thật sự là ghi chép không có chứng cứ thành `documented_claim`/chưa đủ, không dùng chúng như phép đo chính chỉ bằng cách gắn hash hoặc đổi nhãn thành declared. Thu lại những mục không đủ chuỗi nguồn, state, nội dung hoặc độ hỗ trợ predicate. Không bắt buộc thu lại cả 52.

Ví dụ đặc thù cần giữ: manifest V12 ghi `_state-before.txt` của 24917-vuln được lưu bằng validation ngay sau scan, khác với tên file. Không được ghi lại thời điểm thành pre-scan; cân nhắc bằng chứng trạng thái và ghi rõ giới hạn trước khi dùng. Các state còn lại cũng phải ghép đúng, không lấy chung một capture vì cùng container.

### 2 — Xử lý 48 version-pin

**Mặc định đưa vào danh sách xác minh phiên bản thành phần thực tế**, bằng metadata/tệp phiên bản/lệnh đọc ở đúng deployment hoặc bằng quan sát lịch sử đủ nguồn. Không hiểu đó là 48 lệnh mới bắt buộc.

Có thể có ngoại lệ inventory nếu nối được component/version với artifact đáng tin, đúng image/binary đang dùng, và kiểm soát được mount, lớp ghi hoặc update làm thay thành phần. “Không có bind mount” đơn độc chưa đủ. D-053 không ban mọi inventory; nó bác bỏ digest đơn độc thay phiên bản thành phần.

### 3 — HTTP-only và định nghĩa Arm S

**Đề xuất Arm S = HTTP hiện có + quan sát nội bộ bổ sung.** Giữ HTTP là kênh có provenance riêng, cùng hợp đồng probe/G7, khớp đúng state; không gọi chúng là server reads. Không thu nội bộ thay cho một thuộc tính public/reachable nếu đọc thư mục/config chưa chứng minh được thuộc tính đó. Request/response độc lập trong transcript có thể được xét theo nội dung/hợp đồng; không suy fact từ verdict/marker/PoC success.

Nếu thay đổi HTTP contract hay biên thao tác theo D-051, đó là amendment riêng, không được suy là đã cho phép bởi việc dùng mô hình bổ sung. Nuclei V12 vẫn là tham chiếu HTTP đã đo, không phải scanner được cấp server facts.

### 4 — Actor assumptions

**Viết hợp đồng kịch bản, không đo chúng bằng lệnh collector và không bật True cả nhóm.** Với mỗi mục nêu rõ chủ thể là ai (attacker/victim/actor được giả định), quyền/knowledge/session nào được cấp bởi contract đã chốt, và điều gì vẫn phải kiểm ở deployment. Giữ kịch bản đã chấp nhận như D-015; phần chưa có căn cứ/hợp đồng tiếp tục Unknown. Đọc capability của đúng actor/role vẫn là công việc bộ thu, tách khỏi việc actor có session.

Không cấp thêm giả định chỉ cho Arm S. Nếu muốn bổ sung giả định actor mới, phải áp cùng hợp đồng cho các phương pháp/nhánh và tách hiệu ứng đó khỏi thêm quyền quan sát; chưa gộp thay đổi này vào diff tối thiểu D-047. Mười bốn mục D không bao trùm toàn bộ thành phần giả định: E2/E3 còn có các vế knowledge/auth được giữ trong predicate gộp.

## 4. Review chất lượng mapping: chọn (b), có phân loại và điểm kết thúc

Review đủ 13 mục hiện có, nhưng mỗi mục phải kết luận thuộc một trong các nhóm: phép suy luận sai cần amendment; thiếu read contract cho Arm S; quy tắc có chủ đích chỉ cần giải thích; hoặc chưa đủ bằng chứng. Không mở thêm một đợt viết lại toàn bộ mapping, không thay đổi theo hướng tăng điểm.

| Mục §8 v2 | Hướng xử lý dựa trên artifact hiện có |
|---|---|
| #1 41773, #6 6340 actor, #7 2745 fixture | Áp dụng phân biệt đã đề xuất tại D-053; chưa phải ba lỗi mới. Giữ nguyên nghĩa/giá trị trong diff tối thiểu. |
| #2 23752 | Ưu tiên vấn đề construct/biên thao tác đã mở tại D-051. Disclosure quan sát trực tiếp khác với đọc nhãn hay suy từ PoC verdict. Không thay bằng config-present. |
| #3 21661 | Ưu tiên rà tính đặc hiệu của HTTP500→route. Capture body lỗi chung; stack trace nội bộ xác nhận handler nhưng không phải tín hiệu HTTP của mục tiêu ngoài. Cần phân xử giới hạn/đối chứng; chưa chứng minh TP lab sai. |
| #4 10692, #5 6340 field, #8 3440 schema, #10 installer-public, #11 crawler | Viết read/interpretation contract đúng fact. Nhiều mục là khoảng hở của đầu vào S, không tự chứng minh U đang suy luận sai. |
| #9 10924 | Một response hỗ trợ hai predicate không tự là lỗi; D-034 có body/status đối chứng. Không đếm là hai nguồn độc lập. Rà giả định đăng ký route nếu cần, không phủ nhận HTTP inference chỉ vì thiếu read server. |
| #12 nginx | Empty conjunction là thiết kế rõ tại mapping:1170 và methods.py:779. Backport thuộc B/E4, đã có `p_build_patched_backport` kind:build. Spec S cần package revision/source và linkage; không tự thêm điều kiện vào path chỉ để inventory đẹp. |
| #13 42013 | Rà phạm vi tác động/tính nhất quán với 41773; bất đối xứng chưa đủ chứng minh thiếu predicate. Không tự thêm `p_file_outside_docroot`. |

Các đối chiếu quan trọng: 10692 hiện không có observations cho các probe pending, nên U chưa suy route từ active_plugins; 28000 U cũng chưa nhận True từ hash-present. Ngược lại 21661 có prediction đầu vào suy từ HTTP500 nên cần xem trước khi khẳng định validity tổng quát. Đây là ưu tiên chất lượng, không là lệnh đổi prediction.

Chỉ những sửa nghĩa/rule/probe support được xác nhận và duyệt mới cần decision + amendment + re-freeze + đánh giá U/S trên cùng mapping. Thiếu câu lệnh đọc server không tự đòi sửa mapping. Khi báo cáo vẫn giữ V12 lịch sử và các hạn chế; không tuyên bố toàn bộ kết quả cũ invalid.

## 5. Phạm vi để đi tiếp

Spec có thể được soạn ngay cho facts có định nghĩa rõ, kèm bảng trạng thái `reuse-eligible / recapture / interpretation-unresolved / scenario-assumption`. Mục chưa rõ không tự cấp True; triển khai collector/thu lab vẫn là bước được duyệt riêng. Review ngữ nghĩa tập trung giải quyết các điểm ảnh hưởng verdict trước khi đóng băng đầu vào/luật dùng cho benchmark mới.

Chưa có số fact phải thu được xác nhận. Ngoài việc 52 đang phân loại sai, phép tính 35+52+48 còn để ngoài **20 điều kiện pin** vốn cũng cần xác minh effective state nếu được dùng. Một command có thể trả nhiều fact; một fact có thể cần nhiều nguồn. Không dùng 135 làm ước lượng đã kiểm chứng về số fact thiếu, số lệnh hoặc công sức.

Lượt này chỉ tạo review/context; không sửa audit v2 hoặc note diff gốc, không thay methodology đã chấp nhận hay frozen artifacts, không có kết quả thí nghiệm mới.
