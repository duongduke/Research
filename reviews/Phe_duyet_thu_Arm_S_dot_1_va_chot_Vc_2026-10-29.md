# Phê duyệt thu Arm S đợt 1 và chốt cách dùng version evidence

Ngày: 29/10/2026. Quyết định **D-061**. Review ma trận trước đính chính SHA256 `215553b0f2909b18aa5084d496c2f5aa92787621a841f5e18786925ed29b21f6`. Phụ lục này ưu tiên khi mâu thuẫn với các mục chờ duyệt trong matrix.

## Phạm vi được giao chạy

**Duyệt đợt thu theo ma trận hiện có, trừ C14/C15 và các mục ngoài ma trận.** Có 106 hàng có thể xử lý theo gate, không phải 106 phép đo chắc chắn thành công. Cho phép discovery, kiểm reuse, đọc component version, condition reads đủ contract/API, shared-artifact C13 và transport đã định. Không chờ hai ca installer12641 để làm phần còn lại.

Giữ neo mapping `02eede51…`, cases `504ecf92…`, spec D-055 `de3ff7e5…`. Không sửa GT/mapping/rule/metric/template, không chạy benchmark hoặc cấp True theo tên ca/PoC/nhãn. Thiếu tool/state/API hoặc gate phục hồi thì giữ pending/unavailable theo đúng bằng chứng. Không cài thêm package, dựng DB/helper service hoặc tái tạo deployment ngoài phạm vi dưới đây.

## 1. Prep: duyệt ST/G có gate, PB chưa duyệt

**ST — chín hàng, năm container hiện có:** A1–A4, B1–B3, B27–B28. Cho phép start đúng các instance Apache đã tồn tại trên walkzz/labtest sau khi discovery chốt ID, cấu hình, image, mounts và tất cả port bindings đều loopback. Không đổi cấu hình/port/version, không bật CGI/command execution, không kéo dependency/DB mới. Nếu start sẽ kích hoạt CGI đã cấu hình hoặc làm lộ ứng dụng ngoài loopback thì không start trong scope này; dùng phép đọc tĩnh hợp lệ hoặc báo pending.

Ghi running/stopped trước; chỉ start khi cần cho binary/runtime read. Cleanup/finally **stop lại đúng ID do run đã start**, kể cả collector fail. Không stop instance vốn chạy trước run. Không recreate/rebuild để sửa mismatch. Cột restore `—` ở các hàng ST được thay bằng yêu cầu này. Nếu mất container/mount/source thì không suy từ tên cũ.

**G —20 hàng,12 app-state:** C1–C10 và C16–C25. Gom các phép đọc cùng state trong một cửa sổ guard; không cần20 clone/snapshot. Cho phép bootstrap WP/Drupal chỉ sau khi xác minh API đúng phiên bản và có đường phục hồi thực thi được: snapshot/backup nhất quán cho FS, DB và cấu hình có thể chịu ảnh hưởng, hoặc bản trước đầy đủ cho phạm vi tác dụng phụ đã chứng minh. Hash options/active_plugins/cron chỉ là dấu hiệu audit, không thay dữ liệu phục hồi, đặc biệt với Drupal hoặc tác dụng phụ chưa biết.

Guard phải ghi source/state/store/prefix/phạm vi snapshot, các lệnh đọc, so trước/sau và cách phục hồi. Thực hiện tuần tự khi dùng chung store; không restore toàn bộ DB dùng chung làm mất dữ liệu của state khác, không tự dựng DB clone mới. Nếu không đáp ứng guard thì bỏ bootstrap cho state đó, tiếp tục static reads và state khác. Không dùng skip-plugins để kết luận route/plugin vắng. Ghi tác dụng phụ quan sát được; restore fail thì dừng mọi thao tác đổi state tiếp theo. Không xoá raw rồi chạy lại để làm sạch kết quả.

**PB —C14/C15:** vẫn pending, không có quyền triển khai12641 mới trong đợt này. Source/collector C-05 đã có không thay recipe/state/GT của12641.

**Transport:** dùng kiểm origin trước hop đã chốt D-058/D-060, kiểm offline trước HTTP và lưu kết quả. Không thêm vòng phán quyết status: ngoài origin/excess budget→ambiguous, actual timeout/tool/transport→unavailable. Không che rc bằng pipeline/wrapper. Giới hạn request/timeout giữ theo mapping và gate hiện hành. Không truy cập DB/PoC để kiểm fact ứng dụng.

## 2. C-01a/C-01b: giữ tiêu chuẩn, không mở lựa chọn lại

**Không nới V-c, cũng không bắt49 ca phải bootstrap hoặc chạy ứng dụng.** D-055 đã phân biệt:

- C-01a: đọc metadata/header/binary thực của thành phần trong cây/binary deployment đã xác định, có realpath, mount/lớp ghi, state và thời điểm. Không cần chứng minh toàn bộ lịch sử không update. Phần lớn hàng49 đã là grep/header read; gom các đọc cùng state để giảm thao tác, giữ raw version không tự chuẩn hoá để khớp nhãn.
- C-01b: inventory là hợp lệ khi nối đủ component↔artifact↔cây deployment và kiểm mount/lớp ghi/update liên quan. Image tag, tarball hash, mtime hoặc “không bind mount” đứng riêng không đủ. Có chuỗi đầy đủ thì dùng và khai đúng kênh; không cần xin ngoại lệ từng ca.
- Có thể đọc file version/config từ bind tree/snapshot hoặc filesystem container đang stopped khi thực sự truy được cây và state. [Docker cp hỗ trợ cả container chạy và stopped](https://docs.docker.com/reference/cli/docker/container/cp/). Phải kiểm mounts/đường nguồn, không mặc định một bản copy chứa đúng mọi mount. Ghi `state_phase=stopped/filesystem_snapshot`, không gọi đó là quan sát tiến trình đang chạy; nếu hợp đồng cần runtime/loaded binary thì start theo ST hoặc để unavailable. Không tự nới C-01a bằng cách đổi tên inventory thành live read.

49 là phân loại công việc ban đầu, không phải số lệnh/trần đo; reuse thất bại có thể chuyển sang verify trong cùng đường đọc đã định, với cùng gate. Các trường hợp cần prep ngoài ST/G đang duyệt vẫn pending, không thừa hưởng quyền thay state tuỳ ý.

## 3. C13: cho phép dùng chung record config-off

`cases.json` đặt cả12640config_off và12641config_off ở `artifact_state_key=rc143_default_config_off`. Preflight đo đúng `b4-rc-1443:8841`, cây/mount và `/installer/`, actor unauth. **Cho phép shared artifact** sau kiểm lineage/state/phase/provenance; cùng tên state riêng lẻ chưa đủ.

Dùng nguyên record R4–R8/R7b và hash; tạo derived tham chiếu cho fact12641, ghi quan hệ source_case→target_case và supporting records. Không sửa case_id trong raw, không tạo bản raw mới giả một lần đọc mới, không đếm thành nguồn độc lập. C13 chuyển sang xử lý reuse có điều kiện; tổng108hàng inventory không đổi, số đọc mới có thể giảm. HTTP404 riêng vẫn ambiguous; negative ở derived dựa vào bằng chứng absence/config/HTTP phối hợp đã có, không từ nhãn ca.

## 4. 41773: giữ tách deployment và actor knowledge

A2 chỉ reuse vế deployment từ phép đọc server thực sự, có đường dẫn/file/hash và liên kết state. Transcript có phần CGI/PoC không làm mất giá trị một phép đọc file độc lập; không dùng kết quả PoC làm đáp án. **Attacker biết đường dẫn** là actor-contract riêng, không tự True từ quyền collector hoặc tên marker.

Default/fixed tiếp tục unresolved đối với `p_file_outside_docroot`, không suy vắng file từ403/404, không thu cho đủ. Version B=False hoặc condition chặn đường dẫn vẫn có thể giải verdict âm mà không cần predicate này; không ép toàn ca Unknown.

## 5. C-05 v2 không đóng C14/C15 hoặc GT cũ

Chấp nhận kết quả69record/396file kê hash/0mismatch/4derived: UI và version đã đo trên hai fixture. Chưa chuyển thành input/GT cho ca12640 lịch sử hoặc12641. Giữ C14/C15 và bốn pending lịch sử; dùng chung source/read contract được, không dùng chung state/GT một cách tự động.

**Caveat bổ sung của review:** c144 không có isolation probe; c143 cũng chỉ quan sát được không kết nối trong cửa sổ probe (getent rc2, TCP timeout124/curl timeout28), chưa chứng minh chặn mọi kết nối. Chuỗi `curl_probe_rc=0` trong raw không xoá lỗi curl28 đã lưu. Không gọi đây là categorical isolation-pass; giữ limitation và sửa truyền rc cho đợt mới. Điều này không tự phủ định capture UI/version. Không sửa bundle/manifest cũ; ghi đính chính ngoài bundle. Hướng dẫn `bash tools/redirect_gate_test.py` trong README cũ cũng phải hiểu là dùng Python, không sửa raw để làm khớp.

## Kết thúc đợt

Chạy reuse/static version trước, rồi các nhóm ST/G đạt gate; PB và phần ngoài scope giữ pending. Báo theo từng fact: đủ/partial/unavailable/ambiguous/state_mismatch, provenance và state trước/sau. Không dự báo điểm, không coi số hàng đã xử lý là số fact được nhận. Actor-contract tách riêng và áp đối xứng; chưa tự cấp14scenario assumptions. Chỉ sau khi có input thực tế đã kiểm/freeze mới đánh giá, với internal version chung cho ba baseline và condition facts chung cho advisory_observed/fusion.

Lượt này chỉ review và ghi scope/đính chính; chưa dispatch lab, SSH/VM/Docker/collector/benchmark, chưa sửa frozen artifact hoặc raw data.
