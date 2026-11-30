# Phê duyệt hai fixture C-05 v2 và ưu tiên ma trận thu Arm S

Ngày: 29/10/2026. Quyết định **D-060**. Bản recipe v2 được review trước sửa có SHA256 `059262b30c17709d05d6ec553931e35971bb9058a1c291a68760aa47e30bd1e7`. Phụ lục này ưu tiên khi có mâu thuẫn với ví dụ/điểm chờ trong bản DRAFT.

## Chọn bước tiếp theo

**Ưu tiên ma trận thu đợt đầu cho Arm S; hai fixture C-05 v2 được duyệt chạy song song trong phạm vi dưới đây.** Không mở thêm vòng chọn A/B/C. Không để phép kiểm UI installer chặn chuẩn bị version/reuse/condition evidence của phần còn lại.

172 là inventory còn xử lý, không phải 172 lệnh được phép thực thi: gồm 32 reuse có điều kiện, 49 version-verification, 27 condition recapture theo contract, 36 backlog, 10 unresolved, 14 scenario và 4 pending pilot. Các loại có cách xử lý khác nhau; không cấp quyền thu backlog hoặc giải nghĩa unresolved từ tổng đếm.

Ma trận đợt đầu phải ghi theo case/fact: contract, nguồn/mức reuse, instance/state dự kiến, lệnh/đường đọc, tool/version, channel, prep nếu có, gate âm/lỗi/ambiguous, giới hạn HTTP, artifact/provenance và restore. Bắt đầu với kiểm reuse và version có đường đọc rõ, rồi điều kiện có contract/API đã xác minh. Thiếu contract/API hoặc cần prep chưa được duyệt thì giữ pending và tách riêng. Actor-contract không phải phép đọc server, không tự True. D-060 không tự duyệt toàn bộ lệnh/state của đợt rộng chưa trình.

## Phạm vi C-05 được duyệt để giao lab

- Chỉ labtest; hai app clone/state B: `rc143_config_on_v2`, `rc144_config_on_v2`, gắn run_id riêng; tối đa hai app + một helper tuần tự. Không dùng state ID này để tự thay ca benchmark cũ.
- Cho phép tải hai complete archive 1.4.3/1.4.4 và chữ ký S1/S2/S4/S5 từ nguồn chính thức đã liệt kê, tái kiểm hash/fingerprint/GPG và installer tree. Không cài tool/kéo image khác khi thiếu; thiếu điều kiện thì báo pending/unavailable. Lưu lại byte archive/chữ ký và output xác thực trong bundle nguồn để tái kiểm, không chỉ ghi hash rồi xoá bản duy nhất.
- Cho phép chuẩn bị docroot riêng từ đúng image, thêm installer đã xác thực và config B lành tính, override entrypoint, bridge riêng và publish `127.0.0.1:8851/8852` sau khi kiểm trống. Không dùng DB/credential/mount gốc. Không DB mới/sqlite, không CGI, traversal/PoC/marker, step3, POST, `_getconfig`, `_mergeconfig` hoặc login/app request.
- CORE: định danh cây/version/config và GET installer bước1–2 với fresh unauth cookie jar. Triển khai + kiểm redirect offline trước HTTP lab; tối đa ba redirect, trong tổng request budget của mapping, timeout toàn measurement10s. Dừng trước hop ngoài origin hoặc vượt budget: ambiguous, không False; timeout/transport error: unavailable. Ghi tất cả B0/measurement request vào budget.
- Raw/derived của fixture ghi state_id v2 và quan hệ với case lịch sử. Chỉ xác thực C-05; chưa kế thừa GT, chưa tự giải quyết bốn fact pending của benchmark cũ, chưa chạy benchmark hoặc làm mới scanner. Bằng chứng độc lập/tương đương cho GT và matching U/S vẫn là điều kiện riêng để đưa state mới vào đánh giá.

## Các sửa đã chốt trước khi chạy

1. **B0 HTTP dùng `/installer/?_step=1`, không GET `/`.** Route gốc có thể khởi động app và thử DSN giả, ngoài phép kiểm UI. Có timeout10s, không auto-follow; lưu và tính B0 vào request budget.
2. **Không che lỗi network tools.** Bỏ `|| true` khỏi phép đọc có ý nghĩa gate. Lưu rc/stdout/stderr riêng; kiểm tool trước nếu dùng getent/nc/timeout. Lỗi thiếu tool/timeout/sai lệnh không chứng minh không truy cập DB. Thành công TCP tới DB gốc thì dừng, không gửi SQL/auth. Không cài tool chỉ để vượt gate; có thể kiểm topology/ownership bằng các phép inspect đã định nhưng chỉ kết luận điều bằng chứng thực sự hỗ trợ, không tuyên bố chặn mọi kết nối từ một lần resolve thất bại.
3. **Quyền640 với owner33 không chứng minh config không ghi được.** Giữ no-POST và hash config trước/sau; ghi đúng giới hạn. Không tự đổi permission để ép kết quả.
4. **Volume:** inspect `image.Config.Volumes` và mounts thật trước/sau. Không mặc định không có anonymous volume chỉ vì không tạo named volume. Ghi ID mọi resource phát sinh; cleanup chỉ resource thuộc run, kiểm ID/label/mount lineage trước xoá. Có thể dùng `docker rm -fv` cho đúng hai app ID sau gate này để dọn anonymous volumes của chúng; không prune hay đụng volume gốc. [Docker rm quy định -v cho anonymous volumes](https://docs.docker.com/reference/cli/docker/container/rm/).
5. **Giải nén:** kiểm prefix archive rồi strip đúng một top-level directory vào `ref143/ref144` để so cây đúng cấp. Sai/khác cây thì dừng, không tự bỏ khác biệt để ép khớp.
6. **Neo hiện hành:** mapping `02eede519ef1d3e00d9d8cda90ad58eb9042294c526f9c1518f5f6dbfeadf3a3`; cases `504ecf9294a44d7cec07e20ca1727d8c50c280e6431515bf1068a38d31be6d5f`; spec D-055 `de3ff7e53bcad4876c8aa9d619a8df2f10140ea5f19302be8353468b2a47e540`. Không dùng bảng neo trước D-059 để kết luận drift. Các hash cũ giữ như lịch sử.

Cleanup/finally thực hiện cả khi gate/measurement thất bại; chỉ xoá ID/đường dẫn tuyệt đối run-owned đã kiểm, trả nguyên trạng resource gốc, lưu capture trước dọn. Restore/cleanup không đạt thì dừng thao tác đổi state và báo đúng phần còn lại. Không cần hỏi lại các lựa chọn thường lệ đã chốt; chỉ dừng khi ra ngoài phạm vi hoặc không đạt gate.

## Kiểm độc lập kết quả D-059

Archive mapping đúng `fb1d78ea…`, mapping mới đúng `02eede51…`; 32 block, đúng sáu path-condition bị bỏ, không thêm; ranges và toàn bộ phần method giữ nguyên. V12/V13 cùng420record/70case,0verdict đổi; đúng24evidence record của hai method điều kiện bỏ các predicate tương ứng; metrics cùng hash `6f306f58…`.

Kết luận đủ bằng chứng là **prediction-neutral ở Arm U trên input này**. Chưa thể nói Arm S chắc chắn thay đổi hoặc cải thiện. Cần đo S sau khi có input thật. D-060 không sửa frozen artifact, GT, metric hay kết quả; lượt review này chưa gọi lab, SSH/VM/Docker, collector hoặc benchmark.
