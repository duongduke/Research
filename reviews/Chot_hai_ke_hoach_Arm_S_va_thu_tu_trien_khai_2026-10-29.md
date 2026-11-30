# Chốt hai kế hoạch Arm S và thứ tự triển khai

Ngày: 29/10/2026. Quyết định thiết kế: **D-058**. Review recipe `4f9ecb85…` và full-input plan `70e8a969…` trước đính chính. Chưa thực thi lab, amendment, thu dữ liệu hoặc benchmark.

## Năm điểm được chốt

1. **12640 chọn B:** cấu hình sẵn và `enable_installer=true`, khai báo là fixture v2. Chỉ kiểm C-05 bằng file/config/version + GET UI bước 1–2, session unauth mới. Không thêm A/C, bước 3, DB hoặc POST. Config phải lành tính; **bỏ `plugins` traversal và mọi file/marker của PoC cũ**. Không cần giữ payload để kiểm installer.
2. **Theo spec D-055:** 6340 `p_jsonapi_route_on` ×4 là recapture C-02; module-list chỉ partial. 28000 `p_crawler_config_on` ×2 là interpretation-unresolved C-07. Đính chính audit DRAFT; không thay spec/hash âm thầm.
3. **Redirect ngoài origin:** nhận 3xx hợp lệ nhưng Location ngoài origin cho phép → dừng trước request tiếp, `status=ambiguous`, `status_reason=redirect_outside_origin`. Không cấp False. Lỗi tool/kết nối/timeout vẫn unavailable. Đây là bổ sung gate dùng status hiện có, không thêm enum. Một record ambiguous không xoá bằng chứng hợp lệ khác hoặc bắt cả ca Unknown.
4. **D-047 là bước riêng trước so sánh U/S:** chỉ loại sáu predicate nhóm A theo note diff; giữ actor/capability/knowledge và fixture đã định nghĩa, giữ GT. Lưu neo cũ, hash/re-freeze phiên bản mapping mới, kiểm verdict từng ô trên cùng input U cũ. Prediction-neutral là điều cần kiểm; metadata/hash đổi là bình thường. Có diff thì báo nguyên nhân/tách hiệu ứng mapping, không sửa rule/evidence để ép bằng.
5. **12641 dùng chung nguồn release và C-05**, không tự kế thừa fact/GT của 12640. Chỉ dùng chung capture khi đúng cùng instance/state/actor/endpoint và lưu provenance chung; không đếm thành nguồn độc lập. Điều kiện resize/attachment/mail/auth riêng vẫn phải kiểm; không mở trigger hoặc payload.

## Đếm đúng phần việc

Bảng 64 ca/168 fact được đếm lại khớp: version =15 reuse +49 verification; điều kiện =17 reuse +27 recapture có contract +36 backlog +10 unresolved +14 scenario-assumption. Đây là **phân vùng công việc**, không phải dữ liệu đã thu hoặc tất cả đã đủ gate.

Sáu ca pilot được phân bổ **15 fact**, nhưng mới có **11 derived fact ở bốn ca**. Hai ca 12640 còn **bốn fact pending**. Phần inventory chưa hoàn tất trên toàn benchmark là **172 =168 +4**, trước khi kiểm lại gate reuse; không viết “preflight đã thu 15”.

32 mục reuse còn điều kiện cây/state/provenance. 49 version verification là phân loại ban đầu, không phải số lệnh hoặc trần công việc: 12625 ×2 và Joomla 23752 4.2.7 có thể phải chuyển sang verification nếu không nối được bằng chứng với cây đang phục vụ. Inventory/pin chỉ đủ khi đạt chuỗi C-01b; không cấm mọi inventory một cách tuyệt đối. 36 backlog và 10 unresolved chưa có quyền/contract thu cứng của đợt này.

## B kiểm bộ thu, chưa tự là ca benchmark có GT mới

Recipe không DB có thể đủ để kiểm installer UI theo source, nhưng chưa chứng minh app/login hoặc đường tác động của ca lịch sử hoạt động. **Không chuyển nhãn GT cũ sang clone chỉ vì build và predicate vừa đo khớp quy tắc B∧P của phương pháp.** Cần hồ sơ tương đương hoặc GT độc lập cho state mới trước khi đưa vào benchmark; không tự chấm GT bằng đầu ra cần đánh giá.

Đặt fixture/state ID v2 và liên kết với ca lịch sử; dữ liệu kiểm C-05 mới không tự điền vào input ca cũ. Giữ V12; nếu deployment đổi, quan sát U/S so sánh phải thuộc state tương ứng. Giữ ca pending trong mẫu, không đổi nhãn/mẫu số để tăng điểm. B=False từ version hợp lệ vẫn có thể giải ca fixed mà không biết mọi điều kiện.

HTTP200 riêng lẻ không đủ. UI enabled phải nhận diện bằng body/step trong fresh unauth session. Thông báo disabled đặc hiệu nối với đúng source/state có thể hỗ trợ negative; trang chung/không rõ vẫn ambiguous. UI hiện ra không chứng minh khả năng ghi config; scope này không thử POST. Ghi state không khớp thay vì tune đến response mong muốn.

## Sửa recipe trước khi thực thi

- **Network:** bỏ `<none|default>` cho app phục vụ; chọn network riêng theo run, publish host loopback và kiểm đường HTTP. `none` chỉ có loopback trong container, phù hợp helper copy cây, không phải cấu hình phục vụ host port như ví dụ. Bridge riêng hỗ trợ port publishing; phải cấu hình/kiểm không truy cập DB/mạng gốc. Nguồn: [Docker none driver](https://docs.docker.com/engine/network/drivers/none/), [bridge driver](https://docs.docker.com/engine/network/drivers/bridge/).
- **Khởi động:** helper copy cây phải override entrypoint rõ ràng; app phải kiểm không tự sinh config/datastore/init DB. Không để lựa chọn khởi động chưa được giải quyết.
- **Cleanup:** bỏ wildcard `rm -rf /tmp/rc12640*`; dùng đúng thư mục tuyệt đối và resource IDs/labels thuộc run trong manifest, kiểm ownership trước xoá. Số container trở lại như cũ chưa thay kiểm đúng resource gốc.
- **Version read CORE** cho cả hai clone. Pin image không thay đọc version trong cây đang phục vụ. Kiểm lại archive bytes/hash/chữ ký khi tải và lưu output gốc; lần xác thực trước được báo từ thư mục tạm ngoài workspace.
- **Transport:** kiểm Location/origin trước từng hop, có timeout/request budget; kiểm offline URL/origin trước thu rộng. Không mở `_getconfig`, `_mergeconfig`, step3 hoặc UI submit.

Các sửa này thuộc chuẩn bị recipe, không phải quyền tự mở thêm lab/DB/PoC. Không duyệt chạy nguyên ví dụ shell DRAFT cũ.

## Thứ tự triển khai

1. Amendment D-047 tối thiểu + kiểm U trên input cũ; lưu mapping mới và kết quả đối chiếu riêng. Không gộp thay deployment 12640 vào phép thử này.
2. Song song sửa recipe B và redirect; chuẩn bị command/state matrix đợt thu rộng. Giữ API/contract pending và 36 backlog theo giới hạn hiện có.
3. Discovery, thu/kiểm lại bằng chứng theo contract và phạm vi lệnh/state phù hợp; lập actor-contract riêng. 14 nhóm D và các vế giả định E2/E3 không auto-True; nếu được cấp thì áp đối xứng U/S.
4. Khi có dữ liệu: kiểm hash/provenance/state, đóng băng **input thực tế** và quy tắc/adapter rồi mới benchmark. Kế hoạch 168 hàng không thay bước thu. Mục §11 của full-input plan đã có bước này; bản tóm tắt đã bỏ sót nó.
5. Cùng internal version cho cpe_only/advisory_only/patch_only; cùng điều kiện hợp lệ cho advisory_observed/fusion; advisory_observed bắt buộc. Tách delta mapping, actor, access và deployment. Giữ metric D-026, không hứa điểm tăng.

Không sửa frozen mapping/cases/spec, code, GT hoặc raw bundle trong lượt review. Hoàn tất hai track là hoàn tất tài liệu chuẩn bị, chưa phải hoàn tất đầu vào đo được.
