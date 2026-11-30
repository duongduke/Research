# Rà soát spec Arm S rev.2 và xác minh API Drupal

Ngày: 29/10/2026. Đã đọc rev.2 của `notes/arm-s-collector-spec-draft-2026-10-29.md`, SHA256 `1de34276977a54aebed517483535e71c518e0a2c2fde219c112eb719c706d771`. Kết luận: **đã làm phần (a) kiểm source API offline/no-VM; chưa nên đóng băng toàn bộ rev.2 như collector sẵn chạy**. Chỉ cần sửa các điểm có giới hạn dưới đây, không mở lại toàn bộ audit.

## 1. API core đã xác minh đúng phiên bản

Lần thử qua web không lấy được exact tag. Sau đó đã tải được ba tệp mã nguồn công khai, chỉ lưu trong workspace, không kết nối lab và không thực thi PHP. Nguồn và hash nằm tại `tmp/drupal-route-api-review-2026-10-29/download-manifest.json`.

| Tệp | Nguồn | SHA256 |
|---|---|---|
| `8.6.9-RouteProvider.php` | [Drupal 8.6.9](https://raw.githubusercontent.com/drupal/drupal/8.6.9/core/lib/Drupal/Core/Routing/RouteProvider.php) | `85adb00e795890820fa3db6d458bcdc4e3c08d7d041205f6573da2169036b3a7` |
| `8.6.10-RouteProvider.php` | [Drupal 8.6.10](https://raw.githubusercontent.com/drupal/drupal/8.6.10/core/lib/Drupal/Core/Routing/RouteProvider.php) | cùng hash trên |
| `8.6.9-RouteProviderInterface.php` | [Interface 8.6.9](https://raw.githubusercontent.com/drupal/drupal/8.6.9/core/lib/Drupal/Core/Routing/RouteProviderInterface.php) | `bdf5a8a84f11628eac46fb28f1e93ddbadaf26f350402ab98746c05befdbc7fd` |

Hai implementation byte-identical. Các chữ ký đã kiểm:

- `getRoutesByNames($names)` dòng 241: trả array keyed theo route name.
- `getAllRoutes()` dòng 396: trả `PagedRouteCollection`.
- `getRoutesPaged($offset, $length = NULL)` dòng 420: đọc table và trả route objects keyed theo tên.
- `getRoutesCount()` dòng 441.
- `getRouteNames()` **không xuất hiện trong implementation/interface core đã kiểm**; không giữ nó như lệnh đã xác minh.

Điểm quan trọng: `getRoutesByNames()` gọi `preLoadRoutes()`. Khi cache miss, có `cache->set()` ở dòng 227; exception bị bắt ở dòng 229 và đổi thành mảng rỗng. Vì thế đây không phải phép đọc tuyệt đối không tác dụng phụ; kết quả rỗng không tự chứng minh route vắng.

Candidate nên xem cho C-02 là duyệt `getAllRoutes()` hoặc đọc phân trang phù hợp, lọc đúng route/resource rồi lưu name/path/methods/requirements/options. Bootstrap/service decoration/cache vẫn cần gate và preflight riêng; không gọi route rebuild để tạo ra trạng thái mong muốn. Nếu duyệt chưa hết hoặc provider/state không xác minh được, giữ Unknown, không kết luận vắng.

**Đây là xác minh API/source, chưa phải lệnh collector đã chạy thành công trên deployment.** Không bootstrap Drupal/Drush hay đo route trên VM trong lượt này.

## 2. JSON:API contrib đúng archive

Đã đối chiếu `experiments/pilot-3cve/releases/jsonapi-8.x-1.24.tar.gz`:

- `jsonapi/jsonapi.routing.yml:1–2`: callback `Drupal\jsonapi\Routing\Routes::routes`.
- `jsonapi/src/Routing/Routes.php:98–108`: sinh route động theo resource types và thêm auth options.
- Dòng 127–140 bỏ internal resources; route collection có GET/POST hoặc POST.
- Dòng 169–184: individual có GET/PATCH/DELETE.
- Dòng 255–256: tên dạng `jsonapi.<resource_type_name>.<route_type>`.

Không dùng module-enabled hay một route JSON:API bất kỳ để chứng minh resource/endpoint đang xét. Lệnh cần ghi rõ tên/resource thực tế và state; route tồn tại cũng chưa chứng minh quyền truy cập của actor.

## 3. Các sửa nhỏ cần áp vào rev.2

1. **C-02:** thay tham chiếu API chưa kiểm bằng kết quả ở §1, giữ trạng thái `source-verified / runtime-pending`. Chọn read path và gate có xét cache write/catch-empty; không xem source verification là chứng minh lab route hiện hữu.
2. **C-02 row trạng thái và §6.2:** bỏ câu “route-table tuỳ chọn / chờ researcher chọn”. Quyết định #3 ở §6.1 đã chọn route cụ thể. Module-list chỉ hỗ trợ thành phần, không đủ quyết route predicate. Không cần hỏi lại lựa chọn đã chốt cho draft.
3. **C-01 plugin header:** regex `^[[:space:]]*Version:` bỏ sót header hợp lệ có prefix comment. Phản ví dụ local: `experiments/pilot-3cve/releases/really-simple-ssl.9.1.1.1.zip`, member `really-simple-ssl/rlrsssl-really-simple-ssl.php:6` là ` * Version: 9.1.1.1`. Dùng parser header tương thích định dạng WordPress hoặc hỗ trợ comment prefix; không-match là thiếu metadata, không phải CVE âm.
4. **C-10 MO:** không đóng băng parser chỉ chấp nhận magic little-endian `de 12 04 95`. GNU MO có cả big-endian; dùng parser hỗ trợ hai thứ tự byte hoặc kết quả `msgunfmt`, không gán malformed chỉ từ phép so một magic. Không biến marker/msgid riêng của lab thành điều kiện chung để kết luận toàn CVE.
5. **Gate tool-presence:** `command -v` không thấy binary là âm của tool-presence; đối với fact CVE đang cần công cụ đó thì là unavailable, không phải False. Cũng giữ tách lỗi permission/parse với âm thực sự.

Các API tùy chọn khác của C-03/C-09 nếu chưa kiểm thì không đưa vào danh sách lệnh “đã xác minh”; dùng đường đọc được xác minh phù hợp hoặc để runtime/API-pending. Đây là làm rõ trạng thái, không cần mở một loạt quyết định phương pháp mới.

## 4. Cách kết thúc draft để có thể đi tiếp

Sau các chỉnh lý giới hạn trên, có thể chuẩn bị **bản protocol/schema đợt 1 với danh sách contract và trạng thái rõ ràng**, thay vì coi toàn bộ 109/183 đã sẵn chạy. C-01 reuse candidates vẫn phải qua kiểm cây/state; không đạt thì recapture/Unknown theo gate, không tự nâng 17 mục thành bằng chứng đã xác minh.

Giữ nguyên danh sách ngoài phạm vi: C-07 chưa phân xử semantics; 21661 chưa có đối chứng mới; 23752 biên D-051; 42013 pending; 36 fact backlog; actor assumptions chưa có hợp đồng phù hợp. Không cần giải quyết hết chúng để chốt phần protocol đã rõ, nhưng không gọi chúng là contract đã được xác nhận.

Đóng băng tài liệu/protocol không chứng nhận facts đã đo, không tự cấp quyền chạy lab và không thay mapping `fb1d78ea…`. Trước đợt thu, cần danh sách lệnh/state matrix cụ thể và preflight có giới hạn theo phạm vi được duyệt; trước benchmark cần đóng băng inputs/rules đúng hợp đồng. Không dùng preflight để tune theo điểm số.

Lượt này chỉ tải/đọc source công khai, đọc archive/artifact và ghi review/context. Không sửa spec rev.2 gốc, mapping/code/cases/nhãn/template; không VM/SSH/Docker hay benchmark. Không có phép đo deployment mới.
