# Rà soát D-085: parser YAML, grammar và identity

Ngày 2026-11-12. Review độc lập, chỉ đọc và tái lập offline. Không gọi API, SSH, socket hay binary thật; không sửa runtime hoặc dữ liệu lab.

## Kết luận chính

Không nên quy toàn bộ thất bại cho model hoặc đóng nhánh generation ở mốc này. Có lỗi parser cụ thể đang làm biến dạng contract model đã viết đúng. Sau khi sửa cách đọc trong tái lập cô lập, raw gen7 qua production gate trên cùng cặp capture. Native admission/execution vẫn chưa được chứng minh.

## R1 — `on` bị parser đổi thành boolean, không phải model viết sai

- Đối chiếu 183/183 checksum bundle D085. Cả 9 response model thành công đều có nguyên văn `on: extracted` trong `rq_c1.contract.true_when`.
- `yaml.safe_load` dùng boolean resolver YAML 1.1: `yaml.safe_load('on: extracted')` trả `{True: 'extracted'}`. Khi `safe_dump`, nó thành `true: extracted` trong artifact. `_load_yaml` ở `runtime/template_research.py` dùng đường đọc này; các hàm đọc draft cũng cần nhất quán.
- Nhận định trong README D085 §3.1 rằng model ghi `true` thay `on` là attribution sai. Ví dụ raw model còn trong `generations/gen7/assess-report.json`, nhưng bản YAML sau serialize đã đổi khóa.
- Reviewer dùng loader SafeLoader cô lập, giữ khóa on/off là string và vẫn nhận true/false là boolean; không thay global resolver. Không sửa bất cứ semantic field nào trong output model. Gắn lại đúng registry fixture evaluator của lượt cũ rồi gọi `gate_draft` thật cùng CVEKnowledge/synthetic view.
- **Gen7 passed toàn bộ 9 check**. Dương: native matcher=True, claim=True, extracted=4.7.1. Đối chứng: native matcher=False, claim=Unknown, extracted=4.7.2. Tám draft còn lại vẫn pending do grammar/enum/options. Không hạ gate.
- Đây là sửa biểu diễn/parser, không phải tự điền contract hoặc chọn verdict theo GT. Cần parse/serialize/reload nhất quán và schema phát hiện key bị sai kiểu. Giữ artifact D085 cũ, tạo artifact dẫn xuất mới với provenance/hash thực tế.

Tái lập:

```powershell
python -B reviews/repro_d085_yaml_2026-11-12.py --out reviews/artifacts/d085-yaml-2026-11-12.json
```

## R2 — Grammar/schema/provider vẫn cần sửa, nhưng sau khi tách lỗi parser

- `validate_draft_schema` trả không lỗi cho cả chín artifact hiện tại, kể cả `assertion_kind=build` và contract không còn khóa string `on`. Nó mới kiểm hiện diện các field.
- Prompt không mô tả đầy đủ safe grammar cho `rq_c1.match`, còn dùng diễn đạt same matcher expression as native. Đồng thời `assertions.conditions.kind=build` khác enum `rq_c1.assertion_kind=version|state|impact`, dễ gây nhầm.
- Nên xuất bản một hợp đồng syntax/enum/contract từ các định nghĩa runtime, có ví dụ tổng quát; kiểm đủ contract, regex, on và dialect trước khi inject fixture. Không nới request policy để sửa lỗi định dạng. Các kết quả fixture hoặc GT không được đưa vào repair feedback.
- Output malformed được provider raise DeepseekOutputError trước tầng repair. Cần giữ nội dung/error có cấu trúc cho tối đa một lượt repair ở drafter; không tự cắt phần JSON để coi output đã hợp lệ, không làm lỏng các role khác.

## R3 — Identity fallback là lỗi correctness đã tái lập

`rules/conclusion.py:233` thiếu identity_text thì tự ghép expected product tokens và version. Tái lập qua **rules.claims.accept thật → Ledger thật → b_from_version_claim thật** với một contract version không ràng buộc product trong response:

| HTTP body | claim accepted | identity trong claim | identity do conclusion tự ghép | B |
|---|---|---|---|---|
| 4.7.1 | True | thiếu | wordpress 4.7.1 | True |
| Drupal 4.7.1 | True | thiếu | wordpress 4.7.1 | True |
| WordPress 4.7.1 | True | thiếu | wordpress 4.7.1 | True |

Tái lập chỉ chứng minh B/identity, chưa thêm path claim để phát verdict Applicable. Một candidate bare-version vẫn có thể qua fixture controls, nên upstream G7/version gate chưa loại được rủi ro này. Không kết luận mọi verdict D085 sai: captures WordPress thực tế có identity; lỗi nằm ở khả năng runtime tạo căn cứ nhận diện khi thiếu binding.

Cần identity có căn cứ từ HTTP evidence được chấp nhận hoặc component binding cụ thể của probe đã kiểm chứng. Public CPE chỉ nói sản phẩm cần tìm. Không tự bù identity từ CPE; thiếu binding thì Unknown. Giữ đường pinned probe hợp lệ bằng provenance/binding, không bắt mọi response phải in tên sản phẩm. Không sửa frozen methods.py/mapping.

```powershell
python -B reviews/repro_d085_identity_2026-11-12.py --out reviews/artifacts/d085-identity-2026-11-12.json
```

## Diễn giải thí nghiệm và bước tiếp

- Có 12 lượt sau sync: 9 model response thành công, 3 lượt hết transport retry. Không gọi 12 lượt này là 12 draft đã đánh giá đầy đủ. Chưa có binary target execution.
- Đây là đợt dò lỗi với nhiều generation, khác protocol một generation + tối đa một schema repair. Các tỷ lệ chỉ mô tả đợt dò lỗi này; không dùng làm ước lượng yield/efficacy đã đăng ký trước.
- Ưu tiên sửa parser/schema/provider, kiểm lại toàn bộ output đã lưu offline. Gen7 có thể dùng làm native diagnostic với provenance rõ là model output cũ được tái xử lý sau tìm lỗi, pin một candidate cho cả hai target. Không gọi đó là generation mới hoặc phép đo độc lập.
- Không cần rút thêm nhiều mẫu API để tìm lượt xanh. Nếu đo generation mới, chốt số lượt và budget repair/transport trước, giữ mọi lỗi và không chọn theo verdict. Không đóng vĩnh viễn nhánh chỉ vì một smoke tiếp theo pending.
- Sửa identity fallback trước khi freeze benchmark mới; có thể làm song song với sửa giao tiếp drafter. Giữ D069/D080/D083/D085 cũ và cập nhật đính chính ở interpretation, không viết lại raw.
