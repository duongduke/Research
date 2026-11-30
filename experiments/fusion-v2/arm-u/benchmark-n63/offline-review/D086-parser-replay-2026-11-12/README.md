# D-086 — Replay gen7 bằng parser đã sửa (artifact dẫn xuất)

Ngày: 2026-11-12. Phạm vi: **D-086 §1 (parser YAML) + §2 (grammar/schema) offline replay** trên raw model
output **đã lưu** của đợt D-085. Chỉ đọc; không gọi model, không socket, không binary, không chạm target.

- Script tái lập: `../d086_replay_parser_fix_2026-11-12.py`
- Kết quả máy đọc: `parser-replay.json`
- **Không sửa** `../D085-resmoke-1001000/` (README, reports, `SHA256SUMS`, draft YAML): artifact D-085 giữ
  nguyên. Đây là **bản dẫn xuất mới**, không phải bản viết lại.

## 1. Đính chính attribution (D-086 §1 / review R1)

| | Nội dung |
|---|---|
| Kết luận D-085 (README §3.1) | "`contract.true_when` thiếu `on` — model ghi `true: extracted` thay vì `on: extracted`" |
| Thực tế (đo lại) | **9/9** raw answer đã lưu có nguyên văn `on: extracted` (`raw_on_preserved_by_model = 9`). |
| Nguyên nhân | `yaml.safe_load` dùng boolean resolver YAML 1.1 ⇒ **khóa** `on` thành `True`; `yaml.safe_dump` ghi lại thành `true:`. Mất khóa string `on` là lỗi **parser/serializer**, không phải lỗi model. |
| Sửa | `runtime/yaml_safe.py` — copy resolver của SafeLoader, bỏ tag bool YAML 1.1, thêm resolver hẹp `^(?:true\|false)$`; dùng nhất quán ở `runtime/template_research.py`, `runtime/template_draft.py`, `runtime/nuclei_matchers.py` (pinned artifact). Không sửa global resolver, không sửa field ngữ nghĩa nào của model. |

gen7 (raw model output, **không sửa tay** `on`/`match`/`assertion`):

- `raw_sha256` (envelope model) = `4b6fa0d126ed4a77728d18e92e9338fc2344ce8e08d8dc407bbef26e5a8c764c`
  — khớp `draft_attempts[-1].raw_sha256` của report D-085 (provenance của lượt sinh giữ nguyên).
- `reserialized_sha256` (draft sau khi parse→serialize bằng loader/writer mới) =
  `d4534b26721db9c9e6e01b8828541e5187f4c94c1fc52f8c8ee4366981900bee`
  (hash **mới**, tính lại sau khi sửa parser; hash cũ trong D-085 là hash của bản đã bị đổi khóa).
- `contract.true_when.on` = `extracted` (string), `true_when_keys = ['on', 'pattern']`.
- `validate_draft_schema` = **0 lỗi**; **gate 9/9 passed** (yaml_schema, request_artifact, cve_product,
  request_read_only, auth_scope, matcher_read_only, assertion_mapping, fixture_positive, fixture_control)
  trên đúng registry fixture D-085 (`sha256 37e285fa…`, capture `6d2937d9…` / `c0694ef5…`).
- Fixture dương: native=True, claim=True, extracted=`4.7.1`. Đối chứng: native=False, claim=`Unknown`,
  extracted=`4.7.2`.

## 2. Tám draft còn lại vẫn pending — gate không bị hạ

Với loader đúng, 8 draft còn lại **vẫn pending** vì lỗi thật của chúng (không liên quan parser):

| gen | gate | lý do (rút gọn) |
|---|---|---|
| 1, 2, 6, 12 | pending | `rq_c1.match` sai dialect (`status_code`, `body =~ /…/`, `AND`) |
| 3, 4 | pending | `assertion_kind=build` (copy `kind: build` từ block `conditions`) |
| 9 | pending | DSL `compare_versions(...)` ngoài safe subset |
| 4, 11 | pending | option ngoài gate (`http[0].redirects` / `max-redirects`) |
| 2, 3, 4, 6 | pending | `ambiguity_when` thiếu `on` (model bỏ trường) |

Đây chính là nhóm R2: prompt D-086 §2 giờ công bố rõ grammar/enum/contract và validator chặn **trước**
khi inject fixture với field path cụ thể, nên lượt sinh sau không lặp lại các lỗi này.

## 3. Những gì artifact này **không** chứng minh

- Không phải generation mới và không phải phép đo yield: đây là tái xử lý raw output cũ sau khi tìm lỗi.
- Không có admission/binary nuclei/target execution (offline, `binary_executed=false`,
  `target_contacted=false`).
- Không chọn verdict theo GT: fixture registry chỉ dùng để **validate template**, không phải target
  evidence; không field ngữ nghĩa nào được điền hộ model.
- Việc gen7 qua gate chỉ nói template + contract là hợp lệ theo gate hiện tại; nó **không** nói
  method/benchmark đạt chỉ tiêu nào.
