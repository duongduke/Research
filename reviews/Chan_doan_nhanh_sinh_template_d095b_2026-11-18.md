# Chẩn đoán nhánh sinh template d095b — 2026-11-18

Phạm vi: chỉ đọc code/artifact và thống kê offline, không model/API/lab/benchmark mới, không sửa runtime frozen.
Theo yêu cầu người dùng, ưu tiên đóng góp template mới; các nhánh cải thiện khác tạm gác.

## Sửa cách đếm trước khi chọn cách sửa

23 assessment missing thuộc 12 CVE, không phải 18 template đã được viết:

| Đầu ra model/nhánh | Số assessment | YAML thực |
|---|---:|---:|
| Có YAML, gate_rejected | 7 | 7 |
| JSON hợp lệ `state=pending` | 11 | 0 |
| provider_error | 5 | 0 |

11 pending không có template/contract/check_id/hash/file. Các nhóm: 12625×2, 13671×3,
44026×2, 5631×2, 37383-fixed, 5798-fixed. `output_valid=18` cộng cả 11 envelope pending,
không chứng minh 18 draft tốt bị chặn. Artifact thống kê độc lập:
`reviews/artifacts/d095b-generation-output-kinds-2026-11-18.json`.

## Chuỗi nguyên nhân xác minh được

1. `runtime/template_research.py:222–224` bắt mọi matcher false trên patched build,
   assertion phải thuộc mapping, version chỉ được `p_version_observed`.
2. Nhiều mapping của các CVE missing không có `p_version_observed`, chỉ có identity observable;
   model nêu đúng hạn chế này và thiếu bằng chứng cho các hành vi cần authenticated interaction.
3. Parser nhận pending thành không document/YAML (`615–620`); valid pending kết thúc không repair
   (`1081–1086`), trả no-written (`1106–1120`). Coordinator return trước gate/scheduling
   (`coordinator.py:1361–1367`). Đây không phải planner bỏ quên một impact template khả dụng.
4. Gate cũng thực sự chặn version assertion vắng khỏi mapping (`template_draft.py:453–458`),
   không thể chữa chỉ bằng thay prompt. State/impact ngoài paths cũng bị chặn (`459–467`).
5. `source_sufficient` mới xác nhận có advisory + range/product, chưa có endpoint, response signal
   hoặc check được phép (`template_research.py:356–479`). Có đủ mô tả CVE không đồng nghĩa đủ vật liệu sinh probe.

## Fixture không bị luật GT cấm khỏi validator

`template_research.py:975–984,1126–1129` cho phép evaluator cấp control sau model/schema;
model fixtures bị xoá, model không nhận capture/label. `cli.py:2089–2110` có registry loader.
Vì vậy “fixture evaluator-side nên không bao giờ cấp được cho gate” là diễn giải sai.
Campaign không có material/config validation cần thiết, chứ kiến trúc không tuyệt đối cấm.

Cần tránh dùng chung `--draft-fixture-dir` để chữa vội: nó còn được dùng tìm YAML dựng sẵn;
coordinator có thể bỏ qua model khi thấy static draft. Phải tách input validator khỏi static-template lookup.

Gate hiện dùng positive-match/control-no-match cho mọi claim. Điều này quá hẹp cho version/identity:
bản vá vẫn có thể thuộc cùng product và công bố version hợp lệ. Khi gate pass,
`template_draft.py:592` tạo generated addition verified; do đó chất lượng oracle phải được bảo đảm,
không chỉ đưa một cặp bất kỳ cùng CVE vào gate.

Các ràng buộc còn giữ sau fixture: exact artifact/hash binding, origin, quyền request, existing
path allowlist, identity từ HTTP thật. Fixture của request khác không chứng minh candidate này đúng;
gate pass không thay được actual-target evidence. Không tự mở endpoint mới khi sửa fixture.

## Đề xuất

Xem `methodology/fusion-v2-generated-template-improvement-proposal-2026-11-18.md` và
D-096 **PROPOSED**. Trọng tâm là sinh theo mục tiêu bằng chứng + kiểm định theo loại claim + đo
bằng chứng/đóng góp bổ sung, thay vì đếm JSON/YAML hoặc ép model bỏ pending.
