# NOTE — D-086: YAML parser, grammar/schema sync, identity correctness (2026-11-12)

Phạm vi: sửa 3 root cause của D-085 theo **D-086** (ACCEPTED, execution scope) + regression offline.
Không đổi GT/mapping/methods/metrics; không đụng artifact frozen; không gọi model/binary/socket.

## 1. Parser YAML (R1)

- Mới: `runtime/yaml_safe.py` — `DraftLoader` (copy bảng resolver của `yaml.SafeLoader`, **bỏ**
  `tag:yaml.org,2002:bool`, thêm resolver hẹp `^(?:true|false)$` case-insensitive) +
  `DraftDumper` (quote các scalar `on/off/yes/no/true/false/y/n` để reader YAML 1.1 không đọc lại
  thành bool) + `load_yaml` / `load_yaml_bytes` / `load_yaml_file` / `dump_yaml`.
  Global resolver của PyYAML **không** bị sửa (test khoá điều này).
- Dùng nhất quán: `runtime/template_research.py` (`_load_yaml`, `parse_drafter_output`,
  `nuclei_template_projection`, `draft_template`), `runtime/template_draft.py` (`load_draft`),
  `runtime/nuclei_matchers.py` (`load_pinned_artifact`).
- Không field ngữ nghĩa nào bị điền/sửa: chỉ đổi **cách đọc/ghi**; `on: extracted` của model giữ nguyên.

## 2. Grammar/schema sync (R2)

- `DRAFTER_SYSTEM` + `build_drafter_messages` công bố: safe grammar của `rq_c1.match` (và mọi
  `http[0].matchers[].dsl`), enum `assertion_kind` (`version|state|impact`, tách khỏi
  `conditions[].kind=build`), cấu trúc `contract.true_when/ambiguity_when/false_when` với `on` là
  **string** (`extracted|excerpt`), `extract` bắt buộc khi `on: extracted`, regex hợp lệ; bỏ cách
  nói mơ hồ "same matcher expression as native".
- `validate_draft_schema` kiểm (trước khi inject fixture, lỗi có field path): `contract` +
  `true_when.on`/`ambiguity_when.on`/`false_when.on` đúng kiểu/enum, key bool do YAML 1.1 bị bắt,
  pattern/extract là regex hợp lệ, `match` + dsl nằm trong safe subset, matcher type hợp lệ,
  `assertion_kind` đúng enum. Vẫn max **1** repair; feedback chỉ chứa schema + grammar/enum/contract
  (không fixture/GT/verdict/capture).
- `provider/deepseek.py`: cờ `preserve_invalid_output` (mặc định `False`; chỉ drafter bật). Với cờ này,
  output JSON+prose (HTTP 200, content không phải JSON object) được **trả nguyên** (redacted, không
  retry, không cắt JSON ra khỏi prose) để tầng drafter repair thấy; `attempts[].preserved_invalid_output`
  ghi lại. Các role method giữ nguyên hành vi cũ (`DeepseekOutputError` sau 1 retry).

## 3. Identity correctness (R3)

- `rules/conclusion.py::b_from_version_claim`: bỏ fallback `identity_tokens + version`. Identity lấy theo
  thứ tự: (1) `details.identity_text` của claim **nếu text đó thật sự có trong excerpt đã accept**;
  (2) chính excerpt HTTP đã được accept nếu nó chứa product token của case; (3) **verified binding** của
  probe (probe có trong registry đã pin — frozen mapping hoặc live evidence contract — với
  `validation_status/validation.status == verified`, và không record nào mang `identity_binding: false`);
  (4) còn lại `None` ⇒ E5 không identify ⇒ **B=Unknown**.
- Contract do **model draft** sinh (`runtime/template_draft.draft_contracts_for_plan`) mang
  `identity_binding: False`: offline gate chỉ chứng minh matcher khớp capture, **không** ràng buộc
  response với component của case ⇒ không phải identity basis.
- `conclude_from_ledger` / `Coordinator` truyền `evidence_contracts` xuống deriver; kết quả có thêm
  `identity_basis` để trace. Không sửa `methods.py`/mapping.
- Hệ quả có chủ đích: body chỉ có `4.7.1` hoặc `Drupal 4.7.1` ⇒ B=Unknown (trước là `True` nhờ
  "wordpress 4.7.1" tự ghép); body thật `WordPress 4.7.1` hoặc pinned probe verified ⇒ vẫn B=True.

## 4. Regression + replay

- `tests/test_phase25_d086_parser_grammar_identity.py` (15 test): loader/round-trip, replay raw gen7
  (9/9 gate, hash mới tính lại), 8 draft còn lại vẫn pending, prompt/validator, provider preserve +
  repair, identity (bare/Drupal → Unknown, WordPress/pinned probe → True, draft contract → no binding,
  `identity_text` không có trong evidence → không dùng).
- Artifact dẫn xuất: `arm-u/benchmark-n63/offline-review/D086-parser-replay-2026-11-12/`
  (`parser-replay.json` + `README.md`), script
  `arm-u/benchmark-n63/offline-review/d086_replay_parser_fix_2026-11-12.py`. Artifact D-085 giữ nguyên.

## 5. Chưa làm / giới hạn

- Không có native diagnostic gate→admission→binary→observation→verifier→ledger (D-086 §4) — cần
  binary/lab, ngoài phạm vi offline này.
- `identity_basis` là metadata chẩn đoán mới trong kết quả dẫn xuất; không phải một field của
  protocol/GT.
- Chưa chạy lượt generation mới nào, nên chưa biết model có tuân thủ prompt D-086 §2 hay không;
  validator chỉ bảo đảm lỗi sẽ được phát hiện sớm và có đường repair.
