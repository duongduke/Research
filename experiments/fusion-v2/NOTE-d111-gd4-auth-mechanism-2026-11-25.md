# NOTE — D-111 / GĐ4: cơ chế authenticated observation (P1 + P1b), 2026-11-25

Trạng thái: **offline only — không lab, không API, không nuclei thật, không
benchmark, không commit**. Mapping neo `5c611094…`, live contract v7 `82f7f7e7…`,
GT, scorer, snapshot: **không đổi một byte**. P1b áp 5 ruling của researcher
(2026-11-25) + sửa derived 6340 + viết SPEC probe (chưa áp vào mapping).

Căn cứ: D-110/D-111/D-112 (ACCEPTED 2026-11-25); `reviews/Ke_hoach_Giai_doan_4_auth_2026-11-25.md`;
lab preflight `arm-u/benchmark-n63/offline-review/GD4-PREFLIGHT-2026-11-25.md`
(+ capture `gd4-preflight-2026-11-25/`, 100 file, SHA256SUMS OK).

---

## 0. Năm ruling của researcher — đã áp thế nào

| # | Ruling | Hiện thực | Test |
|---|---|---|---|
| 1 | Secret store **ngoài repo qua env**, **fail-closed nếu chưa set**, `.gitignore` là phòng thủ thứ 2 | `runtime/auth_secrets.py`: **bỏ** default `<workspace>/secrets`; `secret_dir()` trả `None` khi env trống ⇒ `resolve_credential` → `secret_dir_unset`. Hai `.gitignore` giữ `secrets/` + `config/auth-secrets.json`. Example ghi rõ env là bắt buộc | `test_the_environment_selects_the_store_and_there_is_no_fallback`, `test_an_unset_secret_directory_fails_closed_through_the_adapter`, `test_the_gitignore_entries_stay_as_a_second_line_of_defence` |
| 2 | Giữ **layer riêng**, không bump live v8 | `config/auth-probes-d110.json` giữ nguyên; live contract v7 byte-identical (test khẳng định) | `test_the_pinned_live_contract_and_the_frozen_mapping_do_not_move` |
| 3 | 6340 inject `Authorization` **runtime** từ store, key `(cve, template sha)`, kiểu D-103/D-109, template không chứa secret | `runtime/auth_nuclei.py` + `-H` trong `build_argv`/`check_argv_policy` + `SubprocessNucleiRunner.bind_auth`; **`-config` bị policy từ chối** nên `-H` là đường duy nhất; argv ghi lại đã redact | `tests/test_phase56_gd4_nuclei_auth_injection.py` (14 test) |
| 4 | Probe khai `auth` mà layer thiếu/role không resolve ⇒ **từ chối** (`auth_not_available:*`), không chạy như unauth | `auth_probe_authorizes(layer_loaded=…)` → `layer_missing`; mọi lỗi store đổi sang `auth_not_available:<reason>` (thay `secret_unavailable:`) | `test_a_probe_that_declares_auth_without_a_loaded_layer_is_refused` + toàn bộ ma trận |
| 5 | 1 role = 1 header-set (không 2 cookie) | giữ nguyên mô hình: mỗi probe một role, một header-set | phạm vi P1 |

---

## 1. File đổi / thêm

### 1.1 P1 + P1b (code/cấu hình)

| File | Trạng thái | sha256 |
|---|---|---|
| `experiments/fusion-v2/runtime/auth_secrets.py` | **mới** (P1, sửa P1b) | `d62959430b667c05f8a94d0083af3110f443e99dc4669b488f0355d6c0da636a` |
| `experiments/fusion-v2/runtime/auth_admission.py` | **mới** (P1, sửa P1b) | `bbdb86032f4ae1001cd59eb3cc79a6b675f884216a6036ea2ca7f54edc363b62` |
| `experiments/fusion-v2/runtime/auth_nuclei.py` | **mới** (P1b, ruling 3) | `eee94aa4ae5ff0900c4e5dd6af3b73e1262b842f91074927cd2bce9b9b51d446` |
| `experiments/fusion-v2/runtime/nuclei_runner.py` | sửa (P1b: `-H`, policy, redact argv) | `91b681d7694af760d724d3ebc7dc984e4e088a70c77037a57dba09514a71a31c` |
| `experiments/fusion-v2/adapters/live.py` | sửa (P1 + P1b) | `8a30cd1373bff78cc0dc225f55efe7d94da0d0793070e9b8e28da82b667c8feb` |
| `experiments/fusion-v2/adapters/nuclei.py` | sửa (P1b: `bind_auth` + provenance `auth`) | `a84f46b25d13ac277cc90f97840fc209d55b51986613e0b673950bd476eb08d2` |
| `experiments/fusion-v2/runtime/state_changing.py` | sửa (P1: allowance + auth) | `46d4a8797cfc20715ae2f9817c4e904cc1ebd5442aca1ce1109c023fe52c2836` |
| `experiments/fusion-v2/config/auth-probes-d110.json` | **mới** (layer, `auth: {}`) | `4bc5480bf3bc9bb703aefeae3897c28d99e74b6390d24f5af7953cea345d543e` |
| `experiments/fusion-v2/config/auth-secrets.example.json` | **mới** (mẫu, không value) | `3d86eed2eecd076063ccc99ad66bb043f4662d978a8691a2e8cd2adda6e4ea9e` |
| `experiments/fusion-v2/config/nuclei-template-catalog.json` | sửa (6340 re-pin) | `9be2a8cd8d75fe407059083b79b9e6529e0806c711d5eedc08ba3e82a8ff962f` |
| `experiments/fusion-v2/config/evidence-contracts-nuclei.json` | sửa (v3, 6340 contract) | `6774cfb58fcdf22b8618bbf16df4eef6037da4e4a8c7df3b3a0b9dbf92434dcd` |
| `experiments/methods/nuclei/templates/derived/CVE-2019-6340-hal.yaml` | **sửa (P1b)** | `520cca139e491aa6b388252c6071df17538255ae2f513d75850be25e9d8b5105` |
| `experiments/fusion-v2/.gitignore` / root `.gitignore` | sửa | `419a2200…` / `0c2f84bc…` |
| `experiments/fusion-v2/.env.example` | sửa (+`FUSION_V2_AUTH_SECRET_DIR`, bắt buộc) | `d84ce58090c7598730eb3e6beb713e5002e6b94a73ae0ad0aac0d7307a99c1f9` |

### 1.2 Test + tài liệu

| File | Trạng thái | sha256 |
|---|---|---|
| `tests/test_phase55_gd4_auth_mechanism.py` | **mới** (33 test) | `a46719458c737b023a504248f8154070b0d639832bbaaca7cf1b135e3022c5b1` |
| `tests/test_phase56_gd4_nuclei_auth_injection.py` | **mới** (14 test) | `77175db784b8a1bc0c9eef74dff7373e972cd2ad6626d451c639e037244f5977` |
| `tests/test_phase54_6340_derived_impact.py` | viết lại (artifact mới) | `192c1da55cb5210410a994aacf672eb626129268a5d104be2b4a9f2ffcd6d52f` |
| `tests/test_phase15/16/17/18/19/20/27/47` | repoint anchor (overlay `6774cfb5…`, template `520cca13…`, catalog `amended_at` 2026-11-25) | — |
| `arm-u/benchmark-n63/offline-review/GD4-PROBE-SPEC-2026-11-25.md` | **mới** (SPEC, chưa áp) | `794018dcd3cc80de1d1ea0a5a8f1241ad7ac617bf6d6bb7fa97614fd4e857e14` |

**Không đổi (verify lại):** `notes/collector-mapping-30cve.md` = `5c61109439e7b8…`;
`config/evidence-contracts-live.json` (v7) = `82f7f7e7…`; `cli.py`, `runtime/policy.py`,
`rules/*`, `runtime/nuclei_matchers.py`, GT, scorer, snapshot: không chạm.

---

## 2. Ba finding preflight — đã gộp

| Finding | Xử lý |
|---|---|
| **#1** WP REST cần cookie **+ `X-WP-Nonce`** | Resolver hỗ trợ **header-set**: `extra_headers: [{name, ref_name}]`, nonce là file riêng (chỉ reference). Header name validate: cấm framing/routing + credential-bearing. Nonce không rò vào record/provenance/raw/excerpt (test). |
| **#2** `?rest_route=…` chứ không literal `/wp-json` | Cơ chế path-agnostic (test `test_a_rest_route_probe_path_is_sent_verbatim`); SPEC §1 ghi route đúng cho P3. |
| **#3** 6340: `POST /node` + `field_link` + `uid=` trên **500** | Derived template sửa thật (§4); credential inject runtime (§3); SPEC không cần cho 6340. |

---

## 3. Cơ chế (P1 + P1b)

### 3.1 Store (ruling 1)

- Registry `experiments/fusion-v2/config/auth-secrets.json` (gitignored, **references only**):
  `role → {kind, ref_name, extra_headers?, note?}`.
- Values: **chỉ** thư mục `FUSION_V2_AUTH_SECRET_DIR` (bắt buộc, ngoài repo). Không có
  fallback; trống ⇒ `secret_dir_unset`. `.gitignore` (`secrets/`,
  `config/auth-secrets.json`) chỉ là phòng thủ thứ 2.
- `kind: basic` = base64 token (raw `user:pass` bị từ chối); `kind: cookie` = value
  header `Cookie`; `extra_headers` = header-set (mỗi header một file).
- Value bị từ chối: rỗng / CRLF / >8 KiB / non-UTF8 / cookie sai form / tên file
  có path.

### 3.2 Admission và fail-closed (ruling 4)

`auth_probe_authorizes`: allowlist CVE (đúng 4) → `layer_loaded` (False ⇒
`layer_missing`) → method theo arm → (POST) allowance D-107 + role khớp → resolve
credential → loopback resolved. Reason: `cve_not_allowlisted`, `layer_missing`,
`method_not_allowed`, `state_change_not_allowed`, `auth_role_mismatch`,
`auth_not_available:<store reason>`, `origin_not_loopback`/`origin_unresolved`.
**Không có nhánh nào chạy unauth khi probe khai auth.**

### 3.3 Nuclei runtime injection (ruling 3)

- `runtime/auth_nuclei.py`: `AUTH_TEMPLATE_HEADER_ALLOWANCE = {"CVE-2019-6340":
  {"520cca13…": {role: drupal_admin_basic, headers: ("Authorization",)}}}` —
  sha-scoped; artifact D-109 cũ **không** có trong registry.
- `build_argv(extra_headers=…)` → append `-H "Authorization: Basic …"` (prefix argv
  không đổi khi không có auth ⇒ mọi template khác byte-identical).
- `check_argv_policy(..., auth_header_names=…)`: `-H` **bị từ chối mặc định**; chỉ
  nhận tên trong allowlist, value không CR/LF. `-config`/`-proxy` vẫn bị từ chối
  ⇒ **`-H` là đường duy nhất** (đây là câu trả lời cho câu hỏi "nuclei có hỗ trợ
  `-H` không": có, và chính policy của runner loại `-config`).
- `SubprocessNucleiRunner.bind_auth(cve, sha)` → resolve store; lỗi ⇒ **raise**
  (không dispatch). `_recorded_argv` redact value → `Authorization: <redacted:D110>`
  trước khi đưa vào finding/provenance/record model-visible.
- `adapters/nuclei.py` gọi `bind_auth` trong cùng `try` với `run` (lỗi thành
  operational error, không phải no-match) và ghi provenance `auth`.

### 3.4 Derived 6340 template (P1b)

| | D-109 (`8533a2d9…`, bỏ) | P1b (`520cca13…`) |
|---|---|---|
| path | `/node/1?_format=hal_json` | **`/node?_format=hal_json`** (collection) |
| body | `"link"` + `href` trỏ `192.168.1.25/shortcut/default` | **`field_link`** + `href = {{BaseURL}}/rest/type/node/article` + gadget `options` (530 B) |
| headers | Content-Type + Accept | Content-Type + Accept (**không** Authorization) |
| matcher | words AND status **200** | words AND status **500** |
| credential | — | runtime `-H` từ store, sha-scoped |

Kiểm bằng gate: 500+`uid=` → match; 500 generic → no-match; 200+`uid=` → no-match;
406 → no-match. G7 **vẫn `pending`** (preflight xác nhận *request*, chưa chạy
*artifact*); P4 cấp cặp control.

---

## 4. Ma trận admission (đo bằng test)

| # | Tình huống | Kết quả / reason | request |
|---|---|---|---|
| 1 | GET auth, role+header-set có trong store, `127.0.0.1` | admit (`ok`) | 1 |
| 2 | CVE ngoài 4 | `cve_not_allowlisted` | 0 |
| 3 | probe khai auth nhưng layer chưa load (ruling 4) | `layer_missing` | 0 |
| 4 | role không có / registry trống | `auth_not_available:role_not_in_store` | 0 |
| 5 | env `FUSION_V2_AUTH_SECRET_DIR` trống (ruling 1) | `auth_not_available:secret_dir_unset` | 0 |
| 6 | file secret chính thiếu | `…:secret_file_missing` | 0 |
| 7 | file secret nonce thiếu | `…:extra_header:X-WP-Nonce:secret_file_missing` | 0 |
| 8 | value rỗng/CRLF/basic không base64/cookie sai | `…:secret_empty|secret_multiline|secret_invalid` | 0 |
| 9 | extra header reserved/trùng/không token | load `ValueError` | — |
| 10 | origin non-loopback / DNS mixed | `origin_not_loopback` | 0 |
| 11 | ingress resolve loopback | admit, `basis=resolved-loopback` | 1 |
| 12 | POST trên arm GĐ4-A | `method_not_allowed` | 0 |
| 13 | POST auth 6340 không allowance entry | `state_change_not_allowed` | 0 |
| 14 | POST auth 6340, entry pin role khác | `auth_role_mismatch` | 0 |
| 15 | POST auth 6340, entry đúng | admit, 1 POST, restore bắt buộc | 1 |
| 16 | lần 2 state-changing | `state_change_already_executed` | 1 tổng |
| 17 | contract chứa `Cookie:`/`X-WP-Nonce:` | `auth_header_in_contract` | 0 |
| 18 | probe không khai auth (store có role) | unauth như cũ, không header | 1 |
| 19 | D-107 3440 + credential | `auth_not_allowed` / `auth_required` | — |
| 20 | nuclei: sha bị thay / CVE khác / D-109 cũ | không inject (`injected: False`) | — |
| 21 | nuclei: allowlisted nhưng store unset/role thiếu | **raise**, 0 dispatch | 0 |
| 22 | nuclei: `-H` không nằm trong allowlist / có CRLF | `NucleiPolicyError` | — |

---

## 5. Test

| Bộ | Kết quả |
|---|---|
| `tests/test_phase55_gd4_auth_mechanism.py` (auth mechanism) | **33 passed** |
| `tests/test_phase56_gd4_nuclei_auth_injection.py` (nuclei injection) | **14 passed** |
| `tests/test_phase54_6340_derived_impact.py` (artifact mới) | **15 passed** |
| Regression targeted (phase15–20, 27, 32–34, 46, 47, 50, 52–54, 55, 56) | pass (trừ 3 pin-drift) |
| **Full suite** | **1158 passed / 3 failed** (495,79 s) — đúng 3 pin-drift §6 |

### 5.1 Mutation checks (tay, revert ngay; suite không tự sửa source)

| Mutation | Kết quả |
|---|---|
| A. `auth_provenance` trả raw credential | **9 failed** (leak + refusal mang value) |
| B. bỏ chặn admission trong `live.py` | **10 failed** (mọi nhánh refuse) |
| C. bỏ redact raw artifact | **2 failed** |
| D. bỏ `extra_headers` (single-header) | **7 failed** |
| E. `_recorded_argv` không redact | **1 failed** (argv chứa token) |
| F. `bind_auth` bỏ fail-closed | **1 failed** (dispatch khi store thiếu) |
| G. bỏ sha-scoping trong `resolve_template_auth` | **2 failed** |
| Revert | **47 passed** |

---

## 6. Pin-drift (đúng 3)

Freeze manifest d100 **không** build lại (P5). Ba test đỏ:

1. `test_phase27_d087_campaign_freeze.py::test_campaign_manifest_hashes_still_match_the_workspace`
2. `test_phase29_d087_label_free_cases.py::test_1d_every_pinned_code_file_still_exists_and_hashes_to_its_pin`
3. `test_phase29_d087_label_free_cases.py::test_2g_manifest_is_reproducible_from_its_builder`

Code file đổi hash so với d100 (2 file của P1 + 2 file của P1b):

| File | d100 pin | hiện tại |
|---|---|---|
| `adapters/live.py` | `748d7ce0…` | `8a30cd13…` |
| `runtime/state_changing.py` | `32941645…` | `46d4a879…` |
| `runtime/nuclei_runner.py` | *(xem manifest)* | `91b681d7…` |
| `adapters/nuclei.py` | `6f810122…` | `a84f46b2…` |

File mới vào tree map: `runtime/auth_secrets.py`, `runtime/auth_admission.py`,
`runtime/auth_nuclei.py`, `tests/test_phase55…`, `tests/test_phase56…`.
Cấu hình mới/đổi P5 phải pin: `auth-probes-d110.json`,
`nuclei-template-catalog.json` (`9be2a8cd…`), `evidence-contracts-nuclei.json`
(`6774cfb5…`), derived 6340 (`520cca13…`).

**Một divergence có tên (không phải drift thứ 4):** `test_d100_new_inputs_still_match_the_workspace`
so *manifest d100* với workspace; mục `nuclei_derived_impact.CVE-2019-6340` đã được
P1b cấp lại. Test **ghi rõ** cặp sha cũ/mới thay vì bỏ qua (mọi input d100 khác
vẫn khớp) — P5 sẽ re-pin và trả lại assertion chặt.

---

## 7. SPEC probe (chưa áp mapping)

`arm-u/benchmark-n63/offline-review/GD4-PROBE-SPEC-2026-11-25.md`:

1. 29447 `probe_author_upload` → `p_author_upload` (thay `probe_login_page`; flip
   observable).
2. 8942 `probe_upload_capable_author` → `p_upload_capable_author` (thay
   `probe_login_page`; flip observable) — nhưng **không** +1 TP vì
   `p_image_editor_and_self_fetch` giữ `observable: false` (D-112 fail-closed).
3. 7602 `probe_authenticated_session` → `p_authenticated_session`: **probe hiện tại
   `probe_login_form` sai ngữ nghĩa** ("form đăng nhập tồn tại" ≠ session hợp lệ),
   SPEC đề xuất **thay**, không promote.
4. 7602 `observe_changelog_version` → `p_core_version_lt_759` (flip observable;
   `CHANGELOG.txt` phân biệt 7.58/7.59).
5. 8942 `p_image_editor_and_self_fetch`: **không probe**, giữ Unknown.

Mỗi probe có request chính xác, true/false/ambiguity, `control_state_ids`,
`artifact_refs` trỏ `gd4-preflight-2026-11-25/`. P3 = mapping amendment theo D-105;
P4 = chạy đúng probe (không dựa capture tay) rồi mới `pending → verified`.

---

## 8. Còn mở / cần researcher xác nhận

1. **`-H` thay vì `-config`**: đã kiểm trong code rằng policy runner **từ chối**
   `-config` (lý do egress/proxy), nên `-H` là đường duy nhất. Cần xác nhận rằng
   chấp nhận **giá trị credential nằm trong argv** của tiến trình con (thấy được
   qua `ps` trên VM lab, cùng user). Đã giảm thiểu: argv ghi lại bị redact; không
   vào record/provenance; lab chạy một user. Nếu researcher muốn tránh cả `ps`:
   phải nới policy cho `-config` (decision mới) + file 0600 trong store.
2. **Nonce TTL**: `extra_headers` đọc file mỗi lần resolve, nên refresh nonce =
   ghi lại file; nhưng không có cơ chế *phát hiện* nonce hết hạn ngoài 401 →
   ambiguity. Có cần một probe/decision riêng cho việc refresh nonce trong P4 không?
3. **8942**: xác nhận chấp nhận "auth quan sát được nhưng verdict vẫn Unknown"
   (không có +1 TP) — đúng D-112.
4. **P5 pin**: layer auth + catalog/overlay/template mới phải vào freeze manifest;
   nếu scanner thiếu layer ⇒ auth probe fail-closed (`layer_missing`) — nhưng
   *việc thiếu layer* chỉ phát hiện khi có probe khai auth, nên vẫn cần pin + gate.

---

# P3 — mapping amendment (protocol D-105), 2026-11-25

Trạng thái: **offline only** — không lab/API/nuclei/benchmark, không commit. Đây là
sửa **neo mapping** theo đúng nghi thức D-105/D-107: archive byte-identical + diff
tối thiểu + promote chỉ trên control đã đo + re-pin + test.

## P3.1 Archive + hash

| | |
|---|---|
| Bản trước | `notes/collector-mapping-30cve.md` sha256 `5c61109439e7b8cd3722b84c95966591ac170a47f61c9904a62eaa3567152c90` |
| Archive | `notes/archive/collector-mapping-30cve-GD4-5c611094-superseded-2026-11-25.md` — **byte-identical** (`cmp` + sha256 khớp) |
| Bản mới | sha256 **`c56fb643a6f0bb3dd26f614a5aaf2dbb65816c85859a740b0f82957ee31e93e4`** |
| Kích thước | 2 726 → 2 789 dòng (10 hunk, +106/−43) |

## P3.2 Diff scope (chứng minh)

10 hunk, chia đúng 3 nhóm:

| Hunk | Vùng | Nội dung |
|---|---|---|
| 1 | preamble (`@@ -86`) | 1 đoạn amendment GĐ4 P3 (26 dòng) |
| 2–3 | `CVE-2021-29447` | condition `p_author_upload` (observable+note) + danh sách probe (xoá `probe_login_page`, thêm `probe_author_upload`) |
| 4–5 | `CVE-2019-8942` | condition `p_upload_capable_author` + probe (xoá/thêm như trên) |
| 6–7 | `CVE-2018-7602` | condition `p_core_version_lt_759` + probe (xoá `probe_login_form`, thêm 2 probe) |
| 8–10 | bảng thống kê Mục A | 3 dòng CVE + TỔNG + đoạn giải thích |

**Bất biến đã kiểm bằng test** (`tests/test_phase57_gd4_mapping_amendment.py`):

- 29/32 block **byte-identical** với archive (so từng vùng text `## CVE-…`);
- 3 block đổi: `ranges_by_source`, `paths`, `method.contract`, `decision_inputs`,
  `development_use` **bằng nhau**; condition chỉ đổi đúng leaf `observable` + `note`
  của condition được flip; probe so **theo id**: removed = đúng probe bị xoá,
  added = đúng probe mới, mọi probe còn lại **bằng nhau**;
- preamble: toàn bộ text trước đoạn amendment **giống hệt** archive;
- `probe_login_page` vẫn còn ở 12625/12640/12641/44026/5631/5798/37383 và
  `probe_login_form` vẫn còn ở 2014-3704 + 6340 (chỉ xoá đúng 3 chỗ SPEC nói);
- GT (`data/cases.json` `504ecf92…`), live contract v7 `82f7f7e7…`, catalog,
  derived template 6340 `520cca13…`: **không đổi**.

## P3.3 Probe thêm / xoá / flip

| CVE | Thêm (verified ngay) | Xoá | observable flip |
|---|---|---|---|
| 2021-29447 | `probe_author_upload` (`GET /?rest_route=/wp/v2/users/me&context=edit`, auth `wp_author`) | `probe_login_page` (needs_control) | `p_author_upload` false→**true** |
| 2019-8942 | `probe_upload_capable_author` (cùng request, auth `wp_author`) | `probe_login_page` (needs_control) | `p_upload_capable_author` false→**true**; `p_image_editor_and_self_fetch` **giữ false** |
| 2018-7602 | `probe_authenticated_session` (`GET /user/1/cancel`, auth `drupal_uid1_cookie`) + `observe_changelog_version` (`GET /CHANGELOG.txt`, unauth) | `probe_login_form` (**sai ngữ nghĩa**) | `p_core_version_lt_759` false→**true** |

Promote `pending→verified` **ngay trong P3** theo correction của researcher: mỗi
probe có `control_state_ids` (≥2 trạng thái `gd4_*`) + `artifact_refs` (≥2 capture
preflight, tất cả tồn tại) + `note` n=1/trạng thái + "D-105 protocol". Riêng 8942
ghi rõ cực False là **role-toggle trên cùng session author** (WP 5.0 không mint
nonce `wp_rest` qua HTTP cho subscriber).

## P3.4 Counts (đếm lại từ file, không phải chép tay)

| | verified | pending | needs_control | probe | điều kiện `observable: false` |
|---|---|---|---|---|---|
| trước (5c611094) | 32 | 26 | 4 | 62 | 68 |
| **sau (c56fb643)** | **36** | **25** | **2** | **63** | **65** |
| delta | +4 | −1 | −2 | +1 | −3 |

Bảng Mục A (32 dòng + TỔNG) đã được cập nhật và **test so lại với recount**.

## P3.5 Re-pin

`c56fb643…` đã thay `5c611094…` ở: `adapters/knowledge.py` (+docstring),
`experiments/methods/harness.py` (constant + docstring),
`experiments/methods/build_inputs.py` (+ ghi chú "không regenerate data"),
`arm-u/benchmark-n63/build_freeze_manifest_n63_campaign.py` (constant + lineage
`… -> 5c611094 -> c56fb643` + thêm archive GD4 vào `MAPPING_ARCHIVE_PINS`), và
**16 file test anchor** (phase9/13/14/15/16/17/18/19/20/28/39/47/48/50/52/55).
`test_phase52` được chỉnh đúng nghi thức: proof D-107 giờ so **hai archive**
(`5c9291c5` → `5c611094`) + pin file sống riêng; `test_phase48` so archive như cũ.

**Auth layer (bắt buộc để arm chạy đúng):** `config/auth-probes-d110.json` được
điền 3 binding (`29447.probe_author_upload`→`wp_author`, `8942.probe_upload_capable_author`
→`wp_author`, `7602.probe_authenticated_session`→`drupal_uid1_cookie`; probe CHANGELOG
unauth nên không bind) = `94f134ed…`; example registry thêm role
`drupal_uid1_cookie` = `907f470e…`. Nếu thiếu layer, live adapter fail-closed
(`layer_missing`) chứ không chạy unauth (ruling 4).

## P3.6 Test

- `tests/test_phase57_gd4_mapping_amendment.py` — **15 passed** (archive/hash, diff
  scope, 4 probe, 3 xoá, 3 flip, counts, GT/live-contract untouched).
- `tests/test_phase52_6340_preconditions.py` — 23 passed (repoint đúng nghi thức).
- Toàn bộ anchor phase9/13–20/28/39/47/48/50/52–57: pass.
- **Full suite: `1173 passed / 3 failed` (487,72 s)** — đúng 3 pin-drift (phase27
  manifest, phase29 1d, phase29 2g), **không** có drift thứ 4.

### Drift thứ 4 đã xuất hiện và đã xử lý đúng cách (không phải repoint mù)

`test_phase27_d088_baseline_recollect.py::test_recipe_covers_every_probe_exactly_once`
đỏ vì recipe baseline (D-088) phải *phân loại* mọi probe trong mapping. Sửa: thêm
`AUTH_ARM_OUT_OF_BASELINE` + reason **`auth_arm_out_of_scope`** trong
`baseline-recollect/recipe.py` (đúng tiền lệ D-107 `state_changing_out_of_scope`),
để 4 probe auth được ghi `not_run` **theo tên + lý do** — không bị bỏ im lặng và
không bao giờ chạy unauth trong baseline. Totals: `n_probe_steps` 51 (không đổi),
`n_not_run_probes` 77 → **79** (−6 do 3 probe bị xoá, +8 do 4 probe mới × 2 case),
`n_wire_requests` 47 (không đổi).

## P3.7 Trạng thái sau P3

- Mapping mới `c56fb643…` là neo tạm thời cho tới P5 (re-freeze manifest d10x).
  Freeze manifest d100 **không** build lại, nên 3 pin-drift là dự kiến.
- `experiments/methods/data/*` **không regenerate**: 4 probe mới không có
  `VERIFIED_EXTRACTORS`, nên observations.json sẽ chỉ đổi text `unobserved[]`;
  baseline V3 và neo `.3793` không bị đụng. P4 (targeted, arm auth) và P5 (paired
  re-run) mới là nơi số liệu đổi.
- P4 cần: chạy đúng 4 probe (không dựa capture tay) trên clone non-scored, xác nhận
  verdict 29447 +1 / 6340 +2 / 7602 +1 (nếu control xanh) / 8942 vẫn Unknown.
