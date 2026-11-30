# Recipe thu thập lại 6 baseline — N=63 qua ingress (D-088 §1)

> Ngày 2026-11-12. **Spec để researcher duyệt trước freeze** — chưa chạy lab, chưa chạy benchmark.
> Thực thi: `experiments/fusion-v2/arm-u/benchmark-n63/baseline-recollect/` (offline, không mạng).
> Neo không đổi: mapping `02eede51…`, cases `504ecf92…`, methods `f129afd3…`, metrics `507b07e8…`,
> freeze D-080 `0728dc9e…`, template `28425602…`, binary `c49588…` (v3.11.1).

## 0. Cập nhật D-089 (2026-11-12) — phần §8/§9 dưới đây đã được chốt

D-089 (ACCEPTED) chốt policy và sửa một lỗi collector; các mục phân tích §1–§7 giữ nguyên
làm lịch sử soạn thảo, nhưng **khi thực thi phải đọc mục này**:

| Hạng mục | Trạng thái sau D-089 |
|---|---|
| Policy mặc định | **`pinned_observation_post`** — GET/HEAD **+ đúng 3 probe POST quan sát đã đóng băng**, allowlist theo `(CVE, probe)`; không phải "mở POST" |
| Opt-out còn giữ, có tên trong recipe | `get_head_only` (bỏ cả 3 POST) và `verified_post_allowed` (mọi probe verified POST — rộng hơn D-089, cần quyết định riêng) |
| Số liệu plan (policy mặc định) | 59 probe step / **55** wire request / 63 probe `not_run` (`probe_not_verified:pending` 53, `needs_control` 10) |
| 6553 empty-body | Chỉ `### RESPONSE 200 (0 bytes)` khi framing **complete** (`complete=true`, `received == declared`); `0/63` hoặc thiếu `Content-Length` → **Unknown**, không có annotation |

**Ba wire body được pin** (`baseline-recollect/recipe.py::REQUEST_PINS`, và bản v2 ở
`experiments/fusion-v2/config/post-pins-d089.json`, sha256 `fb99396d…`):

| Probe | method/path | headers | body trên dây |
|---|---|---|---|
| `CVE-2024-10924` `probe_two_fa_route` | `POST /?rest_route=/reallysimplessl/v1/two_fa/skip_onboarding` | `Content-Type: application/json` | **`{}`** (ghi chú `# KHÔNG gửi nonce/user_id …` trong mapping bị bỏ, không gửi) |
| `CVE-2023-6553` `probe_direct_file_reachable` | `POST /wp-content/plugins/backup-backup/includes/backup-heart.php` | **đúng 18 header `Content-*`** benign của mapping (`Content-Url: http://<target>` literal) | **không body** |
| `CVE-2022-21661` `probe_fixture_route` | `POST /wp-admin/admin-ajax.php` | `Content-Type: application/x-www-form-urlencoded` | body numeric đã pin trong `captures-v4/MANIFEST-2026-10-25.md` (`terms:["1"]`, `post_id:1`); placeholder `{…}` **không bao giờ được gửi** |

Đối chiếu v2 (D-089 §2): 10924 và 6553 vốn đã đúng (`runtime.policy.wire_body` bỏ note;
mapping không có body), riêng 21661 v2 gửi placeholder `{…}` (xem
`fusion-v2-live/runs/w44/raw/…` → 400 + `"0"`). Lớp pin của v2 là **lớp riêng**, không sửa
`evidence-contracts-live.json` v5 `bf2ddee0…` hay `request_overrides` của nó.

## 1. Recipe thu thập lại cái gì

D-088 §1: 6 baseline **không** dùng lại evidence đã đóng băng, mà **thu lại bằng HTTP thật** qua ingress
`http://case-<token>.lab.test:18080`, rồi để **đúng luật của từng baseline** diễn giải evidence mới. Recipe dưới
đây chỉ định nghĩa **request read-only**; nó không đổi method, không đổi range nguồn công khai, không đổi threshold.

Chuỗi thực thi (mỗi bước ghi artifact riêng, không ghi đè file đóng băng):

```
cohort (D-080, chỉ 6 field allowlist)
  → recipe (probe verified + có VERIFIED_EXTRACTORS) → request plan
  → acquisition (runtime.transport.HttpTransport + runtime.policy gate) → captures/<case>/NN-<probe>.txt
  → re-extraction (build_inputs.VERIFIED_EXTRACTORS, KHÔNG sửa) → observations-<label>.json
  → predict (methods.py 5 baseline) → predictions-<label>.json
  → [bước riêng] score (nhãn ghép SAU khi đã có prediction) → metrics-<label>.json
```

## 2. Nguồn suy ra danh sách request (không suy đoán)

| Thành phần | Nguồn (đọc-only) | Ghi chú |
|---|---|---|
| request per probe | `notes/collector-mapping-30cve.md` → `method.probes[].request {method, path, headers, body}` | hash-pinned `02eede51…` |
| probe nào được chạy | `method.probes[].validation.status == "verified"` | G7 gate: pending/needs_control → không có giá trị → `not_run` + lý do |
| extractor per probe | `experiments/methods/build_inputs.py::VERIFIED_EXTRACTORS` (dòng 658–813) | regex/kind/product dùng nguyên văn |
| cách biến response → text mà extractor đọc | `build_inputs._extract` + `_observation` | KHÔNG viết lại predicate handler |
| cohort + ingress URL | `freeze-manifest-n63-2026-11-09.json::case_ids[]` | chỉ 6 field: `case_id, cve_id, token, hostname, ingress_url, app_group` |
| format capture | `adapters/live.py::_raw_text` (request + `--- response ---` + wire response) | cùng format với fusion-v2 live |
| transport + gate | `runtime/transport.HttpTransport`, `runtime/policy.validate_check_request` | no-redirect, no-proxy, loopback-hoặc-ingress-allowlist |
| POST body bị placeholder | `experiments/methods/captures-v4/MANIFEST-2026-10-25.md` (dòng "POST body sent") | xem §6.4 |

## 3. Bảng request × app-family × extractor field × ingress

Ingress mapping: `https://…` không dùng; mọi URL = `ingress_url` của case (`http://case-<token>.lab.test:18080/`)
+ `path` trong bảng. Cùng một `(method, path, headers, body)` trên nhiều case → **một** request (R4: 1 response,
nhiều extraction).

**Policy `get_head_only`** — 51 probe step, **47 wire request**, 71 probe `not_run`
(đây là policy **opt-out** từ D-089; mặc định hiện hành là `pinned_observation_post`, xem §0):

| # | request | app family | probes | condition(s) | extractor field | kind | dialect | policy |
|---|---|---|---|---|---|---|---|---|
| 1 | `GET /administrator/manifests/files/joomla.xml` | joomla | observe_joomla_version | p_version_observed | `<version>\s*([0-9][0-9A-Za-z.\-]*)\s*</version>` | version | wire | run |
| 2 | `GET /wp-content/plugins/ultimate-member/readme.txt` | wp_plugin | observe_plugin_readme_version | p_version_observed | `Stable tag:\s*([0-9][0-9A-Za-z.\-]*)` | version | wire | run |
| 3 | `GET /?page_id=6` | wp_plugin | probe_um_register_form | p_open_registration_form | `HTTP/1\.[01]\s+(\d{3})` | form_markers | wire | run |
| 4 | `GET /wp-content/plugins/wps-hide-login/readme.txt` | wp_plugin | observe_plugin_readme_version | p_version_observed | `Stable tag:\s*([0-9][0-9A-Za-z.\-]*)` | version | wire | run |
| 5 | `GET /wp-login.php` | wp_plugin | probe_secret_login_redirect, probe_home_no_assistant_version, observe_plugin_asset_version | p_secret_login_configured; p_version_observed; p_version_observed | `HTTP/1\.[01]\s+(\d{3})`; `assistant asset:\s*(.*)`; `plugin asset ver\s*->\s*ver=([0-9.]+)` | redirect_off_login, negative_version, version | wire, assistant_asset, rsssl_asset_ver | run |
| 6 | `GET /api/index.php/v1/config/application?public=true` | joomla | probe_config_application_public | p_config_object_readable | `HTTP/1\.[01]\s+(\d{3})` | config_disclosure | wire | run |
| 7 | `GET /?rest_route=/` | wp_core | probe_rest_root | p_rest_reachable | `HTTP/1\.[01]\s+(\d{3})` | rest_routes | wire | run |
| 8 | `GET /wp-content/plugins/backup-backup/readme.txt` | wp_plugin | observe_plugin_readme_version | p_version_observed | `Stable tag:\s*([0-9][0-9A-Za-z.\-]*)` | version | wire | run |
| 9 | `GET /` | drupal7, wp_core, drupal8, wp_plugin | observe_xgenerator_drupal, observe_wp_generator, observe_php_version, observe_fixture_asset_version | p_product_drupal7; p_version_observed; p_php8_runtime; p_trigger_plugin_present | `X-Generator:\s*(Drupal\s+\d+)`; `generator:\s*content="WordPress\s+([^"]+)"`; `X-Powered-By: PHP/([0-9.]+)`; `ECS fixture asset:\s*(.*)` | family, version, php8, fixture_asset | wire, wp_generator_colon, wire, ecs_fixture_asset | run |
| 10 | `HEAD /` | httpd | observe_server_header | p_version_observed | `Server:\s*(Apache/[0-9.]+)` | version | wire | run |

(Recipe JSON/Markdown đầy đủ sinh bằng `run_recollect.py --plan-only --out <dir>`; mỗi dòng gồm cả
`headers`, `body`, `request_id`, `url` tuyệt đối, `extractor.regex/kind/product`.)

### 3.1 Theo app-family (distinct request)

| family | case | request đã dùng | trạng thái |
|---|---:|---|---|
| `wp_core` | 12 | `GET /`, `GET /?rest_route=/`, `POST /wp-admin/admin-ajax.php` (21661) | 2 GET chạy; POST → `not_run` dưới policy A |
| `wp_plugin` | 22 | `GET /wp-login.php`, `GET /wp-content/plugins/<slug>/readme.txt` (ultimate-member, wps-hide-login, backup-backup), `GET /?page_id=6`, `POST /?rest_route=…/two_fa/skip_onboarding`, `POST …/backup-heart.php` | slug lấy từ mapping (public CPE/product), không từ GT; 2 POST → `not_run` dưới policy A |
| `drupal7` | 4 | `GET /` (X-Generator) | chạy |
| `drupal8` | 9 | `GET /` (X-Generator) | chạy |
| `roundcube` | 10 | — (probe của 12625/12640/12641/44026/5631/37383 đều `pending`) | `not_run` (không có probe verified) |
| `joomla` | 2 | `GET /administrator/manifests/files/joomla.xml`, `GET /api/index.php/v1/config/application?public=true` | chạy |
| `nginx` | 1 | — (23017 `observe_server_header` = `pending`: header không lộ revision) | `not_run` |
| `httpd` | 3 | `HEAD /` (Server header) | chạy |

## 4. Cờ reachability qua ingress (ghi `not_run`, không bỏ im lặng)

| Nhóm | Số probe | Lý do | Hệ quả |
|---|---:|---|---|
| `probe_not_verified:pending` | 53 | mapping chưa có capture đối chứng đầy đủ (roundcube, 7602, 10692, 25213, 28121, 32243, 23017, 28000, 37383…) | condition Unknown (đúng G7) |
| `probe_not_verified:needs_control` | 10 | cần login/role nên HTTP unauth không quan sát được | Unknown |
| `method_not_in_policy:POST` | 8 | policy A chỉ GET/HEAD (ràng buộc 2026-11-12) | Unknown cho `p_fixture_route_unauth`, `p_plugin_files_present`, `p_2fa_enabled` → §8 |
| Endpoint không tới được qua ingress | **0** | không probe verified nào cần traversal/double-encoding | — |

`CVE-2021-42013` không có trong cohort (D-080 loại vì ingress không tái hiện được traversal mã hoá kép); extractor
`Server: Server:` của nó cũng chỉ đọc được annotation dạng double-prefix — `recipe.NOT_IN_RECIPE` ghi lý do này
nên nếu về sau CVE đó được đưa lại vào cohort, plan sẽ hiện `out_of_cohort` chứ không âm thầm bỏ.

Case **không có probe verified nào** (**27 case**): roundcube 10 (12625 ×2, 12640, 12641, 44026 ×2, 5631 ×2,
37383 ×2), drupal8 6340 ×4, 7602 ×2, 10692 ×2, 25213 ×2, 28121 ×2, 32243 ×2, 28000 ×2, nginx 23017 ×1 →
case status `not_run`, `n_probe_steps = 0`, lý do `no probe in the recipe for this case`; mọi baseline trả
`Unknown` (giống hệt evidence đóng băng hiện tại).

## 5. Input nào được đọc — và chốt "không GT/version vào scanner"

Recipe **chỉ** đọc:

- 6 field của manifest: `case_id, cve_id, token, hostname, ingress_url, app_group` (`cohort.py::ACQUISITION_CASE_FIELDS`);
- mapping đã khoá (public-source) + `VERIFIED_EXTRACTORS` (regex/kind), tức *luật* chứ không phải *giá trị*.

Recipe **không** đọc `ground_truth_label`, `label_branch`, `build`, `config_state`, `clone_backend_port`,
`clone_container`, `gate*`. Chốt thực thi:

1. `cohort.load_cohort()` chỉ project 6 field; **quét đệ quy** document trả về, gặp bất kỳ key bị cấm → `LabelLeakError`.
2. `cohort.assert_acquisition_view()` được gọi **trước mỗi request**; view còn field cấm (hoặc field ngoài allowlist) → raise.
3. Test `test_no_ground_truth_key_is_written_by_acquisition` quét **mọi file** trong thư mục acquisition, cấm
   `ground_truth_label`/`label_branch`/`label_source`/`config_state`.
4. Version/identity chỉ xuất hiện **sau** khi parse capture (`observations-<label>.json`), với provenance `captures/…`;
   test `test_replay_pipeline_keeps_frozen_artifacts…` assert `artifact_ref` bắt đầu bằng `captures/`.
5. Nhãn GT chỉ được đọc ở bước `score` (module riêng), sau khi `predictions-<label>.json` đã ghi xong.

## 6. Capture và dialect extraction

### 6.1 Format capture (giống fusion-v2 live)

```
GET http://case-<token>.lab.test:18080/<path> HTTP/1.1
<request headers>

--- response ---
HTTP/1.1 <status> <reason>
<response headers>

<body verbatim>
```

kèm `<NN>-<probe>.meta.json` (status, `received_bytes`, `declared_content_length`, `complete`, `elapsed_ms`) —
cần cho probe đếm byte (`backup-heart.php` khai `Content-Length: 63` nhưng gửi 0 byte, D-081).

### 6.2 Dialect "annotation" (7 regex không đọc wire trực tiếp → 11 cặp (CVE, probe))

`VERIFIED_EXTRACTORS` có **7 regex** đọc **dòng annotation** do script lab cũ in ra, không đọc wire (phủ 11 cặp
`(CVE, probe)` của cohort). Để **không sửa
extractor**, recipe tái tạo đúng dòng đó từ response mới (`projection.py`), và ghi lại `projection_id/rule/lines`
trong từng observation:

| (CVE, probe) | dialect | dòng phát ra | nguồn annotation gốc | rule wire |
|---|---|---|---|---|
| 2015-3440 / 2017-1001000 / 2023-2745 `observe_wp_generator` | `wp_generator_colon` | `generator: content="WordPress X"` | `_batch3-stack/artifacts/http-observations.txt` | `<meta name=generator content="WordPress X">` |
| 2019-8942 / 2021-29447 / 2022-21661 `observe_wp_generator` | `wp_generator_meta_colon` | `generator meta: content="WordPress X"` | `_batch0-stack/…` | như trên |
| 2024-10924 `observe_wp_generator` | `wp_generator_meta_arrow` | `generator meta   -> content="WordPress X"` | `pilot-3cve/artifacts/http-verification.txt` | như trên |
| 2024-10924 `observe_plugin_asset_version` | `rsssl_asset_ver` | `plugin asset ver -> ver=…` | `pilot-3cve/scripts/90-http-checks.sh` | `really-simple-ssl[^"'\s>]*?ver=([0-9.]+)` |
| 2022-21661 `observe_fixture_asset_version` | `ecs_fixture_asset` | `ECS fixture asset: <refs>` | `_batch0-stack/…` | `[^"'\s>]*ele-custom-skin[^"'\s>]*` |
| 2023-5798 `probe_home_no_assistant_version` | `assistant_asset` | `assistant asset: <refs>` | `CVE-2023-5798/artifacts/5798-http-observations.txt` | `[^"'\s>]*plugins/assistant/[^"'\s>]*` |
| 2023-6553 `probe_direct_file_reachable` | `response_bytes` | `### RESPONSE <status> (<n> bytes)` | `topup…/d-137-active-benign-include.raw.txt` | transport `received_bytes` |

**Quy tắc fail-safe quan trọng:** nếu token wire **không** có, annotation được **bỏ** (không phát dòng rỗng) →
extractor không match → probe ghi `ran_no_evidence` → predicate `Unknown`. Lý do: với `fixture_asset`, dòng rỗng
sẽ khiến handler trả `False` (khẳng định "không có plugin"), trong khi mapping xếp trường hợp đó vào
`ambiguity_when` → `Unknown`. Đây là điểm **khác** so với capture cũ (script cũ in dòng rỗng) và được ghi rõ.

### 6.3 Kiểm chứng offline các dialect

Test `test_projections_match_frozen_values_on_prior_ingress_captures` chạy projection + extractor **nguyên bản**
trên **capture ingress thật** của đợt 2026-11-09/10 (`fusion-v2-live/runs/<token>/raw/…`, 104 file): **43 cặp
(case, probe) so sánh được → 0 khác biệt** về `version` / `version_status` / `predicate_value` so với
`observations.json` đóng băng. Thêm **3 cặp bỏ annotation** đúng thiết kế (2× `assistant asset` trên 5798,
1× `plugin asset ver` trên 10924/`b5n`): token wire thật sự không có trên trang, và dòng rỗng sẽ biến "không thấy"
thành `False`. 1 cặp bị loại khỏi so sánh vì request cũ dùng body placeholder (§6.4).

### 6.4 POST body bị placeholder (đã chốt: D-089 pin đúng body — xem §0)

`CVE-2022-21661.probe_fixture_route` trong mapping có body `action=ecsload&ecs_ajax_settings={…}&query={…}`.
Request mang nguyên `{…}` (như đợt 2026-11-09) bị lab trả **400 + body `"0"`** — đúng `ambiguity_when` của
mapping ⇒ probe **vô hiệu** kể cả trên build affected. Recipe pin body thật đã dùng (ghi trong
`captures-v4/MANIFEST-2026-10-25.md`) và ghi `body_source` vào plan. Test
`test_placeholder_body_would_destroy_the_21661_probe` giữ regression này.

## 7. Determinism và giới hạn

- Thứ tự request cố định (sort theo `method, path`), index `NN` ổn định; mỗi request **một** lần gọi, **không**
  follow redirect (3xx + `Location` là evidence, đúng như capture cũ), **không** proxy, timeout 10 s mặc định,
  **không** retry (retry không đóng băng được thì không được phép im lặng thêm request).
- Mỗi case ≤ `max_requests_per_case = 20` (thực tế tối đa 2); vượt → `RecipeError` (fail closed, không cắt bớt).
- Gate request: `validate_check_request` (method ∈ {GET,HEAD,POST}, path/query/header/body == plan, không
  `Authorization`/`Cookie`, origin = ingress allowlist `FUSION_V2_INGRESS_ORIGINS` đặt trong thời gian chạy).
- Output vào **thư mục mới**; thư mục khác rỗng → từ chối (trừ `--allow-existing` khi resume có chủ đích).
- Không dùng `Accept-Encoding` gzip: `HttpTransport` không giải nén (adapter live cũng vậy) nên body nén sẽ không
  match regex → vì recipe không gửi `Accept-Encoding`, server trả plain (giống capture cũ: body đọc được).
  **Ghi nhận là giả định** — nếu ingress/clone trả gzip mặc định, probe sẽ `ran_no_evidence` và điều đó hiện ra
  trong báo cáo per-probe chứ không bị che.

## 8. Quyết định policy POST (đã chốt: **D-089** → `pinned_observation_post`)

| | `get_head_only` (mặc định) | `verified_post_allowed` |
|---|---|---|
| request | 47 | 55 |
| probe chạy | 51 | 59 |
| probe `not_run` | 71 | 63 |
| POST probe | 3 probe/8 case `not_run` | chạy đúng request đã đóng băng (body benign, có nguồn) |

Bảng request đầy đủ cho policy B (13 dòng, gồm 3 dòng POST) sinh bằng
`run_recollect.py --plan-only --method-policy verified_post_allowed --out <dir>`
(`recipe-<label>.md`), không chép tay vào đây để tránh lệch số.

Ảnh hưởng định lượng (ablation trên **evidence đóng băng**, không phải kết quả đo): bỏ các condition do POST
quyết định thì `cpe_only`/`advisory_only`/`patch_only` **không đổi**; `advisory_observed` và `fusion` đổi **5
case** thành `Unknown`:

```
CVE-2022-21661__vuln            Applicable     -> Unknown
CVE-2023-6553__1_3_7_active     Applicable     -> Unknown
CVE-2023-6553__1_3_7_inactive   Applicable     -> Unknown
CVE-2024-10924__9_1_1_1_2fa_on  Applicable     -> Unknown
CVE-2024-10924__9_1_1_1_2fa_off Not Applicable -> Unknown
```

(tương ứng TP 8→4 cho cả hai method). Vì vậy policy A **làm yếu** 2 baseline level-2 một cách hệ thống, không
phải do target. Cần chốt 1 trong 2 trước freeze và ghi vào manifest; nếu chọn B thì phải ghi rõ 3 request POST
benign (không payload, không filter-chain, không marker) nằm trong phạm vi đã duyệt.

## 9. Việc cần researcher chốt trước freeze

1. ~~**Policy A hay B** (§8).~~ **Đã chốt (D-089):** `pinned_observation_post`.
   Lý do kỹ thuật cũ: Đề xuất kỹ thuật: **B**, vì evidence của baseline v1 vốn được chấm `verified` trên
   chính 3 probe POST đó; dùng A sẽ tạo ra khác biệt do recipe chứ không do target. Nếu giữ A, phải ghi trong
   báo cáo là "level-2 bị giới hạn bởi recipe".
2. **Pinned body của 21661** (§6.4): **đã chốt (D-089)** — body lấy từ `captures-v4/MANIFEST` (benign, không `SLEEP`/injection), pin ở `recipe.REQUEST_PINS`.
3. **Dialect annotation** (§6.2): chấp nhận 6 projection + quy tắc "bỏ annotation khi thiếu token"? Đây là phần
   duy nhất của pipeline không nằm trong `build_inputs.py` cũ.
4. **`observed_as`/`Accept-Encoding`**: chấp nhận không gửi `Accept-Encoding` (như capture cũ) và ghi nhận rủi ro
   gzip trong báo cáo? (§7)
5. **Trạng thái per-case** dùng 3 nhãn `ran` / `ran_no_evidence` / `not_run` (+ `partial` khi một case có cả ran và
   not_run). Hiện `partial` xuất hiện khi một case có probe chạy được và probe bị policy chặn — có muốn tách thành
   cột riêng thay vì nhãn `partial` không?
6. **27 case zero-probe** (roundcube/…): giữ nguyên trạng thái `not_run` chứ không thêm probe ngoài mapping (thêm
   probe = đổi method; ví dụ `readme.txt` của Really Simple Security **có** quan sát được version qua ingress
   nhưng mapping 10924 không khai probe đó).
