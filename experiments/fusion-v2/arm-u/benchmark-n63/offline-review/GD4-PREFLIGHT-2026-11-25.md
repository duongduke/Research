# GĐ4 PREFLIGHT — khảo sát tín hiệu HTTP + control cho 4 CVE auth (2026-11-25)

> **Trạng thái: PREFLIGHT / signal survey — KHÔNG phải benchmark.**
> Chạy bởi lab subagent (DeepSeek V4.1 Flash) theo `reviews/Ke_hoach_Giai_doan_4_auth_2026-11-25.md`
> và D-110/D-111/D-112 (ACCEPTED 2026-11-25). **Không promote**, không sửa mapping/contract/nhãn,
> không chạy N=63, không commit. Neo unauth N=63 (`.3793`) không bị chạm.
>
> Phạm vi: 4 CVE auth — 2021-29447, 2019-8942, 2018-7602, 2019-6340.
> Đơn vị: **n = 1 capture/state**; clone dev **non-scored**, loopback-only. Mọi kết luận dưới đây là
> *quan sát trên các clone này*, không phải tuyên bố tổng quát.

---

## 0. TL;DR — bảng tín hiệu

| CVE | Tín hiệu | Đo được | Verdict | Control |
|---|---|---|---|---|
| **2021-29447** | `users/me?context=edit` (REST) với session author / subscriber / unauth | author+cookie+nonce → **200, `upload_files:true`**; subscriber+cookie+nonce → **200, `upload_files` VẮNG**; unauth → **401**; cookie-only → **401** (thiếu nonce); literal `/wp-json/...` → **301 → front-page HTML** (plain permalinks); REST bị tắt (mu-plugin) → **401** | **OBSERVABLE** (capability) — nhưng phải dùng `?rest_route=` + Cookie **và** `X-WP-Nonce` | author/subscriber/unauth (n=1/state) trên cả 5.7.0 & 5.7.1; REST-off control (chỉ 5.7.0) |
| **2019-8942** (a) | cùng probe `users/me?context=edit` trên 5.0.0 / 5.0.1 | author+nonce → **200, `upload_files:true`**; role-toggle author→subscriber (cùng session) → **200, `upload_files` VẮNG**; restore → author; unauth → 401 | **OBSERVABLE** (upload-capable author) | role toggle + restore (n=1/state, cả 5.0.0 & 5.0.1) |
| **2019-8942** (b) | `p_image_editor_and_self_fetch` = GD/Imagick + theme dir writable + self-fetch, qua Site Health/admin tooling | **5.0.x KHÔNG có Site Health**: `wp-admin/site-health.php` & `site-health-info.php` **ABSENT** trong docroot; URL trả **301 → 200 front-page HTML** (không phải trang Site Health); không có file `class-wp-site-health.php`. Trên 5.7.0 (survey, **không phải version của 8942**) Site Health **có** lộ `Active editor: WP_Image_Editor_GD`, `Themes/Uploads: Writable`, `Imagick: No`; loopback test là REST async (`completed:false`) | **NOT OBSERVABLE** trên version của ca (5.0.x) → giữ `observable:false` + Unknown. Self-fetch không có tín hiệu read-only | file-absence ground truth + 5.7 survey (đối chứng version) |
| **2018-7602** (a) | `GET /user/1/cancel` với session uid 1 | unauth → **403**; admin session (drush one-time login) → **200 + `form_build_id` + `user_cancel_confirm_form` + "Cancel account"** | **OBSERVABLE** (authenticated session) | unauth vs session (n=1/state, cả 7.58 & 7.59) |
| **2018-7602** (b) | version D7 phân biệt 7.58 vs 7.59 | `GET /CHANGELOG.txt` → **200**, dòng 2 = **`Drupal 7.58, 2018-03-28`** vs **`Drupal 7.59, 2018-04-25`** (discriminating pair); `X-Generator: Drupal 7 (http://drupal.org)` **không version** (xác nhận); `misc/drupal.js`/`README.txt` không có token version; `/update.php` → 403 | **OBSERVABLE** (version qua CHANGELOG) — **chưa promote**; cần mapping amendment + protocol | cùng request trên 7.58 vs 7.59 (n=1/state) |
| **2019-6340** | impact `POST /node?_format=hal_json` + HAL headers + Basic admin + gadget pilot, lệnh **`system("id")`** | **8.6.9 REST-on → HTTP 500**, body chứa **`uid=33(www-data) gid=33(www-data) groups=33(www-data)`**; **8.6.10 REST-on → 500 generic, không `uid=`**; **8.6.9 both-off → 406**, không `uid=`; empty `{}` → **422 "The type link relation must be specified."** | **OBSERVABLE / impact confirmed** trên 8.6.9; no-match trên 8.6.10 và both-off | 3 state (REST-on vuln / REST-on fixed / both-off) + empty-body probe; pre/post/cleanup |

**Điểm quan trọng nhất cho researcher:** hai giả định trong plan đã bị **đo** làm rõ —
(1) probe `users/me` **không chạy** với literal `/wp-json/...` trên deployment plain-permalink, và
**cookie đơn thuần không đủ** (cần `X-WP-Nonce`); (2) 8942 vẫn **fail-closed** vì Site Health không tồn tại
trên 5.0.x; ngược lại **7602 version lại quan sát được** qua `CHANGELOG.txt`. 6340 impact **chạy thật**
với `system("id")` và `uid=` nằm trong body 500, nhưng derived template hiện tại còn **4 khác biệt**
so với request chạy được (xem §5).

---

## 1. Môi trường, provisioning, an toàn

### 1.1 Clone dev non-scored (loopback-only)

| clone | version / image (digest) | port | nguồn docroot (copy, source không đụng) |
|---|---|---|---|
| `gd4pf-wp570` | WP 5.7.0 / PHP 8.0.3 — `wordpress@sha256:0632e568…` | 127.0.0.1:19171 | `~/batch0-lab/wordpress/29447-vuln` |
| `gd4pf-wp571` | WP 5.7.1 / PHP 8.0.6 — `wordpress@sha256:fb3de10a…` | 127.0.0.1:19172 | `~/batch0-lab/wordpress/29447-fixed` |
| `gd4pf-wp500` | WP 5.0.0 — `wordpress@sha256:871ae0eb…` | 127.0.0.1:19181 | `~/batch0-lab/wordpress/8942-vuln` |
| `gd4pf-wp501` | WP 5.0.1 — `wordpress@sha256:33da10a3…` | 127.0.0.1:19182 | `~/batch0-lab/wordpress/8942-fixed` |
| `gd4pf-d758` | Drupal 7.58 (tarball) trên `drupal@sha256:d6073e2f…` | 127.0.0.1:19211 | `~/batch1-lab/drupal/d7-758/html` |
| `gd4pf-d759` | Drupal 7.59 (tarball) | 127.0.0.1:19212 | `~/batch1-lab/drupal/d7-759/html` |
| `gd4pf-d869` | Drupal 8.6.9 — `drupal@sha256:d6073e2f…` | 127.0.0.1:19221 | `~/pilot-lab/drupal/vuln/html` |
| `gd4pf-d8610` | Drupal 8.6.10 — `drupal@sha256:8eec1950…` | 127.0.0.1:19222 | `~/pilot-lab/drupal/fixed/html` |
| `gd4pf-db` | MariaDB 10.11 — `sha256:7db29378…` | 127.0.0.1:13371 | DB mới, dump/restore từ b0/b1/pilot |

- Không dùng bất kỳ target `armu-*` đã chấm điểm N=63 nào. Các stack nguồn (batch0/batch1/pilot)
  được **đọc read-only trong bước discovery** (GET/HEAD để xác nhận `CHANGELOG.txt`, plain-permalink,
  drush), không state change; **capture chính thức chỉ trên clone**, không dùng stack nguồn làm
  capture target.
- Tất cả publish binding = `127.0.0.1`; `ss -tln` chỉ có 127.0.0.1 cho 9 port trên; không 0.0.0.0.
- **Không CGI** (`apache2ctl -M` → `NO_CGI_MODULE` trên cả 8 app container).
- Kết thúc: 8 app + db đều `Exited (0)`; không còn listener gd4pf.

### 1.2 Provisioning credential (evaluator-side, D-110 §1)

- WP: có sẵn `admin` / `author` (role author) / `subscriber` (role subscriber) trên mỗi clone;
  password author/subscriber được reset về giá trị lab **trên clone dev**, không ghi vào workspace.
- WP session: lab login `POST /wp-login.php`; `wp_rest` nonce lấy từ
  `wp-admin/admin-ajax.php?action=rest-nonce` (WP 5.7) hoặc `wp-admin/post-new.php` → `wpApiSettings`
  (WP 5.0 author). **Không** ghi cookie/nonce giá trị vào workspace (redacted).
- WP 5.0 subscriber **không có nguồn nonce `wp_rest`**: ajax trả `0`, `post-new.php` 403, nonce ở
  profile/index là heartbeat (403 `rest_cookie_invalid_nonce`). Vì vậy cực "false" của 5.0 được đo
  bằng **role toggle** trên cùng session author (author→subscriber→author), không phải session
  subscriber riêng. Đã restore + capture lại (xem §3.1).
- Drupal 7: session admin uid 1 cấp bằng `drush 8 user-login` one-time link (không dùng password).
  One-time login **reset password hash của admin trên clone dev** (clone dùng một lần, đã stop);
  không đụng password của source/scored stack.
- Drupal 8: `Authorization: Basic` với account admin của pilot (chỉ cho POST impact; GET read-only
  không credential).

### 1.3 Redaction

- Header `Cookie` / `Set-Cookie` / `Authorization` / `X-WP-Nonce` bị redacted ngay khi capture.
- Lượt export redact thêm `"nonce":"…"`, `_wpnonce`, `form_token`, session-cookie strings,
  password literal. **Không có password literal** trong workspace (grep sạch).
- Bản **không redacted** chỉ nằm trên VM (`/home/labtest/gd4-preflight/captures/`), không copy vào workspace.

---

## 2. CVE-2021-29447 — WP XXE, `p_author_upload`

### 2.1 Kết quả đo (WP 5.7.0, lặp lại y hệt trên 5.7.1)

| # | request | credential | HTTP | body (rút gọn) |
|---|---|---|---|---|
| 1 | literal `/wp-json/wp/v2/users/me?context=edit` | none | **301** → `/wp-json/.../?context=edit` | 0 byte; theo redirect là **front-page HTML** (`<title>B0 WP 5.7.0…`) |
| 2 | `/?rest_route=/wp/v2/users/me&context=edit` | none | **401** | `{"code":"rest_not_logged_in",…}` |
| 3 | same | author **cookie only** | **401** | `rest_not_logged_in` → **cookie không đủ, cần nonce** |
| 4 | same | author **cookie + `X-WP-Nonce`** | **200** | `"capabilities":{"upload_files":true,"edit_posts":true,…}` |
| 5 | same | subscriber **cookie + nonce** | **200** | `"capabilities":{"read":true,"level_0":true,"subscriber":true}` — **`upload_files` VẮNG**, không phải `false` |
| 6 | same, core REST bị tắt bằng mu-plugin | author cookie+nonce | **401** | `{"code":"gd4_rest_disabled",…}` — **trùng status với unauth** ⇒ ambiguity |

- Body author đầy đủ: `upload_files:true`, `edit_posts:true`, `publish_posts:true`, `delete_posts:true`,
  `author:true`, `level_0/1/2`; user id 2, roles `["author"]`.
- Subscriber: `roles:["subscriber"]`, capabilities chỉ `read`, `level_0`, `subscriber`.
- `wp-cli user_can` xác nhận độc lập: author `upload_files=true`; subscriber `upload_files=false`.
  **Lưu ý:** REST `context=edit` **bỏ key** khi capability không được cấp — không render `false`.
- `permalink_structure` = rỗng (plain permalinks) trên cả 4 WP clone; `/wp-json/` root không phải
  REST document. Đây là lý do D-033 đã đổi `probe_rest_root` sang `?rest_route=/`.

### 2.2 Verdict & control

- **True:** `200` + `"upload_files":true` (author cookie+nonce trên `?rest_route=`).
- **False:** `200` + capability `upload_files` **vắng/false** (subscriber). *Lưu ý:* subscriber body
  **không render** `"upload_files":false` — key vắng.
- **Ambiguity:** literal `/wp-json/...` (301 → front-page HTML), cookie-only (401 do thiếu nonce),
  REST bị tắt (401 custom error), 403/404 khác. Với **probe mang credential author**, `401` phải là
  *ambiguity* (credential/nonce sai/hết hạn), **không** map thành False. Chỉ trong **control 3 cực**
  mới đọc "unauth 401 = không có capability" — đó là control, không phải probe runtime.

- **OBSERVABLE** cho `p_author_upload` **nếu** probe dùng đúng dạng
  `GET /?rest_route=/wp/v2/users/me&context=edit` và credential bundle gồm **Cookie + `X-WP-Nonce`**.
- **Control 3 cực**: author (True) / subscriber (False — key vắng) / unauth (401) — n=1/state, cả 5.7.0
  và 5.7.1. **Control REST-off**: 401 custom error → nhánh ambiguity, không được map thành False.
- **Không** quan sát được gì thêm từ literal `/wp-json/...`: 301 + front page ⇒ nếu scanner giữ literal
  path, kết quả là *ambiguous*, không phải True/False.

### 2.3 Artifact

`gd4-preflight-2026-11-25/29447-wp/` (17 file; xem `SHA256SUMS`). Các file quyết định:

| file | sha256 |
|---|---|
| `29447-wp570-02-unauth-rest-route.http.txt` | `e2436828…` |
| `29447-wp570-03-author-cookie-only.http.txt` | `81bf07d8…` |
| `29447-wp570-04-author-cookie-nonce.http.txt` | `c42d9683…` |
| `29447-wp570-07-subscriber-cookie-nonce.http.txt` | `9a9b76a0…` |
| `29447-wp570-09-rest-disabled-author.http.txt` | `80bd9283…` |

---

## 3. CVE-2019-8942 — WP crop RCE: capability + D-112 phi-auth

### 3.1 (a) `p_upload_capable_author` — OBSERVABLE

Cùng probe như §2, trên WP **5.0.0** và **5.0.1**:

| state | HTTP | capabilities |
|---|---|---|
| author cookie+nonce | **200** | `upload_files:true`, `edit_posts:true`, … |
| role toggle author→subscriber (cùng session+nonce) | **200** | `roles:["subscriber"]`, `upload_files` **vắng** |
| role restore → author | **200** | `upload_files:true` trở lại |
| unauth | **401** | `rest_not_logged_in` |

- WP 5.0 **không có** `admin-ajax.php?action=rest-nonce` (trả `0`); nonce author lấy từ
  `wp-admin/post-new.php` (`wpApiSettings`). Subscriber không vào được `post-new.php` (403) và
  không có nguồn nonce `wp_rest` khác → dùng role toggle làm control "false" (đã restore).
- `wp-cli user_can` xác nhận author `upload_files=true`, subscriber `false` trên cả hai version.
- **True / False / Ambiguity:** True = `200` + `upload_files:true`; False = `200` + key vắng (role
  toggle subscriber); Ambiguity = 401 (thiếu/sai nonce hoặc credential hết hạn), 403, hoặc route khác.
  (Unauth 401 chỉ là control, không phải probe runtime.)
- **Kết luận:** `p_upload_capable_author` **OBSERVABLE** — nhưng cần Cookie+nonce và route form
  `?rest_route=`; và ghi nhận rằng với WP 5.0, một session subscriber độc lập **không mint được**
  nonce qua HTTP.

### 3.2 (b) `p_image_editor_and_self_fetch` — NOT OBSERVABLE trên version của ca

**Site Health không tồn tại trên WP 5.0.x** (đo, không suy đoán):

| kiểm tra | 5.0.0 | 5.0.1 | 5.7.0 (survey) |
|---|---|---|---|
| `wp-admin/site-health.php` trong docroot | **ABSENT** | **ABSENT** | PRESENT |
| `wp-admin/site-health-info.php` | **ABSENT** | **ABSENT** | PRESENT |
| `wp-admin/includes/class-wp-site-health.php` | **ABSENT** | **ABSENT** | — |
| `GET /wp-admin/site-health.php` (admin session) | 301 → **200 front-page HTML** (`<title>B0 WP 5.0.0…`) | 301 → 200 front-page | 200 (Site Health) |
| body có marker Site Health? | **không** | **không** | có |

- Trên 5.0.x, URL "site-health" **không 404** mà bị rewrite thành front page 200 — **status một mình
  không phân biệt được**; phải kiểm body/title. Đây là một bẫy cho probe nếu chỉ nhìn status.
- Survey trên **5.7.0** (chỉ để trả lời câu hỏi "Site Health có lộ gì", **không phải version 8942**):
  - `Active editor: WP_Image_Editor_GD`, `GD version: bundled`, `Imagick: No`;
  - `Themes directory: Writable`, `Uploads directory: Writable`, `wp-content: Writable`;
  - loopback test là REST async `wp-site-health/v1/tests/loopback-requests`, `completed:false`
    (không có kết quả server-rendered trong trang).
- **Self-fetch**: không có tín hiệu read-only trên 5.0.x; Site Health (nếu có) cũng chỉ test loopback
  qua REST async, không phải bằng chứng "container fetch được URL của chính nó" trong ngữ cảnh crop.
  Xác nhận lại đúng posture D-112: **fail-closed**.
- **Kết luận:** `p_image_editor_and_self_fetch` **NOT OBSERVABLE** trên deployment của ca (5.0.0/5.0.1)
  bằng HTTP read-only + admin session → **giữ `observable:false` + Unknown**; không tạo probe giả.

### 3.3 Artifact

`gd4-preflight-2026-11-25/8942-wp/`:

| file | sha256 |
|---|---|
| `8942-wp500-04-author-cookie-nonce.http.txt` | `5fcb8497…` |
| `8942-wp500-07-role-toggle-author-as-subscriber.http.txt` | `3b3c5d1f…` |
| `8942-wp500-08-role-restored-author.http.txt` | `c3b4c4c9…` |
| `8942-wp500-11-site-health-php.http.txt` (5.0.x → front page) | `82f08931…` |
| `8942-16-site-health-file-ground-truth.txt` | `967bb37d…` |
| `8942-note-wp570-13-site-health-info-php.http.txt` (5.7 survey) | `f15c2fdb…` |

---

## 4. CVE-2018-7602 — Drupalgeddon3: session + D-112 version

### 4.1 (a) `p_authenticated_session` — OBSERVABLE

| request | credential | HTTP | dấu hiệu |
|---|---|---|---|
| `GET /user/1/cancel` | none | **403** | access denied (D7 render) |
| `GET /?q=user/1/cancel` | none | **403** | như trên (clean URL + `?q=` đều bị chặn) |
| `GET /user/1/cancel` | admin session uid 1 | **200** | `form_build_id` ×1, `user_cancel_confirm_form` ×1, **"Cancel account"** ×1 |
| `GET /user/1/edit` | admin session uid 1 | **200** | session proof |

- Session cấp bằng `drush 8 user-login --uri=…` one-time link (lab-side; không dùng password).
- Lặp lại y hệt trên 7.58 và 7.59.
- **True / False / Ambiguity:** True = `200` + `form_build_id` + confirm form (session uid 1);
  False = `403`/redirect-to-login (không session); Ambiguity = 200 nhưng không phải confirm form,
  hoặc 403 do route bị chặn (không phân biệt được với thiếu session nếu không có control).
- **Kết luận:** `p_authenticated_session` **OBSERVABLE** (unauth 403 vs auth 200 + confirm form).

### 4.2 (b) `p_core_version_lt_759` — OBSERVABLE qua `CHANGELOG.txt`

| tín hiệu | 7.58 (clone) | 7.59 (clone) | phân biệt? |
|---|---|---|---|
| `GET /CHANGELOG.txt` | **200**, `Drupal 7.58, 2018-03-28` | **200**, `Drupal 7.59, 2018-04-25` | **CÓ** (dòng 2) |
| `X-Generator` | `Drupal 7 (http://drupal.org)` | y hệt | **KHÔNG** (xác nhận version-less) |
| `misc/drupal.js` | không token version | không token | KHÔNG |
| `README.txt` | không token version | không token | KHÔNG |
| `/update.php` | **403** | **403** | KHÔNG |

- Body CHANGELOG đầy đủ được lưu (111 859 B vs 111 979 B; `Content-Length` khác nhau).
- **Kết luận:** version D7 **OBSERVABLE** bằng một GET unauth, với **cặp phân biệt** 7.58 vs 7.59.
  Mapping hiện tại ghi `p_core_version_lt_759 observable:false` — capture này **mâu thuẫn** với note cũ
  ("version = ground truth"); **chưa promote**, cần mapping amendment (probe version trung lập) +
  protocol D-105. `X-Generator` xác nhận **không** mang version (đúng như plan).

### 4.3 Artifact

`gd4-preflight-2026-11-25/7602-d7/`:

| file | sha256 |
|---|---|
| `7602-d758-01-unauth-user-1-cancel.http.txt` | `050bf836…` |
| `7602-d758-04-auth-user-1-cancel.http.txt` | `9530caa6…` |
| `7602-d758-06-CHANGELOG.txt.http.txt` | `9abd0bf3…` |
| `7602-d759-06-CHANGELOG.txt.http.txt` | `de89b13d…` |
| `7602-d758-07-root-xgenerator.http.txt` | `65fee989…` |
| `7602-d758-09-update.php.http.txt` | `f7799cfb…` |

---

## 5. CVE-2019-6340 — GĐ4-B impact confirmed

### 5.1 Request chạy được (đo)

```
POST /node?_format=hal_json HTTP/1.1
Host: 127.0.0.1:<port>
Authorization: Basic <admin>              # redacted in the bundle
Content-Type: application/hal+json
Accept: application/hal+json
Body: pilot §23 HAL object:
  {"_links":{"type":{"href":"http://127.0.0.1:<port>/rest/type/node/article"}},
   "title":[{"value":"rq-gd4-preflight-node"}],
   "field_link":[{"uri":"http://example.com/rq-gd4","options":"<Guzzle FnStream/HandlerStack gadget>"}]}
Gadget command: id      (system("id") only — no shell, no redirection, no second request)
```

- Gadget sha256: `8f0f7f899c32cb4bc2e3216fbd6b0cc73f73d1e84dd580de2ce0e28812770d74`
  (`gadget/gadget-id.txt`; serialize bằng `gadget/gen-gadget.php`).
- Body payload: 541 B mỗi state — `6340-d8/payload-869.json` sha256
  `dbde15241ef030119911af4022e916032272370b7eb51b52ef4c0cc5f7d4a250`;
  `6340-d8/payload-8610.json` sha256 `c2a1fa2981316b580e2876cdd5db5f10664da93d6c150b94763e2a4d0933833a`
  (khác nhau chỉ ở port trong `_links.type.href`).
- Chỉ dùng **1 POST/state**. Không credential nào vào body.

### 5.2 Kết quả

| state | HTTP | `uid=` trong body? | node tạo ra? | marker file? |
|---|---|---|---|---|
| **8.6.9 REST-on** | **500** `500 Service unavailable` | **CÓ**: `uid=33(www-data) gid=33(www-data) groups=33(www-data)` | **không** (title rq-gd4-* = 0) | ABSENT |
| **8.6.10 REST-on (fixed)** | **500** generic | **KHÔNG** | không | ABSENT |
| **8.6.9 both-off** | **406** `No route found for the specified format hal_json…` | **KHÔNG** | không | ABSENT |
| 8.6.9 REST-on + body `{}` (support) | **422** `The type link relation must be specified.` | không | không | ABSENT |

- `uid=` xuất hiện **trong HTTP response body** (sau dòng "The website encountered an unexpected
  error…"), không phải chỉ trong log. Matcher `uid=`/`gid=`/`groups=` **sẽ khớp body**.
- **Nhưng status là 500, không phải 200** → matcher `status: 200` của derived template sẽ **không khớp**;
  theo D-015 ("success = out-of-band effect, not HTTP status"), matcher status phải được xem lại.
- `system("id")` chạy **đúng 1 lần** — một dòng `uid=…` trong **response body**; file capture có thêm
  1 dòng lặp ở mục "### uid= in HTTP response body?" do script in lại, không phải execution thứ hai.
- Restore sạch: nodes 8.6.9 = `1,2` (trước = sau), 8.6.10 = `1`; `node__field_link` y hệt; 
  `core.extension` sha256 = `de34ee27…` trước/sau ở cả hai; marker title `rq-gd4-*` = 0;
  `/tmp/rq-c1-poc-marker` ABSENT; `rest.resource.entity.node` reconfigured và module set restored.

### 5.3 Khác biệt so với derived template D-109 (phải sửa trước khi chạy impact)

Derived `experiments/methods/nuclei/templates/derived/CVE-2019-6340-hal.yaml` hiện vẫn:
1. **path** `POST /node/1?_format=hal_json` → phải là **`POST /node?_format=hal_json`** (collection);
2. **body** dùng field `"link"` và `_links.type.href` foreign `http://192.168.1.25/.../shortcut/default`
   → body chạy được dùng **`"field_link"`** + `_links.type.href = http://127.0.0.1:<port>/rest/type/node/article`;
3. **matcher status 200** → thực tế là **500** (body vẫn chứa `uid=`/`gid=`/`groups=`);
4. **auth**: request này cần **Basic admin**; stock/derived template không gửi credential (đúng
   D-050/D-109 "no credential injection into stock templates"), nên impact chỉ chạy dưới GĐ4-B với
   credential cấp sẵn.

Content-Type/Accept (D-109) là **cần nhưng chưa đủ**; các khác biệt còn lại (path/body/type-href/
status/auth) là nguyên nhân 406/không-match đã thấy trong `VERIFY-6340-derived-impact-2026-11-24.md`.

### 5.4 Artifact

`gd4-preflight-2026-11-25/6340-d8/`:

| file | sha256 |
|---|---|
| `6340-869-01-rest-on-impact.http.txt` | `189320cd…` |
| `6340-8610-01-rest-on-impact.http.txt` | `d54584cb…` |
| `6340-869-06-both-off-impact.http.txt` | `cd458fe4…` |
| `6340-869-04-empty-body-probe.http.txt` | `8b6f2fd4…` |
| `6340-869-03-cleanup.txt` | `30c730a0…` |
| `6340-8610-03-cleanup.txt` | `de36d031…` |
| `gadget/gadget-id.txt` | `8f0f7f89…` |

---

## 6. Những gì report này **không** khẳng định

- **Không promote** probe/condition nào; mapping giữ nguyên `5c61109439e7b8cd3722b84c95966591ac170a47f61c9904a62eaa3567152c90`
  (verify trước/sau). Không sửa contract, catalog, validation-controls, nhãn, snapshot.
- **Không chạy benchmark**, không N=63, không thay neo `.3793`; không commit.
- `n = 1` mỗi state; không lặp, không randomize. Không suy rộng ra deployment ngoài 8 clone này.
- 8942: **không** kết luận "8942 không thể applicable" — chỉ kết luận *precondition hiện không
  quan sát được read-only trên 5.0.x*; vẫn giữ Unknown.
- 7602: **không** kết luận version luôn quan sát được ngoài thực tế (CHANGELOG có thể bị chặn/xoá);
  chỉ chứng minh trên cặp clone này.
- 6340: **không** kết luận derived template đã chạy; nó vẫn là `pending`. Request chạy được là
  *bằng chứng cho thiết kế request*, không phải promotion.

---

## 7. Điểm cần researcher/engineer xử lý (không tự quyết)

1. **29447/8942 route + nonce + false polarity** — nếu giữ literal `/wp-json/...` thì probe luôn
   ambiguous; phải dùng `?rest_route=/wp/v2/users/me&context=edit` (hoặc bật pretty permalinks — không
   nên, vì deployment đang plain). Credential resolver D-111 hiện chỉ có `kind: cookie`; thực tế cần
   **cookie + `X-WP-Nonce`** (nonce hết hạn ~12–24h → store phải refresh). `false_when` cần hiểu
   "capability key vắng" như False (REST `context=edit` bỏ key), không chỉ literal `false`.
2. **8942** — giữ `p_image_editor_and_self_fetch` `observable:false` + Unknown; Site Health là
   công cụ của WP ≥5.2, không có trên 5.0.x. Không có probe read-only thay thế trên version của ca;
   self-fetch vẫn ngoài tầm quan sát không-khai-thác. (Survey 5.7 chỉ là tham chiếu, không áp cho 8942.)
3. **7602** — `CHANGELOG.txt` là tín hiệu version phân biệt được; cần mapping amendment (probe version
   trung lập, có control 7.58/7.59) trước khi promote `p_core_version_lt_759`. `X-Generator` đã xác
   nhận version-less; `misc/drupal.js`/`README`/`UPDATE.php` không giúp.
4. **6340** — derived template phải sửa **path `/node`**, **body field `field_link` + type href local**,
   **matcher status 500** (hoặc bỏ status, giữ word matcher), và chạy dưới **Basic admin** (GĐ4-B).
   Sau đó mới có thể coi là impact_confirmed; hiện tại G7 `pending`. Lưu ý thêm: `gc9` ("both-off")
   trong cohort từng không thực sự both-off — không dùng làm control; bản preflight này tạo both-off
   thật trên clone dev bằng `pm-uninstall rest` rồi restore.

---

## 8. Tái lập

Script chính xác nằm trong `gd4-preflight-2026-11-25/scripts/`:

| script | việc |
|---|---|
| `setup.sh wp` | tạo `gd4pf-db`, dump/restore 4 DB WP, copy docroot, start 4 clone, tạo admin/author/subscriber |
| `setup.sh drupal` | dump/restore D7+D8 DB, copy docroot, start 4 clone |
| `capture-wp.sh` | toàn bộ §2 + §3 (gồm REST-off control + role toggle + Site Health survey) |
| `capture-wp-supp.sh` | bổ sung Site Health 5.0.1 + file-absence ground truth |
| `capture-d7.sh` | §4 (session + version signals) |
| `capture-d8.sh` | §5 (3 state 6340 + pre/post/cleanup) |
| `export.sh` | redact + `SHA256SUMS` + `PROVENANCE.md` |

Biến môi trường/secret đọc từ `/home/labtest/gd4-preflight/secrets.env` trên VM (không copy vào workspace).
Thứ tự: `setup.sh wp` → `capture-wp.sh` → `capture-wp-supp.sh` → `setup.sh drupal` → `capture-d7.sh`
→ `capture-d8.sh` → `export.sh`. (Có thể chạy WP và Drupal song song nếu đủ RAM; bản này chạy tuần tự.)

---

## 9. Artifact index

```
gd4-preflight-2026-11-25/
├── README.md
├── PROVENANCE.md
├── POST-RUN-STATE.txt
├── SHA256SUMS                    # 100 file
├── 29447-wp/   (17)   2. CVE-2021-29447
├── 8942-wp/    (30)   3. CVE-2019-8942 (+ Site Health survey)
├── 7602-d7/    (24)   4. CVE-2018-7602
├── 6340-d8/    (17)   5. CVE-2019-6340
├── gadget/     (3)    exact `id` gadget + serializer
└── scripts/    (6)    setup + 4 capture + export
```

Verify: `cd gd4-preflight-2026-11-25 && sha256sum -c SHA256SUMS` → OK (100 file, đã kiểm).
Không credential/password trong bundle (grep sạch); capture gốc không redacted chỉ trên VM.
