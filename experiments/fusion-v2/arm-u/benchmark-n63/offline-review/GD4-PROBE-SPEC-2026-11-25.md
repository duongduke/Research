# GĐ4 PROBE SPEC — 4 probe auth + 1 version probe (đề xuất cho P3, **CHƯA áp vào mapping**)

Ngày: 2026-11-25. Trạng thái: **SPEC / PROPOSED ONLY** — không sửa mapping
(`5c611094…` giữ nguyên byte-identical), không sửa catalog/GT/scorer, không
promote, không chạy benchmark. Đây là đầu vào cho **P3 mapping amendment** theo
protocol D-105 (flip `observable` + `pending → verified` **chỉ sau** control phân
biệt) và cho P4 targeted re-measure.

Căn cứ:
- `context/DECISIONS.md` D-110/D-111/D-112 (ACCEPTED 2026-11-25);
- `reviews/Ke_hoach_Giai_doan_4_auth_2026-11-25.md` §3–§5;
- lab preflight `GD4-PREFLIGHT-2026-11-25.md` + capture
  `gd4-preflight-2026-11-25/` (n=1/state, clone dev **non-scored**, loopback-only,
  header credential đã redacted khi capture).

**Nguyên tắc chung** (không đổi so với D-105/D-028):

1. Probe là **request + interpret**, không phải nhãn; `interpret` chỉ được trả
   True/False khi `validation.status == "verified"` (G7). Trước P3, mọi entry
   dưới đây phải là `pending` hoặc `needs_control`.
2. `true_when`/`false_when` phải **phân biệt được** bằng capture đã có; nhánh
   không phân biệt được ⇒ `ambiguity_when`/`Unknown`, không ép False.
3. Không dùng kết quả PoC/DB/log làm predicate; chỉ HTTP response.
4. Probe auth gắn credential theo **reference** (D-111): record/provenance chỉ có
   `auth:{role,kind,ref_name}`; giá trị không vào artifact.

---

## 0. Bảng tổng hợp

| # | CVE | probe id (đề xuất) | condition | thay đổi mapping đề xuất | control (đã chụp) | kết luận preflight |
|---|---|---|---|---|---|---|
| 1 | CVE-2021-29447 | `probe_author_upload` (**thay** `probe_login_page`) | `p_author_upload` | `observable: false → true`; probe mới auth; `pending` (P4 → `verified`) | author / subscriber / unauth (+ REST-off) trên 5.7.0 & 5.7.1 | OBSERVABLE |
| 2 | CVE-2019-8942 | `probe_upload_capable_author` (**thay** `probe_login_page`) | `p_upload_capable_author` | `observable: false → true`; probe mới auth; `pending` | author / role-toggle→subscriber / unauth trên 5.0.0 & 5.0.1 | OBSERVABLE (nhưng xem §3) |
| 3 | CVE-2018-7602 | `probe_authenticated_session` (**thay** `probe_login_form`) | `p_authenticated_session` | probe thay thế (`observable` đã `true`); `pending → verified` sau P4 | unauth 403 vs session uid 1 → 200 + confirm form, trên 7.58 & 7.59 | OBSERVABLE |
| 4 | CVE-2018-7602 | `observe_changelog_version` (**mới**, unauth) | `p_core_version_lt_759` | `observable: false → true`; probe mới; `pending` | `/CHANGELOG.txt` 7.58 vs 7.59 (cặp phân biệt) | OBSERVABLE |
| — | CVE-2019-8942 | *(không có probe)* | `p_image_editor_and_self_fetch` | **giữ `observable: false`** | file-absence ground truth trên 5.0.x | **NOT observable → D-112 fail-closed** |

---

## 1. CVE-2021-29447 — `probe_author_upload` → `p_author_upload`

### 1.1 Request (chính xác)

```yaml
- id: probe_author_upload
  request:
    method: GET
    path: "/?rest_route=/wp/v2/users/me&context=edit"
    headers: ["Accept: application/json"]
  auth: {role: wp_author}          # credential cấp sẵn: Cookie + X-WP-Nonce
  maps_to: p_author_upload
```

- Route **phải** là form `?rest_route=`: literal `/wp-json/wp/v2/users/me` trên
  plain-permalink trả **301 → front-page HTML** (`29447-wp570-01`, `-05`).
- Credential là **bundle 2 header**: session `Cookie` **và** `X-WP-Nonce`
  (cookie-only → **401** `rest_not_logged_in`, `29447-wp570-03`). Resolver D-111
  hỗ trợ `extra_headers` đúng cho trường hợp này.
- Không POST, không upload: probe chỉ **đọc** capability.

### 1.2 Interpret

| nhánh | điều kiện | capture |
|---|---|---|
| `true_when` | HTTP 200 **và** body JSON có `"upload_files":true` | `29447-wp570-04`, `29447-wp571-04` |
| `false_when` | HTTP 200 **và** body JSON là user object của chính session **và** capability `upload_files` **vắng hoặc `false`** | `29447-wp570-07`, `29447-wp571-07` |
| `ambiguity_when` | 401 / 403 / 404 / 301-302 (kể cả REST bị tắt trả 401 custom `gd4_rest_disabled`), hoặc 200 nhưng body không phải user object (`rest_no_route`, HTML) | `29447-wp570-02`, `-03`, `-09`, `-01` |
| `otherwise` | Unknown | — |

**Bẫy đã đo (phải giữ trong interpret):**

1. Với REST `context=edit`, capability **không được cấp thì key VẮNG**, không
   render `false`. `false_when` phải hiểu "key vắng" là False, **chỉ khi** body
   đúng là user object của session (có `id`/`slug`/`roles`) — nếu không, 200 HTML
   của front-page sẽ bị đọc thành "không có upload_files".
2. `401` với probe **mang credential** là **ambiguity** (nonce sai/hết hạn, REST
   tắt), **không** phải False. Chỉ trong control 3 cực mới đọc "unauth 401 = không
   có capability".
3. Nonce hết hạn ~12–24h ⇒ store phải refresh; nonce hỏng biểu hiện thành 401 ⇒
   ambiguity, không làm sai nhãn.

### 1.3 Control (đã chụp) và điều kiện promote

| state | capture | kỳ vọng |
|---|---|---|
| `gd4_29447_author_570` | `29447-wp570-04-author-cookie-nonce.http.txt` | 200 + `upload_files:true` → **True** |
| `gd4_29447_subscriber_570` | `29447-wp570-07-subscriber-cookie-nonce.http.txt` | 200 + key vắng → **False** |
| `gd4_29447_unauth_570` | `29447-wp570-02-unauth-rest-route.http.txt` | 401 → **Ambiguous** (control: không capability) |
| `gd4_29447_rest_off_570` | `29447-wp570-09-rest-disabled-author.http.txt` | 401 custom → **Ambiguous** |
| `gd4_29447_*_571` | bộ `29447-wp571-*` | lặp lại y hệt trên bản fixed |

`artifact_refs` đề xuất (8 file, tất cả tồn tại):
`gd4-preflight-2026-11-25/29447-wp/29447-wp570-02-unauth-rest-route.http.txt`,
`…-04-author-cookie-nonce.http.txt`, `…-07-subscriber-cookie-nonce.http.txt`,
`…-09-rest-disabled-author.http.txt`, và 4 file `29447-wp571-*` tương ứng;
`control_state_ids`: `["gd4_29447_author_570", "gd4_29447_subscriber_570",
"gd4_29447_unauth_570", "gd4_29447_rest_off_570", "gd4_29447_author_571",
"gd4_29447_subscriber_571"]`.

**P3 chỉ được flip `observable: true` và (sau P4) `verified`** khi chạy chính
probe này (không phải capture tay) cho ra True trên author và False trên
subscriber. Trước đó: `observable: true`, `validation.status: pending`.

### 1.4 Hệ quả runtime (dự kiến)

`path_media_xxe.all_of = [p_php8_runtime, p_author_upload]`; `p_php8_runtime` đã
`verified` trên cả hai build ⇒ probe này là chốt cuối của 29447. Nếu P4 xác nhận,
`P_i = True` ⇒ **+1 TP** (điều kiện B đã True).

---

## 2. CVE-2019-8942 — `probe_upload_capable_author` → `p_upload_capable_author`

### 2.1 Request / interpret

Giống **hệt** §1.1–§1.2 (cùng route `?rest_route=/wp/v2/users/me&context=edit`,
cùng bundle Cookie+nonce, cùng true/false/ambiguity), chỉ khác `maps_to:
p_upload_capable_author`. Không cần probe thứ hai: capability `upload_files` là
đúng precondition mà NVD/advisory nêu cho 8942.

```yaml
- id: probe_upload_capable_author
  request: {method: GET, path: "/?rest_route=/wp/v2/users/me&context=edit",
            headers: ["Accept: application/json"]}
  auth: {role: wp_author}
  maps_to: p_upload_capable_author
```

### 2.2 Control

| state | capture | kỳ vọng |
|---|---|---|
| `gd4_8942_author_500` | `8942-wp500-04-author-cookie-nonce.http.txt` | 200 + `upload_files:true` → True |
| `gd4_8942_toggle_subscriber_500` | `8942-wp500-07-role-toggle-author-as-subscriber.http.txt` | 200 + key vắng → False |
| `gd4_8942_restored_author_500` | `8942-wp500-08-role-restored-author.http.txt` | True lại (restore) |
| `gd4_8942_unauth_500` | `8942-wp500-02-unauth-rest-route.http.txt` | 401 → Ambiguous |
| `gd4_8942_*_501` | bộ `8942-wp501-*` | lặp lại trên bản fixed |

**Ghi chú access-model:** WP 5.0 **không** mint được nonce `wp_rest` bằng HTTP cho
subscriber (`8942-wp500-06b-subscriber-nonce-sources.txt`), nên cực False của 5.0
được đo bằng **role toggle trên cùng session author** (đã restore). Trong P4, nếu
không dựng được session subscriber có nonce trên 5.0 thì control False phải dùng
đúng role-toggle và **ghi rõ** trong `validation_note` (không được coi đó là
session subscriber độc lập).

### 2.3 Hệ quả runtime — **không** +1 TP cho 8942

`path_crop_rce.all_of = [p_upload_capable_author, p_image_editor_and_self_fetch]`.
`p_image_editor_and_self_fetch` **giữ `observable: false`** (§3) ⇒ `P_i` vẫn
Unknown ⇒ 8942 vẫn Unknown dù auth quan sát được. Kế hoạch §4.2 từng ghi "+1 nếu
D-112 tìm được tín hiệu"; D-112 đã đo là **không** có ⇒ **không** kỳ vọng +1.

---

## 3. CVE-2019-8942 — `p_image_editor_and_self_fetch` (D-112: giữ Unknown)

**Không tạo probe.** Bằng chứng đo:

- WP 5.0.x **không có** Site Health: `wp-admin/site-health.php`,
  `site-health-info.php`, `class-wp-site-health.php` **ABSENT** trong docroot
  (`8942-16-site-health-file-ground-truth.txt`); URL trả **301 → 200 front-page
  HTML** (`8942-wp500-11`, `-12`) — status 200 một mình **không** phân biệt được.
- Survey 5.7.0 (không phải version của ca) có Site Health lộ `Active editor:
  WP_Image_Editor_GD`, dirs `Writable`, `Imagick: No`; loopback test là REST async
  `completed:false` — không phải bằng chứng self-fetch của container.
- Không có tín hiệu read-only cho **self-fetch** trên 5.0.x.

⇒ giữ `observable: false` + `Unknown` (đúng D-112 fail-closed, cùng posture D-102).
Không được dùng 301→front-page 200 làm tín hiệu.

---

## 4. CVE-2018-7602 — `probe_authenticated_session` → `p_authenticated_session`

### 4.1 **Probe hiện tại trong mapping là SAI NGỮ NGHĨA** (phải thay, không phải promote)

Mapping `5c611094…` khai:

```yaml
- id: probe_login_form
  request: {method: GET, path: "/user/login"}
  maps_to: p_authenticated_session
  interpret:
    true_when: "HTTP 200 và body chứa 'form_build_id' (form đăng nhập tồn tại)"
    ...
```

`true_when` đó chứng minh **có form đăng nhập**, không chứng minh **đang có
session hợp lệ** — trên một site tắt đăng nhập hoặc chặn route, nó vẫn có thể
True/False sai hướng. Nó cũng không quan sát được gì về uid 1. Đề xuất **xoá
probe này** và thay bằng probe dưới (mapping amendment P3; probe cũ được ghi lại
trong archive byte-identical).

### 4.2 Request / interpret

```yaml
- id: probe_authenticated_session
  request:
    method: GET
    path: "/user/1/cancel"
    headers: ["Accept: text/html"]
  auth: {role: drupal_uid1_cookie}     # session uid 1 cấp sẵn (drush one-time login)
  maps_to: p_authenticated_session
```

| nhánh | điều kiện | capture |
|---|---|---|
| `true_when` | HTTP 200 **và** body chứa `form_build_id` **và** `user_cancel_confirm_form` | `7602-d758-04`, `7602-d759-04` |
| `false_when` | HTTP 403 **hoặc** 3xx → `/user/login` (không có session) | `7602-d758-01`, `-02`, `7602-d759-01`, `-02` |
| `ambiguity_when` | 404 (route khác/bị chặn) **hoặc** 200 nhưng không phải confirm form (200 front-page/khác form) | — (không có capture 404; ghi là ambiguity để fail-closed) |
| `otherwise` | Unknown | — |

`control_state_ids`: `["gd4_7602_unauth_758", "gd4_7602_auth_758",
"gd4_7602_unauth_759", "gd4_7602_auth_759"]`.
`artifact_refs`: `7602-d758-01-unauth-user-1-cancel.http.txt`,
`7602-d758-04-auth-user-1-cancel.http.txt`,
`7602-d759-01-unauth-user-1-cancel.http.txt`,
`7602-d759-04-auth-user-1-cancel.http.txt`.

**Ghi chú:** `p_authenticated_session` đã `observable: true`; thứ chặn verdict là
probe `pending` + interpret sai. P3 thay probe (không phải flip observable);
`pending → verified` sau P4.

---

## 5. CVE-2018-7602 — `observe_changelog_version` → `p_core_version_lt_759`

### 5.1 Request / interpret

```yaml
- id: observe_changelog_version
  request:
    method: GET
    path: "/CHANGELOG.txt"
    headers: ["Accept: text/plain"]
  maps_to: p_core_version_lt_759
  # KHÔNG auth: tín hiệu version là unauth, read-only
```

| nhánh | điều kiện | capture |
|---|---|---|
| `true_when` | 200 **và** parse được `Drupal 7.<xx>` với `xx < 59` | `7602-d758-06-CHANGELOG.txt.http.txt` → `Drupal 7.58, 2018-03-28` |
| `false_when` | 200 **và** parse được `Drupal 7.<xx>` với `xx >= 59` | `7602-d759-06-CHANGELOG.txt.http.txt` → `Drupal 7.59, 2018-04-25` |
| `ambiguity_when` | 404/403 (file bị xoá/chặn), **hoặc** 200 nhưng không parse được token `Drupal 7.<số>` (CHANGELOG bị thay/bị cắt) | `7602-d758-10-README.txt.http.txt`, `-08-misc-drupal.js`, `-09-update.php` (đều không có token) |
| `otherwise` | Unknown | — |

`false_when` **chỉ** được trả False khi parse được token version ≥ 7.59 — không
được suy "không thấy token" = "không phải bản cũ" (missing ≠ absence).
`control_state_ids`: `["gd4_7602_changelog_758", "gd4_7602_changelog_759"]`.
`artifact_refs`: 2 file CHANGELOG + `7602-d758-07-root-xgenerator.http.txt`
(chứng minh `X-Generator` **không** mang version), `7602-d758-11-token-scan.txt`.

### 5.2 Hệ quả runtime

`p_core_version_lt_759` là **B** (kind `build`). Hiện đang `observable: false` nên
7602 không có version ⇒ B Unknown. Nếu P4 xác nhận trên cặp 7.58/7.59 và
`probe_authenticated_session` cho True, `path_confirm_form_rce` (`all_of:
[p_authenticated_session]`) có thể thành **Applicable ⇒ +1 TP** (điều kiện: nhãn
GT của 7602__vuln là Applicable — giữ nguyên, không đổi).

---

## 6. Tác động lên danh sách chờ (honest, có điều kiện)

| CVE | hiện tại | sau P3+P4 nếu mọi control xanh | ghi chú |
|---|---|---|---|
| 29447 | Unknown | **Applicable** (+1 TP) | B đã True; chỉ thiếu `p_author_upload` |
| 6340 | Unknown | **Applicable** (+2 TP, 2 case) | impact_confirmed qua template đã sửa (P1b); cần P4 chạy artifact |
| 7602 | Unknown | **Applicable** (+1 TP) | cần cả session probe và CHANGELOG version |
| 8942 | Unknown | **Unknown** (không đổi) | `p_image_editor_and_self_fetch` fail-closed (D-112) |

Tổng kỳ vọng thực tế: **+1…+4 TP tuỳ P4**, không phải cam kết. Fixed
counterparts: 29447/8942 đã TN; 7602/6340 fixed vẫn Unknown (không ép).

---

## 7. Việc P3 phải làm (protocol D-105)

1. Archive mapping hiện tại **byte-identical** (`notes/archive/…-5c611094-superseded-…md`).
2. Sửa **chỉ** các block liên quan: thêm 4 probe, xoá `probe_login_page` (29447,
   8942) và `probe_login_form` (7602); flip `observable` cho
   `p_author_upload`, `p_upload_capable_author`, `p_core_version_lt_759`; giữ
   `p_image_editor_and_self_fetch` `false`.
3. `validation.status` = `pending` cho cả 4 probe mới (promote `verified` **chỉ sau**
   P4 chạy đúng probe, không dựa vào capture tay), `artifact_refs` +
   `control_state_ids` như trên.
4. Cập nhật hash mapping trong `adapters/knowledge.py`, `experiments/methods/harness.py`,
   `build_inputs.py`, các test anchor; thêm contract executable (live contract
   layer nếu interpret cần regex) — **không** đụng live contract v7 nếu chỉ cần
   interpret prose + probe mới (P1b đã tách layer auth).
5. Re-freeze (P5) + chạy lại full suite; 0 nhãn GT đổi.

## 8. Artifact index

```
gd4-preflight-2026-11-25/
├── 29447-wp/    (17 file)  §1  author/subscriber/unauth + REST-off, 5.7.0 & 5.7.1
├── 8942-wp/     (30 file)  §2–§3 capability + role toggle + Site Health survey
├── 7602-d7/     (24 file)  §4–§5 session + CHANGELOG + token scan, 7.58 & 7.59
├── 6340-d8/     (17 file)  impact + 3 state (dùng cho P1b template, không phải SPEC này)
├── gadget/      (3 file)   exact `id` gadget
└── SHA256SUMS              verify: sha256sum -c SHA256SUMS (100 file, OK)
```

Không có credential/password trong bundle (capture gốc không redacted chỉ trên VM).
