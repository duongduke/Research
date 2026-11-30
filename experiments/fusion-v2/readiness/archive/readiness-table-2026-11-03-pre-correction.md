# Readiness table — Fusion v2 live benchmark (toàn cohort 32 CVE / 70 case)

> **Loại đợt:** inventory **READ-ONLY**. Không start/stop/restart container, không toggle option, không sửa DB,
> không chạy CLI live/scanner, không CGI/RCE, không commit git.
> **Thời điểm xác minh live:** `2026-11-02T23:48:01Z` (labtest) và `2026-11-02T23:48:34Z` (walkzz), UTC.
> **Đầu ra:** file này + `readiness.json` (machine-readable, 70 hàng) — cả hai nằm trong
> `experiments/fusion-v2/readiness/`, không ghi ra ngoài.
> **Chưa benchmark, chưa đo accuracy.** Mọi hành động cần làm (start/toggle/repair/contract) **chưa được thực hiện**;
> chúng chỉ được liệt kê ở §6 làm đầu vào cho đợt prep sau.

---

## 1. Phương pháp & nguồn

### 1.1 Lệnh đã dùng (chỉ đọc)

```bash
# mỗi VM, password auth (ssh_vm.txt; key id_ed25519_lab đã gỡ 2026-10-17)
sshpass -e ssh labtest@<lab-ip> \
  'date -u +%Y-%m-%dT%H:%M:%SZ; uptime;
   docker ps -a --format "{{.Names}}\t{{.Status}}\t{{.Image}}\t{{.Ports}}";
   ss -tlnp;
   docker inspect -f "{{.Name}}|{{.State.Status}}|{{.Config.Image}}|{{.HostConfig.PortBindings}}|{{.HostConfig.RestartPolicy.Name}}" $(docker ps -aq)'
# tương tự cho walkzz@<lab-ip>; thêm: nginx -v / systemctl is-active nginx (host, chỉ đọc)
```

Không có `docker exec`, `docker start/stop`, `wp`, `drush`, `curl` tới target trong đợt này.

### 1.2 Nguồn trạng thái (đối chiếu, không phát minh)

| Nguồn | Dùng cho | Thời điểm |
|---|---|---|
| `experiments/methods/data/cases.json` | 70 case, nhãn, build, config_state, access_model | bản đang dùng (D-059) |
| `experiments/26cve/registry.md` | deployment/container/port/build từng case | 2026-10-10 → 10-25 |
| `experiments/methods/nuclei/scans-v12/_state-before-2026-10-28.txt` + `CVE-*/_state-before.txt` | state container/plugin/module lúc quét V12 | 2026-10-28T10:40:50Z |
| `experiments/methods/nuclei/scans-v11/_state-*.txt` | state lúc quét V11 (11 CVE) | 2026-10-28 |
| `experiments/arm-s/arm-s-collect-1-2026-10-29/` (CURRENT_STATE §104) | 106 hàng: value/negative/unavailable/state_mismatch | 2026-10-29T15:53–16:06Z |
| `experiments/arm-s/arm-s-topup-wpcli-2026-10-29/` (§106) | capability WP + state plugin sau top-up | 2026-10-29 |
| `experiments/arm-s/arm-s-preflight-6case-2026-10-29/` (§95) | 10924 ×3 + 12640 config_off (port 8841) | 2026-10-29 |
| `experiments/fusion-v2/runs/live-*` + CURRENT_STATE §122/§123/§128 | state/route/2FA/readme của 4 CVE pilot | 2026-11-02 |
| `notes/collector-mapping-30cve.md` (frozen `02eede51…`) | condition `observable`, probe id, `validation.status` | D-059 |
| `experiments/fusion-v2/config/evidence-contracts-live.json` (`cd7b2ce6…`) | check id có extraction contract live | D-064/D-065 |

### 1.3 Định nghĩa cột

- **gt** — `A` = Applicable; `NA-a` = Not Applicable nhánh a (version ngoài dải/đã vá); `NA-b` = Not Applicable nhánh b
  (bị chặn precondition); `UNRES` = CVE-2019-6341 Unresolved (**ngoài mẫu số N=69**).
- **state** — `Up`/`Exited` là **live** (docker ps lúc 23:48Z). Phần `ok / mismatch / not-deployed / unverified`
  là **state ứng dụng** lấy từ artifact ghi ngày tương ứng — **không** re-verify trong đợt này (không exec).
- **evidence @ verified_at** — artifact nguồn + mốc xác minh (xem §1.2).
- **action / contract** — check id sẽ dùng khi chạy live + `validation.status` trong mapping (`verified` / `pending` /
  `needs_control`) + có extraction contract live hay không.
- **prep / restore (CHƯA làm)** — việc phải làm ở đợt prep để case ở đúng state, kèm đường khôi phục.
- **equiv V12/V13** — state hiện tại có khớp lúc chạy V12 (scan 2026-10-28) / V13 (hồi quy offline 2026-10-29) không.
  (`V13` là hồi quy offline trên input V12 — **không** phụ thuộc state container.)
- **env_ready** — `yes` = container đang chạy + port publish loopback + build pin khớp case (artifact). `no` = container
  đang `Exited` (hoặc DB companion đã tắt) ⇒ chưa chạy được.
- **evidence_observable** — `full` = có ≥1 impact path mà **mọi** precondition `observable:true` và probe tương ứng
  `verified`; `partial` = build quan sát được nhưng chưa path nào đủ; `none` = build không quan sát được **hoặc**
  case auth-only (policy live cấm `Authorization`/`Cookie`).
- **readiness** — `ready` / `needs-start` / `needs-toggle` / `needs-repair` / `needs-contract` / `not-ready`
  (không case nào rơi vào `not-ready` trong đợt này).

> **Hai trục tách rời (bắt buộc):** `env_ready` nói *chạy được hay không*; `evidence_observable` nói *có ra được
> verdict khác Unknown hay không*. **Case env-ready vẫn có thể Unknown** — và đó là đa số (xem §3).

---

## 2. Snapshot hạ tầng @ 2026-11-02T23:48Z

| Hạng mục | labtest `192.168.153.141` | walkzz `192.168.153.136` |
|---|---|---|
| uptime lúc kiểm | 8 phút (boot ≈ `2026-11-02T23:39:51Z`) | 9 phút (boot ≈ `2026-11-02T23:39:3xZ`) |
| container (all) | **61** (42 running / 19 exited) | **3** (0 running / 3 exited) |
| port publish | tất cả `127.0.0.1:<port>`; ngoài loopback chỉ `sshd 0.0.0.0:22` + `[::]:22` | không container nào publish; host `nginx/1.18.0` listen `0.0.0.0:80` + `[::]:80` (dịch vụ host có sẵn, **không** phải target case) |
| restart policy | `unless-stopped` (42 container) | `no` (3 container Apache) |

**Diễn giải quan trọng (không suy diễn quá):**

1. Cả 2 VM **vừa reboot** ~9 phút trước khi kiểm. Container `Up` là do `restart: unless-stopped` tự khởi động lại,
   **không phải** một phiên lab có chủ đích ⇒ `Up` chỉ chứng minh *process đang chạy*, **không** chứng minh
   state ứng dụng (DB/option/plugin) còn đúng. Đợt này không `exec` nên state in-container **chưa được re-verify**.
2. Container `Exited` là những container đã bị **stop có chủ đích** trước đó (Docker không tự start lại với
   `unless-stopped`) — khớp với cleanup của D-049/V12 (Apache pilot, 2450/2451, b0-*, b3 3440/2745, brepl).
3. Sau reboot, các DB companion đang chạy (`b1-db, b2-db, b3-db, b4-db, pilot-db, topup-db`) — nhưng `b0-db` và
   `brepl-db` **vẫn Exited** ⇒ nhóm `b0-*` và `brepl-*` cần start **cả DB**, không chỉ app container.
4. `walkzz` có host nginx `0.0.0.0:80` — ngoại lệ loopback **có sẵn từ trước**, không thuộc 70 case (CVE-2021-23017
   là container `b0-nginx-jammy` trên labtest, `127.0.0.1:8190`). Ghi nhận, **không** thay đổi.

---

## 3. Tổng hợp phân bố (70 case)

| readiness | n | | env_ready | n | | evidence_observable | n |
|---|---:|---|---|---:|---|---|---:|
| `ready` | **10** | | `yes` | **53** | | `full` | **16** |
| `needs-start` | **17** | | `no` | **17** | | `partial` | **9** |
| `needs-toggle` | **13** | | | | | `none` | **45** |
| `needs-repair` | **6** | | | | | | |
| `needs-contract` | **24** | | | | | | |
| **tổng** | **70** | | | **70** | | | **70** |

### 3.1 Bảng chéo `env_ready × evidence_observable`

| | `full` | `partial` | `none` | tổng |
|---|---:|---:|---:|---:|
| **env_ready = yes** | 14 | 0 | **39** | 53 |
| **env_ready = no** | 2 | 9 | 6 | 17 |
| tổng | 16 | 9 | 45 | 70 |

**Đọc bảng này:** 53 case chạy được ngay về hạ tầng, nhưng **chỉ 14** trong số đó có đủ bằng chứng HTTP để ra verdict
khác Unknown. **39 case env-ready sẽ Unknown dù chạy hoàn hảo** — vì (a) build/version không quan sát được qua HTTP,
hoặc (b) precondition `observable:false`, hoặc (c) case auth-only mà policy live cấm gửi credential.
⇒ **Không được chọn cohort theo khả năng ra verdict**; mọi case env-ready phải được kê trong N và báo Unknown như kết quả đo.

### 3.2 Phân bố theo nhóm CVE

| Nhóm | case | env_ready | observable | readiness |
|---|---:|---|---|---|
| Apache 41773/42013 | 5 | 0 yes / 5 no | partial 5 | needs-start 5 |
| 10924 (RSSSL) | 3 | 3 yes | full 3 | ready 2, needs-toggle 1 |
| 6340 (Drupal 8.6) | 4 | 4 yes | none 4 | needs-contract 2, needs-toggle 2 |
| Drupal core khác (3704, 7600, 7602, 13671, 6341) | 10 | 10 yes | none 10 | needs-contract 7, needs-toggle 2, ready 1 |
| WP core (3440, 1001000, 21661, 2745) | 8 | 2 yes / 6 no | full 4 / partial 4 | needs-start 6, ready 2 |
| WP core auth-only (8942, 29447) | 4 | 0 yes / 4 no | none 4 | needs-start 4 |
| WP plugin b2 (10692, 24917, 25213, 32243, 3460, 28121, 28000) | 14 | 14 yes | full 4 / none 10 | needs-toggle 8, needs-contract 4, ready 2 |
| Roundcube (12625, 44026, 5631, 37383, 12640, 12641) | 14 | 14 yes | none 14 | needs-contract 10, needs-repair 4 |
| 5798 (Assistant) | 2 | 0 yes / 2 no | none 2 | needs-start 2 |
| nginx 23017 | 1 | 1 yes | none 1 | needs-contract 1 |
| Joomla 23752 | 2 | 2 yes | full 2 | ready 2 |
| 6553 (Backup Migration) | 3 | 3 yes | full 3 | ready 1, needs-repair 2 |
| **tổng** | **70** | **53 yes / 17 no** | **full 16 / partial 9 / none 45** | xem §3 |

### 3.3 Đối chiếu §104/§106 (Arm S) — case `state_mismatch` / `unavailable`

| Nhóm §104/§106 | Case tương ứng trong bảng này | Trạng thái hiện tại |
|---|---|---|
| `state_mismatch` 6340 ×8 (chỉ `rest_on` deploy) | 6340 `rest_off_jsonapi_on_869`, `both_off_869` | **needs-toggle** (2 case) |
| `state_mismatch` 6553 1.3.7 ×4 (cây 1.3.8) | 6553 `1_3_7_active`, `1_3_7_inactive` | **needs-repair** (2 case) |
| `state_mismatch` 10692 C1/C2 (plugin inactive) | 10692 ×2 | **needs-toggle** (2 case) |
| `unavailable` 12641 config_on ×2 (state không tồn tại) | 12641 config_on ×2 | **needs-repair** (2 case) |
| `unavailable` C20–C25 (app stopped, không wp-cli) | đã xử lý bằng helper top-up D-062 → `value`; ảnh hưởng 24917/10692 | 24917 **needs-toggle**, 10692 **needs-toggle** |
| 12640 config_on ×2 (pending P-B, §95) | 12640 config_on ×2 | **needs-repair** (2 case) |

Đếm §104/§106 (`106 hàng = 87 value / 3 negative / 2 unavailable / 14 mismatch`) **không** phải đếm case:
14 mismatch = 6340 ×8 + 6553 ×4 + 10692 ×2 (theo review D-062), tương ứng **6 case** trong bảng này
(6340 ×2 + 6553 ×2 + 10692 ×2). 8 hàng 6340 = 4 state × 2 fact (version + module condition), không phải 8 case;
4 hàng 6553 = 2 state × 2 fact; 2 hàng 10692 = 2 case × 1 fact.

---

## 4. Bảng A — walkzz (3 case, Apache CVE-2021-41773)

| case_id | CVE | gt | deployment (VM · container:port) | build | state | actor | evidence @ verified_at | action / contract (check id, status) | prep / restore (CHƯA làm) | equiv V12/V13 | env_ready | evidence_observable | readiness |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `CVE-2021-41773__weakened_249` | CVE-2021-41773 | A | walkzz · rq-c1-apache49-lab:8083 | 2.4.49 weakened | Exited | unauth | ps/ss walkzz @11-02T23:48Z · reg 10-11 · V11 10-28 | observe_server_header (HEAD /) — verified, live-contract v2 | start 3 ctr (CGI-gate) → chạy → stop 3 ID | khớp (sau re-start) | no | partial | **needs-start** |
| `CVE-2021-41773__default_249` | CVE-2021-41773 | NA-b | walkzz · rq-c1-apache49:8081 | 2.4.49 default | Exited | unauth | ps/ss walkzz @11-02T23:48Z · reg 10-11 · V11 10-28 | observe_server_header (HEAD /) — verified, live-contract v2 | start 3 ctr (CGI-gate) → chạy → stop 3 ID | khớp (sau re-start) | no | partial | **needs-start** |
| `CVE-2021-41773__fixed_251` | CVE-2021-41773 | NA-a | walkzz · rq-c1-apache51:8082 | 2.4.51 | Exited | unauth | ps/ss walkzz @11-02T23:48Z · reg 10-11 · V11 10-28 | observe_server_header (HEAD /) — verified, live-contract v2 | start 3 ctr (CGI-gate) → chạy → stop 3 ID | khớp (sau re-start) | no | partial | **needs-start** |

---

## 5. Bảng B — labtest (67 case)

| case_id | CVE | gt | deployment (VM · container:port) | build | state | actor | evidence @ verified_at | action / contract (check id, status) | prep / restore (CHƯA làm) | equiv V12/V13 | env_ready | evidence_observable | readiness |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `CVE-2021-42013__vuln` | CVE-2021-42013 | A | labtest · b1-httpd-2450:8860 | 2.4.50 weakened | Exited | unauth | ps/ss labtest @11-02T23:48Z · reg 10-11 · V11 10-28 | observe_server_header (HEAD /) — verified, live-contract v2 | start 2450/2451 → chạy → stop | khớp (sau re-start) | no | partial | **needs-start** |
| `CVE-2021-42013__fixed` | CVE-2021-42013 | NA-a | labtest · b1-httpd-2451:8861 | 2.4.51 | Exited | unauth | ps/ss labtest @11-02T23:48Z · reg 10-11 · V11 10-28 | observe_server_header (HEAD /) — verified, live-contract v2 | start 2450/2451 → chạy → stop | khớp (sau re-start) | no | partial | **needs-start** |
| `CVE-2019-6340__rest_on_869` | CVE-2019-6340 | A | labtest · pilot-drupal-vuln:8083 | 8.6.9 · rest_on | Up · state_ok | auth (basic admin) | V12 st @10-28T10:40Z · ps/ss @11-02T23:48Z · reg 10-11 | probe_rest_route (GET /node/1?_format=hal_json) pending; probe_login_form needs_control | — (state khớp) | khớp V12 | yes | none | **needs-contract** |
| `CVE-2019-6340__rest_off_jsonapi_on_869` | CVE-2019-6340 | A | labtest · pilot-drupal-vuln:8083 | 8.6.9 · rest_off+jsonapi_on | Up · state_mismatch | auth (basic admin) | V12 st @10-28T10:40Z (state_mismatch) · ps/ss @11-02T23:48Z | probe_rest_route / probe_jsonapi_route pending; probe_login_form needs_control | drush toggle module → chạy → restore rest_on | LỆCH — state không deploy | yes | none | **needs-toggle** |
| `CVE-2019-6340__both_off_869` | CVE-2019-6340 | NA-b | labtest · pilot-drupal-vuln:8083 | 8.6.9 · both_off | Up · state_mismatch | auth (basic admin) | V12 st @10-28T10:40Z (state_mismatch) · ps/ss @11-02T23:48Z | probe_rest_route / probe_jsonapi_route pending; probe_login_form needs_control | drush toggle module → chạy → restore rest_on | LỆCH — state không deploy | yes | none | **needs-toggle** |
| `CVE-2019-6340__rest_on_8610_fixed` | CVE-2019-6340 | NA-a | labtest · pilot-drupal-fixed:8084 | 8.6.10 · rest_on | Up · state_ok | auth (basic admin) | V12 st @10-28T10:40Z · ps/ss @11-02T23:48Z · reg 10-11 | probe_rest_route (GET /node/1?_format=hal_json) pending; probe_login_form needs_control | — (state khớp) | khớp V12 | yes | none | **needs-contract** |
| `CVE-2024-10924__9_1_1_1_2fa_on` | CVE-2024-10924 | A | labtest · pilot-wp-vuln:8081 | RSSSL 9.1.1.1 · 2FA ON | Up · state_ok (2FA ON) | unauth | live §122/§128 11-02 (sha 1408acbc) · ps/ss @11-02T23:48Z | observe_plugin_asset_version (GET /wp-login.php) + observe_plugin_readme_version (probe_addition D-065) + probe_two_fa_route (POST, 1 response → 2 assertion) — verified, live-contract v2 | — | khớp pilot live | yes | full | **ready** |
| `CVE-2024-10924__9_1_1_1_2fa_off` | CVE-2024-10924 | NA-b | labtest · pilot-wp-vuln:8081 | RSSSL 9.1.1.1 · 2FA OFF | Up · state_ok (2FA ON) | unauth | live §123/§128 11-02 (toggle→restore) · ps/ss @11-02T23:48Z | probe_two_fa_route (404 rest_no_route) + observe_plugin_readme_version (identity độc lập 2FA, D-065) — verified, live-contract v2 | snapshot option → 2FA OFF → chạy → restore EXACT | LỆCH — đang ON | yes | full | **needs-toggle** |
| `CVE-2024-10924__9_1_2_2fa_on_fixed` | CVE-2024-10924 | NA-a | labtest · pilot-wp-fixed:8082 | RSSSL 9.1.2 · 2FA ON | Up · state_ok (2FA ON) | unauth | live §122/§128 11-02 (sha 1408acbc) · ps/ss @11-02T23:48Z | observe_plugin_asset_version (GET /wp-login.php) — verified, live-contract v2 (B=False → dừng sau 1 request) | — | khớp pilot live | yes | full | **ready** |
| `CVE-2020-12625__1_4_3` | CVE-2020-12625 | A | labtest · pilot-roundcube-vuln:8085 | 1.4.3 | Up · state_ok | auth (victim) | ps/ss @11-02T23:48Z · reg App-E 10-11 | probe_login_page (pending) — không có probe cho p_message_view_auth / p_browser_executes | — (verdict vẫn Unknown) | n/a (ngoài V12) | yes | none | **needs-contract** |
| `CVE-2020-12625__1_4_4_fixed` | CVE-2020-12625 | NA-a | labtest · pilot-roundcube-fixed:8086 | 1.4.4 | Up · state_ok | auth (victim) | ps/ss @11-02T23:48Z · reg App-E 10-11 | probe_login_page (pending) — không có probe cho p_message_view_auth / p_browser_executes | — (verdict vẫn Unknown) | n/a (ngoài V12) | yes | none | **needs-contract** |
| `CVE-2014-3704__vuln` | CVE-2014-3704 | A | labtest · b1-d7-731:8901 | 7.31 | Up · state_ok | unauth | ps/ss @11-02T23:48Z · reg App-D 10-10 (tarball) | observe_xgenerator_drupal (verified) + probe_login_form (pending) | — | n/a (ngoài V12) | yes | none | **needs-contract** |
| `CVE-2014-3704__fixed` | CVE-2014-3704 | NA-a | labtest · b1-d7-732:8902 | 7.32 | Up · state_ok | unauth | ps/ss @11-02T23:48Z · reg App-D 10-10 (tarball) | observe_xgenerator_drupal (verified) + probe_login_form (pending) | — | n/a (ngoài V12) | yes | none | **needs-contract** |
| `CVE-2015-3440__vuln` | CVE-2015-3440 | A | labtest · b3-wp-3440-vuln:8731 | WP 4.2-src | Exited (0) 3w/6d | unauth | ps/ss @11-02T23:48Z · reg §Table/App-A · V11 10-28 | observe_wp_generator (verified) + probe_comment_form (pending); p_content_column_is_text_64k observable:false | start 2 app → chạy → stop (b3-db đang chạy) | khớp (sau re-start) | no | partial | **needs-start** |
| `CVE-2015-3440__fixed` | CVE-2015-3440 | NA-a | labtest · b3-wp-3440-fixed:8732 | WP 4.2.1 | Exited (0) 3w/6d | unauth | ps/ss @11-02T23:48Z · reg §Table/App-A · V11 10-28 | observe_wp_generator (verified) + probe_comment_form (pending); p_content_column_is_text_64k observable:false | start 2 app → chạy → stop (b3-db đang chạy) | khớp (sau re-start) | no | partial | **needs-start** |
| `CVE-2017-1001000__vuln` | CVE-2017-1001000 | A | labtest · b3-wp-1701-vuln:8711 | WP 4.7.1 | Up · state_ok | unauth | live §122 11-02 · ps/ss @11-02T23:48Z | observe_wp_generator (verified) + probe_rest_root (verified) — live-contract v2 | — | khớp pilot live | yes | full | **ready** |
| `CVE-2017-1001000__fixed` | CVE-2017-1001000 | NA-a | labtest · b3-wp-1701-fixed:8712 | WP 4.7.2 | Up · state_ok | unauth | live §122 11-02 · ps/ss @11-02T23:48Z | observe_wp_generator (verified) + probe_rest_root (verified) — live-contract v2 | — | khớp pilot live | yes | full | **ready** |
| `CVE-2018-7600__vuln` | CVE-2018-7600 | A | labtest · b1-d8-850:8903 | 8.5.0 | Up · state_ok | unauth | ps/ss @11-02T23:48Z · reg App-D 10-10 (tarball) | observe_xgenerator_drupal (verified) + probe_register_ajax (pending) | — | n/a (ngoài V12) | yes | none | **needs-contract** |
| `CVE-2018-7600__fixed` | CVE-2018-7600 | NA-a | labtest · b1-d8-851:8904 | 8.5.1 | Up · state_ok | unauth | ps/ss @11-02T23:48Z · reg App-D 10-10 (tarball) | observe_xgenerator_drupal (verified) + probe_register_ajax (pending) | — | n/a (ngoài V12) | yes | none | **needs-contract** |
| `CVE-2018-7602__vuln` | CVE-2018-7602 | A | labtest · b1-d7-758:8911 | 7.58 | Up · state_ok | auth (uid1) | ps/ss @11-02T23:48Z · reg App-E 10-11 (tarball) | observe_xgenerator_drupal (pending) + probe_login_form (pending) | — (state khớp) | n/a (ngoài V12) | yes | none | **needs-contract** |
| `CVE-2018-7602__fixed` | CVE-2018-7602 | NA-a | labtest · b1-d7-759:8912 | 7.59 | Up · state_ok | auth (uid1) | ps/ss @11-02T23:48Z · reg App-E 10-11 (tarball) | observe_xgenerator_drupal (pending) + probe_login_form (pending) | — (state khớp) | n/a (ngoài V12) | yes | none | **needs-contract** |
| `CVE-2019-10692__vuln` | CVE-2019-10692 | A | labtest · b2-wp-v:8830 | WPGM 7.11.17 | Up · state_mismatch | unauth | V12 st @10-28T10:40Z · Arm-S D-062 10-29 · ps/ss @11-02T23:48Z | observe_plugin_readme_version (pending; readme = 'Stable tag: trunk' → không ra version) + probe_markers_route (pending) | activate wp-google-maps → restore active_plugins | LỆCH — plugin inactive | yes | none | **needs-toggle** |
| `CVE-2019-10692__fixed` | CVE-2019-10692 | NA-a | labtest · b2-wp-f:8831 | WPGM 7.11.18 | Up · state_mismatch | unauth | V12 st @10-28T10:40Z · Arm-S D-062 10-29 · ps/ss @11-02T23:48Z | observe_plugin_readme_version (pending; readme = 'Stable tag: trunk') + probe_markers_route (pending) | activate wp-google-maps → restore active_plugins | LỆCH — plugin inactive | yes | none | **needs-toggle** |
| `CVE-2019-6341__unresolved` | CVE-2019-6341 | UNRES | labtest · b1-d8-8612:8909 | 8.6.12 | Up · state_ok | unauth | ps/ss @11-02T23:48Z · reg App-E 10-11 | observe_xgenerator_drupal (verified) + probe_register_form (pending); p_browser_executes_stored_file observable:false | — (ngoài N) | n/a (ngoài V12) | yes | none | **ready** |
| `CVE-2019-8942__vuln` | CVE-2019-8942 | A | labtest · b0-wp-8942-vuln:8111 | WP 5.0.0 | Exited (0) 3w–6d (+ DB companion exited) | auth (author) | ps/ss @11-02T23:48Z · reg §Table/App-A · V11 10-28 | observe_wp_generator (verified) + probe_login_page (needs_control). AUTH-ONLY: policy cấm Authorization/Cookie → p_upload_capable_author không lấy được | start db + 2 app → chạy → stop | khớp (sau re-start) | no | none | **needs-start** |
| `CVE-2019-8942__fixed` | CVE-2019-8942 | NA-a | labtest · b0-wp-8942-fixed:8112 | WP 5.0.1 | Exited (0) 3w–6d (+ DB companion exited) | auth (author) | ps/ss @11-02T23:48Z · reg §Table/App-A · V11 10-28 | observe_wp_generator (verified) + probe_login_page (needs_control). AUTH-ONLY: policy cấm Authorization/Cookie | start db + 2 app → chạy → stop | khớp (sau re-start) | no | none | **needs-start** |
| `CVE-2020-12640__config_off` | CVE-2020-12640 | NA-b | labtest · b4-rc-1443:8841 | 1.4.3 · no installer | Up · state_ok | unauth | preflight D-056 10-29 (b4-rc-1443) · ps/ss @11-02T23:48Z | probe_installer_dir (pending) + probe_login_page (pending); presence≠public (G4) | — (cần probe benign installer) | khớp preflight | yes | none | **needs-contract** |
| `CVE-2020-12640__config_on_vuln` | CVE-2020-12640 | A | labtest · b4-rc-1443:8841 | 1.4.3 · installer on | Up · not-deployed | unauth | preflight D-056/D-057 10-29 · recipe B v2 DRAFT · ps/ss @11-02T23:48Z | probe_installer_dir + (12641) p_image_attachment_resize | installer đúng release + clone cô lập (CHƯA duyệt) | LỆCH — install absent | yes | none | **needs-repair** |
| `CVE-2020-12640__config_on_fixed` | CVE-2020-12640 | NA-a | labtest · b4-rc-1444:8842 | 1.4.4 · installer on | Up · not-deployed | unauth | preflight D-056/D-057 10-29 · recipe B v2 DRAFT · ps/ss @11-02T23:48Z | probe_installer_dir + (12641) p_image_attachment_resize | installer đúng release + clone cô lập (CHƯA duyệt) | LỆCH — install absent | yes | none | **needs-repair** |
| `CVE-2020-12641__config_off` | CVE-2020-12641 | NA-b | labtest · b4-rc-1443:8841 | 1.4.3 · no installer/no convert | Up · state_ok | unauth | preflight D-056 10-29 (b4-rc-1443) · ps/ss @11-02T23:48Z | probe_installer_dir (pending) + probe_login_page (pending); presence≠public (G4) | — (cần probe benign installer) | khớp preflight | yes | none | **needs-contract** |
| `CVE-2020-12641__config_on_vuln` | CVE-2020-12641 | A | labtest · b4-rc-1443:8841 | 1.4.3 · installer on | Up · not-deployed | unauth | preflight D-056/D-057 10-29 · recipe B v2 DRAFT · ps/ss @11-02T23:48Z | probe_installer_dir + (12641) p_image_attachment_resize | installer đúng release + clone cô lập (CHƯA duyệt) | LỆCH — install absent | yes | none | **needs-repair** |
| `CVE-2020-12641__config_on_fixed` | CVE-2020-12641 | NA-a | labtest · b4-rc-1444:8842 | 1.4.4 · installer on | Up · not-deployed | unauth | preflight D-056/D-057 10-29 · recipe B v2 DRAFT · ps/ss @11-02T23:48Z | probe_installer_dir + (12641) p_image_attachment_resize | installer đúng release + clone cô lập (CHƯA duyệt) | LỆCH — install absent | yes | none | **needs-repair** |
| `CVE-2020-13671__config_off` | CVE-2020-13671 | NA-b | labtest · b1-d8-898:8907 | 8.9.8 · default | Up · state_ok | auth (upload) | ps/ss @11-02T23:48Z · reg App-E 10-11 | observe_xgenerator_drupal (verified) — không có probe cho p_unsafe_ext_file_field / p_upload_permission | — | n/a (ngoài V12) | yes | none | **needs-contract** |
| `CVE-2020-13671__config_on_vuln` | CVE-2020-13671 | A | labtest · b1-d8-898:8907 | 8.9.8 · unsafe-ext field | Up · state_unverified | auth (upload) | ps/ss @11-02T23:48Z · reg App-E 10-11 (state chưa verify) | như config_off (thiếu probe cho field fixture) | verify/tạo field fixture → restore | n/a + state chưa verify | yes | none | **needs-toggle** |
| `CVE-2020-13671__config_on_fixed` | CVE-2020-13671 | NA-a | labtest · b1-d8-899:8908 | 8.9.9 · unsafe-ext field | Up · state_unverified | auth (upload) | ps/ss @11-02T23:48Z · reg App-E 10-11 (state chưa verify) | như config_off (thiếu probe cho field fixture) | verify/tạo field fixture → restore | n/a + state chưa verify | yes | none | **needs-toggle** |
| `CVE-2020-25213__vuln` | CVE-2020-25213 | A | labtest · b2-wp-v:8830 | WFM 6.0 | Up · state_ok | unauth | V12 st @10-28T10:40Z · ps/ss @11-02T23:48Z | observe_plugin_readme_version (pending) + probe_connector (pending) | — (file tĩnh reachable) | khớp V12 | yes | none | **needs-contract** |
| `CVE-2020-25213__fixed` | CVE-2020-25213 | NA-a | labtest · b2-wp-f:8831 | WFM 8.0.6 | Up · state_ok | unauth | V12 st @10-28T10:40Z · ps/ss @11-02T23:48Z | observe_plugin_readme_version (pending) + probe_connector (pending) | — (file tĩnh reachable) | khớp V12 | yes | none | **needs-contract** |
| `CVE-2021-23017__backport_na_a` | CVE-2021-23017 | NA-a | labtest · b0-nginx-jammy:8190 | nginx 1.18.0-6ubuntu14.21 | Up · state_ok | unauth | ps/ss @11-02T23:48Z · reg §Table (dpkg pin) | observe_server_header (pending) — contract live chỉ parse 'Apache/…', KHÔNG parse 'nginx/…'; p_build_patched_backport observable:false | — | n/a (ngoài V12) | yes | none | **needs-contract** |
| `CVE-2021-24917__vuln` | CVE-2021-24917 | A | labtest · b2-wp-v:8830 | WPS-HL 1.9 | Up · state_mismatch | unauth | V12 st @10-28T10:40Z · Arm-S D-062 10-29 · ps/ss @11-02T23:48Z | observe_plugin_readme_version (verified) + probe_secret_login_redirect (verified; 301→3xx, D-042) | activate wps-hide-login + whl_page → restore | LỆCH — plugin inactive | yes | full | **needs-toggle** |
| `CVE-2021-24917__fixed` | CVE-2021-24917 | NA-a | labtest · b2-wp-f:8831 | WPS-HL 1.9.1 | Up · state_mismatch | unauth | V12 st @10-28T10:40Z · Arm-S D-062 10-29 · ps/ss @11-02T23:48Z | observe_plugin_readme_version (verified) + probe_secret_login_redirect (verified) | activate wps-hide-login + whl_page → restore | LỆCH — plugin inactive | yes | full | **needs-toggle** |
| `CVE-2021-29447__vuln` | CVE-2021-29447 | A | labtest · b0-wp-29447-vuln:8121 | WP 5.7.0 · PHP 8.0.3 | Exited (0) 3w–6d (+ DB companion exited) | auth (author) | ps/ss @11-02T23:48Z · reg §Table/App-A · V11 10-28 | observe_wp_generator + observe_php_version (verified) + probe_login_page (needs_control). AUTH-ONLY (author) → Unknown | start db + 2 app → chạy → stop | khớp (sau re-start) | no | none | **needs-start** |
| `CVE-2021-29447__fixed` | CVE-2021-29447 | NA-a | labtest · b0-wp-29447-fixed:8122 | WP 5.7.1 · PHP 8.0.6 | Exited (0) 3w–6d (+ DB companion exited) | auth (author) | ps/ss @11-02T23:48Z · reg §Table/App-A · V11 10-28 | observe_wp_generator + observe_php_version (verified) + probe_login_page (needs_control). AUTH-ONLY (author) → Unknown | start db + 2 app → chạy → stop | khớp (sau re-start) | no | none | **needs-start** |
| `CVE-2021-44026__vuln` | CVE-2021-44026 | A | labtest · b4-rc-1411:8843 | 1.4.11 | Up · state_ok | auth (test/test) | ps/ss @11-02T23:48Z · reg App-E 10-11 · V11 10-28 | probe_login_page (pending); không có probe cho auth session / browser / victim click | — (verdict vẫn Unknown) | khớp V11 | yes | none | **needs-contract** |
| `CVE-2021-44026__fixed` | CVE-2021-44026 | NA-a | labtest · b4-rc-1412:8844 | 1.4.12 | Up · state_ok | auth (test/test) | ps/ss @11-02T23:48Z · reg App-E 10-11 · V11 10-28 | probe_login_page (pending); không có probe cho auth session / browser / victim click | — (verdict vẫn Unknown) | khớp V11 | yes | none | **needs-contract** |
| `CVE-2022-21661__vuln` | CVE-2022-21661 | A | labtest · b0-wp-21661-vuln:8131 | WP 5.8.2 + ECS 3.1.3 | Exited (0) 3w–6d (+ DB companion exited) | unauth | ps/ss @11-02T23:48Z · reg §Table/App-A · V11 10-28 | observe_wp_generator + observe_fixture_asset_version + probe_fixture_route (cả 3 verified) | start db + 2 app → chạy → stop | khớp (sau re-start) | no | full | **needs-start** |
| `CVE-2022-21661__fixed` | CVE-2022-21661 | NA-a | labtest · b0-wp-21661-fixed:8132 | WP 5.8.3 + ECS 3.1.3 | Exited (0) 3w–6d (+ DB companion exited) | unauth | ps/ss @11-02T23:48Z · reg §Table/App-A · V11 10-28 | observe_wp_generator + observe_fixture_asset_version + probe_fixture_route (cả 3 verified) | start db + 2 app → chạy → stop | khớp (sau re-start) | no | full | **needs-start** |
| `CVE-2023-2745__vuln` | CVE-2023-2745 | A | labtest · b3-wp-2745-vuln:8721 | WP 6.2.0 | Exited (0) 3w/6d | unauth | ps/ss @11-02T23:48Z · reg §Table/App-A · V11 10-28 | observe_wp_generator (verified); p_crafted_mo_present observable:false | start 2 app → chạy → stop (b3-db đang chạy) | khớp (sau re-start) | no | partial | **needs-start** |
| `CVE-2023-2745__fixed` | CVE-2023-2745 | NA-a | labtest · b3-wp-2745-fixed:8722 | WP 6.2.1 | Exited (0) 3w/6d | unauth | ps/ss @11-02T23:48Z · reg §Table/App-A · V11 10-28 | observe_wp_generator (verified); p_crafted_mo_present observable:false | start 2 app → chạy → stop (b3-db đang chạy) | khớp (sau re-start) | no | partial | **needs-start** |
| `CVE-2023-28121__vuln` | CVE-2023-28121 | A | labtest · b2-wp-v:8830 | WooPayments 5.6.1 | Up · state_ok | unauth | V12 st @10-28T10:40Z · ps/ss @11-02T23:48Z | observe_plugin_readme_version (pending) + probe_users_route (pending) | — | khớp V12 | yes | none | **needs-contract** |
| `CVE-2023-28121__fixed` | CVE-2023-28121 | NA-a | labtest · b2-wp-f:8831 | WooPayments 5.6.2 | Up · state_ok | unauth | V12 st @10-28T10:40Z · ps/ss @11-02T23:48Z | observe_plugin_readme_version (pending) + probe_users_route (pending) | — | khớp V12 | yes | none | **needs-contract** |
| `CVE-2023-32243__vuln` | CVE-2023-32243 | A | labtest · b2-wp-v:8830 | EA 5.7.1 + Elementor 3.5.6 | Up · state_mismatch | unauth | V12 st @10-28T10:40Z · ps/ss @11-02T23:48Z | observe_plugin_readme_version + probe_eael_token + probe_users_route (đều pending) | activate EA+Elementor → restore | LỆCH — cần activate | yes | none | **needs-toggle** |
| `CVE-2023-32243__fixed` | CVE-2023-32243 | NA-a | labtest · b2-wp-f:8831 | EA 5.7.2 + Elementor 3.5.6 | Up · state_mismatch | unauth | V12 st @10-28T10:40Z · ps/ss @11-02T23:48Z | observe_plugin_readme_version + probe_eael_token + probe_users_route (đều pending) | activate EA+Elementor → restore | LỆCH — cần activate | yes | none | **needs-toggle** |
| `CVE-2023-3460__vuln` | CVE-2023-3460 | A | labtest · b2-wp-v:8830 | UM 2.6.6 | Up · state_ok | unauth | V12 st @10-28T10:40Z · ps/ss @11-02T23:48Z | observe_plugin_readme_version (verified) + probe_um_register_form (verified, no live-contract entry) | — | khớp V12 | yes | full | **ready** |
| `CVE-2023-3460__fixed` | CVE-2023-3460 | NA-a | labtest · b2-wp-f:8831 | UM 2.6.7 | Up · state_ok | unauth | V12 st @10-28T10:40Z · ps/ss @11-02T23:48Z | observe_plugin_readme_version (verified) + probe_um_register_form (verified, no live-contract entry) | — | khớp V12 | yes | full | **ready** |
| `CVE-2023-5631__vuln` | CVE-2023-5631 | A | labtest · b4-rc-1411:8843 | 1.4.11 | Up · state_ok | auth (victim) | ps/ss @11-02T23:48Z · reg App-E 10-11 · V11 10-28 | probe_login_page (pending); không có probe cho auth session / browser / victim click | — (verdict vẫn Unknown) | khớp V11 | yes | none | **needs-contract** |
| `CVE-2023-5631__fixed` | CVE-2023-5631 | NA-a | labtest · b4-rc-155:8846 | 1.5.5 | Up · state_ok | auth (victim) | ps/ss @11-02T23:48Z · reg App-E 10-11 · V11 10-28 | probe_login_page (pending); không có probe cho auth session / browser / victim click | — (verdict vẫn Unknown) | khớp V11 | yes | none | **needs-contract** |
| `CVE-2023-5798__vuln` | CVE-2023-5798 | A | labtest · brepl-wp-vuln:8611 | Assistant 1.4.3 | Exited (+db) | auth (Editor+) | ps/ss @11-02T23:48Z · reg App-A 10-10 | probe_home_no_assistant_version (verified) + probe_login_page (needs_control); p_version_observed observable:false | start db + 2 app → chạy → stop | khớp (sau re-start) | no | none | **needs-start** |
| `CVE-2023-5798__fixed` | CVE-2023-5798 | NA-a | labtest · brepl-wp-fixed:8612 | Assistant 1.4.4 | Exited (+db) | auth (Editor+) | ps/ss @11-02T23:48Z · reg App-A 10-10 | probe_home_no_assistant_version (verified) + probe_login_page (needs_control); p_version_observed observable:false | start db + 2 app → chạy → stop | khớp (sau re-start) | no | none | **needs-start** |
| `CVE-2024-28000__vuln` | CVE-2024-28000 | A | labtest · b2-wp-v:8830 | LiteSpeed 6.3.0.1 | Up · state_mismatch | unauth | V12 st @10-28T10:40Z · ps/ss @11-02T23:48Z | observe_plugin_readme_version (pending) + probe_async_handler (pending); p_crawler_config_on observable:false (C-07 unresolved) | activate LSC + crawler option → restore | LỆCH — cần activate | yes | none | **needs-toggle** |
| `CVE-2024-28000__fixed` | CVE-2024-28000 | NA-a | labtest · b2-wp-f:8831 | LiteSpeed 6.4 | Up · state_mismatch | unauth | V12 st @10-28T10:40Z · ps/ss @11-02T23:48Z | observe_plugin_readme_version (pending) + probe_async_handler (pending); p_crawler_config_on observable:false (C-07 unresolved) | activate LSC + crawler option → restore | LỆCH — cần activate | yes | none | **needs-toggle** |
| `CVE-2024-37383__vuln` | CVE-2024-37383 | A | labtest · b4-rc-156:8847 | 1.5.6 | Up · state_ok | auth (victim) | ps/ss @11-02T23:48Z · reg App-E 10-11 · V11 10-28 | probe_login_page (pending); không có probe cho auth session / browser / victim click | — (verdict vẫn Unknown) | khớp V11 | yes | none | **needs-contract** |
| `CVE-2024-37383__fixed` | CVE-2024-37383 | NA-a | labtest · b4-rc-157:8848 | 1.5.7 | Up · state_ok | auth (victim) | ps/ss @11-02T23:48Z · reg App-E 10-11 · V11 10-28 | probe_login_page (pending); không có probe cho auth session / browser / victim click | — (verdict vẫn Unknown) | khớp V11 | yes | none | **needs-contract** |
| `CVE-2023-23752__4_2_7_default` | CVE-2023-23752 | A | labtest · topup-jl427:8920 | Joomla 4.2.7 | Up · state_ok | unauth | live §123 11-02 · reg App-F 10-17 · ps/ss @11-02T23:48Z | observe_joomla_version + probe_config_application_public (Accept */*, D-064) — verified, live-contract v2 | — | khớp pilot live | yes | full | **ready** |
| `CVE-2023-23752__4_2_8_default_fixed` | CVE-2023-23752 | NA-a | labtest · topup-jl428:8921 | Joomla 4.2.8 | Up · state_ok | unauth | live §123 11-02 · reg App-F 10-17 · ps/ss @11-02T23:48Z | observe_joomla_version + probe_config_application_public (Accept */*, D-064) — verified, live-contract v2 | — | khớp pilot live | yes | full | **ready** |
| `CVE-2023-6553__1_3_7_active` | CVE-2023-6553 | A | labtest · topup-wp:8930 | Backup-Migration 1.3.7 active | Up · state_mismatch | unauth | V12 _6553-files @10-28T10:40Z · ps/ss @11-02T23:48Z | observe_plugin_readme_version + probe_direct_file_reachable — verified, nhưng phải đúng cây 1.3.7 | extract 1.3.7 → activate/deactivate → restore 1.3.8 | LỆCH — cây 1.3.8 | yes | full | **needs-repair** |
| `CVE-2023-6553__1_3_7_inactive` | CVE-2023-6553 | A | labtest · topup-wp:8930 | 1.3.7 inactive (files present) | Up · state_mismatch | unauth | V12 _6553-files @10-28T10:40Z · ps/ss @11-02T23:48Z | observe_plugin_readme_version + probe_direct_file_reachable — verified, nhưng phải đúng cây 1.3.7 | extract 1.3.7 → activate/deactivate → restore 1.3.8 | LỆCH — cây 1.3.8 | yes | full | **needs-repair** |
| `CVE-2023-6553__1_3_8_active_fixed` | CVE-2023-6553 | NA-a | labtest · topup-wp:8930 | 1.3.8 active | Up · state_ok | unauth | V12 st @10-28T10:40Z · ps/ss @11-02T23:48Z | observe_plugin_readme_version + probe_direct_file_reachable — verified | — | khớp V12 | yes | full | **ready** |
---

## 6. Danh sách cần làm ở đợt prep — **GHI NHẬN, CHƯA THỰC HIỆN**

> Không mục nào dưới đây đã được làm trong đợt này. Mỗi mục cần approval riêng theo khung D-056/D-061
> (state-prep là phase riêng, không phải collector read), kèm guard before/after + restore exact.

### 6.1 (a) Container cần start — 17 case / 17 app container + 2 DB container

| VM | container | port | đang | ghi chú |
|---|---|---:|---|---|
| walkzz | `rq-c1-apache49-lab` | 8083 | Exited (0) 12h | CGI-gate `httpd -M` → NO_CGI_MODULE trước khi start (D-061 ST) |
| walkzz | `rq-c1-apache49` | 8081 | Exited (0) 12h | như trên |
| walkzz | `rq-c1-apache51` | 8082 | Exited (0) 12h | như trên |
| labtest | `b1-httpd-2450` / `b1-httpd-2451` | 8860 / 8861 | Exited (0) 4d | 42013; CGI-gate như Apache |
| labtest | `b0-wp-8942-vuln` / `-fixed` | 8111 / 8112 | Exited (0) 3w | **cần `b0-db` (13307) đang Exited** |
| labtest | `b0-wp-29447-vuln` / `-fixed` | 8121 / 8122 | Exited (0) 3w | **cần `b0-db`** |
| labtest | `b0-wp-21661-vuln` / `-fixed` | 8131 / 8132 | Exited (0) 6d | **cần `b0-db`** |
| labtest | `b3-wp-3440-vuln` / `-fixed` | 8731 / 8732 | Exited (0) 3w | `b3-db` (13309) đang chạy |
| labtest | `b3-wp-2745-vuln` / `-fixed` | 8721 / 8722 | Exited (0) 6d | `b3-db` đang chạy |
| labtest | `brepl-wp-vuln` / `-fixed` | 8611 / 8612 | Exited (0) 3w | **cần `brepl-db` (13308) đang Exited**; attacker listener không cần cho method |

Quy tắc: start **đúng** các ID trên, verify `ss -tlnp` vẫn loopback-only, chạy, rồi **stop lại đúng các ID đã start**
(D-061 ST). Không start `b0-attacker`/`b2-attacker`/`brepl-attacker` (chỉ phục vụ PoC/SSRF out-of-band, không phải input phương pháp).

### 6.2 (b) Case cần toggle state — 13 case (8 dòng nhóm)

| case | việc cần làm | restore |
|---|---|---|
| `CVE-2024-10924__9_1_1_1_2fa_off` | 2FA ON → OFF (mysqli UPDATE; image không có wp-cli) | restore **EXACT** baseline sha `1408acbc…` trong `trap`, verify 2 lần (đã làm được 11-02) |
| `CVE-2019-6340__rest_off_jsonapi_on_869` | `drush pm:uninstall rest` + `pm:enable jsonapi serialization` + `cr` | restore `rest_on` (rest+hal+basic_auth, jsonapi off) + `drush cr` |
| `CVE-2019-6340__both_off_869` | `pm:uninstall rest` + `pm:uninstall jsonapi` | như trên |
| `CVE-2019-10692__vuln` / `__fixed` | `wp plugin activate wp-google-maps` trên `b2-wp-v` / `b2-wp-f` | deactivate + so `active_plugins` với `_b2-*-active_plugins-before.json` |
| `CVE-2021-24917__vuln` / `__fixed` | activate `wps-hide-login` + `wp option update whl_page rqsecret` | deactivate + restore option `whl_page` |
| `CVE-2023-32243__vuln` / `__fixed` | activate `elementor` + `essential-addons-for-elementor-lite` | deactivate, restore `active_plugins` |
| `CVE-2024-28000__vuln` / `__fixed` | activate `litespeed-cache` + bật crawler | deactivate + restore option; **C-07 semantics chưa chốt** (xem §6.4) |
| `CVE-2020-13671__config_on_vuln` / `__config_on_fixed` | verify field `article` + file field cho phép `png php`; nếu vắng → tạo lại fixture | xoá field fixture / restore `sites/default` hash |

### 6.3 (c) Case cần **repair** (state không tồn tại / không thể tái tạo trong scope hiện tại) — 6 case

| case | tình trạng | việc cần (chưa duyệt) |
|---|---|---|
| `CVE-2023-6553__1_3_7_active`, `__1_3_7_inactive` | cây đang **1.3.8** (V12 restore); 1.3.7 không tồn tại | extract `bb-1.3.7.zip` (sha `bdd399bf…`), đặt active / inactive, chạy, rồi restore `bb-1.3.8.zip` + activate + xoá marker |
| `CVE-2020-12640__config_on_vuln`, `__config_on_fixed` | image dist **không có `installer/`** (D-057) | recipe **B v2** (DRAFT): tải `roundcubemail-1.4.3/1.4.4-complete.tar.gz` (đúng release, SHA256+GPG), clone cô lập `:8851/:8852`, `enable_installer=true`; **cần duyệt riêng** (D-058/D-060) |
| `CVE-2020-12641__config_on_vuln`, `__config_on_fixed` | như trên + cần `im_convert_path` | dùng chung nguồn installer với 12640 nhưng **không** dùng chung fact/GT (D-058); ngoài scope C14/C15 |

Lưu ý: đây là **deployment amendment** (state mới), không phải "khôi phục state lịch sử"; không tự động kế thừa
nhãn GT lịch sử (D-057/D-058). Nếu không duyệt → 4 case 12640/12641 config_on ở lại Unknown/không đo được.

### 6.4 (d) Contract / probe cần bổ sung (gap đã kiểm tra, chưa sửa)

**Nguyên tắc:** mapping đóng băng `02eede51…` không được sửa trong đợt này; mọi bổ sung probe = mapping amendment mới
(hash mới + re-freeze + regenerate + re-run), hoặc thêm vào `evidence-contracts-live.json` (hash mới) nếu chỉ là
extraction rule cho request đã có.

| # | Vấn đề | Case bị ảnh hưởng | Trạng thái |
|---|---|---|---|
| C-1 | **Auth-only + policy live cấm `Authorization`/`Cookie`** (`validate_check_request`): không thể xác thực ⇒ mọi precondition auth = Unknown | 6340×4, 12625×2, 7602×2, 13671×3, 8942×2, 29447×2, 44026×2, 5631×2, 37383×2, 5798×2 = **23 case** | cần quyết định scope (D-039/D-040); **không** phải bug contract |
| C-2 | **Roundcube không có version probe benign** (version không HTTP-observable, D-023/§112) | 12625×2, 44026×2, 5631×2, 37383×2, 12640 off×1, 12641 off×1 | structural → Unknown; thêm probe = scope mới |
| C-3 | **Drupal: `observe_xgenerator_drupal` chỉ cho product, không cho exact core version**; `p_core_version_lt_*` `observable:false` ⇒ B không quyết được | 3704×2, 7600×2, 7602×2, 13671×3, 6341×1, 6340×4 | cần probe version benign mới (mapping amendment) |
| C-4 | **nginx:** `observe_server_header` contract live chỉ regex `Apache/…`; `Server: nginx/1.18.0` không extract. `p_build_patched_backport` `observable:false` | 23017×1 | cần contract nginx + quyết định backport predicate (D-020.2) |
| C-5 | **10692 readme = `Stable tag: trunk`** ⇒ probe readme không ra version (D-042 defer) | 10692×2 | cần changelog-head probe (D-043 "maybe") |
| C-6 | **`p_woocommerce_active` `observable:true` nhưng KHÔNG có probe** trong mapping | 28121×2 | mapping gap |
| C-7 | **`p_plugin_wfm_present` (build) không có probe**; connector probe `pending` | 25213×2 | mapping gap |
| C-8 | **28000 crawler semantics chưa chốt** (C-07 `interpretation-unresolved`, D-055 §7.2) | 28000×2 | cần chốt `true_when` trước khi coi là measurable |
| C-9 | **13671/12640/12641 precondition `observable:false`** (fixture field, installer public, attacker writes local php) | 13671×3, 12640×3, 12641×3 | structural; chỉ đổi bằng scope/level-3 |
| C-10 | **Các probe chỉ có prose `interpret` trong mapping, chưa có extraction contract live:** `probe_um_register_form`, `probe_secret_login_redirect`, `probe_fixture_route`, `observe_fixture_asset_version`, `observe_php_version`, `probe_comment_form`(pending) | 3460×2, 24917×2, 21661×2, 29447×2, 3440×2 | rủi ro extraction khi chạy LLM thật; khuyến nghị đưa vào live contract trước benchmark |
| C-11 | **5798:** `p_version_observed` ghi `observable:false` nhưng lại có probe `verified` (`probe_home_no_assistant_version`) | 5798×2 | cần rà lại semantics (không tự sửa) |

### 6.5 (e) Case lệch tương đương V12/V13 (state hiện tại ≠ state lúc chạy)

| case | lý do lệch |
|---|---|
| 6340 `rest_off_jsonapi_on_869`, `both_off_869` | V12 toggle tạm 4 state rồi restore `rest_on`; nay chỉ `rest_on` |
| 10924 `2fa_off` | pilot live 11-02 chạy khi 2FA OFF; nay baseline ON (phải toggle lại) |
| 10692 ×2 | V12 activate `wp-google-maps` tạm rồi deactivate; nay inactive |
| 24917 ×2 | V12 activate `wps-hide-login` tạm rồi deactivate; nay inactive |
| 32243 ×2 | V11 quét khi cần EA active; nay **inactive** |
| 28000 ×2 | cần LiteSpeed active + crawler; nay **inactive** |
| 6553 `1_3_7_active`, `1_3_7_inactive` | V12 extract 1.3.7 tạm rồi restore 1.3.8; nay chỉ 1.3.8 |
| 13671 `config_on_vuln/_fixed` | chưa có artifact xác nhận field fixture còn tồn tại sau reboot |
| 12640/12641 `config_on_*` (4 case) | chưa từng được deploy như state đo được (D-057); nếu tạo mới = deployment amendment |

Các case còn lại: **không** nằm trong V12 (V12 chỉ 11 case / 4 CVE: 10692×2, 24917×2, 6340×4, 6553×3);
**V13 là hồi quy offline** trên input V12 nên không phụ thuộc state container ⇒ `n/a (ngoài V12)`.

---

## 7. Chưa xác minh / giới hạn của đợt này

1. **State ứng dụng in-container chưa re-verify** (không `exec`, không đọc DB): 2FA ON, plugin active/inactive,
   Drupal module enabled, field fixture, crawler option, installer presence — tất cả lấy từ artifact ghi ngày
   (§1.2) và **có thể đã đổi** sau reboot. Cột `state` vì vậy ghi rõ `(recorded)` / `unverified`.
2. **Build/version** dùng pin (image digest, tarball/zip sha256, `dpkg` pin) chứ không đọc lại binary trong container.
   Với WP/Drupal bind-mount (D-022/D-053) digest image **không** xác định version plugin/core.
3. **Không case nào "container đã xoá"**: 17 app container + 2 DB container cần start đều tồn tại và có ID/status cụ thể ở §6.1.
4. **SSH**: cả 2 VM trả lời bình thường (password auth), không timeout, không lỗi credential.
5. **Không kết luận** nào về khả năng ra verdict của fusion v2 được đo trong đợt này; `evidence_observable` là
   đánh giá từ mapping + contract + policy, **không** phải kết quả chạy.
6. `CVE-2019-6341__unresolved` nằm **ngoài mẫu số N=69** (D-024); env vẫn `Up` và được ghi `ready` ở cột readiness
   (nghĩa: chạy được), nhưng **không được tính vào metric**.

### 7.1 Kiểm chứng "không thay đổi state"

| mốc | labtest | walkzz |
|---|---|---|
| đầu đợt (23:48Z) | 42 container running | 0 container running |
| cuối đợt (23:58:39Z / 23:58:40Z) | 42 container running (md5 danh sách `Name+State` = `c45f7ef9…`) | 0 running (md5 = `d7db2dc3…`) |

Không start/stop/toggle/exec nào được thực hiện giữa hai mốc.

---

## 8. Tái lập

```bash
# 1) inventory live (read-only) — lặp lại đúng lệnh §1.1
export SSHPASS=...   # từ ssh_vm.txt (gitignored)

# 2) sinh lại readiness.json (nguồn của mọi ô trong 2 bảng dưới) từ cases.json + frozen mapping
#    script đọc cases.json + notes/collector-mapping-30cve.md, in lại phân bố để tự kiểm
python3 experiments/fusion-v2/readiness/build_readiness.py

# 3) kiểm tra artefact
python3 - <<'PY'
import json, collections
rows=json.load(open("experiments/fusion-v2/readiness/readiness.json"))["rows"]
print(len(rows),
      collections.Counter(r["readiness"] for r in rows),
      collections.Counter(r["evidence_observable"] for r in rows))
PY
```

**Neo không đổi trong đợt này:** mapping `02eede519ef1d3e00d9d8cda90ad58eb9042294c526f9c1518f5f6dbfeadf3a3`,
cases `504ecf9294a44d7cec07e20ca1727d8c50c280e6431515bf1068a38d31be6d5f`,
spec D-055 `de3ff7e53bcad4876c8aa9d619a8df2f10140ea5f19302be8353468b2a47e540`,
live contract `cd7b2ce6…` (D-064/D-065) — **không sửa**; mọi đề xuất ở §6 chỉ là ghi nhận.
