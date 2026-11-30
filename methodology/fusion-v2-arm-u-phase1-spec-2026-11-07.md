# Arm U · Phase-1 — hostname-routed ingress (24917 pair) + 70-case map + per-case ops

Ngày: **2026-11-07**. Trạng thái: **spec cho Phase-1 (researcher), chưa triển khai.**
Căn cứ: **D-076 (ACCEPTED)** + 3 điểm đã chốt với user (port 18080, scanner = workspace host, dừng ở Phase-1).
Kế thừa pilot `experiments/fusion-v2/ingress-pilot-24917-2026-11-06/` (nginx loopback + clone + tunnel đã chứng minh).

## 1. Mục tiêu Phase-1 (dừng ở đây, báo cáo)

1. Dựng lại cặp **CVE-2021-24917** (1.9 / 1.9.1) trên ingress **route theo Host**, thay pilot port-per-case
   (18029/18030) bằng **hostname trung tính + chung port 80 ở lab**.
2. Sinh **bảng 70 ca** (65 scored + 1 no-GT 6341 + 4 excluded 12640/12641) gồm hostname/backend port/fixture +
   trạng thái `ready` | `pending` + blocker.
3. Soạn **lệnh start/stop/verify/restore per-case** tái dùng được.
4. Verify từ **máy scanner (workspace host)** + bằng chứng lưu lại.

**Ngoài phạm vi Phase-1:** mở rộng 68 ca còn lại, benchmark, đổi GT/mapping/methods/metrics, ghi đè freeze
`af6beef6…`/`790caf5f…`.

## 2. Quyết định đã khóa

| Điểm | Giá trị |
|---|---|
| Ingress | nginx **loopback `127.0.0.1:80`** trên labtest, `server_name` route theo Host → backend loopback per-case |
| Scanner → ingress | SSH tunnel **workspace host → labtest**: `-L 18080:127.0.0.1:80`; URL scanner `http://case-<token>.lab.test:18080/` |
| Phân giải hostname | `/etc/hosts` (hoặc `curl --resolve`) trên scanner: `case-<token>.lab.test → 127.0.0.1` |
| WP siteurl/home | đặt **trong clone** = `http://case-<token>.lab.test:18080` (clone-only, restore-able — như pilot §"WP state prep") |
| Proxy hành vi | `proxy_redirect off`; `proxy_pass_header Server`; KHÔNG `sub_filter`; giữ nguyên status/body/`Location` backend |
| Scanner | workspace/WSL host (không fixture; chỉ tunnel tới ingress; GT-on-disk = redaction runtime như D-069) |
| Hostname token | **opaque, unique, ổn định**, không tương quan case_id/vuln/fixed/GT/port; map **evaluator-only** |
| Policy origin | `runtime/policy.py` thêm allowlist origin hostname + port 18080 (giữ base loopback; gated, default không đổi) |
| Bind | backend + ingress **chỉ 127.0.0.1** (D-005); không NAT/firewall/CGI/RCE |

## 3. Hostname scheme (yêu cầu cho engineer, không suy đoán)

- Token = chuỗi 3 ký tự base32 (Crockford, không ký tự mơ hồ), sinh collision-free cho 70 ca, gieo seed cố định
  (seed/salt nằm **chỉ** trong file map evaluator), KHÔNG phái sinh từ `case_id`/CVE/version/vuln/fixed/GT/port.
- Map cuối: `experiments/fusion-v2/arm-u/hostname-map-70.json` (visibility `EVALUATOR-SIDE ONLY`), generator
  `build_hostname_map.py` idempotent + kiểm sha neo đầu vào (`cases.json` `504ecf92…`,
  `benchmark-eligibility.json` `89f565dc…`) như `build_design_65_case_map.py`.
- Hai ca pilot nhận token riêng (vd `case-<t-vuln>` / `case-<t-fixed>`).

## 4. Deliverable (engineer → workspace, chưa đụng VM)

1. `arm-u/hostname-map-70.json` + `build_hostname_map.py`.
2. `arm-u/case-table-70.csv` + `.md`: cột tối thiểu `hostname, case_id, cve_id, scored, status, blocker,
   source_vm, source_container, source_port, fixture_note`. `status ∈ {ready, pending}`; `pending` phải có
   `blocker` (không để trống). Phân loại blocker: (a) 6 ca cần dựng lại fixture (13671×2 `config_on`, 6553×2
   `1.3.7 active/inactive`, 2745×2 plant `.mo`); (b) 4 ca excluded `12640/12641__config_on` — "GT config không
   tái lập (pending equivalence, D-068)"; (c) `6341` no-GT — "chạy được, không chấm (D-024)"; (d) các ca scored
   còn lại — "chưa clone (Phase-2, theo nhóm app)".
3. `arm-u/nginx/ingress-hostname.conf` + `arm-u/docker-compose.yml` cho **2 clone 24917** (route Host → 2 backend
   loopback; image pin như pilot `nginx@sha256:1eadbb…`, `wordpress@sha256:7e46cf…`,
   `mariadb@sha256:7db293…`; DB + volume riêng `wp_pilot24917_v/f`).
4. `arm-u/ops/case-ops.sh <case_token> <start|stop|verify|restore|status>` + bản ghi lệnh thủ công per-case
   (cho user dùng lại). Verify theo checklist pilot (plugin active đúng version, `whl_page=rqsecret`, readme
   Stable tag, `/wp-login.php` redirect, `/wp-admin/options.php` + Referer → `Location` origin, không leak backend).
5. `runtime/policy.py`: allowlist origin ingress (hostname + port 18080), **giữ** loopback base + hành vi mặc định
   byte-identical khi chưa bật (flag/env gate); thêm test. Không sửa rule kết luận/methods/metrics/contract.

## 5. Verify (lab → VMs, có bằng chứng)

1. **Scanner reachability (làm trước, rẻ):** workspace host SSH tới labtest + mở tunnel 18080→127.0.0.1:80;
   ghi rõ nếu không tới được (blocker).
2. Deploy stack clone 24917 lên labtest; set siteurl/home = `http://case-<t>.lab.test:18080`; activate plugin.
3. Từ scanner: `curl` 2 hostname (qua `--resolve`) → đúng fixture (readme 1.9/1.9.1), `Location` đúng origin
   (`http://case-<t>.lab.test:18080/...`), không lộ backend port.
4. **Restore isolation:** restore 1 ca (siteurl về mặc định clone / deactivate plugin) → verify ca còn lại
   **không đổi** state.
5. Lưu evidence `arm-u/verify/` (curl -D -, log, SHA256SUMS). Không đụng fixture gốc / D-069.

## 6. Gate chấp nhận Phase-1 (researcher duyệt)

- 2 hostname → 2 fixture đúng; version + `Location` origin đúng; không leak backend; restore 1 ca không ảnh hưởng ca kia.
- Bảng 70 ca đủ hostname/port/fixture/status+blocker; neo nguyên vẹn; `pytest` pass; policy allowlist gated.
- Evidence + SHA256SUMS lưu trong workspace. → rồi **checkpoint**, báo user, chờ go-ahead Phase-2.
