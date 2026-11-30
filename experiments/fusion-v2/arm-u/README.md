# Arm U — Phase-1 (hostname-routed ingress, 2026-11-07)

> **Evaluator-side.** Toàn bộ thư mục này chứa map hostname ↔ case ↔ backend/GT-adjacent
> info. **Không** đưa cho scanner.
>
> Trạng thái: **workspace-only**. Chưa SSH, chưa Docker, chưa chạy lab, chưa benchmark.
> Căn cứ: `methodology/fusion-v2-arm-u-phase1-spec-2026-11-07.md` §3–§6 + **D-076** (ACCEPTED).

## Nội dung

| Tệp | Vai trò |
|---|---|
| `build_hostname_map.py` | generator idempotent (kiểm sha256 neo trước khi ghi). Sinh 4 tệp dưới. |
| `hostname-map-70.json` | token ↔ 70 ca (`case-<token>.lab.test`), scheme + seed hash + visibility |
| `case-table-70.csv` | 70 dòng = 65 scored + 5 non-scored, `status`/`blocker`/`source_*`/`fixture_note` |
| `case-table-70.md` | bản render của bảng trên |
| `nginx/ingress-hostname.conf` | ingress loopback `127.0.0.1:80`, **3** `server` block: catch-all `default_server` → 421 + 2 block route theo Host |
| `docker-compose.yml` | 2 WP clone (18830/18831) + mariadb (13330) + nginx ingress, image pin như pilot |
| `db-init/01-init.sql` | tạo `wp_pilot24917_v`/`_f` + grant `labuser` (copy nguyên pilot) |
| `ops/case-ops.sh` | `start\|stop\|verify\|restore\|teardown\|status` cho token đã `ready` |
| `ops/scan-labels.sh` | quét nhãn nhân tạo (`B2 v`/`B2 f`, container prefixes, token title) trước khi `ready` |
| `ops/cases-ready.json` | token → tham số runtime (sinh tự động; chỉ 2 ca pilot) |
| `ops/README.md` | lệnh thủ công copy-paste + chuẩn bị một lần + troubleshooting |
| `ops/tests/smoke.sh` | smoke test workspace-only (stub `docker`/`curl`, 43 check) |

## Sinh lại (idempotent)

```bash
python3 experiments/fusion-v2/arm-u/build_hostname_map.py
python3 experiments/fusion-v2/arm-u/build_hostname_map.py --check   # rc=0 nếu không drift
```

Neo bắt buộc khớp trước khi ghi: `cases.json` `504ecf92…`, `benchmark-eligibility.json`
`89f565dc…`, `design-65-case-map-2026-11-06.csv` `f32aee29…`. Lệch ⇒ exit 2, không ghi gì.

## Token scheme

3 ký tự, alphabet 30 ký tự = Crockford base32 bỏ `0/1` **và** `I/L/O/U`
(`23456789abcdefghjkmnpqrstvwxyz`), `HMAC-SHA256(seed, 'v1|<case_id>|<attempt>')`,
seed chỉ nằm trong generator (evaluator-side). 70/70 unique, 1 collision đã xử lý,
1 ứng viên bị lọc (trùng chuỗi con với id/CVE/nhãn). Không cần extension 4 ký tự.

## Cái gì KHÔNG bị đụng

`cases.json`, mapping, methods, metrics, replay/live contracts, freeze manifests,
eligibility manifest, nuclei template/binary pins, `legacy/`, `notes/`, methodology files.
Thay đổi code duy nhất ngoài `arm-u/`: `runtime/policy.py` (+ test) — allowlist origin
ingress **gated**, mặc định vẫn loopback-only.

## Việc chưa làm (Phase-1 dừng ở đây)

Mở 68 ca còn lại (theo nhóm app), benchmark N=65, đổi GT/mapping/methods/metrics,
manifest mới (không ghi đè `af6beef6…`/`790caf5f…`), NAT/firewall, CGI/RCE.
