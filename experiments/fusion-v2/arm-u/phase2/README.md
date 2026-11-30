# Arm U / Phase-2 — clone machinery cho 70 ca

> **Evaluator-side.** Thư mục này chứa hostname ↔ case ↔ build/state/DB. **Không** đưa cho scanner.
>
> Trạng thái: **workspace-only**. Chưa SSH, chưa Docker, chưa chạy lab, chưa benchmark.
> Căn cứ: **D-076** (per-case isolated lab) + **D-077** (F1–F3 + mở rộng Phase-2).
> Phase-1 (2 ca 24917 đã `ready`) nằm ở thư mục cha `../` — không bị sửa.

## Nội dung

| Tệp | Vai trò |
|---|---|
| `build_plan_phase2.py` | generator idempotent: kiểm sha256 neo → sinh 4 tệp dưới. `--check` để phát hiện drift. |
| `plan-phase2.json` | **nguồn sự thật** của Phase-2: 70 dòng (hostname, case, app_group, source, clone port/container/DB, neutral title, status/blocker). |
| `plan-phase2.csv` | bản phẳng của cùng 70 dòng (để lọc/so sánh). |
| `plan-phase2.md` | bản đọc cho người (bảng 70 ca + nhóm app + blocker). |
| `nginx-ingress-all.conf` | ingress loopback `127.0.0.1:80`: **1** `default_server` → 421 + **66** `server` block route theo Host. 4 ca excluded D-068 **không** được route (chỉ comment). |
| `clone-case.sh` | orchestrator per-case: copy tree → dump source (read-only) → import DB riêng → repoint config clone → set siteurl/title → start container → assert + probe. Có `--dry-run`. |
| `runbook.md` | vận hành: tìm DB name khi `chưa ghi`, chạy theo batch, giới hạn RAM, verify trước `ready`, restore/teardown, ca không tái lập được. |
| `tests/smoke.sh` | test workspace-only (stub `docker`/`curl`/`ss`), 44 check: patch config từng app group, idempotency, guard "không ghi source", các nhánh từ chối. |

## Quan hệ giữa các tệp

```
../hostname-map-70.json  ─┐
../case-table-70.csv     ─┼─► build_plan_phase2.py ─► plan-phase2.{json,csv,md}
../../design-65-case-map ─┘                        └─► nginx-ingress-all.conf

plan-phase2.json ─► clone-case.sh <token>      (đọc token/hostname/case_id)
plan-phase2.json ─► nginx-ingress-all.conf     (clone_backend_port)
plan-phase2.json ─► runbook.md                 (nhóm app, batch, blocker)
```

`plan-phase2.json` là **dẫn xuất**. Không sửa tay — sửa input rồi chạy lại generator.
Generator **dừng** (exit 2) nếu sha256 của 3 input lệch `ANCHORS`, nên không thể đổi
âm thầm.

## Sinh lại

```bash
python3 experiments/fusion-v2/arm-u/phase2/build_plan_phase2.py
python3 experiments/fusion-v2/arm-u/phase2/build_plan_phase2.py --check   # rc 0 = không drift
```

Neo bắt buộc khớp trước khi ghi:

| Input | sha256 |
|---|---|
| `../hostname-map-70.json` | `0eee2d5ce696a179…` |
| `../case-table-70.csv` | `b8f9cbf3600b40cf…` |
| `../../design-65-case-map-2026-11-06.csv` | `f32aee29a1aa721d…` |

## Số liệu

| Hạng mục | Giá trị |
|---|---|
| Tổng ca | 70 (65 scored + 1 no-GT `6341` + 4 excluded D-068) |
| `ready` | 2 (`case-s7h`, `case-scm` — Phase-1, giữ port 18830/18831) |
| `pending` | 68 (57 chưa clone · 6 fixture cần dựng lại · 4 excluded · 1 no-GT) |
| Có clone port (ingress route) | 66 |
| Có clone DB | 60 |
| Dải port clone | `19001–19064` (+ 18830/18831) — 0 xung đột với source port, source DB port, port reserved |
| Ingress `server` block | 67 (1 default_server 421 + 66 case) |
| `armu-db` | `127.0.0.1:13340`, DB + account `armu_<token>` mỗi ca |

Nhóm app: `wp_plugin` 22 · `wp_core` 12 · `roundcube` 14 · `drupal8` 10 · `httpd` 5 ·
`drupal7` 4 · `joomla` 2 · `nginx` 1.

Neutral title (một giá trị cho mỗi nhóm, giống hệt giữa các ca): `WordPress` (WP),
`Drupal` (Drupal), `Webmail` (Roundcube), `Joomla` (Joomla), `It works!` (httpd),
`Welcome to nginx!` (nginx).

## Kiểm tra workspace-only

```bash
python3 -m json.tool plan-phase2.json >/dev/null          # JSON hợp lệ
bash -n clone-case.sh && shellcheck -S warning clone-case.sh
bash -n tests/smoke.sh && shellcheck -S warning tests/smoke.sh
bash tests/smoke.sh                                      # 44/44

# nginx -t trên bản copy (port cao, log/pid/temp trong /tmp; config gốc giữ :80)
d=/tmp/armu-nginx-test; mkdir -p "$d"/{body,proxy,fastcgi,uwsgi,scgi}
sed -e 's|listen 127.0.0.1:80|listen 127.0.0.1:18081|g' \
    -e "s|error_log /var/log/nginx/error.log warn;|error_log $d/error.log warn;|" \
    -e "s|pid       /var/run/nginx.pid;|pid $d/nginx.pid;|" \
    -e "s|access_log /dev/stdout;|access_log $d/access.log; client_body_temp_path $d/body; proxy_temp_path $d/proxy; fastcgi_temp_path $d/fastcgi; uwsgi_temp_path $d/uwsgi; scgi_temp_path $d/scgi;|" \
    nginx-ingress-all.conf > "$d/nginx.conf"
nginx -t -p "$d" -c "$d/nginx.conf"
```

## Cái gì KHÔNG bị đụng

`experiments/methods/` (cases/eligibility/mapping/methods/metrics/contracts),
`runtime/policy.py`, freeze manifest `af6beef6…` / kết quả D-069 `790caf5f…`,
`../verify/`, `../verify-f1f3/`, `../hostname-map-70.json`, `../case-table-70.csv`,
`legacy/`, `context/`.

## Việc chưa làm (Phase-2 dừng ở machinery)

- Chạy clone trên `labtest` theo batch (việc của lab, xem `runbook.md`).
- Áp `config_state` per case (2FA, plugin active/inactive, module on/off, fixture plant)
  — script chỉ làm phần chung và cố ý **không** tự đánh `ready`.
- Neutral title cho Drupal/Roundcube: hiện là `TODO(app_group)` (cần drush / không có
  site title trong image) — ca ở lại `pending` tới khi `scan-labels.sh` sạch.
- Benchmark N=65, manifest mới, đổi GT/mapping/methods/metrics.
