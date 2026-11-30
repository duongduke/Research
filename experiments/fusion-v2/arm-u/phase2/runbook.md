# Arm U / Phase-2 — runbook vận hành lab (clone-per-case)

> **Evaluator-side.** Chứa hostname ↔ case ↔ DB. **Không** đưa cho scanner.
>
> Phạm vi: dựng + verify **lab** cho 70 ca (65 scored + 1 no-GT + 4 excluded) theo
> **D-076 + D-077**. **Không** phải benchmark N=65; không đổi GT/mapping/methods/metrics;
> không ghi đè freeze `af6beef6…`/`790caf5f…`.
>
> Trạng thái: **workspace-only**. Chưa SSH, chưa Docker, chưa chạy trên `labtest`.
> Các lệnh dưới đây là bản sao/vận hành của pattern **đã chứng minh** ở
> `../ops/README.md` + `../verify-f1f3/`, mở rộng cho mọi nhóm app.

## 0. Kiến trúc (một lần)

```
scanner (workspace/WSL host)
  └─ ssh -L 18080:127.0.0.1:80 labtest@…        (1 tunnel dùng chung)
       └─ nginx ingress 127.0.0.1:80            nginx-ingress-all.conf
            ├─ default_server → 421             (Host lạ: KHÔNG forward)
            ├─ case-<token>.lab.test → 127.0.0.1:<clone_backend_port>
            │      └─ armu-<token>  (app container, image = image của source)
            │             └─ armu-db:3306  (1 process MariaDB, DB + account riêng mỗi ca)
            └─ … 66 block
```

- **1 ca = 1 hostname + 1 container + 1 backend port + 1 DB + 1 tree.** Start/stop/restore
  một ca không được ảnh hưởng ca khác (D-076.1).
- **DB dùng chung process, tách DB + account:** `armu-db` (127.0.0.1:13340), mỗi ca
  `armu_<token>` / user `armu_<token>`. Password lấy từ env, **không** ghi vào workspace.
- **Source fixture không bao giờ bị ghi.** Mọi thao tác lên source là đọc
  (`docker inspect`, `docker cp`, `cp -a`, `mariadb-dump --single-transaction`).
- **Loopback only** (D-005): mọi publish là `127.0.0.1:<port>`.

### 0.1 Chuẩn bị một lần trên `labtest`

```bash
# 1) ingress cũ (Phase-1, 2 ca) đang giữ 127.0.0.1:80 -> stop (giữ nguyên config/evidence)
docker stop armu-pilot24917-ingress

# 2) đặt config ingress đầy đủ + chạy
mkdir -p ~/armu-phase2
cp -a <workspace>/experiments/fusion-v2/arm-u/phase2/nginx-ingress-all.conf ~/armu-phase2/
docker run -d --name armu-ingress --restart unless-stopped --network host \
  -v ~/armu-phase2/nginx-ingress-all.conf:/etc/nginx/nginx.conf:ro \
  nginx@sha256:1eadbb07820339e8bbfed18c771691970baee292ec4ab2558f1453d26153e22d
docker exec armu-ingress nginx -t          # phải OK

# 3) kiểm 421 + 1 host đã map (backend chưa lên -> 502 là đúng)
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: case-unknown.lab.test:18080' http://127.0.0.1:80/   # 421
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: case-s7h.lab.test:18080'     http://127.0.0.1:80/   # 200 (Phase-1 còn chạy)

# 4) `armu-db` do clone-case.sh tạo tự động ở lần clone DB đầu tiên (127.0.0.1:13340).
```

Port **18830/18831** của cặp 24917 (Phase-1) được giữ nguyên, nên ingress đầy đủ vẫn
route đúng 2 ca `ready` mà không cần dựng lại.

---

## (a) Khi plan ghi `chưa ghi`: tìm DB name / credential trên VM

Plan ghi **`chưa ghi`** ở 2 chỗ, và `clone-case.sh` **dừng** (rc 3) thay vì đoán:

| Trường | Ca bị ảnh hưởng | Cách tìm |
|---|---|---|
| `source_db_name` | Drupal 7/8 (`b1-db`), Joomla (`topup-db`), `6341` | xem dưới |
| `source_db_server` | hiếm (chỉ khi design map không ghi) | `docker ps --format '{{.Names}}' \| grep -i db` |

Nguồn **đọc**, không ghi:

```bash
# 1) env của app container (compose truyền DB_NAME/DB_HOST vào đây)
docker inspect b1-d7-732 --format '{{range .Config.Env}}{{println .}}{{end}}' \
  | grep -Ei 'DB_NAME|DB_DATABASE|MYSQL_DATABASE|MARIADB_DATABASE|DB_HOST'

# 2) env của DB container (tên DB mặc định do image tạo)
docker inspect b1-db --format '{{range .Config.Env}}{{println .}}{{end}}' \
  | grep -Ei 'MYSQL_DATABASE|MARIADB_DATABASE|MYSQL_USER'

# 3) liệt kê DB thật (cần root password của source DB — lấy từ compose/env, KHÔNG ghi vào workspace)
docker exec b1-db mariadb -uroot -p"$SRC_ROOT_PASS" -e 'SHOW DATABASES;'

# 4) app tự khai báo DB trong config của nó
docker exec b1-d7-732 grep -n "'database'" /var/www/html/sites/default/settings.php
docker exec topup-jl427 grep -n 'public \$db' /var/www/html/configuration.php

# 5) compose file của stack (nếu còn trên VM)
grep -rn -A4 -E 'MYSQL_DATABASE|MARIADB_DATABASE|DB_NAME' ~/<stack>/docker-compose.yml
```

Đặt kết quả **chỉ trong shell**:

```bash
export ARMU_SRC_DB_NAME='<tên đọc được>'
export ARMU_SRC_DB_SERVER='<container DB>'      # chỉ khi plan ghi chưa ghi
export ARMU_SRC_DB_USER='root'                  # hoặc user đọc được
export ARMU_SRC_DB_PASS='<password>'            # không ghi vào file trong workspace
```

> Nếu **không** tìm được: **không** đoán. Ca ở lại `pending` + blocker
> (xem §f). `clone-case.sh` in đúng các lệnh trên khi nó dừng.

Credential của **clone** (không phải của source):

```bash
export ARMU_DB_ROOT_PASS='<root của armu-db>'   # do bạn đặt khi tạo armu-db
export ARMU_CLONE_DB_PASS='<password dùng chung cho account per-case>'
```

`armu-db` là lab DB loopback-only; password chỉ tồn tại trong env của shell và trong
container, **không** nằm trong workspace.

---

## (b) Chạy `clone-case.sh` theo nhóm app, theo batch

Danh sách token theo nhóm (đọc từ plan, không gõ tay):

```bash
cd <workspace>/experiments/fusion-v2/arm-u/phase2
jq -r '.rows[] | select(.app_group=="wp_plugin" and .status=="pending") | .token' plan-phase2.json
```

Thứ tự đề nghị (nhóm có DB name đã biết trước, nhóm phải điều tra sau):

| Đợt | app_group | Số ca | Ghi chú |
|---|---|---|---|
| 1 | `wp_plugin` | 22 | DB name đã biết (`b2-db`, `b0-db`, `b3-db`, `brepl-db`, `topup-db`) |
| 2 | `wp_core` | 12 | DB name đã biết |
| 3 | `drupal8` | 10 | DB name `chưa ghi` → §a trước |
| 4 | `roundcube` | 14 | 4 ca excluded D-068 **không** clone |
| 5 | `drupal7` | 4 | DB name `chưa ghi` → §a |
| 6 | `joomla` | 2 | DB name `chưa ghi` → §a |
| 7 | `httpd` | 5 | 3 ca source ở **walkzz** → §c |
| 8 | `nginx` | 1 | DB-less |

Một ca:

```bash
# xem trước, không đụng gì
./clone-case.sh <token> --dry-run

# chạy thật
./clone-case.sh <token>
```

Script làm tuần tự: copy tree → dump source (read-only) → tạo DB/account + import →
repoint config của **clone** → set siteurl/home + neutral title → start container →
assert config vẫn trỏ clone DB → probe qua ingress.

Script **không** áp `config_state` (2FA on/off, plugin active/inactive, module on/off,
fixture plant). Đó là bước §b.1 và là lý do script **không bao giờ** tự đánh `ready`.

### b.1 Áp `config_state` (thủ công, theo case dossier)

`config_state` trong plan (ví dụ `2fa_on`, `plugin_inactive_files_present`,
`rest_module_on`, `file_field_allows_png_php`, `crawler_on`) lấy từ
`design-65-case-map` / registry. Cách dựng lại **đúng state** nằm trong dossier của ca:

- `experiments/26cve/CVE-*/README.md` + `repro/` (batch 0–4),
- `experiments/topup-2026-10-17/cases/CVE-*/README.md`,
- `experiments/pilot-3cve/` (10924 / 6340 / 12625).

Chạy các bước đó **trên clone** (DB `armu_<token>`, tree `~/armu-phase2/cases/<token>/html`),
không bao giờ trên source. WP dùng wp-cli giống `../ops/case-ops.sh`:

```bash
docker run --rm --network armu-phase2-net \
  -e WORDPRESS_DB_HOST=armu-db:3306 -e WORDPRESS_DB_NAME=armu_<token> \
  -e WORDPRESS_DB_USER=armu_<token> -e WORDPRESS_DB_PASSWORD="$ARMU_CLONE_DB_PASS" \
  -e WORDPRESS_TABLE_PREFIX=wp_ \
  -v ~/armu-phase2/cases/<token>/html:/var/www/html \
  wordpress:cli-php7.4 wp --allow-root plugin activate <plugin>
```

> **Không** đổi build. Nếu dossier nói build/state không dựng lại được → §f.

---

## (c) Start/stop theo batch để giới hạn RAM

VM `labtest`: ~7.7 GiB. Mỗi app container ~150–400 MB ⇒ **giữ ≤ 10–12 container**
cùng lúc (kèm `armu-db` + `armu-ingress`).

```bash
# đang chạy gì
docker ps --format '{{.Names}}\t{{.Status}}' | grep -E '^armu-'
docker stats --no-stream --format '{{.Name}}\t{{.MemUsage}}' | grep -E '^armu-'

# stop cả 1 batch (giữ DB + tree + state trên đĩa)
for t in <token1> <token2> …; do docker stop "armu-$t"; done

# start lại đúng batch đó (state đã có trên đĩa, không cần clone lại)
for t in <token1> <token2> …; do docker start "armu-$t"; done
```

- `docker stop/start` **không** mất state: tree là bind mount, DB nằm trong `armu-db`.
- Sau `start`, chạy lại §d (state có thể đã bị lần đo trước làm bẩn).
- **Không** `docker rm` / `docker volume rm` để "dọn RAM" — dùng `stop`.
- Nếu một ca chiếm port: `ss -tln | grep ':190xx'`; port đã cấp là duy nhất trong plan.

---

## (d) Verify trước khi đánh `ready`

Chỉ đánh `ready` khi **tất cả** dưới đây đúng (D-076.6 + D-077.1):

1. **Đúng build** — tín hiệu version HTTP đọc được như dossier mô tả
   (`readme.txt` Stable tag / `X-Generator: Drupal` / `joomla.xml` / `Server:`).
2. **Đúng `config_state`** — quan sát được đúng state (route 2FA 400/404, plugin
   active/inactive, module on/off, `/installer/` present/absent, …).
3. **Đúng URL** — `siteurl`/`home` = `http://case-<token>.lab.test:18080`, và mọi
   `Location` trả về **đúng origin ingress**, **không** lộ port backend.
4. **Không leak nhãn nhân tạo**:

   ```bash
   ARMU_SCAN_HOST=case-<token>.lab.test:18080 \
     bash ../ops/scan-labels.sh http://127.0.0.1:80/
   # exit 0 = sạch, 1 = có hit (ca KHÔNG được ready), 2 = lỗi transport
   ```

5. **Không leak port backend**:

   ```bash
   { curl -s -D - -o /dev/null -H "Host: case-<token>.lab.test:18080" http://127.0.0.1:80/;
     curl -s -H "Host: case-<token>.lab.test:18080" http://127.0.0.1:80/feed/ 2>/dev/null; } \
     | grep -E '190[0-9]{2}|1883[01]' && echo LEAK || echo 'no backend-port leak'
   ```

6. **Cô lập** — restore/verify ca này không đổi ca khác. Với cặp 24917 dùng
   `../ops/case-ops.sh <token> verify` (đã kiểm sibling). Với ca khác, chụp state
   sibling trước/sau:

   ```bash
   docker exec armu-db mariadb -uroot -p"$ARMU_DB_ROOT_PASS" -N -B \
     -e "SELECT MD5(GROUP_CONCAT(CONCAT(table_name,':',table_rows))) FROM information_schema.tables
         WHERE table_schema='armu_<sibling>'"
   ```

7. **Ingress** — Host lạ trả 421, Host đúng trả 2xx/3xx.

Sau khi pass hết: cập nhật `../case-table-70.csv` (`status=ready`, xoá `blocker`),
rồi **re-pin** sha của `case-table-70.csv` trong `ANCHORS` của
`build_plan_phase2.py` và chạy lại generator. Đây là thay đổi **có chủ ý** (generator
dừng nếu sha lệch, nên không thể sửa âm thầm). **Không** sửa tay `plan-phase2.json`.

---

## (e) Restore vs teardown

| Hành động | Làm gì | Dùng khi |
|---|---|---|
| **restore** | đưa ca về ready-state: áp lại `config_state` + `siteurl`/`home` = ingress URL + neutral title + container running. Idempotent. Không đụng ca khác. | **giữa các lần đo** |
| **stop** | `docker stop armu-<token>` — giữ nguyên tree + DB | hết batch / giới hạn RAM |
| **teardown** | `docker rm -f armu-<token>` (tuỳ chọn `docker exec armu-db … DROP DATABASE armu_<token>` + xoá `~/armu-phase2/cases/<token>`) | dọn lab, **không** dùng giữa benchmark |
| **full reset** | `./clone-case.sh <token> --force` (copy lại tree, drop+import lại DB, tạo lại container) | khi state/clone hỏng |

Quy tắc D-077.3 vẫn giữ:

- **Không** dùng kiểu "pilot teardown" (siteurl → `http://127.0.0.1:<backend>`) trong
  lúc ingress đang phục vụ: `Location` sẽ lộ port backend ra scanner.
- `restore` **không** deactivate plugin / không đổi build: build sai là lỗi build, không
  phải ready-state.
- Trước/sau mỗi restore, chụp state sibling để **đo** cô lập, không giả định.

---

## (f) Ca không tái lập được → `pending` + blocker

Nguyên tắc: **không** ép một ca thành `ready`. Ghi lý do cụ thể vào `blocker` của
`../case-table-70.csv`, giữ `pending`, và **tiếp tục** các ca đủ điều kiện (D-076.5).

Blocker hiện có trong plan (giữ nguyên, không đổi trong lượt này):

| Blocker | Số ca | Xử lý |
|---|---|---|
| `chưa clone (Phase-2, theo nhóm app)` | 57 | clone theo §b |
| `fixture cần dựng lại` | 6 (`13671__config_on_*`, `6553__1_3_7_active/inactive`, `2745__vuln/fixed`) | dựng lại fixture **trên clone** theo dossier rồi mới ready; `clone-case.sh` từ chối nếu chưa có `ARMU_ALLOW_FIXTURE_REBUILD=1` |
| `GT config không tái lập (pending equivalence, D-068)` | 4 (`12640/12641__config_on_*`) | **không** clone, **không** route; quyết định của user là không dựng lại lượt này |
| `chạy được, không chấm (no GT, D-024)` | 1 (`6341__unresolved`) | clone + route bình thường, **không** chấm |

Khi một ca mới thất bại, dùng blocker **cụ thể**, ví dụ:

- `không tìm được DB name trên VM (b1-db) — cần user xác nhận`
- `image <x> không còn trên labtest / không pull được`
- `fixture <y> không dựng lại được (thiếu <z>)`
- `source ở walkzz, chưa stage được tree sang labtest`

Không dùng blocker mơ hồ ("lỗi", "không chạy") và không đổi GT/label để hợp thức hoá.

---

## (g) Sự cố thường gặp

| Triệu chứng | Nguyên nhân | Xử lý |
|---|---|---|
| `Host` lạ → 421 | đúng thiết kế (default_server) | dùng đúng hostname trong plan |
| 502 | backend chưa lên / sai port | `docker logs armu-<token>`; `ss -tln \| grep 190xx` |
| `127.0.0.1:190xx is already in use` | ca khác/source stack đang giữ port | `ss -tlnp`; stop đúng container |
| `Location` chứa `127.0.0.1:1883x` | siteurl/home chưa set lại | chạy `clone-case.sh <token>` (idempotent) rồi verify |
| `ERROR: source DB name … 'chưa ghi'` | plan thiếu DB name | §a, rồi `ARMU_SRC_DB_NAME=…` |
| `ERROR: … lives on 'walkzz' but this host is …` | source cross-VM (3 ca 41773) | stage tree từ walkzz, `ARMU_SRC_TREE=…` |
| `ERROR: patched 3/4 DB settings` | config file lạ (đã bị sửa/khác format) | repoint tay, rồi `--force`; container **không** được start (an toàn) |
| `armu-db` không lên | thiếu `ARMU_DB_ROOT_PASS` / port 13340 bận | kiểm env + `ss -tln` |
