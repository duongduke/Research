# Arm U / Phase-1 — lệnh vận hành per-case (CVE-2021-24917)

> **Trạng thái:** Phase-1 **đã chạy + verify** trên `labtest` ngày 2026-11-07
> (`../verify/`: 11/11 PASS mỗi ca). Bản **F1–F3** (neutral title, 421 catch-all,
> `restore` vs `teardown`) là **workspace-only**, chưa chạy lại trên VM: phải chạy
> `verify` + `scan-labels.sh` trên `labtest` trước khi tin bản mới.
> Mọi lệnh dưới đây là bản sao/vận hành của pattern **đã chứng minh** ở
> `experiments/fusion-v2/ingress-pilot-24917-2026-11-06/` (README + verify script + compose + nginx),
> đổi đúng hai thứ: ingress nghe `127.0.0.1:80` và route theo **Host** thay vì theo port.
>
> **Evaluator-side.** File này chứa hostname ↔ case ↔ backend. **Không** đưa cho scanner.

## 0. Phạm vi Phase-1

Chỉ **2 ca** được `ready`: cặp clone CVE-2021-24917 (WPS Hide Login 1.9 / 1.9.1).
68 ca còn lại trong `../case-table-70.csv` là `pending` (blocker ghi rõ) và **không**
resolve được bằng `case-ops.sh`.

| token | hostname | case_id | plugin | backend loopback | DB |
|---|---|---|---|---|---|
| `s7h` | `case-s7h.lab.test` | `CVE-2021-24917__vuln` | 1.9 | `127.0.0.1:18830` | `wp_pilot24917_v` |
| `scm` | `case-scm.lab.test` | `CVE-2021-24917__fixed` | 1.9.1 | `127.0.0.1:18831` | `wp_pilot24917_f` |

Nguồn: `../hostname-map-70.json` (sinh bởi `../build_hostname_map.py`), `../ops/cases-ready.json`,
`../docker-compose.yml`, `../nginx/ingress-hostname.conf`.
Bảng port/DB/giá trị verify lấy từ `ingress-pilot-24917-2026-11-06/pilot-24917-ingress-map-2026-11-06.json`.

## 0.1 F1–F3 (D-077) — neutral title, 421 catch-all, restore vs teardown

### F1 — neutral title (`blogname`)

Hai clone 24917 kế thừa `blogname` = `B2 v` / `B2 f` từ fixture b2, và nó lộ trong
`<title>` trang chủ + RSS ⇒ scanner suy ra vuln/fixed dù hostname opaque. F1 đặt **một**
giá trị trung tính cố định, giống hệt nhau ở cả hai clone:

| Hằng số trong `case-ops.sh` | Giá trị | Ghi chú |
|---|---|---|
| `ARMU_NEUTRAL_BLOGNAME` | `WordPress` | generic, không informative; **cố ý không** cho override bằng env (override từng ca sẽ làm hai clone khác nhau và tái tạo leak) |

`start` và `restore` đều set `blogname` về hằng số này (idempotent). `verify` kiểm tra:
option `blogname`, `<title>` trang chủ, và `<title>` RSS (`/feed/`, fallback `/?feed=rss2`)
chứa giá trị trung tính và **không** chứa `B2 v`/`B2 f`.

Trước khi đánh dấu **bất kỳ** ca nào `ready`, chạy scan nhãn nhân tạo:

```bash
# scanner side (hostname resolve qua /etc/hosts hoặc tên thật)
bash scan-labels.sh http://case-s7h.lab.test:18080/

# labtest side, qua ingress loopback, không sửa /etc/hosts
ARMU_SCAN_HOST=case-s7h.lab.test:18080 bash scan-labels.sh http://127.0.0.1:80/
```

`scan-labels.sh` fetch `GET /` + RSS feed, grep **body** cho `B2 v`, `B2 f`, `b2-wp`,
`wp_b2_v`, `wp_b2_f`, `pilot24917`, `armu-pilot`, các prefix container `b0-wp-`, `b1-`,
`b2-`, `b3-`, `b4-`, `brepl-`, `topup-`, `pilot-`; và grep **chỉ trong `<title>`** cho
các token trần `vuln`, `fixed`, `config_on`, `config_off` (tránh false positive ở body).
Exit `0` = sạch, `1` = có hit, `2` = lỗi usage/transport. Override danh sách pattern bằng
`ARMU_SCAN_PATTERNS` (body) / `ARMU_SCAN_TITLE_PATTERNS` (title).

Regression workspace-only (không cần VM):
`bash experiments/fusion-v2/arm-u/ops/tests/smoke.sh` — stub `docker`/`curl`, kiểm
restore/teardown/verify/scan-labels (43 check).

### F2 — 421 catch-all

`../nginx/ingress-hostname.conf` có **ba** `server` block: block đầu là
`listen 127.0.0.1:80 default_server;` + `return 421;` (không `proxy_pass`), rồi hai block
map `case-s7h` → `18830` và `case-scm` → `18831` như cũ. Host không có trong map **không**
còn rơi vào fixture vuln; nó nhận `421 Misdirected Request`.

```bash
# từ scanner qua tunnel: Host lạ -> 421; Host đã map -> fixture
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: case-unknown.lab.test:18080' http://127.0.0.1:18080/   # 421
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: case-s7h.lab.test:18080'     http://127.0.0.1:18080/   # 200
```

### F3 — `restore` vs `teardown`

| Action | `siteurl`/`home` | Plugin / config / title | Dùng khi nào |
|---|---|---|---|
| **`restore`** | `http://case-<token>.lab.test:18080` (ingress) | plugin active đúng version, `whl_page=rqsecret`, `blogname=WordPress` | **giữa các lần benchmark** — đưa ca về ready-state, idempotent, kiểm sibling trước/sau và fail loudly nếu sibling đổi |
| **`teardown`** | `http://127.0.0.1:18830` / `:18831` (backend loopback, kiểu pilot) | không đổi (trừ khi `ARMU_TEARDOWN_PLUGIN=1`) | **chỉ teardown**; khi ingress còn phục vụ, `Location` có thể lộ port backend ra scanner ⇒ **không bao giờ** dùng trong benchmark |

`restore` **không** deactivate plugin (plugin inactive là build sai, không phải ready-state).
`teardown` mới là hành vi pilot cũ; `ARMU_TEARDOWN_PLUGIN=1` mới deactivate plugin.


## 1. Chuẩn bị một lần trên `labtest`

### 1.1 Copy stack vào `~/armu-pilot-24917`

```bash
mkdir -p ~/armu-pilot-24917
cp -a <workspace>/experiments/fusion-v2/arm-u/docker-compose.yml ~/armu-pilot-24917/
cp -a <workspace>/experiments/fusion-v2/arm-u/nginx              ~/armu-pilot-24917/
cp -a <workspace>/experiments/fusion-v2/arm-u/db-init            ~/armu-pilot-24917/
```

(`<workspace>` = đường dẫn workspace trên máy bạn. Nếu dùng `case-ops.sh` thì có thể
override `ARMU_COMPOSE_DIR`.)

### 1.2 Dừng pilot stack (trùng port)

`docker-compose.yml` của Arm U **cố ý** dùng lại đúng port của pilot
(`127.0.0.1:13330`, `18830`, `18831`) và đúng tên DB (`wp_pilot24917_v/_f`) theo spec.
Pilot phải **stop** trước, nhưng **không** xoá volume của pilot:

```bash
cd ~/pilot24917-lab && docker compose stop
# KHÔNG chạy `docker compose down -v` — volume pilot phải còn nguyên.
```

Kiểm tra port trống:

```bash
ss -tln | grep -E ':(13330|18830|18831)\b'   # phải rỗng
```

### 1.3 Dựng WP trees (bind mount)

Copy từ **pilot clone** (đã có `wp-config.php` trỏ đúng `wp_pilot24917_v/_f`):

```bash
mkdir -p ~/armu-pilot-24917/wordpress
cp -a ~/pilot24917-lab/wordpress/v ~/armu-pilot-24917/wordpress/v
cp -a ~/pilot24917-lab/wordpress/f ~/armu-pilot-24917/wordpress/f
```

> Không copy trực tiếp từ `b2-wp-v/b2-wp-f`: `wp-config.php` ở đó trỏ `wp_b2_v/_f`.
> (Pilot map ghi `wp_bind_mount = /home/labtest/pilot24917-lab/wordpress/{v,f}`.)

### 1.4 Nạp DB (một lần)

`b2-db` (port `13310`) vẫn chạy được trong lúc này — nó **không** trùng port với Arm U.
Tài khoản/root password của `b2-db` **chưa ghi trong workspace** (compose dùng
`${DB_PASSWORD:-changeme}` / `${MARIADB_ROOT_PASSWORD:-changeme}`); lấy từ shell lab của bạn:

```bash
export B2_ROOT_PASS='<chưa ghi trong workspace>'
docker compose -f ~/armu-pilot-24917/docker-compose.yml up -d db
# đợi db healthy
docker inspect -f '{{.State.Health.Status}}' armu-pilot24917-db   # -> healthy

docker exec b2-db mariadb-dump -uroot -p"$B2_ROOT_PASS" --single-transaction wp_b2_v > /tmp/wp_b2_v.sql
docker exec b2-db mariadb-dump -uroot -p"$B2_ROOT_PASS" --single-transaction wp_b2_f > /tmp/wp_b2_f.sql
docker exec -i armu-pilot24917-db mariadb -uroot -prootlab wp_pilot24917_v < /tmp/wp_b2_v.sql
docker exec -i armu-pilot24917-db mariadb -uroot -prootlab wp_pilot24917_f < /tmp/wp_b2_f.sql
```

(`mariadb-dump`; bản mariadb cũ dùng `mysqldump` — cùng cú pháp.)
Root password của DB Arm U là `rootlab` (lấy từ `../docker-compose.yml`, giống pilot).

### 1.5 Kiểm image pin (đúng digest như pilot)

```bash
docker image inspect nginx@sha256:1eadbb07820339e8bbfed18c771691970baee292ec4ab2558f1453d26153e22d >/dev/null
docker image inspect wordpress@sha256:7e46cf3373751b6d62b7a0fc3a7d6686f641a34a2a0eb18947da5375c55fd009 >/dev/null
docker image inspect mariadb@sha256:7db29378d4fdab73f8123bbc2b48905c90d1a4b00cf848b028f1e81e623257f2 >/dev/null
docker image inspect "${ARMU_WPCLI_IMAGE:-wordpress:cli-php7.4}" >/dev/null   # wp-cli, tag như pilot
```

## 2. Tunnel từ máy scanner (workspace/WSL host)

```bash
ssh -N -L 18080:127.0.0.1:80 labtest@192.168.153.141
```

Tunnel **kết thúc ở nginx ingress**, không tới WordPress backend. Chỉ `18080` được mở.

## 3. Phân giải hostname trên scanner

Chọn một trong hai:

```bash
# (a) /etc/hosts
echo '127.0.0.1 case-s7h.lab.test case-scm.lab.test' | sudo tee -a /etc/hosts

# (b) không sửa hosts: dùng --resolve cho từng request
curl --resolve case-s7h.lab.test:18080:127.0.0.1 http://case-s7h.lab.test:18080/
```

## 4. Lệnh thủ công per-case (copy-paste)

Biến cho ca **vuln** (`s7h`); đổi 3 giá trị trong ngoặc là dùng cho ca **fixed** (`scm`):

```bash
TOKEN=s7h
HOST=case-s7h.lab.test          # fixed: case-scm.lab.test
SVC=wp-vuln                     # fixed: wp-fixed
BE=18830                        # fixed: 18831
DB=wp_pilot24917_v              # fixed: wp_pilot24917_f
DIR=v                           # fixed: f
BASE=~/armu-pilot-24917
```

### 4.1 start (dựng + state prep của pilot)

```bash
docker compose -f $BASE/docker-compose.yml up -d db ingress $SVC
docker inspect -f '{{.State.Running}}' armu-pilot24917-${SVC#wp-}   # -> true

# wp-cli (container tạm, cùng network + bind dir)
wp_() { docker run --rm --network armu-pilot24917-net \
  -e WORDPRESS_DB_HOST=db:3306 -e WORDPRESS_DB_USER=labuser -e WORDPRESS_DB_PASSWORD=labpass \
  -e WORDPRESS_TABLE_PREFIX=wp_ -e WORDPRESS_DB_NAME=$DB \
  -v $BASE/wordpress/$DIR:/var/www/html wordpress:cli-php7.4 wp --allow-root "$@"; }

wp_ option update siteurl "http://$HOST:18080"
wp_ option update home    "http://$HOST:18080"
wp_ plugin activate wps-hide-login
wp_ option update whl_page rqsecret          # nếu khác; dump đã có sẵn
wp_ option update blogname WordPress         # F1: giống hệt ở cả hai clone
```

### 4.2 verify (checklist 24917 + F1, qua ingress)

```bash
# 1. plugin active đúng version
wp_ plugin list --fields=name,status,version | grep wps-hide-login   # active 1.9 / 1.9.1

# 2. whl_page
wp_ option get whl_page                                             # -> rqsecret

# 3. F1: title trung tính, không lộ B2 v/B2 f (home + RSS)
wp_ option get blogname                                             # -> WordPress
curl -s -H "Host: $HOST:18080" http://127.0.0.1:80/ | grep -o -i '<title>[^<]*</title>' | head -1
curl -s -H "Host: $HOST:18080" http://127.0.0.1:80/feed/ | grep -o -i '<title>[^<]*</title>' | head -1
# hoặc gói lại: ARMU_SCAN_HOST=$HOST:18080 bash scan-labels.sh http://127.0.0.1:80/

# 4. readme Stable tag (qua ingress, Host-routed)
curl -s -H "Host: $HOST:18080" http://127.0.0.1:80/wp-content/plugins/wps-hide-login/readme.txt | grep -m1 'Stable tag'

# 5. /wp-login.php -> 301, Location ở origin ingress
curl -s -o /dev/null -D - -H "Host: $HOST:18080" http://127.0.0.1:80/wp-login.php | sed -n '1p;/^[Ll]ocation/p'

# 6. /wp-admin/options.php + Referer -> 302, Location ở origin ingress
#    vuln : ?rqsecret&redirect_to=…&reauth=1
#    fixed: ?404
curl -s -o /dev/null -D - -H "Host: $HOST:18080" \
  -H "Referer: http://$HOST:18080/rq-c1-random-referer" \
  http://127.0.0.1:80/wp-admin/options.php | sed -n '1p;/^[Ll]ocation/p'

# 7. không lộ port backend
{ curl -s -D - -o /dev/null -H "Host: $HOST:18080" -H "Referer: http://$HOST:18080/x" \
    http://127.0.0.1:80/wp-admin/options.php
  curl -s -H "Host: $HOST:18080" \
    http://127.0.0.1:80/wp-content/plugins/wps-hide-login/readme.txt; } \
  | grep -E '18830|18831' && echo LEAK || echo 'no backend-port leak'
```

### 4.3 restore (ready-state cho lần benchmark kế tiếp)

```bash
# KHÔNG phải pilot restore: giữ nguyên ingress URL + plugin active + title trung tính
wp_ option update siteurl "http://$HOST:18080"
wp_ option update home    "http://$HOST:18080"
wp_ plugin activate wps-hide-login
wp_ option update whl_page rqsecret
wp_ option update blogname WordPress          # F1: giống hệt ở cả hai clone
wp_ option get siteurl; wp_ option get home; wp_ option get blogname
```

`restore` **không** deactivate plugin: plugin inactive là build sai, không phải ready-state.
Script kiểm sibling (`siteurl`/`home`/`blogname`/`whl_page`/plugin status+version) **trước và
sau**, fail loudly nếu sibling đổi.

### 4.4 teardown (kiểu pilot — CHỈ teardown, không dùng trong benchmark)

```bash
# đưa siteurl/home về backend loopback: 18830 (vuln) / 18831 (fixed)
wp_ option update siteurl "http://127.0.0.1:$BE"
wp_ option update home    "http://127.0.0.1:$BE"
# tuỳ chọn: wp_ plugin deactivate wps-hide-login   (script: ARMU_TEARDOWN_PLUGIN=1)
```

Khi ingress còn phục vụ, backend trả `Location: http://case-<token>.lab.test:1883x/…`
⇒ lộ port backend ra scanner. **Không dùng giữa các lần benchmark**; chỉ dùng khi dọn lab.

### 4.5 stop (chỉ ca này)

```bash
docker compose -f $BASE/docker-compose.yml stop $SVC
# db + ingress + ca kia vẫn chạy — D-076: một ca không được ảnh hưởng ca khác
```

### 4.6 status

```bash
docker compose -f $BASE/docker-compose.yml ps $SVC
ss -tln | grep -E ':(80|13330|'"$BE"')\b'
wp_ plugin get wps-hide-login --field=status
wp_ option get siteurl
wp_ option get blogname
```

## 5. Dùng `case-ops.sh` (cùng các bước trên, gói lại)

```bash
bash case-ops.sh s7h start     # dựng + ready-state prep (gồm blogname trung tính)
bash case-ops.sh s7h verify    # checklist §4.2 + F1 title/RSS + sibling; exit != 0 nếu FAIL
bash case-ops.sh s7h restore   # ready-state (ingress URL, plugin, whl_page, neutral title)
bash case-ops.sh s7h teardown  # pilot-style -> backend loopback (CHỈ teardown)
bash case-ops.sh s7h stop
bash case-ops.sh s7h status
# ca fixed: thay s7h bằng scm
```

Env override (mặc định an toàn, loopback-only):

| Biến | Mặc định | Ghi chú |
|---|---|---|
| `ARMU_COMPOSE_DIR` | `$HOME/armu-pilot-24917` | nơi đặt compose + `nginx/` + `db-init/` + `wordpress/` |
| `ARMU_READY_JSON` | `./cases-ready.json` | map token → case (sinh bởi `build_hostname_map.py`) |
| `ARMU_DB_USER` / `ARMU_DB_PASS` | `labuser` / `labpass` | giá trị lab trong compose, không phải secret thật |
| `ARMU_WPCLI_IMAGE` | `wordpress:cli-php7.4` | tag như pilot verify script |
| `ARMU_INGRESS_ADDR` | `127.0.0.1:80` | listener ingress trên labtest |
| `ARMU_INGRESS_PORT` | `18080` | port phía scanner (Host header + expected Location) |
| `ARMU_WHL_PAGE` | `rqsecret` | option `whl_page` của fixture |
| `ARMU_TEARDOWN_PLUGIN` | `0` | `1` = deactivate plugin khi **teardown** (không phải ready-state) |
| `ARMU_TIMEOUT` / `ARMU_START_TIMEOUT` | `10` / `60` | giây |

`ARMU_NEUTRAL_BLOGNAME` = `WordPress` là **hằng số cố định trong script**, cố ý không có
env override (xem §0.1).

## 6. Điều kiện `ready` và việc chưa làm

- `ready` chỉ sau khi URL/build/config/data-isolation/restore đã verify (D-076.6) **và**
  `scan-labels.sh` sạch + `blogname` trung tính (F1/D-077.1).
- Phase-1 đã verify 2 ca 24917 trên VM ngày 2026-11-07 (11/11 PASS mỗi ca, `../verify/`).
  Bản F1–F3 hiện là workspace-only: chạy lại `verify` + `scan-labels.sh` trên `labtest`
  trước khi coi bản mới là đã verify.
- **Chưa làm:** mở 68 ca còn lại, benchmark, đổi GT/mapping/methods/metrics, ghi đè freeze
  `af6beef6…`/`790caf5f…`, NAT/firewall, CGI/RCE.
- `runtime/policy.py` đã có allowlist origin ingress **gated** bằng
  `FUSION_V2_INGRESS_ORIGINS` (mặc định vẫn loopback-only). Ví dụ:

  ```bash
  export FUSION_V2_INGRESS_ORIGINS='http://case-s7h.lab.test:18080'
  ```

## 7. Troubleshooting

| Triệu chứng | Nguyên nhân thường gặp | Xử lý |
|---|---|---|
| `port 127.0.0.1:13330 already in use` | pilot stack còn chạy | `cd ~/pilot24917-lab && docker compose stop` |
| `502 Bad Gateway` | backend container chưa lên / sai port | `case-ops.sh <token> status`; kiểm `docker compose ps` |
| Request vào hostname lạ trả về `421 Misdirected Request` | catch-all `default_server` (F2) — đúng thiết kế | dùng đúng hostname trong bảng §0; Host lạ không được proxy tới fixture |
| `Location` trỏ `127.0.0.1:18830` | `siteurl`/`home` chưa đặt lại | `case-ops.sh <token> start` rồi `verify` |
| `verify` FAIL ở readme | WP tree chưa copy đúng (thiếu plugin) | làm lại §1.3 từ pilot clone |
| `wp: command not found` trong `wp_()` | thiếu image wp-cli | `docker pull wordpress:cli-php7.4` |
