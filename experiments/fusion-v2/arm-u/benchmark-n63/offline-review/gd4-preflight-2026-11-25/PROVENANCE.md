# GĐ4 PREFLIGHT — provenance (2026-11-25)

run_id: gd4-preflight-2026-11-25
vm: labtest@192.168.153.141 (Ubuntu 24.04, 6.8.0-149-generic)
utc_now: 2026-11-25T07:11:03Z
workspace_agent: lab subagent (DeepSeek V4.1 Flash)

## non-scored clones (loopback only)
gd4pf-d758	d6073e2f6c66	Up About an hour	127.0.0.1:19211->80/tcp
gd4pf-d759	d6073e2f6c66	Up About an hour	127.0.0.1:19212->80/tcp
gd4pf-d8610	8eec19505eb7	Up About an hour	127.0.0.1:19222->80/tcp
gd4pf-d869	d6073e2f6c66	Up About an hour	127.0.0.1:19221->80/tcp
gd4pf-db	7db29378d4fd	Up 2 hours	127.0.0.1:13371->3306/tcp
gd4pf-wp500	871ae0ebe72e	Up 2 hours	127.0.0.1:19181->80/tcp
gd4pf-wp501	33da10a3c3fb	Up 2 hours	127.0.0.1:19182->80/tcp
gd4pf-wp570	0632e5687c13	Up 2 hours	127.0.0.1:19171->80/tcp
gd4pf-wp571	fb3de10a2019	Up 2 hours	127.0.0.1:19172->80/tcp

## image digests
wordpress@sha256:0632e5687c1365d635e38a850456349972b3f8e8f039a98f6453e3115340b131
wordpress@sha256:33da10a3c3fbf52a815612c9a3688d020b4c3ebcd5c6dff4dbe9ae55bed6cd5b
mariadb@sha256:7db29378d4fdab73f8123bbc2b48905c90d1a4b00cf848b028f1e81e623257f2
wordpress@sha256:871ae0ebe72e7eef309bf2b2b9a33ddaba19410a0b3b487b83a7b0252681659a
drupal@sha256:8eec19505eb7e210b60dd2186fdd5df221d152ad06bc8455bfa57c0e6f5f6eca
drupal@sha256:d6073e2f6c662a9406cbe0b00215276ca206ded5e170268a29faa104bf2b97f0
wordpress@sha256:fb3de10a201997be88ef562fe470552334acef18ca92a01873cdd0ee821aa014

## source docroots (copied, source untouched)
wp570  <- /home/labtest/batch0-lab/wordpress/29447-vuln   (wordpress:5.7.0-php8.0-apache)
wp571  <- /home/labtest/batch0-lab/wordpress/29447-fixed  (wordpress:5.7.1-php8.0-apache)
wp500  <- /home/labtest/batch0-lab/wordpress/8942-vuln    (wordpress:5.0.0-apache)
wp501  <- /home/labtest/batch0-lab/wordpress/8942-fixed   (wordpress:5.0.1-apache)
d758   <- /home/labtest/batch1-lab/drupal/d7-758/html     (drupal 7.58 tarball on drupal:8.6.9-apache base)
d759   <- /home/labtest/batch1-lab/drupal/d7-759/html     (drupal 7.59 tarball)
d869   <- /home/labtest/pilot-lab/drupal/vuln/html        (drupal:8.6.9-apache)
d8610  <- /home/labtest/pilot-lab/drupal/fixed/html       (drupal:8.6.10-apache)

## databases (fresh gd4pf-db; source DBs dumped/restored)
gd4pf-db mariadb:10.11 @ 127.0.0.1:13371; DBs: gd4_wp570/571/500/501, gd4_d758/759/869/8610

## provisioning (evaluator-side; D-110 §R4)
- WP users: admin / author(role author) / subscriber(role subscriber) on every WP clone;
  author+subscriber passwords reset to lab values on the dev clone only (values not copied).
- WP sessions: lab login via POST /wp-login.php; wp_rest nonce obtained via
  admin-ajax.php?action=rest-nonce (WP 5.7) or post-new.php wpApiSettings (WP 5.0 author).
- WP 5.0 subscriber has no wp_rest nonce source -> the false polarity was captured by a
  role toggle (author->subscriber->author) on the same session; restored and re-captured.
- Drupal 7 sessions: drush 8 user-login one-time link (no password used); admin uid 1.
- Drupal 8: HTTP basic auth admin (pilot account) for the REST POST; read-only GET otherwise.

## safety
- all container publish bindings 127.0.0.1 (see below); no 0.0.0.0
- no CGI module; RCE = exactly one system("id") on 8.6.9 REST-on only
- state changes: WP role toggle + mu-plugin (reverted), D8 module uninstall/restore,
  D8 node snapshot/cleanup (0 nodes created), no marker file

## listeners (host 127.0.0.1, gd4pf ports)
State  Recv-Q Send-Q Local Address:Port  Peer Address:PortProcess
LISTEN 0      4096       127.0.0.1:19171      0.0.0.0:*          
LISTEN 0      4096       127.0.0.1:19172      0.0.0.0:*          
LISTEN 0      4096       127.0.0.1:19181      0.0.0.0:*          
LISTEN 0      4096       127.0.0.1:19182      0.0.0.0:*          
LISTEN 0      4096       127.0.0.1:19221      0.0.0.0:*          
LISTEN 0      4096       127.0.0.1:19222      0.0.0.0:*          
LISTEN 0      4096       127.0.0.1:19211      0.0.0.0:*          
LISTEN 0      4096       127.0.0.1:19212      0.0.0.0:*          
LISTEN 0      4096       127.0.0.1:13371      0.0.0.0:*          

## publish bindings
/gd4pf-d8610 [{127.0.0.1 19222}]
/gd4pf-d869 [{127.0.0.1 19221}]
/gd4pf-d759 [{127.0.0.1 19212}]
/gd4pf-d758 [{127.0.0.1 19211}]
/gd4pf-wp501 [{127.0.0.1 19182}]
/gd4pf-wp500 [{127.0.0.1 19181}]
/gd4pf-wp571 [{127.0.0.1 19172}]
/gd4pf-wp570 [{127.0.0.1 19171}]
/gd4pf-db [{127.0.0.1 13371}]

## CGI module check (must be empty)
gd4pf-wp570: NO_CGI_MODULE
gd4pf-wp571: NO_CGI_MODULE
gd4pf-wp500: NO_CGI_MODULE
gd4pf-wp501: NO_CGI_MODULE
gd4pf-d758: NO_CGI_MODULE
gd4pf-d759: NO_CGI_MODULE
gd4pf-d869: NO_CGI_MODULE
gd4pf-d8610: NO_CGI_MODULE

## anchor hashes (workspace, read-only check)
mapping expected 5c61109439e7b8cd3722b84c95966591ac170a47f61c9904a62eaa3567152c90

## redaction
- response header values for Cookie/Set-Cookie/Authorization/X-WP-Nonce redacted at capture;
- export pass also redacts JSON nonce values / _wpnonce / form_token / session-cookie strings;
- no password literal is present; original unredacted captures remain on the VM only.
