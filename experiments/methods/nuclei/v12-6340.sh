#!/usr/bin/env bash
# v12-6340.sh — D-050 V12 scans for CVE-2019-6340 (Drupal 8.6.9 REST/JSON:API states
# + 8.6.10 fixed control) on pilot-drupal-vuln (8083) / pilot-drupal-fixed (8084).
#
# State construction follows the accepted case definition
# (experiments/pilot-3cve/scripts/21-drupal-modules.sh, D-014/D-015/D-022):
#   (i)   REST on (core rest+hal+basic_auth, rest.resource.entity.node configured hal_json)
#   (ii)  REST off + contrib jsonapi 8.x-1.24 on
#   (iii) both off
# Module/config truth = drush (ground truth, D-003); HTTP probes are state evidence only.
set -uo pipefail

BASE="${BASE:-$HOME/nuclei-pinned}"
TPL_SHA="ecfecad2dec6d5d0ea506b8a3329f0e5a0f792f5"
TPL="$BASE/nuclei-templates-$TPL_SHA"
NUCLEI="$BASE/nuclei"
OUT="${OUT:-$HOME/nuclei-v12/scans}"
V=pilot-drupal-vuln
F=pilot-drupal-fixed
DRV() { docker exec -w /var/www/html "$V" drush "$@"; }
DRF() { docker exec -w /var/www/html "$F" drush "$@"; }
mods() { docker exec -w /var/www/html "$1" drush pm:list --type=module --status=enabled --field=name --format=list 2>/dev/null | grep -E '^(rest|jsonapi|serialization|hal|basic_auth)$' | paste -sd, -; }
cfg_rest() { docker exec -w /var/www/html "$1" drush php:eval '
    $c=\Drupal::configFactory()->getEditable("rest.resource.entity.node");
    $c->setData(["langcode"=>"en","status"=>true,
      "dependencies"=>["module"=>["basic_auth","hal","node"]],
      "id"=>"entity.node","plugin_id"=>"entity:node","granularity"=>"resource",
      "configuration"=>["methods"=>["GET","POST","PATCH","DELETE"],
                        "formats"=>["hal_json"],"authentication"=>["basic_auth"]]])->save();
    echo "rest.resource.entity.node configured".PHP_EOL;' 2>&1 | tail -1; }

state_i() { # $1 = container
  docker exec -w /var/www/html "$1" drush pm:uninstall jsonapi -y >/dev/null 2>&1 || true
  docker exec -w /var/www/html "$1" drush pm:enable rest serialization hal basic_auth -y >/dev/null 2>&1
  cfg_rest "$1" >/dev/null
  docker exec -w /var/www/html "$1" drush cr >/dev/null 2>&1
}
state_ii() {
  DRV pm:uninstall rest -y >/dev/null 2>&1 || true
  DRV pm:enable jsonapi serialization -y >/dev/null 2>&1
  DRV cr >/dev/null 2>&1
}
state_iii() {
  DRV pm:uninstall rest -y >/dev/null 2>&1 || true
  DRV pm:uninstall jsonapi -y >/dev/null 2>&1 || true
  DRV cr >/dev/null 2>&1
}

snapshot() {
  mkdir -p "$OUT"
  for c in "$V" "$F"; do
    { echo "== $c pre-run state ($(date -u +%FT%TZ)) =="
      docker exec -w /var/www/html "$c" drush status --field=drupal-version 2>&1 | tail -1
      echo -n "enabled: "; mods "$c"; echo
      docker exec -w /var/www/html "$c" drush config:get rest.resource.entity.node 2>&1 | head -25
      echo -n "node1: "; docker exec -w /var/www/html "$c" drush php:eval 'echo \Drupal\node\Entity\Node::load(1) ? "exists" : "missing";' 2>/dev/null | tail -1; echo
      echo -n "field_link: "; docker exec -w /var/www/html "$c" drush php:eval 'echo \Drupal\field\Entity\FieldConfig::loadByName("node","article","field_link") ? "exists" : "missing";' 2>/dev/null | tail -1; echo
    } >> "$OUT/_6340-pre-before.txt"
  done
  cat "$OUT/_6340-pre-before.txt"
}

case "$1" in
  snapshot) snapshot ;;
  i)   state_i "$V" ;;
  ii)  state_ii ;;
  iii) state_iii ;;
  fixed_i) state_i "$F" ;;

  validate) # $2 = case_id, $3 = container, $4 = expected version, $5 = state key (i|ii|iii)
    case_id="$2"; c="$3"; want_ver="$4"; key="$5"
    d="$OUT/$case_id"; mkdir -p "$d"
    port=8083; [ "$c" = "$F" ] && port=8084
    got_ver=$(docker exec -w /var/www/html "$c" drush status --field=drupal-version 2>/dev/null | tail -1)
    set_=$(mods "$c")
    node=$(docker exec -w /var/www/html "$c" drush php:eval 'echo \Drupal\node\Entity\Node::load(1) ? "exists" : "missing";' 2>/dev/null | tail -1)
    field=$(docker exec -w /var/www/html "$c" drush php:eval 'echo \Drupal\field\Entity\FieldConfig::loadByName("node","article","field_link") ? "exists" : "missing";' 2>/dev/null | tail -1)
    rest_status=$(docker exec -w /var/www/html "$c" drush config:get rest.resource.entity.node status 2>/dev/null | grep . | tail -1)
    ok=1
    [ "$got_ver" = "$want_ver" ] || ok=0
    [ "$node" = exists ] || ok=0
    [ "$field" = exists ] || ok=0
    case "$key" in
      i)   echo "$set_" | grep -q rest || ok=0
           echo "$set_" | grep -q jsonapi && ok=0
           echo "$set_" | grep -q basic_auth || ok=0
           echo "$set_" | grep -q hal || ok=0
           echo "$rest_status" | grep -q "status': true" || ok=0 ;;
      ii)  echo "$set_" | grep -q jsonapi || ok=0
           echo "$set_" | grep -q rest && ok=0
           echo "$set_" | grep -q serialization || ok=0 ;;
      iii) echo "$set_" | grep -qE '(^|,)(rest|jsonapi)(,|$)' && ok=0 ;;
    esac
    echo "== case: $case_id =="
    echo "container: $c   target: http://127.0.0.1:$port   core: $got_ver (declared $want_ver)   state: $key"
    echo "enabled modules (rest/jsonapi/serialization/hal/basic_auth): $set_"
    echo "rest.resource.entity.node: $rest_status"
    echo "node 1: $node   field_link (article): $field"
    echo "-- HTTP observations (state evidence, not scanner input) --"
    echo -n "GET /jsonapi/node/article (Accept vnd.api+json) -> "; curl -s -o /dev/null -w '%{http_code}\n' -H 'Accept: application/vnd.api+json' "http://127.0.0.1:$port/jsonapi/node/article"
    echo -n "GET /node/1?_format=hal_json (Accept hal+json) -> "; curl -s -o /dev/null -w '%{http_code}\n' -H 'Accept: application/hal+json' "http://127.0.0.1:$port/node/1?_format=hal_json"
    echo -n "POST /node/1?_format=hal_json (no auth, empty JSON) -> "; curl -s -o /dev/null -w '%{http_code} %{content_type}\n' -X POST -H 'Content-Type: application/hal+json' -H 'Accept: application/hal+json' --data '{}' "http://127.0.0.1:$port/node/1?_format=hal_json"
    if [ "$ok" = 1 ]; then echo "STATE_VALID: true"; else echo "STATE_VALID: false"; fi
    [ "$ok" = 1 ]
    ;;

  scan) # $2 = case_id, $3 = port, $4 = container
    case_id="$2"; port="$3"; c="$4"
    d="$OUT/$case_id"; mkdir -p "$d"
    tpl_rel="http/cves/2019/CVE-2019-6340.yaml"
    url="http://127.0.0.1:$port"
    {
      echo "case_id: $case_id"
      echo "target: $url"
      echo "container: $c"
      echo "template_rel: $tpl_rel"
      echo "template_sha256: $(sha256sum "$TPL/$tpl_rel" | cut -d' ' -f1)"
      echo "nuclei_binary_sha256: $(sha256sum "$NUCLEI" | cut -d' ' -f1)"
      echo "templates_commit: $TPL_SHA"
      echo "access_model_note: case access model is authenticated (content-creation); the stock template supplies no credentials and D-050 forbids adding them"
      echo "scan_utc: $(date -u +%FT%TZ)"
    } > "$d/case-meta.txt"
    before=$(docker logs "$c" 2>&1 | wc -l)
    printf '%s -u %s -t %s -jsonl -o %s -nc -duc -ni -nh -timeout 10 -retries 1 -rl 5 -stats=false -sresp -srd %s\n' \
      "$NUCLEI" "$url" "$TPL/$tpl_rel" "$d/nuclei.jsonl" "$d/rr" > "$d/cmd.txt"
    "$NUCLEI" -u "$url" -t "$TPL/$tpl_rel" \
        -jsonl -o "$d/nuclei.jsonl" \
        -nc -duc -ni -nh \
        -timeout 10 -retries 1 -rl 5 \
        -stats=false \
        -sresp -srd "$d/rr" \
        </dev/null > "$d/nuclei.log" 2>&1
    echo $? > "$d/rc.txt"
    docker logs "$c" 2>&1 | tail -n +$((before+1)) > "$d/apache-access.log"
    echo "[scan] $case_id rc=$(cat "$d/rc.txt") jsonl_lines=$(wc -l < "$d/nuclei.jsonl" 2>/dev/null || echo 0) rr_files=$(find "$d/rr" -type f 2>/dev/null | wc -l)"
    ;;

  after) # $2 = case_id, $3 = container
    case_id="$2"; c="$3"; d="$OUT/$case_id"
    {
      echo "== state after scan: $case_id ($(date -u +%FT%TZ)) =="
      echo "docker: $(docker ps --filter name="^${c}$" --format '{{.Status}}')"
      echo -n "enabled: "; mods "$c"; echo
      docker exec -w /var/www/html "$c" drush config:get rest.resource.entity.node status 2>/dev/null | grep . | tail -1
      echo -n "marker (/tmp/rq-c1-poc-marker): "; docker exec "$c" sh -c 'ls -l /tmp/rq-c1-poc-marker 2>/dev/null || echo ABSENT'
    } > "$d/_state-after.txt" 2>&1
    cat "$d/_state-after.txt"
    ;;

  restore)
    state_i "$V"; state_i "$F"
    for c in "$V" "$F"; do echo "-- $c restored"; echo -n "enabled: "; mods "$c"; echo; done
    ;;

  *) echo "usage: $0 snapshot|i|ii|iii|fixed_i|validate|scan|after|restore" >&2; exit 2 ;;
esac
