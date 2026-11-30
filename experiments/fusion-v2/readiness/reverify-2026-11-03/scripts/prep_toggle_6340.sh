#!/usr/bin/env bash
# Prep P2.2 — CVE-2019-6340 module toggles on pilot-drupal-vuln (8.6.9), exact restore.
# States built: (ii) rest_off + jsonapi_on ; (iii) both_off.  Baseline = rest_on.
# Ground truth = drush (D-003); HTTP lines below are state evidence only.
set -u
RUN=/tmp/rq-prep
mkdir -p "$RUN"
C=pilot-drupal-vuln
D() { docker exec -w /var/www/html "$C" drush "$@"; }
mods() { D pm:list --type=module --status=enabled --field=name --format=list 2>/dev/null | grep -E '^(rest|jsonapi|serialization|hal|basic_auth)$' | paste -sd, -; }
cfg_rest() {
  D php:eval '
    $c=\Drupal::configFactory()->getEditable("rest.resource.entity.node");
    $c->setData(["langcode"=>"en","status"=>true,
      "dependencies"=>["module"=>["basic_auth","hal","node"]],
      "id"=>"entity.node","plugin_id"=>"entity:node","granularity"=>"resource",
      "configuration"=>["methods"=>["GET","POST","PATCH","DELETE"],
                        "formats"=>["hal_json"],"authentication"=>["basic_auth"]]])->save();
    echo "rest.resource.entity.node configured".PHP_EOL;' 2>&1 | tail -1
}
snapshot() {
  { echo "== snapshot $(date -u +%Y-%m-%dT%H:%M:%SZ) =="
    echo "drupal_version=$(D status --field=drupal-version 2>/dev/null | tail -1)"
    echo "modules=$(mods)"
    echo "rest_config_json=$(D config:get rest.resource.entity.node --format=json 2>/dev/null | tr '\n' ' ')"
    echo "field_link=$(D php:eval 'echo \Drupal\field\Entity\FieldConfig::loadByName("node","article","field_link") ? "exists" : "missing";' 2>/dev/null | tail -1)"
    echo "node1=$(D php:eval 'echo \Drupal\node\Entity\Node::load(1) ? "exists" : "missing";' 2>/dev/null | tail -1)"
  } | tee "$RUN/6340-before.txt"
}
http_state() {
  echo "http_hal_node1=$(curl -s -o /dev/null -w '%{http_code}' --max-time 6 -H 'Accept: application/hal+json' 'http://127.0.0.1:8083/node/1?_format=hal_json')"
  echo "http_jsonapi=$(curl -s -o /dev/null -w '%{http_code}' --max-time 6 -H 'Accept: application/vnd.api+json' 'http://127.0.0.1:8083/jsonapi/node/article')"
}
state_ii() { D pm:uninstall rest -y >/dev/null 2>&1 || true; D pm:enable jsonapi serialization -y >/dev/null 2>&1; D cr >/dev/null 2>&1; }
state_iii() { D pm:uninstall rest -y >/dev/null 2>&1 || true; D pm:uninstall jsonapi -y >/dev/null 2>&1 || true; D cr >/dev/null 2>&1; }
state_restore() {
  D pm:uninstall jsonapi -y >/dev/null 2>&1 || true
  D pm:enable rest serialization hal basic_auth -y >/dev/null 2>&1
  cfg_rest >/dev/null
  D cr >/dev/null 2>&1
}
verify_restore() {
  echo "== restore verify $(date -u +%Y-%m-%dT%H:%M:%SZ) =="
  echo "modules=$(mods)"
  echo "rest_config_json=$(D config:get rest.resource.entity.node --format=json 2>/dev/null | tr '\n' ' ')"
  echo "field_link=$(D php:eval 'echo \Drupal\field\Entity\FieldConfig::loadByName("node","article","field_link") ? "exists" : "missing";' 2>/dev/null | tail -1)"
  echo "node1=$(D php:eval 'echo \Drupal\node\Entity\Node::load(1) ? "exists" : "missing";' 2>/dev/null | tail -1)"
}
trap 'echo "TRAP restore rest_on"; state_restore; verify_restore' EXIT

snapshot
echo "===== state ii (rest off + jsonapi on) ====="
state_ii
echo "modules=$(mods)"; http_state | tee "$RUN/6340-state-ii.txt"
echo "===== state iii (both off) ====="
state_iii
echo "modules=$(mods)"; http_state | tee "$RUN/6340-state-iii.txt"
state_restore
verify_restore
trap - EXIT
