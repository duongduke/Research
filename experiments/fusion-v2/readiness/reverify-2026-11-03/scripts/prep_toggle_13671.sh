#!/usr/bin/env bash
# Prep P2.2 (corrected) — CVE-2020-13671 config-on fixture on b1-d8-898 / b1-d8-899.
# fixture = node/article file field with allowed extensions "png php" (case README §Precondition).
# snapshot → create → verify → delete (restore) → verify absent. No `exit;` inside drush eval.
set -u
RUN=/tmp/rq-prep; mkdir -p "$RUN"
CTRS="b1-d8-898 b1-d8-899"
E() { docker exec -w /var/www/html "$1" drush php:eval "$2" 2>&1 | tail -6; }

has_field() { # $1=container -> present/absent via config entity load
  E "$1" 'echo \Drupal\field\Entity\FieldConfig::loadByName("node","article","field_unsafe_file") ? "present" : "absent";'
}
exts() {
  E "$1" '$f=\Drupal\field\Entity\FieldConfig::loadByName("node","article","field_unsafe_file"); echo $f ? $f->getSetting("file_extensions") : "n/a";'
}

snapshot() {
  { echo "== snapshot $(date -u +%Y-%m-%dT%H:%M:%SZ) =="
    for c in $CTRS; do
      echo "--- $c version=$(docker exec -w /var/www/html "$c" drush status --field=drupal-version 2>/dev/null | tail -1)"
      echo "field_unsafe_file=$(has_field "$c")"
      echo "picture_field=$(E "$c" 'echo \Drupal\field\Entity\FieldConfig::loadByName("node","article","field_image") ? "present" : "absent";')"
    done
  } | tee "$RUN/13671-before.txt"
}

apply() {
  for c in $CTRS; do
    echo "===== apply fixture $c"
    E "$c" '
      $name = "field_unsafe_file";
      if (!\Drupal\field\Entity\FieldStorageConfig::loadByName("node", $name)) {
        $storage = \Drupal\field\Entity\FieldStorageConfig::create([
          "field_name" => $name, "entity_type" => "node", "type" => "file",
          "cardinality" => 1, "settings" => [],
        ]);
        $storage->save(); echo "storage_saved\n";
      }
      if (!\Drupal\field\Entity\FieldConfig::loadByName("node", "article", $name)) {
        $field = \Drupal\field\Entity\FieldConfig::create([
          "field_storage" => \Drupal\field\Entity\FieldStorageConfig::loadByName("node", $name),
          "bundle" => "article", "label" => "Unsafe file", "required" => FALSE,
          "settings" => ["file_extensions" => "png php", "file_directory" => "", "max_filesize" => ""],
        ]);
        $field->save(); echo "field_saved\n";
      }
      \Drupal::service("entity_display.repository")->getFormDisplay("node", "article")
        ->setComponent($name, ["type" => "file_generic", "weight" => 10])->save();
      echo "form_display_component_set\n";'
    echo "field_unsafe_file=$(has_field "$c")"
    echo "allowed_extensions=$(exts "$c")"
    echo "component=$(E "$c" 'echo \Drupal::service("entity_display.repository")->getFormDisplay("node","article")->getComponent("field_unsafe_file") ? "present" : "absent";')"
    echo "munge_png_php=$(E "$c" 'echo file_munge_filename("poc.php.png", "png php");')"
  done
}

restore() {
  for c in $CTRS; do
    echo "===== restore $c"
    E "$c" '
      $name = "field_unsafe_file";
      $fd = \Drupal::service("entity_display.repository")->getFormDisplay("node", "article");
      if ($fd->getComponent($name)) { $fd->removeComponent($name)->save(); echo "component_removed\n"; }
      if (\Drupal\field\Entity\FieldConfig::loadByName("node", "article", $name)) {
        \Drupal\field\Entity\FieldConfig::loadByName("node", "article", $name)->delete(); echo "field_deleted\n";
      }
      if (\Drupal\field\Entity\FieldStorageConfig::loadByName("node", $name)) {
        \Drupal\field\Entity\FieldStorageConfig::loadByName("node", $name)->delete(); echo "storage_deleted\n";
      }
      echo "restore_done\n";'
    echo "field_unsafe_file=$(has_field "$c")"
  done
}
trap 'echo "TRAP restore fixture"; restore' EXIT

snapshot
apply
restore
trap - EXIT
