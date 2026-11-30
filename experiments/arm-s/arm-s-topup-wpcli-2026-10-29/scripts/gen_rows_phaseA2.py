#!/usr/bin/env python3
"""Regenerate the tree-identity row with a WordPress-compatible plugin header parser.

C-01a: header prefix may be `*`, `//`, `#` or absent, and `Version:` may be preceded by
whitespace. Only depth-1 `*.php` files of a plugin directory are considered, matching
WP `get_plugins()` (glob order, first file with a `Plugin Name:` header wins).
"""
import json
import os

RUN = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

TREE_CMD = r'''
for d in /home/labtest/batch0-lab/wordpress/8942-vuln /home/labtest/batch0-lab/wordpress/8942-fixed \
         /home/labtest/batch0-lab/wordpress/29447-vuln /home/labtest/batch0-lab/wordpress/29447-fixed \
         /home/labtest/brepl-lab/wordpress/vuln /home/labtest/brepl-lab/wordpress/fixed \
         /home/labtest/batch2-lab/wordpress/v /home/labtest/batch2-lab/wordpress/f; do
  echo "## $d"
  echo -n "realpath: "; readlink -f "$d"
  echo -n "core: "; grep -m1 "\$wp_version =" "$d/wp-includes/version.php"
  echo -n "plugin_dirs: "; ls -1 "$d/wp-content/plugins" 2>/dev/null | tr "\n" " "; echo
  echo -n "mu_plugins: "; ls -1 "$d/wp-content/mu-plugins" 2>/dev/null | tr "\n" " "; echo
  for p in "$d"/wp-content/plugins/*/; do
    slug=$(basename "$p")
    main=""; hits=0
    for f in "$p"*.php; do
      [ -f "$f" ] || continue
      if head -40 "$f" | grep -qE '^[[:space:]]*(/\*+|\*|//|#)?[[:space:]]*Plugin Name:'; then
        hits=$((hits+1))
        [ -z "$main" ] && main="$f"
      fi
    done
    if [ -z "$main" ]; then
      echo "plugin: $slug main=NO_HEADER_IN_DEPTH1"
      continue
    fi
    name=$(head -40 "$main" | grep -m1 -E '^[[:space:]]*(/\*+|\*|//|#)?[[:space:]]*Plugin Name:' | sed -E 's/^[[:space:]]*(\/\*+|\*|\/\/|#)?[[:space:]]*Plugin Name:[[:space:]]*//')
    ver=$(head -40 "$main" | grep -m1 -E '^[[:space:]]*(/\*+|\*|//|#)?[[:space:]]*Version:' | sed -E 's/^[[:space:]]*(\/\*+|\*|\/\/|#)?[[:space:]]*Version:[[:space:]]*//')
    echo "plugin: $slug main=$(realpath --relative-to="$d" "$main") name=$name version=$ver header_files=$hits"
  done
done
'''

rows = [dict(kind="host", argv=["sh", "-c", TREE_CMD], timeout=300,
             record_id="topup__tree_identity__standalone__20261029T1638Z",
             note=("C-01a component identity read on the host bind trees; plugin header parser accepts "
                   "optional *, //, # prefixes and depth-1 *.php only (WP get_plugins convention); "
                   "DB password not printed"))]
with open(os.path.join(RUN, "scripts", "rows-phaseA2.json"), "w") as fh:
    json.dump(rows, fh, indent=1)
print("wrote", len(rows))
