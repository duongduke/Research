# GĐ4 preflight capture bundle — 2026-11-25

Evidence for the GĐ4 authenticated-observation preflight (4 CVEs: 2026-…, see the
report one level up: `../GD4-PREFLIGHT-2026-11-25.md`).

- Host: `labtest@192.168.153.141`; all clones are **non-scored dev clones**, loopback only.
- `n = 1` capture per state. This is a signal/control survey, **not** a benchmark, not N=63.
- Nothing was promoted, no mapping/contract changed, no credential written to the workspace.

## Layout

| dir | content |
|---|---|
| `29447-wp/` | WP 5.7.0 / 5.7.1 — `users/me?context=edit` author / subscriber / unauth, cookieless, literal `/wp-json/` vs `?rest_route=`, REST-disabled control |
| `8942-wp/` | WP 5.0.0 / 5.0.1 — same capability probe, role-toggle control, Site Health absence (5.0.x) + 5.7 survey |
| `7602-d7/` | Drupal 7.58 / 7.59 — unauth vs admin-session `/user/1/cancel`, `CHANGELOG.txt` version, X-Generator, misc assets, UPDATE.php |
| `6340-d8/` | Drupal 8.6.9 / 8.6.10 — one HAL `POST /node?_format=hal_json` with the pilot gadget (`system("id")`), plus both-off state and pre/post/cleanup state |
| `gadget/` | exact serialized gadget (`id`) + sha256 + the serializer used |
| `scripts/` | exact VM scripts (setup + captures + export) |
| `PROVENANCE.md` | VM/images/ports/source docroots/provisioning/safety |
| `POST-RUN-STATE.txt` | marker sweep, post-restore integrity, containers stopped |
| `SHA256SUMS` | every file in this bundle |

## Redaction

Response headers `Cookie` / `Set-Cookie` / `Authorization` / `X-WP-Nonce` are redacted at
capture time; the export pass additionally redacts JSON nonce values, `_wpnonce`,
`form_token` and session-cookie strings. No password literal is present. The unredacted
captures remain on the VM only (not in the workspace).
