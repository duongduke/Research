# Cleanup / teardown — run `arm-s-preflight-6case-2026-10-29`

## Resources created by this run

| Kind | Created | Removed | Evidence |
|---|---|---|---|
| Long-lived containers | **none** | — | every `docker run` used `--rm` on a pinned image (wp-cli reads, P-A/P-A-restore, two installer-source probes); `docker ps -a --filter name=arm-s` is empty and the container list still has the same 61 entries as at B0-0 |
| Networks | **none** | — | clones were never created (P-B gate failed) |
| Volumes | **none** | — | newest volume on the VM was created `2026-10-17`; no volume created on `2026-10-29` |
| VM scratch | `/tmp/arm-s-tools/` (scripts + baseline JSON), `/tmp/arm-s-preflight/<record_id>/` (curl headers/body) | removed with `rm -rf /tmp/arm-s-preflight /tmp/arm-s-tools` | `ls -d /tmp/arm-s-*` → rc=2 (nothing left) |

No `docker prune`, no volume removal, no `rm -rf` of any path derived from a
placeholder. All fetched HTTP artifacts and scripts live in this workspace run
directory and are hashed in `MANIFEST.json`.

## Original instances — unchanged

| Check | Record | Result |
|---|---|---|
| container identity / no restart | `_shared__post_run_container_identity` | same `Id` for all six, `StartedAt` `2026-10-29T12:56:59Z` (VM boot), status running |
| Roundcube installer still absent + config hashes | `_shared__post_run_b4_origin_state` | `installer_dir=ABSENT` on all four; config sha256 recorded |
| Roundcube config mtimes | `_shared__post_run_config_mtimes` | `2026-10-07` (pilot) / `2026-10-28` (b4) — all before the run |
| WP option state after restore | `CVE-2024-10924__9_1_1_1_2fa_off__restore_verify_o1` | canonical hash `bb43ce8c…` = pre-change baseline |
| loopback-only after | `_shared__b0_net_loopback_after` | only `0.0.0.0:22` (host sshd); unchanged from before |

Final spot check after scratch removal (not a record, terminal output only):
`ss -tlnp` still shows no non-loopback listener except sshd; all six containers
still `Up`.
