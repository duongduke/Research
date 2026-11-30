#!/usr/bin/env python3
"""Reduce `docker inspect <c> --format '{{json .}}'` output to the B0-1 fields
allowed by the D-056 discovery gate.

Kept: Id, Image (manifest digest), Mounts (bind/volume identity), published-port
bindings, and an allowlist of env keys needed to locate the app (<->DB name/user/host,
table prefix). Every other env value is dropped; keys whose name contains
PASS/SECRET/TOKEN/DSN/KEY are emitted as `<MASKED>` with no value.

Run on the lab VM (host python3), reading inspect JSON on stdin.
"""
import json
import sys

ALLOW = {
    "WORDPRESS_DB_HOST", "WORDPRESS_DB_NAME", "WORDPRESS_DB_USER",
    "WORDPRESS_TABLE_PREFIX", "WORDPRESS_CONFIG_EXTRA",
    "ROUNDCUBEMAIL_DB_TYPE", "ROUNDCUBEMAIL_DB_HOST", "ROUNDCUBEMAIL_DB_PORT",
    "ROUNDCUBEMAIL_DB_NAME", "ROUNDCUBEMAIL_DB_USER",
    "ROUNDCUBEMAIL_DEFAULT_HOST", "ROUNDCUBEMAIL_DEFAULT_PORT",
    "ROUNDCUBEMAIL_SMTP_SERVER", "ROUNDCUBEMAIL_SMTP_PORT",
    "APACHE_DOCUMENT_ROOT",
}
SENSITIVE_HINTS = ("PASS", "SECRET", "TOKEN", "DSN", "KEY")


def main():
    d = json.load(sys.stdin)
    env_kept, env_masked, env_dropped = [], [], 0
    for item in (d.get("Config", {}).get("Env") or []):
        key, _, val = item.partition("=")
        if key in ALLOW:
            env_kept.append("%s=%s" % (key, val))
        elif any(h in key.upper() for h in SENSITIVE_HINTS):
            env_masked.append(key)
        else:
            env_dropped += 1
    out = {
        "Id": d.get("Id"),
        "Image": d.get("Image"),
        "Name": d.get("Name"),
        "Mounts": [
            {"Type": m.get("Type"), "Source": m.get("Source"),
             "Destination": m.get("Destination"), "RW": m.get("RW"),
             "Name": m.get("Name")}
            for m in (d.get("Mounts") or [])
        ],
        "PortBindings": d.get("HostConfig", {}).get("PortBindings"),
        "NetworkMode": d.get("HostConfig", {}).get("NetworkMode"),
        "EnvAllowlist": env_kept,
        "EnvKeysMasked": sorted(env_masked),
        "EnvKeysDropped": env_dropped,
        "User": d.get("Config", {}).get("User") or "<image-default>",
        "Entrypoint": d.get("Config", {}).get("Entrypoint"),
        "Cmd": d.get("Config", {}).get("Cmd"),
    }
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
