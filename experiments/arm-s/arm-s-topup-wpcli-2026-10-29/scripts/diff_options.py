#!/usr/bin/env python3
"""Diff wp_options between the pre-run full dump (extended INSERT) and the post-read
row-per-line dump, to name exactly which rows the WP bootstrap wrote.

Usage: python3 diff_options.py <pre.sql> <post.sql> [out.json]
"""
import json
import sys


def extract_options_insert(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        txt = fh.read()
    marker = "INSERT INTO `wp_options` VALUES"
    i = txt.index(marker)
    body = txt[i + len(marker):]
    # statement ends at the first ';' outside a quoted string
    out, q, esc = [], False, False
    for ch in body:
        if esc:
            out.append(ch); esc = False; continue
        if ch == "\\":
            out.append(ch); esc = True; continue
        if ch == "'":
            q = not q; out.append(ch); continue
        if ch == ";" and not q:
            break
        out.append(ch)
    return "".join(out)


def split_tuples(body):
    tuples, cur, depth, q, esc, i = [], [], 0, False, False, 0
    while i < len(body):
        ch = body[i]
        if esc:
            cur.append(ch); esc = False; i += 1; continue
        if ch == "\\":
            cur.append(ch); esc = True; i += 1; continue
        if ch == "'":
            q = not q; cur.append(ch); i += 1; continue
        if not q:
            if ch == "(":
                depth += 1
                if depth == 1:
                    cur = []; i += 1; continue
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    tuples.append("".join(cur)); i += 1; continue
        if depth >= 1:
            cur.append(ch)
        i += 1
    return tuples


def parse_tuple(t):
    # options schema: option_id, option_name, option_value, autoload
    fields, cur, q, esc = [], [], False, False
    for ch in t:
        if esc:
            cur.append(ch); esc = False; continue
        if ch == "\\":
            cur.append(ch); esc = True; continue
        if ch == "'":
            q = not q; cur.append(ch); continue
        if ch == "," and not q:
            fields.append("".join(cur)); cur = []; continue
        cur.append(ch)
    fields.append("".join(cur))
    return [f.strip().strip("'") for f in fields]


def load_pre(path):
    rows = {}
    for t in split_tuples(extract_options_insert(path)):
        f = parse_tuple(t)
        rows[f[0]] = dict(option_id=f[0], option_name=f[1],
                          option_value=f[2][:160], autoload=f[3])
    return rows


def load_post(path):
    rows = {}
    for line in open(path, encoding="utf-8", errors="replace"):
        line = line.strip()
        if not line.startswith("INSERT INTO `wp_options` VALUES ("):
            continue
        body = line[len("INSERT INTO `wp_options` VALUES ("):].rstrip(");")
        f = parse_tuple(body)
        rows[f[0]] = dict(option_id=f[0], option_name=f[1],
                          option_value=f[2][:160], autoload=f[3])
    return rows


pre = load_pre(sys.argv[1])
post = load_post(sys.argv[2])
added = [post[k] for k in post if k not in pre]
removed = [pre[k] for k in pre if k not in post]
changed = [dict(before=pre[k], after=post[k]) for k in post if k in pre and pre[k] != post[k]]
res = dict(pre_rows=len(pre), post_rows=len(post), added=added, removed=removed, changed=changed)
print(json.dumps(res, indent=1, ensure_ascii=False))
if len(sys.argv) > 3:
    json.dump(res, open(sys.argv[3], "w"), indent=1, ensure_ascii=False)
