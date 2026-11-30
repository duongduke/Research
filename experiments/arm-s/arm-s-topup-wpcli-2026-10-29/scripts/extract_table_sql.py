#!/usr/bin/env python3
"""Extract the `wp_options` table block (structure + data) from a mysqldump file.

Used to build a table-scoped pre-state dump for restoring ONLY wp_options on the live
b2 database (the b2 app containers are running and were not stopped by this run).

Usage: python3 extract_table_sql.py <dump.sql> <table> <db> <out.sql>
"""
import sys

src, table, db, out = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
txt = open(src, encoding="utf-8", errors="surrogateescape").read()
head = "--\n-- Table structure for table `%s`\n--\n" % table
i = txt.index(head)
j = txt.index("--\n-- Table structure for table", i + len(head))
block = txt[i:j].rstrip() + "\n"
with open(out, "w", encoding="utf-8", errors="surrogateescape") as fh:
    fh.write("USE `%s`;\n" % db)
    fh.write(block)
print("wrote", out, "bytes=", len(block))
