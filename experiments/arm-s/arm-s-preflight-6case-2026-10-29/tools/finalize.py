#!/usr/bin/env python3
"""Set the D-055 §2.1 status on a record after the operator has read its raw
streams, and optionally write derived/<fact_id>.json.

Deliberately separates *recording* from *interpretation*: the collector writes
PENDING_REVIEW; this tool writes the operator's explicit status/reason. It never
infers status from rc.
"""

import argparse
import hashlib
import json
import os
import sys

RUN_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--record-id", required=True)
    ap.add_argument("--records-dir", default="records")
    ap.add_argument("--status", required=True,
                    choices=["value", "negative", "unavailable", "ambiguous",
                             "state_mismatch"])
    ap.add_argument("--reason", required=True)
    ap.add_argument("--state-note", default=None)
    ap.add_argument("--limitation", action="append", default=None)
    ap.add_argument("--supports", default=None)
    # derived (optional)
    ap.add_argument("--derived-fact", default=None)
    ap.add_argument("--value", default=None, help="JSON literal")
    ap.add_argument("--value-type", default=None)
    ap.add_argument("--transform", default=None)
    ap.add_argument("--extra-record", action="append", default=[],
                    help="additional record_id supporting the same derived fact")
    args = ap.parse_args()

    rec_dir = os.path.join(RUN_DIR, args.records_dir, args.record_id)
    meta_path = os.path.join(rec_dir, "meta.json")
    if not os.path.exists(meta_path):
        sys.exit("no meta.json for %s" % args.record_id)
    with open(meta_path, encoding="utf-8") as fh:
        meta = json.load(fh)
    meta["status"] = args.status
    meta["status_reason"] = args.reason
    if args.state_note is not None:
        meta["state_note"] = args.state_note
    if args.supports is not None:
        meta["supports"] = args.supports
    if args.limitation:
        meta["limitations"] = args.limitation
    with open(meta_path, "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=2, ensure_ascii=False)
        fh.write("\n")

    if args.derived_fact:
        if args.value is None or not args.transform or not args.value_type:
            sys.exit("derived output needs --value/--value-type/--transform")
        src = os.path.join(rec_dir, "stdout.txt")
        derived = {
            "fact_id": args.derived_fact,
            "value": json.loads(args.value),
            "value_type": args.value_type,
            "source_record": args.record_id,
            "transform": args.transform,
            "sha256_source": sha256_file(src),
            "status": args.status,
        }
        if args.limitation:
            derived["limitations"] = args.limitation
        if args.extra_record:
            derived["supporting_records"] = args.extra_record
        out = os.path.join(RUN_DIR, "derived", args.derived_fact + ".json")
        os.makedirs(os.path.dirname(out), exist_ok=True)
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(derived, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        print("derived:", out)

    print("meta updated:", meta_path)


if __name__ == "__main__":
    main()
