#!/usr/bin/env python3
"""Tool demo — advisory_observed (version theo advisory + quan sát HTTP).

Usage:
    python3 demo/tool-advisory-observed.py <CVE> <URL>
Ví dụ:
    python3 demo/tool-advisory-observed.py CVE-2024-10924 http://case-b5n.lab.test:18080
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from demo_methods import run

if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(__doc__)
        sys.exit(2)
    sys.exit(run(sys.argv[1], sys.argv[2], "advisory_observed"))
