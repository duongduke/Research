#!/usr/bin/env python3
"""Tool demo — fusion v1 (đối chiếu build từ CPE + advisory + patch, rồi quan sát HTTP).

Usage:
    python3 demo/tool-fusion-v1.py <CVE> <URL>
Ví dụ:
    python3 demo/tool-fusion-v1.py CVE-2024-10924 http://case-b5n.lab.test:18080
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from demo_methods import run

if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(__doc__)
        sys.exit(2)
    sys.exit(run(sys.argv[1], sys.argv[2], "fusion"))
