#!/usr/bin/env python3
"""Fail unless every runtime library in package/lib/requirements.txt has an upper bound.

A library with only a floor (``solnlib>=5.5.0``) takes whatever major pip resolves on build
day, so a new major is vendored and shipped without anyone choosing it (solnlib 9.0.0 reached
main that way on 22 Dec 2026). Capped below the next major, Dependabot raises it as a pull
request instead, and that runs the full Splunk matrix.

usage: check_lib_caps.py [requirements.txt]
"""
import re
import sys

REQUIRED = ("solnlib", "splunktaucclib", "splunk-sdk", "pysocks")
FLOOR_ONLY = ()


def parse(path):
    reqs = {}
    for raw in open(path).read().splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        m = re.match(r"([A-Za-z0-9_.-]+)\s*(.*)$", line)
        reqs[m.group(1).lower().replace("_", "-")] = m.group(2)
    return reqs


def problems(path):
    reqs = parse(path)
    bad = []
    for name in REQUIRED:
        spec = reqs.get(name)
        if spec is None:
            bad.append("%s is not in %s, so nothing caps it" % (name, path))
        elif not re.search(r"(^|,)\s*(<|<=|~=|==)\s*\d", spec):
            bad.append("%s%s has no upper bound" % (name, spec))
        elif not re.search(r"(^|,)\s*(>=|~=|==)\s*\d", spec):
            bad.append("%s%s has no floor" % (name, spec))
    for name in FLOOR_ONLY:
        if not re.search(r">=\s*\d", reqs.get(name, "")):
            bad.append("%s needs a floor" % name)
    return bad


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "package/lib/requirements.txt"
    errors = problems(target)
    for e in errors:
        print("::error::" + e)
    sys.exit(1 if errors else 0)
