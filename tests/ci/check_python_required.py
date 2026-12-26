#!/usr/bin/env python3
"""Fail unless every Python entry point in the packaged app carries python.required.

Splunk 10.4 and 10.6.2.5 still ship Python 3.9 and use it for any script that does not say
otherwise, while the vendored libraries (solnlib 9, splunk-sdk 3) need 3.10 or 3.13. One input,
search command, alert action or REST handler without ``python.required = 3.13`` imports them on
3.9 and dies at import, and ordinary tests can stay green (see traps.md, mutant-pilot-python).
AppInspect 4.4 also fails a missing value.

Reads the tarball that ships (dist/*.tar.gz), not the source tree, so what ucc-gen generates
(restmap.conf) is checked as well as the hand-written conf files.

usage: check_python_required.py <tarball> <app-id> [python (default 3.13)]
"""
import configparser
import sys
import tarfile

FILES = ("inputs.conf", "commands.conf", "alert_actions.conf", "restmap.conf")


def parse(raw):
    c = configparser.ConfigParser(interpolation=None, strict=False)
    c.optionxform = str
    c.read_string(raw)
    return c


def problems(tarball, app, py="3.13"):
    bad, seen = [], 0
    with tarfile.open(tarball) as tar:
        for name in FILES:
            try:
                raw = tar.extractfile(f"{app}/default/{name}").read().decode()
            except (KeyError, AttributeError):
                continue
            conf = parse(raw)
            for section in conf.sections():
                # [name://instance] stanzas inherit from their scheme stanza; restmap
                # holds [admin:...] routing stanzas as well as the python handlers.
                if "://" in section or (name == "restmap.conf" and conf.get(section, "handlertype", fallback="") != "python"):
                    continue
                seen += 1
                if conf.get(section, "python.required", fallback=None) != py:
                    bad.append(f"{name} [{section}] lacks python.required = {py}")
                if conf.get(section, "python.version", fallback=None) != "python3":
                    bad.append(f"{name} [{section}] lacks python.version = python3")
    if not seen:
        bad.append(f"{tarball} holds no Python entry point in {', '.join(FILES)}: the check would pass on nothing")
    return bad


if __name__ == "__main__":
    if len(sys.argv) not in (3, 4):
        sys.exit(__doc__)
    errors = problems(*sys.argv[1:])
    for e in errors:
        print("::error::" + e)
    sys.exit(1 if errors else 0)
