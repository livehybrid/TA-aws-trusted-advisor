"""Skip the upgrade-from-release test when this build IS the latest release.

Right after a release, main is the release commit: there is nothing to upgrade from, and
the test would compare the release with itself. The rule is exact and about commits only:
skip when the full SHA being tested equals the full SHA the latest release's tag points
to (annotated tags dereferenced). Equal version text never skips. If the release cannot
be resolved (no network, no release, API error) the test runs.
"""
from __future__ import annotations

import json
import os
import subprocess
import urllib.request

API = "https://api.github.com"


def _get(path, token=None):
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "ta-upgrade-test"}
    if token:
        headers["Authorization"] = "Bearer " + token
    with urllib.request.urlopen(urllib.request.Request(API + path, headers=headers), timeout=60) as r:
        return json.loads(r.read())


def latest_release_commit(repo, token=None, get=_get):
    """(tag, full commit SHA) of the latest release's tag, or None if it cannot be resolved."""
    try:
        tag = get(f"/repos/{repo}/releases/latest", token)["tag_name"]
        obj = get(f"/repos/{repo}/git/ref/tags/{tag}", token)["object"]
        for _ in range(5):  # an annotated tag points at a tag object, which points at the commit
            if obj["type"] != "tag":
                break
            obj = get(f"/repos/{repo}/git/tags/{obj['sha']}", token)["object"]
        return (tag, obj["sha"]) if obj["type"] == "commit" else None
    except Exception as exc:  # noqa: BLE001 - any failure means "run the test"
        print(f"release_skip: could not resolve the latest release commit: {exc!r}")
        return None


def build_commit():
    sha = os.environ.get("GITHUB_SHA")
    if sha:
        return sha
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    except Exception:  # noqa: BLE001
        return None


def skip_reason(repo, build, token=None, get=_get):
    """The skip message when `build` (a full SHA) is exactly the latest release's commit, else None."""
    if not repo or not build:
        return None
    found = latest_release_commit(repo, token, get)
    if not found or found[1] != build:
        return None
    tag, sha = found
    return f"Upgrade test skipped: this build is release {tag} (commit {sha[:7]}); nothing to upgrade from"


def skip_if_build_is_release(get=_get):
    """Call first in the upgrade fixture. Needs GITHUB_REPOSITORY (set in CI); local runs never skip."""
    import pytest

    msg = skip_reason(os.environ.get("GITHUB_REPOSITORY"), build_commit(), os.environ.get("GITHUB_TOKEN"), get)
    if msg:
        print(f"::notice::{msg}")
        summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary:
            with open(summary, "a") as f:
                f.write(f"### Upgrade from the latest release\n\n{msg}\n\n")
        pytest.skip(msg)
