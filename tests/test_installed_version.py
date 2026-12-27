"""
The Splunk under test is running the package that ships, not a second build.

CI installs dist/TA-aws-trusted-advisor-<version>.tar.gz (the artefact the release publishes)
and passes the version string its own app.conf declares as EXPECT_APP_VERSION, read
from the tarball by tar, never from the running app. A job that rebuilds the add-on
itself (the old ``ucc-gen build --ta-version 1.0.8``) reports a different string, so
these tests go red.

The running app is read two ways that do not share a route with the tarball read:
the apps endpoint and the raw ``conf-app`` stanzas splunkd serves.
"""
from __future__ import annotations

import os

import pytest

APP = "TA-aws-trusted-advisor"
EXPECTED = os.environ.get("EXPECT_APP_VERSION", "")


@pytest.fixture(scope="module")
def expected():
    if not EXPECTED:
        if os.environ.get("CI"):
            pytest.fail("EXPECT_APP_VERSION is not set in CI: the version the shipped tarball declares must be passed in")
        pytest.skip("EXPECT_APP_VERSION not set (not testing a packaged tarball)")
    return EXPECTED


def test_app_reports_the_packaged_version(splunk, expected):
    content = splunk.entries(f"/services/apps/local/{APP}")[0]["content"]
    assert content.get("version") == expected, (
        f"the running app reports version {content.get('version')!r}, the shipped tarball declares {expected!r}"
    )


def test_app_conf_stanzas_agree_with_the_packaged_version(splunk, expected):
    # [launcher] and [id] both carry the version; read them as splunkd serves them.
    for stanza in ("launcher", "id"):
        entries = splunk.entries(f"/servicesNS/nobody/{APP}/configs/conf-app/{stanza}")
        assert entries, f"no [{stanza}] stanza in app.conf as served by splunkd"
        got = entries[0]["content"].get("version")
        assert got == expected, f"[{stanza}] version {got!r}, the shipped tarball declares {expected!r}"


def test_the_version_is_not_the_old_hardcoded_test_build(expected):
    # The job used to build with --ta-version 1.0.8; a tarball version must carry the
    # release version and the commit it was built from (<x.y.z>+<sha>).
    assert "+" in expected and expected != "1.0.8", f"{expected!r} looks like a hand-stamped build"
