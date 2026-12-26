"""
L10: no secret the add-on is given is in any Splunk log file, in the internal
indexes, in an indexed event or in clear in the app's conf files.

The add-on holds an AWS access key and secret key per input (encrypted by the
UCC handler) and a proxy password, and it builds a proxy URL from the password
for botocore. This file gives it long, distinctive values, runs an input with
the Logging tab at DEBUG (so every debug line has its chance) through the
authenticated proxy and a role, then looks for the values everywhere splunkd
and the collector write.

File name: it sorts after the other suites, so by now the inputs of every
earlier file have run and failed and retried, and their log lines are in the
files this one reads.

Each "nothing found" has a positive control through the same route: a string
that must be there, and is. Without one, a search that cannot find anything at
all would pass as well.

A secret is never written into a search string as it stands: splunkd records
every search in _audit, so the test would plant the very thing it looks for.
The searches build each needle from two halves (see _needle).

The proxy password is the one docker/proxy/e2e-passwd gives Squid, because the
proxy must accept it for the run to reach the mock. The AWS key id, secret key
and the role name are this file's own (the mock accepts any key and secret).
"""
from __future__ import annotations

import json
import os
import time
import urllib.parse
import urllib.request

import pytest

from conftest import CONTAINER, docker_exec

APP = "TA-aws-trusted-advisor"
NS = f"/servicesNS/nobody/{APP}"
HANDLER = f"{NS}/TA_aws_trusted_advisor_aws_trusted_advisor"
INPUTS = f"{NS}/data/inputs/aws_trusted_advisor"
SETTINGS = f"{NS}/TA_aws_trusted_advisor_settings/proxy"
LOGGING = f"{NS}/TA_aws_trusted_advisor_settings/logging"
ENDPOINTS = f"{NS}/configs/conf-ta_aws_trusted_advisor_endpoints"
LOG_DIR = "/opt/splunk/var/log/splunk"
LOCAL_DIR = f"/opt/splunk/etc/apps/{APP}/local"
MOCK_URL = os.environ.get("MOCK_AWS_URL", "http://127.0.0.1:8080").rstrip("/")
ENDPOINT = "https://mockaws:8443"
INPUT = "hygiene_input"
INDEX = "aws_ta_hygiene"
PROXY_USER = "e2euser"
ROLE_NAME = "mock-hygiene-reader"
ROLE = f"arn:aws:iam::111111111111:role/{ROLE_NAME}"
SECRETS = {
    "ACCESS_KEY": "AKIAHYGIENEKEYSENTINEL7Q",
    "SECRET_KEY": "hygiene-secret-sentinel-Qx7Lm2Vb9Rt4",
    "PROXY_PASSWORD": "e2e-p@ss:word",
}
# The proxy URL carries the password percent-encoded (aws_proxy.py quotes it), so a line that
# logs the URL holds this form and not the plain one. In a like() pattern `_` matches any one
# character, so the `%` of the encoding is written as `_` there (see _like_text).
ENCODED = {"PROXY_PASSWORD_ENCODED": urllib.parse.quote(SECRETS["PROXY_PASSWORD"], safe="")}
SEARCH_INDEXES = "index=_internal OR index=_audit"


def _needle(text):
    """An eval expression whose value is `text`, without `text` appearing in it."""
    half = len(text) // 2
    return '"{}"."{}"'.format(text[:half].replace('"', '\\"'), text[half:].replace('"', '\\"'))


def _like_text(text):
    return text.replace("%", "_")


def _hits(splunk, base, needles):
    """{label: events} for each needle found in _raw by one search over `base`."""
    cases = ", ".join(f'like(_raw, "%".{_needle(_like_text(text))}."%"), "{label}"'
                      for label, text in needles.items())
    rows = splunk.search(f"{base} | eval hit=case({cases}) | where isnotnull(hit) | stats count by hit",
                         earliest="-4h")
    return {r["hit"]: int(r["count"]) for r in rows}


def _grep_count(text, path):
    """Files under path that hold `text` (fixed string), counted inside the container."""
    rc, out, err = docker_exec("grep", "-r", "-F", "-l", "-e", text, path)
    if rc not in (0, 1):  # 1 is "no match"
        pytest.fail(f"grep under {path} failed ({rc}): {err[-300:]}")
    return len([line for line in out.splitlines() if line.strip()])


def _mock(path):
    with urllib.request.urlopen(MOCK_URL + path, timeout=30) as r:
        return json.loads(r.read())


@pytest.fixture(scope="module")
def run(splunk):
    try:
        rc, _, err = docker_exec("true")
    except (OSError, FileNotFoundError) as exc:
        rc, err = 1, repr(exc)
    if rc != 0:
        pytest.skip(f"container {CONTAINER!r} not reachable (not a docker backend): {err[-200:]}")
    check = _mock("/_mock/dataset")["support"]["checks"][0]
    st, body = splunk.request("POST", "/services/data/indexes", data={"name": INDEX})
    assert st in (200, 201, 409), f"create index -> {st}: {body[:300]}"
    for stanza in ("support", "sts"):
        st, body = splunk.request("POST", ENDPOINTS, data={"name": stanza, "endpoint_url": ENDPOINT})
        if st == 409:
            st, body = splunk.request("POST", f"{ENDPOINTS}/{stanza}", data={"endpoint_url": ENDPOINT})
        assert st in (200, 201), f"endpoint override [{stanza}] -> {st}: {body[:300]}"
    st, body = splunk.request("POST", LOGGING, params={"output_mode": "json"}, data={"loglevel": "DEBUG"})
    assert st == 200, f"Logging tab -> {st}: {body[:300]}"
    st, body = splunk.request("POST", SETTINGS, params={"output_mode": "json"}, data={
        "proxy_enabled": "1", "proxy_type": "http", "proxy_url": "proxy", "proxy_port": "3129",
        "proxy_username": PROXY_USER, "proxy_password": SECRETS["PROXY_PASSWORD"], "proxy_rdns": "0"})
    assert st == 200, f"Proxy tab -> {st}: {body[:300]}"
    st, body = splunk.request("POST", HANDLER, data={
        "name": INPUT, "interval": "3600", "index": INDEX, "aws_access_key": SECRETS["ACCESS_KEY"],
        "aws_secret_key": SECRETS["SECRET_KEY"], "role_arn": ROLE})
    assert st in (200, 201), f"create {INPUT} -> {st}: {body[:300]}"
    try:
        splunk.request("POST", f"{INPUTS}/{INPUT}/enable")
        deadline = time.time() + 240
        while time.time() < deadline and not splunk.search(f"search index={INDEX} earliest=0 | head 1",
                                                           earliest="0", count=1):
            time.sleep(10)
        time.sleep(30)  # late lines, and _internal indexing the log files
        yield {"check_id": check["id"]}
    finally:
        splunk.request("POST", f"{INPUTS}/{INPUT}/disable")
        splunk.request("DELETE", f"{HANDLER}/{INPUT}")
        splunk.request("POST", SETTINGS, params={"output_mode": "json"}, data={
            "proxy_enabled": "0", "proxy_url": "", "proxy_port": "", "proxy_username": "",
            "proxy_password": "", "proxy_rdns": "0"})
        splunk.request("POST", LOGGING, params={"output_mode": "json"}, data={"loglevel": "INFO"})
        for stanza in ("support", "sts"):
            splunk.request("DELETE", f"{ENDPOINTS}/{stanza}")


def test_secrets_are_long_and_distinct():
    assert ENCODED["PROXY_PASSWORD_ENCODED"] != SECRETS["PROXY_PASSWORD"], "the encoded form must differ"
    assert len(set(SECRETS.values())) == len(SECRETS)
    assert all(len(v) >= 12 for v in SECRETS.values()), "a short sentinel can match by accident"
    assert not any("%" in v or "_" in v for v in SECRETS.values()), "like() wildcards in a sentinel"


def test_the_input_ran_through_the_proxy_and_the_role(run, splunk):
    # Precondition for every "nothing found" below: the run really used the keys
    # and the role, so the secrets had their chance to be logged.
    calls = [c for c in _mock("/_mock/requests") if c.get("access_key_id") == SECRETS["ACCESS_KEY"]]
    assert [c for c in calls if c.get("operation") == "AssumeRole"], f"no AssumeRole with the input's key: {calls[:3]}"
    assert splunk.search(f"search index={INDEX} earliest=0 | head 1", earliest="0", count=1), "nothing indexed"


def test_log_files_hold_the_collectors_lines(run):
    # Positive control for the file greps: this run's role name is in a log file.
    assert _grep_count(ROLE_NAME, LOG_DIR) > 0, f"no line naming {ROLE_NAME} under {LOG_DIR}"


@pytest.mark.parametrize("label", sorted({**SECRETS, **ENCODED}))
def test_secret_is_in_no_log_file(run, label):
    assert _grep_count(ROLE_NAME, LOG_DIR) > 0, "positive control"
    secret = {**SECRETS, **ENCODED}[label]
    assert _grep_count(secret, LOG_DIR) == 0, f"{label} is in a file under {LOG_DIR}"


def test_no_secret_is_in_the_internal_indexes(run, splunk):
    hits = _hits(splunk, SEARCH_INDEXES, {**SECRETS, **ENCODED, "CONTROL_ROLE": ROLE_NAME})
    assert hits.pop("CONTROL_ROLE", 0) > 0, "positive control: _internal holds no line naming the role"
    assert not hits, f"in _internal or _audit: {hits}"


def test_no_secret_is_in_an_event(run, splunk):
    hits = _hits(splunk, f"index={INDEX}", {**SECRETS, **ENCODED, "CONTROL_CHECK": run["check_id"]})
    assert hits.pop("CONTROL_CHECK", 0) > 0, "positive control: no event holds the check id"
    assert not hits, f"in an event: {hits}"


def test_secrets_are_not_stored_in_clear_in_the_apps_conf_files(run):
    # Read while the input and the proxy stanza are still on disk (the module's teardown removes them).
    assert _grep_count(f"aws_trusted_advisor://{INPUT}", LOCAL_DIR) > 0, "positive control: the input stanza"
    assert _grep_count(f"proxy_username = {PROXY_USER}", LOCAL_DIR) > 0, "positive control: the proxy stanza"
    for label, secret in {**SECRETS, **ENCODED}.items():
        assert _grep_count(secret, LOCAL_DIR) == 0, f"{label} is in clear under {LOCAL_DIR}"
