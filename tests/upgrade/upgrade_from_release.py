"""
Upgrade from the latest GitHub release to this build, on the running Splunk.

Not collected by `pytest tests/` (the file name does not start with test_):
CI runs it on its own, last, because it swaps the add-on under Splunk and
restarts it twice.

  1. Install the release tarball over the app directory (local/ and
     metadata/local.meta kept, as an upgrade keeps them) and restart.
  2. With the released code: point the add-on at the mock (endpoint overrides),
     set the Logging tab to DEBUG, save the Proxy tab (auth proxy and its
     password, Enable unticked) and create an input with access key, secret key
     and a role through the Inputs page's handler; let it run once. That stores
     both keys and the proxy password exactly the way the release stores them.
  3. Install this build the same way and restart. Tick Enable on the Proxy
     tab's stanza (nothing else, so the stored password stays the release's)
     and let the same input run again.
  4. Run `| getchecks` (the search command that lists the Trusted Advisor
     checks) from the add-on's app and from the Search app, and the shipped
     "Trusted Advisor Checks Lookup Populator" search, which writes the
     trusted_advisor_checks lookup the dashboards read. The release ran
     `| getchecks` once too, with the proxy off, as the control.

The new code must then use everything the release left: the input's stored
secret key (the mock recovers which secret each call was signed with, so a
placeholder or a wrong secret shows), the role stored on the input (an
AssumeRole for that ARN, and the Support calls signed with the credentials
issued for it), the proxy password the release stored (Squid's log shows the
authenticated CONNECT and the mock sees the proxy's address) and the Logging
tab's level. The collector keeps no checkpoint by design (every run re-emits
every check), so "no re-index" is one event per check for the new run, no more.
Every oracle is outside the add-on: the mock's request log, Squid's log, the
raw conf endpoints and the index.

Environment: UPGRADE_FROM (a release tarball) or GITHUB_REPOSITORY and
GITHUB_TOKEN (the latest release's tarball is downloaded); NEW_BUILD (the
built app directory, a copy of the shipped tarball kept apart from stage/, which is the running app;
default build/TA-aws-trusted-advisor).
"""
from __future__ import annotations

import glob
import json
import os
import subprocess
import tarfile
import tempfile
import time
import urllib.parse
import urllib.request

import pytest

import release_skip

from conftest import CONTAINER

APP = "TA-aws-trusted-advisor"
NS = f"/servicesNS/nobody/{APP}"
HANDLER = f"{NS}/TA_aws_trusted_advisor_aws_trusted_advisor"
INPUTS = f"{NS}/data/inputs/aws_trusted_advisor"
SETTINGS = f"{NS}/TA_aws_trusted_advisor_settings/proxy"
SETTINGS_CONF = f"{NS}/configs/conf-ta_aws_trusted_advisor_settings/proxy"
LOGGING = f"{NS}/TA_aws_trusted_advisor_settings/logging"
LOGGING_CONF = f"{NS}/configs/conf-ta_aws_trusted_advisor_settings/logging"
ENDPOINTS = f"{NS}/configs/conf-ta_aws_trusted_advisor_endpoints"
APP_DIR = f"/opt/splunk/etc/apps/{APP}"
PROXY_CONTAINER = os.environ.get("PROXY_CONTAINER", "ta_aws_trusted_advisor_proxy")
MOCK_URL = os.environ.get("MOCK_AWS_URL", "http://127.0.0.1:8080").rstrip("/")
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, os.pardir))
NEW_BUILD = os.path.abspath(os.environ.get("NEW_BUILD", os.path.join(ROOT, "build", APP)))
POPULATOR = f"{NS}/saved/searches/" + urllib.parse.quote("Trusted Advisor Checks Lookup Populator", safe="")
INPUT = "upgrade_keys"
KEY = "AKIAUPGRADETRUSTED01"
SECRET = "mock-secret-not-real"  # one of the mock's KNOWN_SECRETS
ROLE = "arn:aws:iam::111111111111:role/mock-trusted-advisor-reader"
PROXY_USER, PROXY_PASSWORD = "e2euser", "e2e-p@ss:word"  # docker/proxy/e2e-passwd
INDEX = "aws_ta_upgrade"
MOCK_CERT = "/tmp/mockaws.pem"  # put in the container by CI's "Trust the mock's TLS certificate" step
ENDPOINT = "https://mockaws:8443"


def _docker(*args, user="root", timeout=600):
    p = subprocess.run(["docker", "exec", "-u", user, CONTAINER, *args], capture_output=True, text=True,
                       timeout=timeout)
    return p.returncode, p.stdout + p.stderr


def _release_tarball(workdir):
    local = os.environ.get("UPGRADE_FROM")
    if local:
        return local
    repo, token = os.environ.get("GITHUB_REPOSITORY"), os.environ.get("GITHUB_TOKEN")
    if not repo:
        pytest.fail("set UPGRADE_FROM, or GITHUB_REPOSITORY (and GITHUB_TOKEN) to fetch the latest release")
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "ta-upgrade-test"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(f"https://api.github.com/repos/{repo}/releases/latest", headers=headers)
    with urllib.request.urlopen(req, timeout=60) as r:
        release = json.loads(r.read())
    assets = [a for a in release["assets"] if a["name"].startswith(APP + "-") and a["name"].endswith(".tar.gz")]
    assert assets, f"release {release.get('tag_name')} has no {APP} tarball"
    path = os.path.join(workdir, assets[0]["name"])
    req = urllib.request.Request(assets[0]["url"], headers={**headers, "Accept": "application/octet-stream"})
    with urllib.request.urlopen(req, timeout=300) as r, open(path, "wb") as f:
        f.write(r.read())
    return path


def _extract(tarball, workdir):
    dest = os.path.join(workdir, "release")
    os.makedirs(dest)
    with tarfile.open(tarball) as t:
        for m in t.getmembers():
            assert not (m.name.startswith("/") or ".." in m.name.split("/")), f"unsafe member {m.name}"
        t.extractall(dest)
    app = os.path.join(dest, APP)
    assert os.path.isfile(os.path.join(app, "default", "app.conf")), f"{tarball} holds no {APP}/default/app.conf"
    return app


def _version(app_dir):
    """[launcher] version from an app directory's default/app.conf."""
    section = None
    for line in open(os.path.join(app_dir, "default", "app.conf")):
        line = line.strip()
        if line.startswith("["):
            section = line
        elif section == "[launcher]" and line.replace(" ", "").startswith("version="):
            return line.split("=", 1)[1].strip()
    raise AssertionError(f"no [launcher] version in {app_dir}")


def _wait_ready(splunk, timeout=600):
    """Three management API answers in a row, then the KV store ready."""
    deadline, good = time.time() + timeout, 0
    while time.time() < deadline and good < 3:
        try:
            st, _ = splunk.request("GET", "/services/server/info", params={"output_mode": "json"})
            good = good + 1 if st == 200 else 0
        except Exception:
            good = 0
        time.sleep(5)
    assert good >= 3, "Splunk did not come back after the restart"
    while time.time() < deadline:
        st, body = splunk.request("GET", "/services/kvstore/status", params={"output_mode": "json"})
        if st == 200 and json.loads(body)["entry"][0]["content"]["current"]["status"] == "ready":
            return
        time.sleep(5)
    raise AssertionError("KV store not ready after the restart")


def install(splunk, app_dir):
    """Replace the add-on with app_dir as an upgrade does (local/ and
    metadata/local.meta kept), trust the mock's certificate again (the app's
    certifi bundle is replaced), restart Splunk and wait for it."""
    rc, out = _docker("sh", "-c", "rm -r -f /tmp/upgrade-src && mkdir -p /tmp/upgrade-src")
    assert rc == 0, out
    p = subprocess.run(["docker", "cp", app_dir, f"{CONTAINER}:/tmp/upgrade-src/{APP}"], capture_output=True,
                       text=True, timeout=300)
    assert p.returncode == 0, p.stderr
    script = f"""
set -e
cd {APP_DIR}
find . -mindepth 1 -maxdepth 1 ! -name local ! -name metadata -exec rm -r {{}} +
find metadata -mindepth 1 ! -name local.meta -exec rm -r {{}} + 2>/dev/null || true
cp -R /tmp/upgrade-src/{APP}/. .
for f in $(find . -name cacert.pem); do cat {MOCK_CERT} >> "$f"; done
chown -R splunk:splunk .
chmod -R a+rwX .
"""
    rc, out = _docker("sh", "-c", script)
    assert rc == 0, f"installing {app_dir} failed: {out[-2000:]}"
    rc, out = _docker("/opt/splunk/bin/splunk", "restart", "--accept-license", "--answer-yes", "--no-prompt",
                      user="splunk", timeout=900)
    assert rc == 0, f"splunk restart failed: {out[-2000:]}"
    _wait_ready(splunk)
    st, body = splunk.request("GET", f"/services/apps/local/{APP}", params={"output_mode": "json"})
    assert st == 200, f"{APP} not installed after the swap: {st} {body[:300]}"
    return json.loads(body)["entry"][0]["content"].get("version")


def _mock(path):
    with urllib.request.urlopen(MOCK_URL + path, timeout=30) as r:
        return json.loads(r.read())


def _calls():
    """Every mock call signed with the input's key, or with credentials issued to it."""
    requests = _mock("/_mock/requests")
    issued = {r["issued"]["AccessKeyId"] for r in requests
              if r.get("operation") == "AssumeRole" and r.get("access_key_id") == KEY and r.get("issued")}
    return [r for r in requests if r.get("access_key_id") in ({KEY} | issued)]


def proxy_log():
    out = subprocess.run(["docker", "logs", PROXY_CONTAINER], capture_output=True, text=True, timeout=60)
    rows = []
    for line in (out.stdout + "\n" + out.stderr).splitlines():
        if line.startswith("PROXYLOG "):
            rows.append(dict(kv.split("=", 1) for kv in line.split()[1:] if "=" in kv))
    return rows


def _ip(container):
    out = subprocess.run(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}",
                          container], capture_output=True, text=True, timeout=30)
    return out.stdout.split()[0]


def _events(splunk):
    """{check_id: events indexed} read back through the app's search-time field alias."""
    rows = splunk.search(f"search index={INDEX} earliest=0 | stats count by check_id", earliest="0", count=1000)
    return {r["check_id"]: int(r["count"]) for r in rows if r.get("check_id")}


def _wait(cond, timeout, step=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        got = cond()
        if got:
            return got
        time.sleep(step)
    return cond()


def _run_once(splunk, want_checks, calls_before):
    """Make sure the input is enabled (creating it already started one run;
    interval 3600, so no second), wait for the run to finish (every check
    indexed once more, then a quiet period for anything late or doubled),
    disable it, and return the calls it made."""
    st, body = splunk.request("POST", f"{INPUTS}/{INPUT}/enable")
    assert st == 200, f"enable {INPUT} -> {st}: {body[:300]}"
    before = sum(_events(splunk).values())
    _wait(lambda: sum(_events(splunk).values()) >= before + want_checks, 240)
    time.sleep(20)
    splunk.request("POST", f"{INPUTS}/{INPUT}/disable")
    return _calls()[calls_before:]


def _log(splunk):
    hits = splunk.search('search index=_internal earliest=-30m (source=*ta-aws-trusted-advisor* OR source=*ta_aws_trusted_advisor* '
                         f'OR (sourcetype=splunkd component=ExecProcessor "{APP}")) | head 30 | table _raw source',
                         earliest="-30m", count=30)
    return "\n".join("  {} {}".format(h.get("source", ""), h.get("_raw", "")[:300]) for h in hits)


def _oneshot(splunk, app, spl):
    st, body = splunk.request("POST", f"/servicesNS/admin/{app}/search/jobs/oneshot",
                              data={"search": spl, "output_mode": "json", "count": 0})
    try:
        parsed = json.loads(body)
    except ValueError:
        parsed = {}
    return st, parsed.get("results", []), parsed.get("messages", body[:600])


def _getchecks(splunk, app, spl="| getchecks"):
    """Run a search that calls getchecks; its rows, messages and the AWS calls it made
    (from the mock's log, which getchecks never consults)."""
    calls_from, log_from = len(_calls()), len(proxy_log())
    st, rows, messages = _oneshot(splunk, app, spl)
    time.sleep(3)
    return {"status": st, "rows": rows, "messages": messages, "calls": _calls()[calls_from:],
            "proxy_log": [r for r in proxy_log()[log_from:] if "mockaws" in r.get("url", "")]}


def _check_rows(rows):
    return sorted((r.get("id"), r.get("name"), r.get("category"), r.get("description")) for r in rows)


def _conf(splunk, path):
    return splunk.get_json(path)["entry"][0]["content"]


@pytest.fixture(scope="module")
def upgrade(splunk):
    release_skip.skip_if_build_is_release()  # this build IS the latest release: nothing to upgrade from
    assert os.path.isfile(os.path.join(NEW_BUILD, "default", "app.conf")), f"no build at {NEW_BUILD}"
    work = tempfile.mkdtemp(prefix="upgrade_")
    release_dir = _extract(_release_tarball(work), work)
    out = {"release_version": _version(release_dir), "new_version": _version(NEW_BUILD)}
    out["checks_full"] = _mock("/_mock/dataset")["support"]["checks"]
    checks = [c["id"] for c in out["checks_full"]]
    out["checks"] = checks

    st, body = splunk.request("POST", "/services/data/indexes", data={"name": INDEX})
    assert st in (200, 201, 409), f"create index -> {st}: {body[:300]}"
    try:
        # 1-2: the release, configured through its own handlers.
        out["installed_release"] = install(splunk, release_dir)
        for stanza in ("support", "sts"):
            st, body = splunk.request("POST", ENDPOINTS, data={"name": stanza, "endpoint_url": ENDPOINT})
            if st == 409:
                st, body = splunk.request("POST", f"{ENDPOINTS}/{stanza}", data={"endpoint_url": ENDPOINT})
            assert st in (200, 201), f"endpoint override [{stanza}] -> {st}: {body[:300]}"
        st, body = splunk.request("POST", LOGGING, params={"output_mode": "json"}, data={"loglevel": "DEBUG"})
        assert st == 200, f"save the Logging tab with the release -> {st}: {body[:400]}"
        st, body = splunk.request("POST", SETTINGS, params={"output_mode": "json"}, data={
            "proxy_enabled": "0", "proxy_type": "http", "proxy_url": "proxy", "proxy_port": "3129",
            "proxy_username": PROXY_USER, "proxy_password": PROXY_PASSWORD, "proxy_rdns": "0"})
        assert st == 200, f"save the Proxy tab with the release -> {st}: {body[:400]}"
        calls_before = len(_calls())
        st, body = splunk.request("POST", HANDLER, data={
            "name": INPUT, "interval": "3600", "index": INDEX, "aws_access_key": KEY,
            "aws_secret_key": SECRET, "role_arn": ROLE})
        assert st in (200, 201), f"create {INPUT} with the release -> {st}: {body[:400]}"
        out["release_calls"] = _run_once(splunk, len(checks), calls_before)
        out["release_events"] = _events(splunk)
        out["release_log"] = _log(splunk)
        out["release_getchecks"] = _getchecks(splunk, APP)

        # 3: this build over it.
        out["installed_new"] = install(splunk, NEW_BUILD)
        st, body = splunk.request("POST", SETTINGS_CONF, data={"proxy_enabled": "1"})
        assert st == 200, f"tick Enable -> {st}: {body[:300]}"
        log_from, calls_before = len(proxy_log()), len(_calls())
        out["new_calls"] = _run_once(splunk, len(checks), calls_before)
        out["proxy_log"] = [r for r in proxy_log()[log_from:] if "mockaws" in r.get("url", "")]
        out["new_events"] = _events(splunk)
        out["new_log"] = _log(splunk)
        # 4: the checks list, after the upgrade.
        out["inputs_listed"] = [e["name"] for e in splunk.entries(HANDLER, count=0)]
        out["getchecks"] = {app: _getchecks(splunk, app) for app in (APP, "search")}
        populator = _conf(splunk, POPULATOR).get("search", "")
        assert "getchecks" in populator and "outputlookup" in populator, populator
        out["lookup_before"] = _oneshot(splunk, APP, "| inputlookup trusted_advisor_checks")[1]
        out["populator"] = _getchecks(splunk, APP, populator)
        out["lookup_after"] = _oneshot(splunk, APP, "| inputlookup trusted_advisor_checks")[1]
        out["input"] = _conf(splunk, f"{HANDLER}/{INPUT}")
        out["logging"] = _conf(splunk, LOGGING_CONF)
        out["ips"] = {"splunk": _ip(CONTAINER), "proxy": _ip(PROXY_CONTAINER)}
        yield out
    finally:
        splunk.request("POST", f"{INPUTS}/{INPUT}/disable")
        splunk.request("DELETE", f"{HANDLER}/{INPUT}")
        splunk.request("POST", SETTINGS, params={"output_mode": "json"}, data={
            "proxy_enabled": "0", "proxy_type": "http", "proxy_url": "", "proxy_port": "",
            "proxy_username": "", "proxy_password": "", "proxy_rdns": "0"})
        splunk.request("POST", LOGGING, params={"output_mode": "json"}, data={"loglevel": "INFO"})
        for stanza in ("support", "sts"):
            splunk.request("DELETE", f"{ENDPOINTS}/{stanza}")
        if _version(NEW_BUILD) != (out.get("installed_new") or ""):
            install(splunk, NEW_BUILD)  # never leave the release installed


def _diag(u):
    def show(calls):
        return [(c.get("operation"), c.get("access_key_id"), c.get("client"), c.get("signed_with"), c.get("error"))
                for c in calls][:8]
    return (f"\nrelease {u['release_version']} -> build {u['new_version']}"
            f"\nrelease calls: {show(u.get('release_calls', []))}"
            f"\nnew calls: {show(u.get('new_calls', []))}"
            f"\nproxy log: {[(r.get('status'), r.get('method'), r.get('url'), r.get('user')) for r in u.get('proxy_log', [])][:6]}"
            f"\nevents: release {u.get('release_events')} new {u.get('new_events')}"
            f"\nrelease log:\n{u.get('release_log', '')}\nnew log:\n{u.get('new_log', '')}")


def test_each_version_was_really_installed(upgrade):
    assert upgrade["installed_release"] == upgrade["release_version"], _diag(upgrade)
    assert upgrade["installed_new"] == upgrade["new_version"], _diag(upgrade)
    assert upgrade["release_version"] != upgrade["new_version"], "release and build have the same version"


def test_the_release_collected_with_the_stored_keys(upgrade):
    # Precondition for everything below: the release really stored a secret and a
    # role, ran and indexed one event per check.
    calls = upgrade["release_calls"]
    assert calls, "the release made no AWS call" + _diag(upgrade)
    assert {c.get("signed_with") for c in calls if c.get("operation") == "AssumeRole"} == {SECRET}, _diag(upgrade)
    assert [c for c in calls if c.get("operation") == "DescribeTrustedAdvisorChecks"], _diag(upgrade)
    assert upgrade["release_events"] == {c: 1 for c in upgrade["checks"]}, _diag(upgrade)


def test_new_code_assumes_the_role_with_the_secret_the_release_stored(upgrade):
    calls = upgrade["new_calls"]
    assumes = [c for c in calls if c.get("operation") == "AssumeRole"]
    assert assumes, "the upgraded input never called STS AssumeRole" + _diag(upgrade)
    assert {c.get("signed_with") for c in assumes} == {SECRET}, _diag(upgrade)
    assert {c["params"].get("RoleArn") for c in assumes} == {ROLE}, _diag(upgrade)
    assert not [c for c in calls if c.get("error")], _diag(upgrade)


def test_new_code_collects_with_the_credentials_issued_for_the_role(upgrade):
    support = [c for c in upgrade["new_calls"] if c.get("service") == "AWSSupport_20130415"]
    assert support, "no Support call from the upgraded input" + _diag(upgrade)
    assert all(c["access_key_id"].startswith("ASIAMOCK") and c.get("session_token") for c in support), _diag(upgrade)
    assert all((c.get("signed_with") or "").startswith("mock-temp-secret-") for c in support), _diag(upgrade)


def test_new_code_uses_the_proxy_password_the_release_stored(upgrade):
    calls = upgrade["new_calls"]
    assert {c.get("client") for c in calls} == {upgrade["ips"]["proxy"]}, (
        f"expected every call from the proxy {upgrade['ips']['proxy']}" + _diag(upgrade))
    tunnels = [r for r in upgrade["proxy_log"] if r.get("method") == "CONNECT" and r.get("user") == PROXY_USER]
    assert tunnels and all(r.get("status", "").endswith("/200") for r in tunnels), _diag(upgrade)


def test_the_release_run_did_not_use_the_proxy(upgrade):
    # Control for the one above: with Enable unticked the release went direct, so
    # "from the proxy" after the upgrade is the tick's doing and not a leftover.
    assert {c.get("client") for c in upgrade["release_calls"]} == {upgrade["ips"]["splunk"]}, _diag(upgrade)


def test_new_run_indexes_each_check_exactly_once(upgrade):
    # No checkpoint by design: every run emits every check. The upgrade must not
    # double that (a second copy of the input, or a retried run).
    want = {c: 2 for c in upgrade["checks"]}
    assert upgrade["new_events"] == want, f"expected one event per check from each run: {want}" + _diag(upgrade)


def test_input_kept_its_name_and_fields(upgrade):
    content = upgrade["input"]
    assert content.get("index") == INDEX and content.get("interval") == "3600", content
    assert content.get("role_arn") == ROLE, content
    # Encrypted fields are never handed back in clear.
    assert SECRET not in json.dumps(content) and KEY not in json.dumps(content), "a stored key came back in clear"


def test_logging_tab_survived(upgrade):
    assert upgrade["logging"].get("loglevel") == "DEBUG", upgrade["logging"]



# `| getchecks` after the upgrade: the input's stored secret and role, the stored proxy
# password, every check listed, and the lookup the dashboards read filled from it.

def _gdiag(g):
    return (f"\nstatus {g['status']} messages {g['messages']}\nrows {g['rows'][:4]}"
            f"\ncalls {[(c.get('operation'), c.get('access_key_id'), c.get('client'), c.get('signed_with'), c.get('error')) for c in g['calls']][:8]}"
            f"\nproxy {[(r.get('status'), r.get('method'), r.get('user')) for r in g['proxy_log']][:4]}")


def _assert_getchecks_used_the_stored_role(g, u):
    assumes = [c for c in g["calls"] if c.get("operation") == "AssumeRole"]
    assert assumes and {c.get("access_key_id") for c in assumes} == {KEY}, _gdiag(g) + f"\ninputs {u['inputs_listed']}"
    assert {c.get("signed_with") for c in assumes} == {SECRET}, _gdiag(g)
    assert {c["params"].get("RoleArn") for c in assumes} == {ROLE}, _gdiag(g)
    listed = [c for c in g["calls"] if c.get("operation") == "DescribeTrustedAdvisorChecks"]
    assert listed, "getchecks never asked for the checks" + _gdiag(g)
    assert all(c["access_key_id"].startswith("ASIAMOCK") and c.get("session_token") for c in listed), _gdiag(g)
    assert not [c for c in g["calls"] if c.get("error")], _gdiag(g)


def test_the_release_getchecks_listed_the_checks_directly(upgrade):
    # Control: the same search with the released code and the proxy off works, and
    # went direct, so a pass below is about the upgrade and the proxy, not the harness.
    g, u = upgrade["release_getchecks"], upgrade
    assert g["status"] == 200 and _check_rows(g["rows"]) == _check_rows(u["checks_full"]), _gdiag(g)
    _assert_getchecks_used_the_stored_role(g, u)
    assert {c.get("client") for c in g["calls"]} == {u["ips"]["splunk"]}, _gdiag(g)


@pytest.mark.parametrize("app", [APP, "search"])
def test_getchecks_lists_every_check_after_the_upgrade(upgrade, app):
    g = upgrade["getchecks"][app]
    assert g["status"] == 200 and g["rows"], f"| getchecks from {app} returned no rows" + _gdiag(g)
    assert _check_rows(g["rows"]) == _check_rows(upgrade["checks_full"]), _gdiag(g)


@pytest.mark.parametrize("app", [APP, "search"])
def test_getchecks_signs_with_the_role_the_release_stored(upgrade, app):
    _assert_getchecks_used_the_stored_role(upgrade["getchecks"][app], upgrade)


@pytest.mark.parametrize("app", [APP, "search"])
def test_getchecks_uses_the_proxy_password_the_release_stored(upgrade, app):
    g = upgrade["getchecks"][app]
    assert g["calls"] and {c.get("client") for c in g["calls"]} == {upgrade["ips"]["proxy"]}, _gdiag(g)
    tunnels = [r for r in g["proxy_log"] if r.get("method") == "CONNECT" and r.get("user") == PROXY_USER]
    assert tunnels and all(r.get("status", "").endswith("/200") for r in tunnels), _gdiag(g)


def test_shipped_populator_search_fills_the_checks_lookup(upgrade):
    want = _check_rows(upgrade["checks_full"])
    # Control: before the run the lookup is the shipped file, not the mock's checks.
    assert _check_rows(upgrade["lookup_before"]) != want, upgrade["lookup_before"][:3]
    g = upgrade["populator"]
    assert g["status"] == 200 and _check_rows(g["rows"]) == want, _gdiag(g)
    assert _check_rows(upgrade["lookup_after"]) == want, upgrade["lookup_after"][:5]
