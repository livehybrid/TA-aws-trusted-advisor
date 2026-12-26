"""Reading the Proxy tab: solnlib's get_proxy_dict, and every way it fails, refuses.

No Splunk. The solnlib and splunklib used here are the copies the build
bundled (output/<app>/lib), so this runs the get_proxy_dict the add-on ships.
Only the conf transport is faked: solnlib.conf_manager.ConfManager is replaced
by a stub that answers or fails the way splunkd does (no such conf, no such
stanza, a password placeholder with no stored secret, an HTTP error, no
connection at all). get_proxy_dict turns each of these into its own
ConfManagerException or ConfStanzaNotExistException; the add-on must turn
every one into a refusal, never into "no proxy".

Every refusal case has a positive control with the same stub and readable
settings, and the read itself is watched through a spy on get_proxy_dict, so
"no client was built" cannot pass because the stub never answers or because
something other than get_proxy_dict did the reading.

common.support_client (the input's and getchecks' only way to an AWS client)
is driven with boto3 stubbed: a refusal must raise ProxyUnusable and ask for
no client at all. tests/test_proxy_fail_closed.py proves the decrypt failure
end to end.
"""
from __future__ import annotations

import importlib
import os
import sys
import types

import pytest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir)
BIN = os.path.abspath(os.path.join(ROOT, "package", "bin"))
APP = "TA-aws-trusted-advisor"
CONF = "ta_aws_trusted_advisor_settings"
REALM = f"__REST_CREDENTIAL__#{APP}#configs/conf-{CONF}"
# The packaged app's own lib/: CI unpacks the shipped tarball into stage/<app> (APP_DIR
# says where); a local ucc-gen build leaves it in output/<app>.
_BUILT = os.environ.get("APP_DIR") or next(
    (d for d in (os.path.join(ROOT, "stage", APP), os.path.join(ROOT, "output", APP)) if os.path.isdir(d)),
    os.path.join(ROOT, "output", APP))
LIB = os.path.abspath(os.path.join(_BUILT, "lib"))
AS_SHIPPED = {"proxy_enabled": "", "proxy_type": "http", "proxy_url": "", "proxy_port": "",
              "proxy_username": "", "proxy_password": "", "proxy_rdns": ""}
FAILURES = ["connect", "conf", "stanza", "decrypt", "http"]


class _World:
    """What the stubbed transport returns or raises, and what was asked of it."""
    failure = None
    stanza = None
    realms = []
    clients = []


@pytest.fixture(scope="module")
def solnlib_cm():
    if not os.path.isdir(os.path.join(LIB, "solnlib")):
        if os.environ.get("CI"):
            pytest.fail(f"no bundled solnlib at {LIB}: unpack the packaged tarball into stage/ (or set APP_DIR)")
        pytest.skip(f"no bundled solnlib at {LIB} (build the add-on first)")
    sys.dont_write_bytecode = True  # never leave .pyc in the build or under package/bin
    sys.path.insert(0, LIB)
    try:
        cm = importlib.import_module("solnlib.conf_manager")
        creds = importlib.import_module("solnlib.credentials")
        yield cm, creds
    finally:
        sys.path.remove(LIB)


@pytest.fixture(scope="module")
def common(solnlib_cm):
    stubs = {name: types.ModuleType(name) for name in (
        "splunk", "splunk.entity", "splunk.rest", "boto3", "botocore", "botocore.exceptions")}
    stubs["botocore.exceptions"].EndpointConnectionError = type("EndpointConnectionError", (Exception,), {})
    stubs["botocore.exceptions"].ClientError = type("ClientError", (Exception,), {})
    stubs["boto3"].client = _client
    saved = {k: sys.modules.get(k) for k in stubs}
    sys.modules.update(stubs)
    sys.path.insert(0, BIN)
    try:
        yield importlib.import_module("common")
    finally:
        sys.path.remove(BIN)
        for mod in ("common", "aws_proxy", "aws_endpoint", "botocore_socks"):
            sys.modules.pop(mod, None)
        for k, v in saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v


class _FakeClient:
    class meta:
        class config:
            proxies = None


def _client(service, **kw):
    _World.clients.append(service)
    return _FakeClient()


@pytest.fixture(autouse=True)
def world(solnlib_cm, monkeypatch):
    cm, creds = solnlib_cm
    _World.failure, _World.stanza, _World.realms, _World.clients = None, dict(AS_SHIPPED), [], []

    class ConfFile:
        def get(self, name, only_current_app=False):
            if _World.failure == "stanza":
                raise cm.ConfStanzaNotExistException(f"Stanza: {name} does not exist in {CONF}.conf")
            if _World.failure == "decrypt":
                raise creds.CredentialNotExistException(f"Failed to get password of realm={REALM}, user={name}.")
            return dict(_World.stanza)

    class ConfManager:
        def __init__(self, session_key, app, realm=None, **kw):
            if _World.failure == "connect":
                raise ConnectionRefusedError(111, "Connection refused")
            _World.realms.append((session_key, app, realm))

        def get_conf(self, name, refresh=False):
            assert name == CONF, name
            if _World.failure == "conf":
                raise cm.ConfManagerException(f"Config file: {name} does not exist.")
            if _World.failure == "http":
                raise OSError("splunkd returned 503")
            return ConfFile()

    monkeypatch.setattr(cm, "ConfManager", ConfManager)
    calls = []
    real = cm.get_proxy_dict

    def spy(*args, **kwargs):
        calls.append((args[1:], kwargs))
        return real(*args, **kwargs)

    monkeypatch.setattr(cm, "get_proxy_dict", spy)
    _World.get_proxy_dict_calls = calls
    yield _World


@pytest.mark.parametrize("failure", FAILURES)
def test_unreadable_settings_refuse_before_any_client(common, world, failure):
    world.failure = failure
    with pytest.raises(common.ProxyUnusable) as e:
        common.support_client("key", "AKIA", "secret", role_arn="arn:aws:iam::1:role/r")
    assert "cannot read the [proxy] stanza" in str(e.value)
    assert world.get_proxy_dict_calls, "the settings were not read through get_proxy_dict"
    assert world.clients == [], f"an AWS client was built after a {failure} failure: {world.clients}"


@pytest.mark.parametrize("failure,cause", [
    ("connect", "ConnectionRefusedError"), ("conf", "Config file"), ("stanza", "does not exist"),
    ("decrypt", "CredentialNotExistException"), ("http", "splunkd returned 503")])
def test_read_failures_are_errors_not_no_proxy(common, world, failure, cause):
    world.failure = failure
    with pytest.raises(common.ProxySettingsError) as e:
        common.read_proxy_settings("key")
    # The underlying failure, which get_proxy_dict replaces with its own, is in the reason.
    assert cause in str(e.value), str(e.value)


def test_enabled_but_unusable_refuses_before_any_client(common, world):
    world.stanza = {**AS_SHIPPED, "proxy_enabled": "1", "proxy_port": "3128"}  # no host
    with pytest.raises(common.ProxyUnusable) as e:
        common.support_client("key", "AKIA", "secret")
    assert "no host" in str(e.value)
    assert world.clients == []


def test_never_configured_builds_the_client_direct(common, world):
    # Positive control for the refusals above: the same stubs, readable settings.
    assert common.read_proxy_settings("key") == AS_SHIPPED
    common.support_client("key", "AKIA", "secret", role_arn="")
    assert world.clients == ["support"]


def test_reads_through_get_proxy_dict_with_the_settings_realm(common, world):
    common.read_proxy_settings("the-session-key")
    assert world.get_proxy_dict_calls == [(("the-session-key", APP, CONF), {})], world.get_proxy_dict_calls
    # The realm the Proxy tab's handler stores the password under, so it decrypts.
    assert world.realms == [("the-session-key", APP, REALM)], world.realms


def test_disabled_flag_and_eai_keys_dropped_enable_kept(common, world):
    world.stanza = {**AS_SHIPPED, "proxy_enabled": "0", "disabled": "1", "eai:access": {"app": APP},
                    "eai:appName": APP, "eai:userName": "nobody"}
    got = common.read_proxy_settings("key")
    assert got == {**AS_SHIPPED, "proxy_enabled": "0"}, got


def test_refusal_is_a_collector_setup_failure(common):
    # The input stops on CollectorSetupFailed (logged, nothing written); the
    # getchecks command turns it into the search's error.
    assert issubclass(common.ProxyUnusable, common.CollectorSetupFailed)
    assert issubclass(common.AssumeRoleFailed, common.CollectorSetupFailed)
