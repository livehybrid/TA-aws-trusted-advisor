"""The skip rule of release_skip.py, against a fake GitHub API. No Splunk needed."""
import pytest

import release_skip as rs

COMMIT = "a" * 40
OTHER = "b" * 40
TAGOBJ = "c" * 40


def api(annotated=False, tag_commit=COMMIT):
    def get(path, token=None):
        if path.endswith("/releases/latest"):
            return {"tag_name": "v1.2.3"}
        if path.endswith("/git/ref/tags/v1.2.3"):
            return {"object": {"type": "tag", "sha": TAGOBJ} if annotated else {"type": "commit", "sha": tag_commit}}
        if path.endswith(f"/git/tags/{TAGOBJ}"):
            return {"object": {"type": "commit", "sha": tag_commit}}
        raise AssertionError(path)
    return get


def test_same_commit_skips_with_the_release_in_the_message():
    msg = rs.skip_reason("o/r", COMMIT, get=api())
    assert msg == "Upgrade test skipped: this build is release v1.2.3 (commit aaaaaaa); nothing to upgrade from"


def test_annotated_tag_is_dereferenced():
    assert rs.skip_reason("o/r", COMMIT, get=api(annotated=True)) is not None


def test_different_commit_runs_the_test():
    assert rs.skip_reason("o/r", OTHER, get=api()) is None
    assert rs.skip_reason("o/r", OTHER, get=api(annotated=True)) is None


def test_a_prefix_or_the_tag_object_sha_is_not_the_commit():
    assert rs.skip_reason("o/r", COMMIT[:7], get=api()) is None
    assert rs.skip_reason("o/r", TAGOBJ, get=api(annotated=True)) is None


def test_unresolvable_release_runs_the_test():
    def boom(path, token=None):
        raise OSError("no network")
    assert rs.skip_reason("o/r", COMMIT, get=boom) is None


def test_no_repo_or_no_build_never_skips():
    assert rs.skip_reason("", COMMIT, get=api()) is None
    assert rs.skip_reason("o/r", None, get=api()) is None


def test_the_fixture_helper_is_a_visible_skip_and_writes_the_summary(tmp_path, monkeypatch):
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_REPOSITORY", "o/r")
    monkeypatch.setenv("GITHUB_SHA", COMMIT)
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    with pytest.raises(pytest.skip.Exception) as e:
        rs.skip_if_build_is_release(get=api())
    assert "this build is release v1.2.3 (commit aaaaaaa)" in str(e.value)
    assert "this build is release v1.2.3 (commit aaaaaaa)" in summary.read_text()


def test_the_fixture_helper_returns_quietly_for_another_commit(tmp_path, monkeypatch):
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_REPOSITORY", "o/r")
    monkeypatch.setenv("GITHUB_SHA", OTHER)
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    rs.skip_if_build_is_release(get=api())
    assert not summary.exists()
