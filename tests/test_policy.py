"""The starter policy setup writes: fetching is open only to the hosts named
at setup, and a grant for a host matches the check the plugin makes."""

import argparse

import pytest

from conftest import plugin_pkg

policy = plugin_pkg.policy
mapping = plugin_pkg.mapping
commands = plugin_pkg.commands
provision = plugin_pkg.provision

WS = "/home/hermes/project"
CTX = mapping.Context(workspace=WS, style="posix", home=None, resolve_links=False)


def _rule(pol, action):
    return next((r for r in pol["actions"] if r["action"] == action), None)


def test_the_starter_policy_fetches_from_no_host_unless_one_is_named():
    pol = policy.starter(WS, "posix")
    # No rule at all: the gate refuses an action that isn't in the file.
    assert _rule(pol, "web.fetch") is None


def test_named_hosts_are_the_whole_fetch_grant():
    rule = _rule(policy.starter(WS, "posix", ["docs.python.org", "GitHub.com", "docs.python.org"]), "web.fetch")
    assert rule["grants"] == [{"roles": [policy.ROLE],
                               "resource_ids": ["https/docs.python.org", "https/github.com"]}]
    assert rule["assertions"] == {"max_per_window": 60, "window_seconds": 60}


@pytest.mark.parametrize("url,host", [
    ("https://docs.python.org/3/library/re.html?q=1", "docs.python.org"),
    ("https://GITHUB.com/a/b", "github.com"),
    ("https://bücher.example/", "bücher.example"),
])
def test_a_host_grant_names_a_fetch_exactly_as_the_plugin_checks_it(url, host):
    plan = mapping.plan_for("web_extract", {"urls": [url]}, CTX)
    assert [c.resource_id for c in plan.checks] == [policy.fetch_resource(host)]


@pytest.mark.parametrize("bad", [
    "", "  ", None, "https://docs.python.org", "docs.python.org/3", "*.python.org", "*",
    "example.com:8443", "user@example.com", "a b.example", "[::1]",
])
def test_a_fetch_host_is_a_plain_host_name(bad):
    with pytest.raises(ValueError):
        policy.fetch_resource(bad)


def test_setup_refuses_a_bad_fetch_host_before_touching_docker(tmp_path, monkeypatch):
    monkeypatch.setattr(provision, "require_docker", lambda: pytest.fail("setup reached docker"))
    parser = argparse.ArgumentParser()
    commands._setup_argparse(parser)
    ws = tmp_path / "project"
    ws.mkdir()
    args = parser.parse_args(["setup", "--workspace", str(ws),
                              "--fetch-host", "docs.python.org", "--fetch-host", "https://evil.example/x"])
    with pytest.raises(provision.SetupError, match="--fetch-host"):
        commands.run_setup(None, tmp_path / "data", args)
