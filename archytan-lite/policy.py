"""The starter policy `hermes archytan setup` writes.

Deliberately tight. Hermes can read and write inside one workspace, run a
short list of programs that don't execute other code, search the web,
fetch https pages from the hosts named at setup (none unless some are
named), keep memory and delegate to subagents (which run in the same
process, behind the same gate). Everything else is refused until you add
it: running code (python, node, execute_code), deleting files, pushing,
the browser, MCP servers, other plugins' tools, new cron jobs, editing
skills, and kanban tasks (another profile's worker picks those up, and
that profile may not have this plugin). Every action absent from the file
is refused for every role; there is no catch-all.

Fetching isn't open to every host because the gate decides a fetch on its
host alone: with https/* granted, whatever Hermes puts in a URL's path or
query string can reach any server at all.
"""

from __future__ import annotations

import json
import re

from . import mapping

ROLE = "hermes_agent"
SCHEMA = "https://high-archy.tech/schemas/policy.v1.json"

# None of these runs a program or script it's handed. Interpreters, `find`
# (-exec), `xargs`, `sed` and `awk` are left out because each can.
STARTER_PROGRAMS = (
    "ls", "pwd", "cat", "head", "tail", "wc", "grep", "rg", "sort", "uniq",
    "diff", "echo", "printf", "date", "true", "false", "which", "file",
    "stat", "du", "tree", "mkdir", "touch", "cp", "mv",
    "git/status", "git/diff", "git/log", "git/show", "git/branch",
    "git/add", "git/commit", "git/switch", "git/fetch", "git/rev-parse",
)


def _rule(action: str, *, roles=None, ids=None, per_minute: int | None = None) -> dict:
    rule: dict = {"action": action}
    if ids is None:
        rule["allowed_roles"] = list(roles or [ROLE])
    else:
        rule["grants"] = [{"roles": list(roles or [ROLE]), "resource_ids": list(ids)}]
    if per_minute:
        rule["assertions"] = {"max_per_window": per_minute, "window_seconds": 60}
    return rule


def workspace_pattern(workspace: str, style: str) -> str:
    sep = "\\" if style == "windows" else "/"
    return workspace.rstrip("\\/") + sep + "**" if workspace.rstrip("\\/") else sep + "**"


_NOT_A_HOST = re.compile(r"[/\\:@*?#\s]")


def fetch_resource(host: object) -> str:
    """The web.fetch resource that lets Hermes fetch https pages from
    ``host``: ``https/docs.python.org``. It comes from the same function the
    plugin names a fetch with when it checks one, so a grant written here
    matches the checks it's meant for (lower case, IDNA for non-ASCII
    names). A host is a plain name: no scheme, path, port, user or wildcard.
    Raises ValueError for anything else.
    """
    h = host.strip() if isinstance(host, str) else ""
    rid = mapping._url_id(f"https://{h}/") if h and not _NOT_A_HOST.search(h) else None
    if rid is None:
        raise ValueError(f"give a host name such as docs.python.org, not {host!r}")
    return rid


def starter(workspace: str, style: str, fetch_hosts=()) -> dict:
    """The starter policy for ``workspace``. Hermes may fetch https pages
    only from ``fetch_hosts``; with none, the policy has no web.fetch rule,
    and the gate refuses an action that has no rule."""
    ws = workspace_pattern(workspace, style)
    fetch = list(dict.fromkeys(fetch_resource(h) for h in fetch_hosts))
    actions = [
        _rule("file.read", ids=[ws]),
        _rule("file.write", ids=[ws], per_minute=120),
        _rule("shell.run", ids=STARTER_PROGRAMS, per_minute=60),
        _rule("shell.process"),
        _rule("web.search", per_minute=30),
    ]
    if fetch:
        actions.append(_rule("web.fetch", ids=fetch, per_minute=60))
    actions += [
        _rule("memory.write", per_minute=30),
        _rule("agent.delegate", per_minute=10),
        _rule("media.generate", per_minute=10),
        _rule("cron.manage", ids=["list"]),
    ]
    return {"$schema": SCHEMA, "version": 1, "actions": actions}


def dumps(policy: dict) -> str:
    return json.dumps(policy, indent=2) + "\n"


def grants_pattern(path, pattern: str) -> bool:
    """True when the policy file at ``path`` names ``pattern`` in any grant."""
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        return any(pattern in g.get("resource_ids", [])
                   for rule in doc.get("actions", []) for g in rule.get("grants", []))
    except (OSError, ValueError, AttributeError, TypeError):
        return False
