from __future__ import annotations

import json
import re
import subprocess
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

from helpers import CHECKUP, CheckupTest

sys.path.insert(0, str(CHECKUP.parent))

from repo_checkup import settings, tools  # noqa: E402

PROTECTION, RULES = "branches/main/protection", "rules/branches/main?per_page=100"
WORKFLOW, FORKS = "actions/permissions/workflow", "actions/permissions/fork-pr-contributor-approval"
ACTIONS = "actions/permissions"
RUNNERS, ALERTS, REPORTING = "actions/runners?per_page=100", "vulnerability-alerts", "private-vulnerability-reporting"
KEYS, HOOKS, POLICY, ISSUES = "keys?per_page=100", "hooks?per_page=100", "graphql", "graphql-issues"
BRANCH, RULE = "branches/main", "graphql-rule"
ALERT_LIST, PEOPLE = "dependabot/alerts?per_page=1", "collaborators?permission=push&per_page=100"
RELEASES, IMMUTABLE = "releases?per_page=30", "immutable-releases"
DRAFTS, REPORTS = "security-advisories?state=draft&per_page=100", "security-advisories?state=triage&per_page=100"
RIGHTS = "X-Oauth-Scopes: gist, read:org, repo, workflow\r\n"
SCANNING = {"secret_scanning": {"status": "enabled"}, "secret_scanning_push_protection": {"status": "enabled"}}
REPOSITORY = {
    "id": 42, "full_name": "Owner/project", "default_branch": "main", "visibility": "public", "archived": False,
    "security_and_analysis": SCANNING, "permissions": {"admin": True},
}
READER = {"id": 7, "title": "reader", "read_only": True}
WRITER = {"id": 8, "title": "robot", "read_only": False}
HOOK = {"id": 9, "active": True, "config": {"url": "https://example.com/hook", "insecure_ssl": "0"}}
NOT_FOUND = (404, {"message": "Not Found"})
UNPROTECTED = (404, {"message": "Branch not protected"})
UPGRADE = (403, {"message": "Upgrade to GitHub Pro or make this repository public to enable this feature."})
NO_ALERTS = (403, {"message": "Dependabot alerts are disabled for this repository."})


def policy(value, **beside):
    return 200, {"data": {"repository": {"isSecurityPolicyEnabled": value}}, **beside}


def rule(value, **beside):
    value = value and {"requiresCodeOwnerReviews": False, **value}
    return 200, {"data": {"repository": {"defaultBranchRef": {"refUpdateRule": value}}}, **beside}


def open_issues(*issues, more=False, visibility="PUBLIC", **beside):
    page = {"pageInfo": {"hasNextPage": more, "endCursor": f"after-{len(issues)}" if issues else None}, "nodes": list(issues)}
    return 200, {"data": {"repository": {"visibility": visibility, "nameWithOwner": "Owner/project", "issues": page}}, **beside}


def protected(classic):
    return 200, {"name": "main", "protected": True, "protection": {"enabled": classic}}


GOOD = {
    "": (200, REPOSITORY),
    PROTECTION: (200, {"allow_force_pushes": {"enabled": False}, "enforce_admins": {"enabled": True}}),
    RULES: (200, []),
    ACTIONS: (200, {"enabled": True}),
    WORKFLOW: (200, {"default_workflow_permissions": "read", "can_approve_pull_request_reviews": False}),
    FORKS: (200, {"approval_policy": "first_time_contributors"}),
    RUNNERS: (200, {"total_count": 0, "runners": []}),
    ALERTS: (204, None),
    REPORTING: (200, {"enabled": True}),
    KEYS: (200, [READER]),
    HOOKS: (200, [HOOK]),
    POLICY: policy(True),
    ISSUES: open_issues(),
    PEOPLE: (200, {"people": 1}),
    RELEASES: (200, {"releases": 1}),
    IMMUTABLE: (200, {"enabled": True, "enforced_by_owner": False}),
    DRAFTS: (200, [], RIGHTS),
    REPORTS: (200, [], RIGHTS),
}
OFF = {
    "": (200, {**REPOSITORY, "security_and_analysis": {name: {"status": "disabled"} for name in SCANNING}}),
    PROTECTION: UNPROTECTED,
    ACTIONS: (200, {"enabled": False}),
    WORKFLOW: (200, {"default_workflow_permissions": "write", "can_approve_pull_request_reviews": True}),
    FORKS: (200, {"approval_policy": "first_time_contributors_new_to_github"}),
    RUNNERS: (200, {"total_count": 1, "runners": [{"id": 6, "name": "build-box", "status": "offline"}]}),
    ALERTS: (404, {"message": "Vulnerability alerts are disabled."}),
    REPORTING: (200, {"enabled": False}),
    KEYS: (200, [READER, WRITER]),
    HOOKS: (200, [{**HOOK, "config": {**HOOK["config"], "insecure_ssl": "1"}}]),
    POLICY: policy(False),
    PEOPLE: (200, {"people": 2}),
    IMMUTABLE: (200, {"enabled": False, "enforced_by_owner": False}),
}
NOT_ADMIN = {
    "": (200, {**{key: value for key, value in REPOSITORY.items() if key != "security_and_analysis"}, "permissions": {"admin": False, "push": True}}),
    **dict.fromkeys((PROTECTION, ACTIONS, WORKFLOW, FORKS, RUNNERS, ALERTS, KEYS, HOOKS, IMMUTABLE), NOT_FOUND),
    BRANCH: protected(True), RULE: rule({"allowsForcePushes": False, "requiredApprovingReviewCount": 1}), ALERT_LIST: (200, {"alerts": 0}), PEOPLE: (200, {"people": 2}),
}
ALL = set(settings.SETTINGS)
GH = """\
#!/bin/sh
echo "telemetry:$GH_TELEMETRY" >> "{folder}/telemetry"
[ "$1" = --version ] && echo "gh version 9.9.9" && exit 0
[ "$1" = api ] || exit 1
for last; do case "$last" in owner=*) owner=${{last#owner=}} ;; name=*) name=${{last#name=}} ;; esac; done
echo "$*" >> "{folder}/asked"
[ "$last" = graphql ] && last="repos/$owner/$name/graphql"
case "$*" in *refUpdateRule*) last="$last-rule" ;; *states:OPEN*) last="$last-issues" ;; esac
answer="{folder}/$last.answer"
[ -e "$answer" ] || exit 1
cat "$answer"
read -r status < "$answer"
case "$status" in "HTTP/2.0 2"*) exit 0 ;; esac
exit 1
"""


def response(status, body, *head):
    text = body if isinstance(body, str) else "" if body is None else json.dumps(body)
    return f"HTTP/2.0 {status} Some Text\r\nContent-Type: application/json\r\n{''.join(head)}\r\n{text}".encode() if status else b""


def private(**changes):
    return 200, {**{key: value for key, value in REPOSITORY.items() if key != "security_and_analysis"}, "visibility": "private", **changes}


class SettingsTest(unittest.TestCase):
    def setUp(self):
        self.answers, self.asked = dict(GOOD), []

    def gh(self, tool, args, **options):
        self.asked.append(" ".join(args))
        given = dict(arg.split("=", 1) for flag, arg in zip(args, args[1:]) if flag == "-f")
        name, path = ("{owner}/{name}".format(**given), RULE if "refUpdateRule" in given["query"] else POLICY) if args[-1] == POLICY else re.fullmatch(r"repos/([^/]+/[^/]+)/?(.*)", args[-1]).groups()
        answer = self.answers.get(path, NOT_FOUND) if name == "Owner/project" else NOT_FOUND
        return tools.Result(int(answer[0] // 100 != 2), response(*answer), "")

    def look(self, answers=(), ignore="", host="github.com", github="Owner/project", gh=None, installed=True, tags=(), files=((".github/workflows/ci.yml", "100644"),)):
        self.answers.update(answers)
        source = SimpleNamespace(host=host, github=github, repository="Owner/project", lines=lambda path: (ignore.splitlines(), ""),
                                 remote_tags=dict.fromkeys(tags or (), "0" * 40), remote_tips=None if tags is None else [])
        source.entries = {path: (mode, "blob") for path, mode in files}
        with mock.patch.object(tools, "run", gh or self.gh), mock.patch.object(tools, "find", lambda tool: installed):
            units, findings = settings.run(source, None)
        named = {unit.shown: unit for unit in units}
        return SimpleNamespace(
            units=named, problems={finding.place: finding for finding in findings},
            unread={name for name, unit in named.items() if not unit.checked},
            not_here={name for name, unit in named.items() if unit.not_here},
        )

    def state_of(self, name, answers):
        seen = self.look(answers)
        return next((state for state, names in (("problem", seen.problems), ("not checked", seen.unread), ("not here", seen.not_here)) if name in names), "fine")


class GitHubTest(CheckupTest):
    def setUp(self):
        super().setUp()
        self.github = self.box / "github"
        self.answer(GOOD)
        core = subprocess.run(["git", "--exec-path"], check=True, capture_output=True, text=True).stdout.strip()
        # Never call git itself here, for the same reason as in `toolbox`.
        (self.box / "ssh").write_text(
            f'for last; do :; done\ncase "$last" in\n  git-upload-pack*) exec "{core}/git-upload-pack" "{self.remote}" ;;\n  git-receive-pack*) exec "{core}/git-receive-pack" "{self.remote}" ;;\nesac\nexit 1\n', "utf-8")
        self.git("config", "core.sshCommand", f"sh {self.box / 'ssh'}")
        self.git("config", "ssh.variant", "simple")
        self.move("git@github.com:Owner/project.git")
        self.publish({"README.md": "x"})

    def move(self, address):
        self.git("remote", "set-url", "origin", address)

    def answer(self, answers, name="Owner/project"):
        for path, answer in answers.items():
            file = self.github / (f"repos/{name}/{path}".rstrip("/") + ".answer")
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(response(*answer))

    def asked(self):
        asked = self.github / "asked"
        return asked.read_text("utf-8").splitlines() if asked.exists() else []

    def checkup(self, answers=(), version="9.9.9"):
        self.answer(dict(answers))
        return self.check(PATH=self.toolbox(gh=GH.format(folder=self.github).replace("9.9.9", version)))
