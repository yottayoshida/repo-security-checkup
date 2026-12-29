from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from .model import plain
from .traces import is_for, split_tag

NAMES = DRAFT, REPORT = "unpublished-advisory", "unanswered-report"
DRAFTS, REPORTS = (f"security-advisories?state={state}&per_page=100" for state in ("draft", "triage"))
# Never let gh pass on more than this: the title and the text say how to use a hole that is still open for users.
ONLY = {
    DRAFTS: "[.[] | {id: .ghsa_id, changed: .updated_at, fixed_in: [.vulnerabilities[]? | {name: .package.name, versions: .patched_versions}]}]",
    REPORTS: "[.[] | {id: .ghsa_id}]",
}
RIGHTS = {"repo", "repository_advisories:read"}
FORGOTTEN = timedelta(days=30)
ID = re.compile("GHSA(-[0-9a-z]{4}){3}")
# Never take a number after `<`, `<=` or `>` for a version with the fix: it is one that still has the hole, or the next one that nobody promised.
FIXED = re.compile(r"([<>]=?|) ?v?(?<![\d.])(\d+(?:\.\d+)+(?:-[0-9A-Za-z.]+)?)")
NO_NAME = re.compile(r"(releases?|versions?)[-_/@.]?v?", re.I)

MAY_HIDE = "GitHub does not say when it leaves some out, and this sign-in may not see all of them"


def draft(source):
    tags = defaultdict(list)
    for tag in sorted(source.remote_tags):
        for head, number in split_tag(tag):
            tags[number].append((head, tag))

    def judge(item):
        fixed_in = item.get("fixed_in") if isinstance(item, dict) else None
        if not isinstance(fixed_in, list) or not all(isinstance(package, dict) for package in fixed_in):
            return None
        # Never show the versions as they are written there: that is free text of somebody else. A tag is a name of your own.
        released = next((tag for package in fixed_in for number in _fixed(package) for head, tag in tags.get(number, ()) if _is_its(head, package)), None)
        if released:
            return f"the version with the fix has the tag `{plain(released, 60)}`, but the advisory is still a draft"
        try:
            age = datetime.now(timezone.utc) - datetime.fromisoformat(str(item.get("changed")).replace("Z", "+00:00"))
        except (ValueError, TypeError):
            return None
        if age > FORGOTTEN:
            return f"the advisory is still a draft, and nobody changed it for {FORGOTTEN.days} days"
        return ""

    return judge


def _fixed(package):
    return [number for sign, number in FIXED.findall(" ".join(str(package.get("versions")).split())) if sign in ("", ">=")]


def _is_its(head, package):
    return bool(NO_NAME.fullmatch(head)) or is_for(_plain(head), _plain(package.get("name") or "").rpartition(":")[2])


def _plain(name):
    return str(name).lower().replace("_", "-")


def report(item):
    return "somebody reported a vulnerability privately, and nobody has accepted or closed the report"
