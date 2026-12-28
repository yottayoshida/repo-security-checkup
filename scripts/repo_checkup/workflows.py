from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

from . import tools
from .batch import ask_together
from .model import Finding, Unit, own_rating, plain

CHECK = "workflows"
TITLE = "GitHub Actions"
TOOL = "zizmor"

FILES = re.compile(r"^\.github/workflows/[^/]+\.ya?ml$|(^|/)action\.ya?ml$|^\.github/dependabot\.ya?ml$")
SETTINGS = re.compile(r"^(\.github/)?zizmor\.ya?ml$")
SEVERITY = {"High": "high", "Medium": "medium", "Low": "low", "Informational": "info"}

PLANTED = """\
name: planted
on: pull_request_target
jobs:
  planted:
    runs-on: ubuntu-latest
    steps:
      - uses: tj-actions/changed-files@v44
"""
PLANTED_OFFLINE = {"dangerous-triggers", "unpinned-uses"}
PLANTED_ONLINE = PLANTED_OFFLINE | {"known-vulnerable-actions"}

MISSING_TOOL = "zizmor is not installed"
REFUSED = "zizmor could not read this file"
TOOL_FAILED = "zizmor could not run, or did not finish in time"
MISSED_PLANTED = "zizmor missed the problems that this checkup planted, so its answer cannot be trusted"
ONLINE, OFFLINE = "online", "offline"
OFFLINE_ONLY = (
    "checked without the rules that ask GitHub, such as known-vulnerable actions"
    " (no GitHub sign-in, no answer from GitHub, or it uses an action that this sign-in cannot see)"
)


def run(source, folder, earlier=()):
    units = {}
    for path in sorted(source.entries):
        if FILES.search(path) and not source.is_submodule(path):
            units[path] = Unit(CHECK, CHECK, path, source.obstacle(path) or "")
    readable = {path: unit for path, unit in units.items() if unit.checked}
    if not readable:
        return list(units.values()), []
    if not tools.find(TOOL):
        return [unit.not_checked(MISSING_TOOL) for unit in units.values()], []
    tree = Path(folder, "tree")
    source.export([*readable, *(path for path in source.files() if SETTINGS.search(path))], tree)
    planted = Path(folder, "planted", ".github", "workflows", "planted.yml")
    planted.parent.mkdir(parents=True)
    planted.write_text(PLANTED, "utf-8")

    token = tools.github_token()
    findings, problems = _check(readable, tree, planted, token) if token else ([], dict.fromkeys(readable))
    if problems:
        # One action that GitHub does not show to this sign-in makes zizmor refuse the whole file.
        more, problems = _check({path: readable[path] for path in problems}, tree, planted, None)
        findings += more
    for path, problem in problems.items():
        readable[path].not_checked(problem)
    return list(units.values()), findings


def row(group):
    places = Counter(_place(finding, group) for finding in group)
    return f"`{group[0].subject}` in {', '.join(place + (f' ({count} times)' if count > 1 else '') for place, count in places.items())}: {group[0].label}"


def _place(finding, group):
    rating = own_rating(finding, group)
    return f"`{finding.place}`" + (f" ({rating})" if rating else "")


def _check(units, tree, planted, token):
    answers, problems = ask_together(units, lambda paths: _strict(paths, tree, planted, token), REFUSED)
    code, repository = _scan([tree / path for path in answers], [], token) if answers else (0, [])
    findings = []
    for path, found in answers.items():
        if not token:
            units[path].not_checked(OFFLINE_ONLY, missed={ONLINE})
        mine = [hit for hit in repository if hit["path"] == tree / path] if code == 0 else None
        findings += _findings(units[path], found, mine, ONLINE if token else OFFLINE)
    return findings, problems


def _strict(paths, tree, planted, token):
    code, hits = _scan([planted, *(tree / path for path in paths)], ["--no-config", "--no-ignores"], token)
    if code != 0:
        return TOOL_FAILED, {}
    seen = {hit["rule"] for hit in hits if hit["path"] == planted}
    if not (PLANTED_ONLINE if token else PLANTED_OFFLINE) <= seen:
        return MISSED_PLANTED, {}
    return None, {path: [hit for hit in hits if hit["path"] == tree / path] for path in paths}


def _scan(paths, options, token):
    args = ["--format", "json", "--no-exit-codes", "--strict-collection", *options, *([] if token else ["--offline"])]
    done = tools.run(TOOL, [*args, *map(str, paths)], timeout=300, extra_env={"GH_TOKEN": token} if token else None)
    if done.code != 0:
        return done.code, []
    try:
        return 0, [_hit(item) for item in json.loads(done.stdout)]
    except (ValueError, KeyError, TypeError, IndexError):
        return -1, []


def _hit(item):
    # Never keep `feature` or `annotation`: they quote the workflow, which can hold a secret.
    main = next((place for place in item["locations"] if place["symbolic"]["kind"] == "Primary"), item["locations"][0])
    steps = [next(iter(step.items())) for step in main["symbolic"]["route"]["route"]]
    return {
        "rule": item["ident"],
        "about": item["desc"],
        "severity": SEVERITY.get(item["determinations"]["severity"], "unknown"),
        "path": Path(main["symbolic"]["key"]["Local"]["verbatim_path"]).resolve(),
        "line": main["concrete"]["location"]["start_point"]["row"] + 1,
        "route": tuple(value for _, value in steps),
        "job": ".".join(value for kind, value in steps if kind == "Key"),
        "ignored": bool(item.get("ignored")),
    }


def _findings(unit, strict, repository, part):
    visible = {_spot(hit) for hit in repository or [] if not hit["ignored"]}
    rows = [(hit, repository is not None and _spot(hit) not in visible) for hit in strict]
    known = {_spot(hit) for hit in strict}
    rows += [(hit, False) for hit in repository or [] if not hit["ignored"] and _spot(hit) not in known]
    rows.sort(key=lambda row: (row[1], row[0]["line"]))
    counts = Counter()
    findings = []
    for hit, suppressed in rows:
        same = f"{hit['rule']}|{hit['job']}|{'hidden' if suppressed else 'shown'}"
        counts[same] += 1
        rule = plain(hit["rule"])
        findings.append(Finding(
            check=CHECK, unit=unit.name, part=part, severity=hit["severity"],
            subject=rule, label=plain(hit["about"]), place=plain(f"{unit.name}:{hit['line']}"),
            keys=[f"{same}|{counts[same]}"], loose_keys=[hit["rule"]],
            link=f"https://docs.zizmor.sh/audits/#{rule}" if re.fullmatch(r"[a-z0-9-]+", rule) else "",
            suppressed=suppressed,
        ))
    return findings


def _spot(hit):
    return hit["rule"], hit["route"], hit["line"]
