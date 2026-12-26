from __future__ import annotations

import re
from collections import namedtuple
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from urllib.parse import quote

from . import ignore_list, tools
from .model import UNNAMED, Finding, Unit, plain, read_json
from .source import github_name

CHECK = "settings"
TITLE = "GitHub settings"
TOOL = "gh"
ELSEWHERE = ("", "gitlab.com", "bitbucket.org", "codeberg.org")

SETTINGS = {
    "force-push": ("medium", "settings/branches"),
    "workflow-token": ("medium", "settings/actions"),
    "workflow-approval": ("low", "settings/actions"),
    "fork-approval": ("low", "settings/actions"),
    "self-hosted-runners": ("high", "settings/actions/runners"),
    "secret-scanning": ("medium", "settings/security_analysis"),
    "push-protection": ("medium", "settings/security_analysis"),
    "dependabot-alerts": ("medium", "settings/security_analysis"),
    "private-reporting": ("low", "settings/security_analysis"),
    "security-policy": ("low", "security/policy"),
    "deploy-keys": ("medium", "settings/keys"),
    "webhooks": ("medium", "settings/hooks"),
}
ONLY_IF_PUBLIC = ("fork-approval", "self-hosted-runners", "private-reporting", "security-policy")
# Never accept these by name alone: one that is added later would then be hidden too.
NUMBERED = ("self-hosted-runners", "deploy-keys", "webhooks")
# Never use one name for both: who accepts that they can skip a rule themselves did not accept that there is none.
SKIPPED = "bypass"
ENTRY = re.compile("|".join([*(f"{name}:[0-9]+" if name in NUMBERED else name for name in SETTINGS), f"force-push:{SKIPPED}"]))
WANTED = "a name as the report gives it with a problem, such as `dependabot-alerts`, or `deploy-keys:123` with the number"
WORKFLOW = "actions/permissions/workflow"
GRAPHQL = "graphql"
POLICY = "query($owner:String!,$name:String!){repository(owner:$owner,name:$name){isSecurityPolicyEnabled}}"

NOT_GITHUB = "the address of the remote does not name a repository on github.com, the only place this check can ask"
MISSING_TOOL = "gh is not installed"
SIGNED_OUT = "gh is not signed in to github.com, or GitHub no longer accepts the sign-in; run `gh auth login`"
UNSEEN = "GitHub does not show this repository to the account that gh is signed in with"
NOT_SHOWN = "GitHub does not show it to this sign-in, which usually means that it has no admin rights on the repository"
NOT_SAID = "GitHub does not tell this sign-in whether there is one"
NO_ANSWER = "GitHub did not answer, or asked to try again later"
TOO_MANY = "there are more than GitHub lists at once, so only the first ones were looked at"
ARCHIVED = "the repository is archived, where nobody can change them, so they were not looked at"
NOT_PUBLIC = "they only matter in a public repository, so nobody asked"
NOT_IN_PLAN = "a private repository on this plan does not have it"
RUNNERS_NOTE = "`self-hosted-runners` covers only runners that are registered with this repository itself right now, not those that an organization shares"

OWN_RULES = True
NOTHING_TO_CHECK = " (the remote is not on GitHub)"
COUNTED, LEFT_OUT = "settings", "Not available"
WHY_NOT_RECHECKED = "A setting can also be listed here because the repository no longer has it, for example since it was made private."
WHY_FILE_GONE = "A setting is listed here when the remote now has another address, so nobody looked at the earlier one again."

Answer = namedtuple("Answer", "status body more code")
Result = namedtuple("Result", "problems unread not_here seen", defaults=((), "", "", ()))
FINE = Result()


def run(source, folder, earlier=()):
    if source.host in ELSEWHERE:
        return [], []
    entries, note = ignore_list.read(source, CHECK, ENTRY, WANTED)
    units = {name: Unit(CHECK, CHECK, f"{source.repository.lower()} {name}", shown=name, ignored=entries) for name in SETTINGS}
    first = next(iter(units.values()))
    first.note = note
    answer, unread = _repository(source)
    if unread:
        return [unit.not_checked(unread) for unit in units.values()], []
    repository, results, findings = answer.body, _results(answer), []
    for name, unit in units.items():
        # Never loop over the results instead: a setting that nothing judges would then count as checked.
        result = results[name]
        unit.not_here = result.not_here
        if result.unread:
            unit.not_checked(result.unread, {UNNAMED} if result.seen else (), result.seen)
        findings += [_finding(unit, repository, name, *problem) for problem in result.problems]
    read = {name for name, unit in units.items() if unit.checked and not unit.not_here}
    idle = sorted(entry for entry in entries - {finding.place for finding in findings} if entry.split(":")[0] in read)
    first.note = ". ".join(filter(None, [
        note,
        RUNNERS_NOTE if "self-hosted-runners" in read else "",
        f"These lines of `{ignore_list.IGNORE_LIST}` hide nothing now: {', '.join(f'`{entry}`' for entry in idle)}" if idle else "",
    ]))
    return list(units.values()), findings


def row(group):
    return f"`{group[0].place}`: {group[0].label}"


def _repository(source):
    if not source.github:
        return None, NOT_GITHUB
    if not tools.find(TOOL):
        return None, MISSING_TOOL
    answer = _ask(source.github)
    if answer.code == 4 or answer.status == 401:
        return None, SIGNED_OUT
    if answer.status == 404:
        return None, UNSEEN
    body = _shown(answer)
    known = isinstance(_get(body, "id"), int) and isinstance(_get(body, "default_branch"), str)
    return (answer, "") if known and github_name(_get(body, "full_name")) else (None, _why(answer))


def _results(answer):
    repository = answer.body
    if repository.get("archived") is True:
        return dict.fromkeys(SETTINGS, Result(unread=ARCHIVED))
    visibility = repository.get("visibility")
    judges = {name: judge for name, judge in JUDGES.items() if visibility == "public" or name not in ONLY_IF_PUBLIC}
    branch = quote(repository["default_branch"], safe="")
    protection, rules = f"branches/{branch}/protection", f"rules/branches/{branch}?per_page=100"
    paths = sorted({protection, rules, *(path for path, _ in judges.values())})
    ask = partial(_ask, repository["full_name"])
    with ThreadPoolExecutor(len(paths)) as pool:
        answers = dict(zip(paths, pool.map(ask, paths)))
    unasked = Result(not_here=NOT_PUBLIC) if visibility in ("private", "internal") else Result(unread=NOT_SHOWN)
    return {
        **dict.fromkeys(ONLY_IF_PUBLIC, unasked),
        **{name: judge(answers[path]) for name, (path, judge) in judges.items()},
        "force-push": _force_push(repository["default_branch"], answers[protection], answers[rules], ask),
        "secret-scanning": _scanning(answer, answers[WORKFLOW], "secret_scanning", "secret scanning is off"),
        "push-protection": _scanning(answer, answers[WORKFLOW], "secret_scanning_push_protection", "pushes that hold a known kind of secret are not stopped"),
    }


def _ask(name, path=""):
    if path == GRAPHQL:
        owner, short = name.split("/")
        # Never use `-F` here: gh would send a name such as `2048` as a number, and GitHub refuses that.
        question = ["-f", f"query={POLICY}", "-f", f"owner={owner}", "-f", f"name={short}", GRAPHQL]
    else:
        question = ["--method", "GET", f"repos/{name}/{path}".rstrip("/")]
    done = tools.run(TOOL, ["api", "--hostname", "github.com", "--include", *question], timeout=30, pass_env=tools.GH_ENV)
    head, _, body = done.stdout.replace(b"\r\n", b"\n").partition(b"\n\n")
    status = re.match(rb"HTTP/\S+ (\d{3})\b", head)
    try:
        data = read_json(body)
    except ValueError:
        data = None
    more = re.search(rb'^link:.*rel="next"', head, re.I | re.M)
    return Answer(int(status.group(1)) if status else 0, data, bool(more), done.code)


def _get(value, *keys):
    for key in keys:
        value = value.get(key) if isinstance(value, dict) else None
    return value


def _shown(answer):
    return answer.body if answer.status == 200 else None


def _message(answer):
    return str(_get(answer.body, "message"))


def _why(answer):
    if answer.status in (0, 429) or "rate limit" in _message(answer).lower():
        return NO_ANSWER
    if answer.status in (403, 404):
        return NOT_SHOWN
    return f"GitHub gave an answer that this plugin does not know (HTTP {answer.status})"


# Never read an answer that is not listed below as "fine" or as "off": without the right to see
# a setting GitHub gives the same status as for one that is off, or leaves it out of a normal answer.


def _switch(answer, fine, bad, label, *keys):
    value = _get(_shown(answer), *keys)
    if value in fine:
        return FINE
    return Result([("", label)]) if value == bad else Result(unread=_why(answer))


def _alerts(answer):
    if answer.status == 204:
        return FINE
    if answer.status == 404 and _message(answer) == "Vulnerability alerts are disabled.":
        return Result([("", "GitHub does not tell you when a dependency has a known vulnerability")])
    return Result(unread=_why(answer))


def _policy(answer):
    shown = _shown(answer)
    if isinstance(shown, dict) and "errors" in shown:
        # Never look at the value beside an error: GitHub gives status 200 for a question that failed, too.
        errors = shown["errors"] if isinstance(shown["errors"], list) else []
        return Result(unread=NOT_SAID if any(_get(error, "type") in ("NOT_FOUND", "FORBIDDEN") for error in errors) else NO_ANSWER)
    label = "GitHub finds no security policy, such as a `SECURITY.md`, to tell people how to report a vulnerability"
    result = _switch(answer, (True,), False, label, "data", "repository", "isSecurityPolicyEnabled")
    # Never give the usual reason here: it blames missing admin rights, and everybody may see this.
    return result._replace(unread=NOT_SAID) if result.unread == NOT_SHOWN else result


def _force_push(branch, protection, rules, ask):
    if all(answer.status == 403 and _message(answer).startswith("Upgrade to GitHub") for answer in (protection, rules)):
        return Result(not_here=NOT_IN_PLAN)
    allowed = _get(_shown(protection), "allow_force_pushes", "enabled")
    for_admins = _get(_shown(protection), "enforce_admins", "enabled")
    if allowed is False and for_admins is True:
        return FINE
    listed = _shown(rules) if isinstance(rules.body, list) else None
    sets = {_get(rule, "ruleset_id") for rule in listed or [] if _get(rule, "type") == "non_fast_forward"}
    details = [ask(f"rulesets/{number}") for number in sets if isinstance(number, int)]
    skips = [_get(_shown(answer), "current_user_can_bypass") for answer in details]
    if any(skip in ("never", "pull_requests_only") for skip in skips):
        return FINE
    skipped = allowed is False and for_admins is False
    unprotected = skipped or allowed is True or protection.status == 404 and _message(protection) == "Branch not protected"
    every_rule_read = listed is not None and not rules.more and all(isinstance(_get(rule, "type"), str) for rule in listed)
    unruled = every_rule_read and len(skips) == len(sets) and all(skip in ("always", "exempt") for skip in skips)
    if unprotected and unruled:
        rule = f"the rule that blocks force pushes to `{plain(branch)}`"
        return Result([(SKIPPED, f"{rule} does not apply to you") if skipped or skips else ("", f"{rule} is off")])
    if unprotected and rules.more:
        return Result(unread=TOO_MANY)
    needed = [rules, *details] if unprotected else [protection]
    return Result(unread=_why(next((answer for answer in needed if answer.status != 200), needed[0])))


def _scanning(answer, workflow, field, label):
    if _get(answer.body, "security_and_analysis") is None:
        # Never take one of the two as proof: the first says what the person may do, not what this sign-in may see,
        # and a role that is not admin can be given the right to the second.
        may_see = _get(answer.body, "permissions", "admin") is True and _get(_shown(workflow), "default_workflow_permissions") in ("read", "write")
        return Result(not_here=NOT_IN_PLAN) if may_see and _get(answer.body, "visibility") == "private" else Result(unread=NOT_SHOWN)
    return _switch(answer, ("enabled",), "disabled", label, "security_and_analysis", field, "status")


def _each(answer, judge, field=None):
    items = _get(_shown(answer), field) if field else _shown(answer)
    if not isinstance(items, list):
        return Result(unread=_why(answer))
    cut = answer.more or field and _get(answer.body, "total_count") != len(items)
    problems, unread, seen = [], TOO_MANY if cut else "", set()
    for item in items:
        number, label = _get(item, "id"), judge(item)
        if not isinstance(number, int) or label is None:
            unread = unread or _why(answer)
            continue
        seen.add(str(number))
        if label:
            problems.append((str(number), label))
    return Result(problems, unread, "", seen)


def _deploy_key(item):
    if _get(item, "read_only") is True or _get(item, "enabled") is False:
        return ""
    return f"the deploy key `{plain(_get(item, 'title'), 60)}` can write" if _get(item, "read_only") is False else None


def _webhook(item):
    # Never put the address in the answer, not even a part of it: it can hold a secret.
    active, address, unverified = _get(item, "active"), _get(item, "config", "url"), _get(item, "config", "insecure_ssl")
    if active is False:
        return ""
    if active is not True or not isinstance(address, str) or unverified is None:
        return None
    if not address.lower().startswith("https://"):
        return "a webhook sends over plain http"
    return "" if str(unverified) == "0" else "a webhook does not check the certificate of the server it sends to"


JUDGES = {
    "workflow-token": (WORKFLOW, lambda answer: _switch(
        answer, ("read",), "write", "the token of a workflow can write unless the workflow says otherwise", "default_workflow_permissions")),
    "workflow-approval": (WORKFLOW, lambda answer: _switch(
        answer, (False,), True, "workflows can create and approve pull requests", "can_approve_pull_request_reviews")),
    "fork-approval": ("actions/permissions/fork-pr-contributor-approval", lambda answer: _switch(
        answer, ("first_time_contributors", "all_external_contributors"), "first_time_contributors_new_to_github",
        "workflows of a first pull request run without approval unless its author is new to GitHub", "approval_policy")),
    "self-hosted-runners": ("actions/runners?per_page=100", partial(
        _each, judge=lambda item: "a self-hosted runner in a public repository can be made to run code from a pull request", field="runners")),
    "dependabot-alerts": ("vulnerability-alerts", _alerts),
    "private-reporting": ("private-vulnerability-reporting", lambda answer: _switch(
        answer, (True,), False, "nobody can report a vulnerability to you privately on GitHub", "enabled")),
    "security-policy": (GRAPHQL, _policy),
    "deploy-keys": ("keys?per_page=100", partial(_each, judge=_deploy_key)),
    "webhooks": ("hooks?per_page=100", partial(_each, judge=_webhook)),
}


def _finding(unit, repository, name, number, label):
    severity, page = SETTINGS[name]
    entry = f"{name}:{number}" if number else name
    link = f"https://github.com/{repository['full_name']}/{page}"
    return Finding(
        check=CHECK, unit=unit.name, part=number, severity=severity, subject=entry, label=label, place=entry,
        # Never use the name of the repository here: it changes with a rename, and another repository can get it.
        keys=[f"{repository['id']}|{entry}"], ignore_keys=[entry], ignored=entry in unit.ignored, suppressed=entry in unit.ignored, known_anywhere=True,
        link=f"{link}/{number}" if name == "webhooks" else link,
    )
