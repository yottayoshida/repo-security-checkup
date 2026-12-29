from __future__ import annotations

import re
from collections import namedtuple
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from urllib.parse import quote

from . import advisories, ignore_list, tools
from .model import UNNAMED, Finding, Unit, plain, read_json
from .source import FILE_MODES, NO_ANSWER as NO_TAGS, github_name

CHECK = "settings"
TITLE = "GitHub settings"
TOOL = "gh"
ELSEWHERE = ("", "gitlab.com", "bitbucket.org", "codeberg.org")

SETTINGS = {
    "force-push": ("medium", "settings/branches"),
    "no-review": ("low", "settings/branches"),
    "actions-disabled": ("low", "settings/actions"),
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
    "replaceable-releases": ("low", "settings"),
    advisories.DRAFT: ("medium", "security/advisories"),
    advisories.REPORT: ("medium", "security/advisories"),
}
ONLY_IF_PUBLIC = ("fork-approval", "self-hosted-runners", "private-reporting", "security-policy", "replaceable-releases", *advisories.NAMES)
# Never accept these by name alone: one that is added later would then be hidden too.
NUMBERED = ("self-hosted-runners", "deploy-keys", "webhooks")
# Never use one name for both: who accepts that they can skip a rule themselves did not accept that there is none.
SKIPPED = "bypass"
# Never accept these at all: everybody can read the list, and a line for one would tell them that there is a hole.
NEVER_ACCEPTED = advisories.NAMES
ENTRY = re.compile("|".join([*(f"{name}:[0-9]+" if name in NUMBERED else name for name in SETTINGS if name not in NEVER_ACCEPTED), f"force-push:{SKIPPED}"]))
WANTED = "a name as the report gives it with a problem, such as `dependabot-alerts`, or `deploy-keys:123` with the number, but never one of an advisory"
HAS_ITS_OWN_PAGE = ("webhooks", *NEVER_ACCEPTED)
WORKFLOW = "actions/permissions/workflow"
WORKFLOW_FILE = re.compile(r"\.github/workflows/[^/]+\.ya?ml")
ALERT_LIST, PEOPLE, RELEASES = "dependabot/alerts?per_page=1", "collaborators?permission=push&per_page=100", "releases?per_page=30"
# Never let gh pass on these lists as they are: they hold the names of people, and what is wrong with a dependency.
ONLY = {
    ALERT_LIST: "{alerts: length}",
    PEOPLE: '{people: [.[] | select(.type == "User")] | length}',
    RELEASES: "{releases: [.[] | select(.draft | not)] | length}",
    **advisories.ONLY,
}
QUESTIONS = POLICY, RULE = "isSecurityPolicyEnabled", "defaultBranchRef{refUpdateRule{allowsForcePushes requiredApprovingReviewCount requiresCodeOwnerReviews}}"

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
NO_WORKFLOWS = "the default branch has no workflow files"
ACTIONS_NOTE = "`actions-disabled` checks only the repository switch. It cannot tell whether a job ran or passed"
RUNNERS_NOTE = "`self-hosted-runners` covers only runners that are registered with this repository itself right now, not those that an organization shares"

OWN_RULES = True
NOTHING_TO_CHECK = " (the remote is not on GitHub)"
COUNTED, LEFT_OUT = "settings", "Not available"
WHY_NOT_RECHECKED = "A setting can also be listed here because the repository no longer has it, for example since it was made private."
WHY_FILE_GONE = "A setting is listed here when the remote now has another address, so nobody looked at the earlier one again."

Answer = namedtuple("Answer", "status body more code rights")
Result = namedtuple("Result", "problems unread not_here seen", defaults=((), "", "", ()))
FINE = Result()
Protection = namedtuple("Protection", "allows_force for_you approvals unread", defaults=(None, None, None, ""))
NONE = Protection(True, True, 0)


def run(source, folder, earlier=()):
    if source.host in ELSEWHERE:
        return [], []
    entries, note = ignore_list.read(source, CHECK, ENTRY, WANTED)
    units = {name: Unit(CHECK, CHECK, f"{source.repository.lower()} {name}", shown=name, ignored=entries) for name in SETTINGS}
    first = next(iter(units.values()))
    has_workflows = any(WORKFLOW_FILE.fullmatch(path) and mode in FILE_MODES for path, (mode, _) in source.entries.items())
    answer, unread = _repository(source)
    results = dict.fromkeys(SETTINGS, Result(unread=unread)) if unread else _results(answer, source, has_workflows)
    if not has_workflows:
        results["actions-disabled"] = Result(not_here=NO_WORKFLOWS)
    findings = []
    for name, unit in units.items():
        # Never loop over the results instead: a setting that nothing judges would then count as checked.
        result = results[name]
        unit.not_here = result.not_here
        if result.unread:
            unit.not_checked(result.unread, {UNNAMED} if result.seen else (), result.seen)
        findings += [_finding(unit, answer.body, name, *problem) for problem in result.problems]
    read = {name for name, unit in units.items() if unit.checked and not unit.not_here}
    idle = sorted(entry for entry in entries - {finding.place for finding in findings} if entry.split(":")[0] in read)
    first.note = ". ".join(filter(None, [
        note,
        ACTIONS_NOTE if "actions-disabled" in read else "",
        RUNNERS_NOTE if "self-hosted-runners" in read else "",
        f"These lines of `{ignore_list.IGNORE_LIST}` hide nothing now: {', '.join(f'`{entry}`' for entry in idle)}" if idle else "",
    ]))
    return list(units.values()), findings


def row(group):
    return f"`{group[0].place}`: {group[0].label}"


def actions_status(units, current_findings):
    switch = next((u for u in units if u.check == CHECK and u.shown == "actions-disabled"), None)
    if switch is None:
        return ""
    if switch.not_here:
        return "not checked (no workflow files)"
    if not switch.checked:
        return "unknown"
    return "off" if any(f.check == CHECK and f.unit == switch.name for f in current_findings) else "on"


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


def _results(answer, source, has_workflows):
    repository = answer.body
    if repository.get("archived") is True:
        return dict.fromkeys(SETTINGS, Result(unread=ARCHIVED))
    visibility = repository.get("visibility")
    unpublished = partial(_unpublished, sees_all=_get(repository, "permissions", "admin") is True)
    judges = {
        **JUDGES, advisories.DRAFT: (advisories.DRAFTS, partial(unpublished, judge=advisories.draft(source), unknown=NO_TAGS if source.remote_tips is None else "")),
        advisories.REPORT: (advisories.REPORTS, partial(unpublished, judge=advisories.report)),
    }
    judges = {name: judge for name, judge in judges.items() if visibility == "public" or name not in ONLY_IF_PUBLIC}
    if not has_workflows:
        del judges["actions-disabled"]
    branch = quote(repository["default_branch"], safe="")
    protection, rules, shown = f"branches/{branch}/protection", f"rules/branches/{branch}?per_page=100", f"branches/{branch}"
    # Never ask these for an admin: they do not say that the rule leaves admins out, and an admin whose token sees less would then get "fine".
    others = {RULE, shown} if _get(repository, "permissions", "admin") is False else set()
    paths = sorted({protection, rules, PEOPLE, *others, *(path for *needed, _ in judges.values() for path in needed)})
    ask = partial(_ask, repository["full_name"])
    with ThreadPoolExecutor(len(paths)) as pool:
        answers = dict(zip(paths, pool.map(ask, paths)))
    # Never wait for both from somebody who is not an admin: the first one says "Not Found" to them on every plan.
    if all(answers[path].status == 403 and _message(answers[path]).startswith("Upgrade to GitHub") for path in ((rules,) if others else (protection, rules))):
        on_branch = dict.fromkeys(("force-push", "no-review"), Result(not_here=NOT_IN_PLAN))
    else:
        protected, name = _protection(answers[protection], answers.get(RULE), answers.get(shown)), plain(repository["default_branch"])
        on_branch = {"force-push": _force_push(name, protected, answers[rules], ask), "no-review": _no_review(name, protected, answers[rules], answers[PEOPLE])}
    unasked = Result(not_here=NOT_PUBLIC) if visibility in ("private", "internal") else Result(unread=NOT_SHOWN)
    return {
        **dict.fromkeys(ONLY_IF_PUBLIC, unasked),
        **{name: judge(*(answers[path] for path in needed)) for name, (*needed, judge) in judges.items()},
        **on_branch,
        "secret-scanning": _scanning(answer, answers[WORKFLOW], "secret_scanning", "secret scanning is off"),
        "push-protection": _scanning(answer, answers[WORKFLOW], "secret_scanning_push_protection", "pushes that hold a known kind of secret are not stopped"),
    }


def _ask(name, path=""):
    if path in QUESTIONS:
        return ask_graphql(name, f"query($owner:String!,$name:String!){{repository(owner:$owner,name:$name){{{path}}}}}")
    return _gh(["--method", "GET", *(["--jq", ONLY[path]] if path in ONLY else []), f"repos/{name}/{path}".rstrip("/")])


def ask_graphql(name, query, seconds=30, **more):
    owner, short = name.split("/")
    values = {"query": query, "owner": owner, "name": short, **more}
    # Never use `-F` here: gh would send a name such as `2048` as a number, and GitHub refuses that.
    return _gh([word for key, value in values.items() for word in ("-f", f"{key}={value}")] + ["graphql"], seconds)


def _gh(question, seconds=30):
    done = tools.run(TOOL, ["api", "--hostname", "github.com", "--include", *question], timeout=seconds, pass_env=tools.GH_ENV)
    head, _, body = done.stdout.replace(b"\r\n", b"\n").partition(b"\n\n")
    status = re.match(rb"HTTP/\S+ (\d{3})\b", head)
    try:
        data = read_json(body)
    except ValueError:
        data = None
    more = re.search(rb'^link:.*rel="next"', head, re.I | re.M)
    rights = re.search(rb"^x-oauth-scopes:(.*)$", head, re.I | re.M) or (b"", b"")
    return Answer(int(status.group(1)) if status else 0, data, bool(more), done.code, set(re.findall(r"[\w:]+", rights[1].decode("ascii", "replace"))))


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


def _actions(answer):
    enabled = _get(_shown(answer), "enabled")
    if answer.code != 0 or not isinstance(enabled, bool):
        return Result(unread=_why(answer))
    return FINE if enabled else Result([("", "the default branch has workflow files, but GitHub Actions is off for this repository")])


def _alerts(answer, listed):
    if answer.status == 204 or _number(listed, "alerts") is not None:
        return FINE
    if (answer.status, _message(answer)) == (404, "Vulnerability alerts are disabled.") or (
            listed.status, _message(listed)) == (403, "Dependabot alerts are disabled for this repository."):
        return Result([("", "GitHub does not tell you when a dependency has a known vulnerability")])
    return Result(unread=_why(listed if answer.status in (403, 404) else answer))


def _number(answer, field):
    number = _get(_shown(answer), field)
    return number if type(number) is int else None


def _releases(setting, releases):
    number = _number(releases, "releases")
    if number == 0 and not releases.more:
        return FINE
    # Never look at the releases themselves for the setting: those from before it was on can still be replaced.
    result = _switch(setting, (True,), False, "the files and the tag of a release can be replaced after it was published", "enabled")
    if number or not result.problems:
        return result
    return Result(unread=TOO_MANY if number == 0 else _why(releases))


def _refused(answer):
    # Never look at the value beside an error: GitHub gives status 200 for a question that failed, too.
    shown = _shown(answer)
    if not isinstance(shown, dict) or "errors" not in shown:
        return ""
    errors = shown["errors"] if isinstance(shown["errors"], list) else []
    return NOT_SHOWN if any(_get(error, "type") in ("NOT_FOUND", "FORBIDDEN") for error in errors) else NO_ANSWER


def _policy(answer):
    label = "GitHub finds no security policy, such as a `SECURITY.md`, to tell people how to report a vulnerability"
    refused = _refused(answer)
    result = Result(unread=refused) if refused else _switch(answer, (True,), False, label, "data", "repository", "isSecurityPolicyEnabled")
    # Never give the usual reason here: it blames missing admin rights, and everybody may see this.
    return result._replace(unread=NOT_SAID) if result.unread == NOT_SHOWN else result


def _protection(answer, rule, shown):
    allows_force = _get(_shown(answer), "allow_force_pushes", "enabled")
    if isinstance(allows_force, bool):
        reviews = answer.body.get("required_pull_request_reviews", {"required_approving_review_count": 0})
        approvals = _approvals(_get(reviews, "required_approving_review_count"), _get(reviews, "require_code_owner_reviews"))
        return Protection(allows_force, rule is not None or _get(answer.body, "enforce_admins", "enabled"), approvals, _why(answer))
    if answer.status == 404 and _message(answer) == "Branch not protected":
        return NONE
    if rule is None:
        return Protection(unread=_why(answer))
    refused, branch = _refused(rule), _get(_shown(rule), "data", "repository", "defaultBranchRef")
    if refused or not isinstance(branch, dict) or "refUpdateRule" not in branch:
        return Protection(unread=refused or _why(rule))
    if branch["refUpdateRule"] is None:
        # Never take this alone for "not protected": it could also mean that GitHub does not show the rule.
        if _get(_shown(shown), "protection", "enabled") is False:
            return NONE
        return Protection(unread=NOT_SHOWN if shown.status == 200 else _why(shown))
    given = partial(_get, branch, "refUpdateRule")
    return Protection(given("allowsForcePushes"), True, _approvals(given("requiredApprovingReviewCount"), given("requiresCodeOwnerReviews")), _why(rule))


def _approvals(count, by_owners, by_teams=()):
    # Never call it "no approval" when only some files need one: then somebody decided that the others do not.
    teams = by_teams if isinstance(by_teams, list) else []
    return 1 if by_owners is True or any(_get(team, "minimum_approvals") not in (0, None) for team in teams) else count


def _listed(rules):
    listed = _shown(rules) if isinstance(rules.body, list) else None
    return listed or [], listed is not None and not rules.more and all(isinstance(_get(rule, "type"), str) for rule in listed)


def _no_review(branch, protected, rules, people):
    listed, every_rule_read = _listed(rules)
    given = [partial(_get, rule, "parameters") for rule in listed if _get(rule, "type") == "pull_request"]
    counts = [protected.approvals, *(_approvals(get("required_approving_review_count"), get("require_code_owner_review"), get("required_reviewers")) for get in given)]
    if any(type(count) is int and count > 0 for count in counts):
        return FINE
    number = _number(people, "people")
    if number == 1 and not people.more:
        return FINE
    if type(protected.approvals) is not int:
        return Result(unread=protected.unread)
    if not every_rule_read or any(type(count) is not int for count in counts):
        return Result(unread=TOO_MANY if rules.more else _why(rules))
    if not number:
        return Result(unread=_why(people))
    if number == 1:
        return Result(unread=TOO_MANY)
    return Result([("", f"a change can get into `{branch}` without the approval of a second person")])


def _force_push(branch, protected, rules, ask):
    allowed, for_you = protected.allows_force, protected.for_you
    if allowed is False and for_you is True:
        return FINE
    listed, every_rule_read = _listed(rules)
    sets = {_get(rule, "ruleset_id") for rule in listed if _get(rule, "type") == "non_fast_forward"}
    details = [ask(f"rulesets/{number}") for number in sets if isinstance(number, int)]
    skips = [_get(_shown(answer), "current_user_can_bypass") for answer in details]
    if any(skip in ("never", "pull_requests_only") for skip in skips):
        return FINE
    skipped = allowed is False and for_you is False
    unprotected = skipped or allowed is True
    unruled = every_rule_read and len(skips) == len(sets) and all(skip in ("always", "exempt") for skip in skips)
    if unprotected and unruled:
        rule = f"the rule that blocks force pushes to `{branch}`"
        return Result([(SKIPPED, f"{rule} does not apply to you") if skipped or skips else ("", f"{rule} is off")])
    if not unprotected:
        return Result(unread=protected.unread)
    if rules.more:
        return Result(unread=TOO_MANY)
    needed = [rules, *details]
    return Result(unread=_why(next((answer for answer in needed if answer.status != 200), needed[0])))


def _scanning(answer, workflow, field, label):
    if _get(answer.body, "security_and_analysis") is None:
        # Never take one of the two as proof: the first says what the person may do, not what this sign-in may see,
        # and a role that is not admin can be given the right to the second.
        may_see = _get(answer.body, "permissions", "admin") is True and _get(_shown(workflow), "default_workflow_permissions") in ("read", "write")
        return Result(not_here=NOT_IN_PLAN) if may_see and _get(answer.body, "visibility") == "private" else Result(unread=NOT_SHOWN)
    return _switch(answer, ("enabled",), "disabled", label, "security_and_analysis", field, "status")


def _each(answer, judge, field=None, is_id=lambda number: type(number) is int):
    items = _get(_shown(answer), field) if field else _shown(answer)
    if not isinstance(items, list):
        return Result(unread=_why(answer))
    cut = answer.more or field and _get(answer.body, "total_count") != len(items)
    problems, unread, seen = [], TOO_MANY if cut else "", set()
    for item in items:
        number, label = _get(item, "id"), judge(item)
        if not is_id(number) or label is None:
            unread = unread or _why(answer)
            continue
        seen.add(str(number))
        if label:
            problems.append((str(number), label))
    return Result(problems, unread, "", seen)


def _unpublished(answer, judge, sees_all, unknown=""):
    result = _each(answer, judge, is_id=lambda number: isinstance(number, str) and advisories.ID.fullmatch(number))
    if unknown and len(result.problems) < len(result.seen):
        # Never call the others fine without the tags of the remote, and never say that they were seen: that would close an open problem.
        result = result._replace(unread=result.unread or unknown, seen={number for number, _ in result.problems})
    # Never take an empty list for "there are none" from anybody else: GitHub gives them one with status 200, too.
    return result if result.unread or sees_all and advisories.RIGHTS & answer.rights else result._replace(unread=advisories.MAY_HIDE)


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
    "actions-disabled": ("actions/permissions", _actions),
    "workflow-token": (WORKFLOW, lambda answer: _switch(
        answer, ("read",), "write", "the token of a workflow can write unless the workflow says otherwise", "default_workflow_permissions")),
    "workflow-approval": (WORKFLOW, lambda answer: _switch(
        answer, (False,), True, "workflows can create and approve pull requests", "can_approve_pull_request_reviews")),
    "fork-approval": ("actions/permissions/fork-pr-contributor-approval", lambda answer: _switch(
        answer, ("first_time_contributors", "all_external_contributors"), "first_time_contributors_new_to_github",
        "workflows of a first pull request run without approval unless its author is new to GitHub", "approval_policy")),
    "self-hosted-runners": ("actions/runners?per_page=100", partial(
        _each, judge=lambda item: "a self-hosted runner in a public repository can be made to run code from a pull request", field="runners")),
    "dependabot-alerts": ("vulnerability-alerts", ALERT_LIST, _alerts),
    "private-reporting": ("private-vulnerability-reporting", lambda answer: _switch(
        answer, (True,), False, "nobody can report a vulnerability to you privately on GitHub", "enabled")),
    "security-policy": (POLICY, _policy),
    "deploy-keys": ("keys?per_page=100", partial(_each, judge=_deploy_key)),
    "webhooks": ("hooks?per_page=100", partial(_each, judge=_webhook)),
    "replaceable-releases": ("immutable-releases", RELEASES, _releases),
}


def _finding(unit, repository, name, number, label):
    severity, page = SETTINGS[name]
    entry = f"{name}:{number}" if number else name
    link = f"https://github.com/{repository['full_name']}/{page}"
    return Finding(
        check=CHECK, unit=unit.name, part=number, severity=severity, subject=entry, label=label, place=entry,
        # Never use the name of the repository here: it changes with a rename, and another repository can get it.
        keys=[f"{repository['id']}|{entry}"], ignore_keys=[entry], ignored=entry in unit.ignored, suppressed=entry in unit.ignored, known_anywhere=True,
        link=f"{link}/{number}" if name in HAS_ITS_OWN_PAGE else link,
    )
