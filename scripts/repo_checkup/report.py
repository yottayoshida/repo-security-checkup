from __future__ import annotations

from itertools import accumulate

from .model import SEVERITIES, listed, plain, verdict

NEVER_CHECKED = (
    "Vulnerabilities in your own code. Anthropic's Claude Security plugin looks for those (`/claude-security`).",
    "What the install scripts of your dependencies do, and which packages have one outside the lockfiles of npm, such as those of pnpm, Yarn, Bun, Cargo and Python.",
    "Apart from GitHub Actions, what your code and your dependencies do when they run. None of it is run, and a malicious package is found only if the lists of known vulnerabilities name it.",
    "What the words in files for AI coding tools ask a model to do, commands inside the text of a skill, and the scripts, programs and containers that hooks and MCP servers start. Also not a file that is downloaded first and run later, and the hooks and servers of tools other than Claude Code, except `.cursor/mcp.json`.",
    "Known vulnerabilities in a language itself, such as Go's standard library, Python or Node.js, and dependency files with a name that the plugin does not know.",
    "Secrets in pull requests, in commit messages, and in the files that gitleaks skips, such as images and lockfiles.",
    "The files in other versions of your published packages than the one people get by default, except for problems that were found in them before. Also not packages at other registries, container images and release files, and not who published a version on PyPI. On npm and crates.io the plugin looks at who published each version since the first checkup, but one that somebody else published with your own account is only found when the repository has no tag or commit for it, and one from your own workflow is not found.",
    "The settings of your account or organization on GitHub or at a registry.",
)
LINES_SHOWN = 20
# Never raise this to have all names at once: whoever publishes a package chooses the names of its files, up to 50,000 of them, and Claude reads them.
NAMES_LENGTH = 10_000
WHY_FILE_GONE = (
    "The file they were found in is no longer among the files that this plugin checks. It may have been removed, renamed"
    " or replaced by something the plugin cannot read, so they stay open."
)


def render(source, checks, units, comparison, previous, versions):
    missing = [unit for unit in units if not unit.checked]
    exploited = [finding for finding in comparison.to_keep() if finding.exploited]

    def section(title, findings, dates=False, note="", more="", brief=False):
        return _section(title, findings, {check.CHECK: check for check in checks}, dates, note, more, brief)

    lines = [
        f"# Security checkup: {source.repository}",
        "",
        f"**{verdict(comparison, units)}** · {len(comparison.open + comparison.not_rechecked + comparison.file_gone)} open"
        f" ({len(comparison.new)} new, {len(comparison.not_rechecked)} not rechecked, {len(comparison.file_gone)} file gone)"
        f" · {len(missing)} not checked"
        f" · {len(comparison.newly_suppressed + comparison.suppressed)} suppressed ({len(comparison.newly_suppressed)} new)"
        + (f" · {len(exploited)} used in attacks ({sum(f.newly_exploited for f in exploited)} new)" if exploited else ""),
        "",
        f"Looked at `{plain(source.branch)}` at `{source.commit[:7]}` ({source.date}). {_baseline(previous)}",
    ]
    lines += section("New", comparison.new)
    lines += section("Still open", comparison.still_open, dates=True)
    lines += section(
        "Not rechecked", comparison.not_rechecked, dates=True, more="WHY_NOT_RECHECKED",
        note="Found in an earlier checkup, not always the last one. This run could not confirm that they are fixed, so they stay open.",
    )
    lines += section("File gone", comparison.file_gone, dates=True, note=_file_gone_note(comparison.file_gone, checks))
    lines += section("No longer found", comparison.gone, note=_version_note(comparison.gone, checks, previous, versions), more="WHY_GONE", brief=True)
    hidden = "Hidden by this repository's own settings, lists or comments for osv-scanner, zizmor, gitleaks or this plugin"
    lines += section("Newly suppressed", comparison.newly_suppressed, note=f"{hidden}. Not listed as suppressed there before.")
    lines += section("Suppressed", comparison.suppressed, note=f"{hidden}.", brief=True)
    if missing:
        lines += ["", "## Not checked", ""] + _not_checked(missing)
    lines += ["", "## Checked", ""] + [_coverage(check, units, versions) for check in checks]
    lines += ["", "## Never checked by this plugin", ""] + [f"- {item}" for item in NEVER_CHECKED]
    return "\n".join(lines) + "\n"


def _baseline(previous):
    if previous is None:
        return "This is the first checkup, so there is nothing to compare with."
    return f"Compared with the checkup of {plain(previous['at'])[:10]}, which looked at `{plain(previous['commit'])[:7]}`."


def _section(title, findings, checks, dates, note, more, brief):
    if not findings:
        return []
    note = " ".join(filter(None, [note, *(getattr(check, more, "") for check in _found_by(findings, checks.values()))]))
    rows = {}
    for finding in sorted(findings, key=lambda f: (*_rank(f), f.place, f.subject)):
        same_row = getattr(checks[finding.check], "same_row", lambda f: (f.check, f.unit, f.subject))
        # Never put one that is used in attacks on a line with others: the mark stands for the whole line.
        rows.setdefault((bool(finding.exploited), finding.newly_exploited, same_row(finding)), []).append(finding)
    rows = dict(sorted(rows.items(), key=lambda row: (*_rank(row[1][0]), getattr(checks[row[1][0].check], "order", lambda _: ())(row[1]))))
    alike = {}
    for key, (first, *_) in rows.items():
        words = getattr(checks[first.check], "summed_up_as", lambda _: None)(first)
        if words is not None:
            alike.setdefault((first.check, first.subject, words), []).append(key)
    left_out = {kind: [rows.pop(key) for key in keys[LINES_SHOWN:]] for kind, keys in alike.items()}
    lines = [_row(group, checks[group[0].check], dates) for group in rows.values()]
    lines += [_summed_up(groups, checks[check], words, brief) for (check, _, words), groups in left_out.items() if groups]
    return ["", f"## {title}", ""] + ([note, ""] if note else []) + lines


def _rank(finding):
    return not finding.exploited, SEVERITIES.index(finding.severity), finding.check


def _found_by(findings, checks):
    names = {finding.check for finding in findings}
    return [check for check in checks if check.CHECK in names]


def _row(group, check, dates):
    since = f", open since {min(f.first_seen for f in group)}" if dates else ""
    mark = f", **used in attacks{' (new)' if group[0].newly_exploited else ''}**" if group[0].exploited else ""
    return f"- **{group[0].severity}**{mark} {check.row(group)}{since}" + (f" <{group[0].link}>" if group[0].link else "")


def _summed_up(groups, check, words, brief):
    first = groups[0][0]
    count = f"{sum(map(len, groups))} more in {len(groups)} other places"
    # Never name them where nobody has to put them on a list any more: the same long line would come back in every report.
    names = [] if brief or not hasattr(check, "named") else list(map(check.named, groups))
    fitting = sum(length <= NAMES_LENGTH for length in accumulate(map(len, names)))
    return f"- **{first.severity}** " + ": ".join(filter(None, [f"`{first.subject}`", count, listed(names, fitting), words]))


def _file_gone_note(findings, checks):
    return " ".join(dict.fromkeys(getattr(check, "WHY_FILE_GONE", WHY_FILE_GONE) for check in _found_by(findings, checks)))


def _not_checked(units):
    rows = {}
    for unit in units:
        rows.setdefault((unit.check, unit.reason if unit.shown else unit.name), []).append(unit)
    return [f"- {_names(group)}: {group[0].reason}" for group in rows.values()]


def _names(units):
    # Never shorten this list: a name that is left out would look as if it had been checked.
    return ", ".join(f"`{plain(unit.shown or unit.name)}`" for unit in units)


def _version_note(gone, checks, previous, versions):
    changed = [
        f"{check.TOOL} changed from {plain(previous['tools'].get(check.TOOL) or 'unknown')} to {versions[check.TOOL] or 'unknown'}"
        for check in _found_by(gone, checks)
        if not hasattr(check, "OWN_RULES") and previous["tools"].get(check.TOOL) != versions[check.TOOL]
    ]
    return f"Since the last checkup, {' and '.join(changed)}. That can also make a problem disappear." if changed else ""


def _coverage(check, units, versions):
    mine = [unit for unit in units if unit.check == check.CHECK]
    if not mine:
        return f"- {check.TITLE}: nothing to check{getattr(check, 'NOTHING_TO_CHECK', '')}"
    if hasattr(check, "coverage"):
        words = check.coverage(mine)
    else:
        words = _counted(check, mine) if hasattr(check, "COUNTED") else _files(mine)
    tool = f" ({check.TOOL} {versions[check.TOOL] or 'not installed'})" if check.TOOL else ""
    return f"- {check.TITLE}{tool}: {words}"


def _files(units):
    done = [f"`{plain(unit.name)}`" for unit in units if unit.checked]
    text = f"{len(done)} of {len(units)} files fully checked" + (f": {listed(done, 20)}" if done else "")
    return ". ".join(filter(None, [text, units[0].note]))


def _counted(check, units):
    done = [unit for unit in units if unit.checked and not unit.not_here]
    absent = {}
    for unit in units:
        if unit.not_here:
            absent.setdefault(unit.not_here, []).append(unit)
    text = f"{len(done)} of {len(units)} {check.COUNTED} checked" + (f": {_names(done)}" if done else "")
    left_out = (f"{check.LEFT_OUT}: {_names(group)} ({reason})" for reason, group in absent.items())
    return ". ".join([text, *left_out, *filter(None, [units[0].note])])
