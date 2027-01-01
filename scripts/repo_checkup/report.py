from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime
from itertools import accumulate, islice

from .model import SEVERITIES, SOURCE, Comparison, SetupError, listed, plain, result_for, verdict

TITLES = {
    SOURCE: "Latest commit",
    "dependencies": "Dependencies",
    "exploited": "Used in attacks",
    "install-scripts": "Install scripts",
    "runtimes": "Versions outside lockfiles",
    "workflows": "GitHub Actions",
    "ai-files": "Files for AI coding tools",
    "contacts": "Possible contact exports",
    "secrets": "Secrets in the git history",
    "published": "Published packages",
    "changelogs": "Changelogs",
    "issues": "Open issues",
    "settings": "GitHub settings",
}
NEVER_CHECKED = (
    "Vulnerabilities in your own code. Anthropic's Claude Security plugin looks for those (`/claude-security`).",
    "What the install scripts of your dependencies do, and which packages have one outside the lockfiles of npm, such as those of pnpm, Yarn, Bun, Cargo and Python.",
    "Apart from GitHub Actions, what your code and your dependencies do when they run. None of it is run, and a malicious package is found only if the lists of known vulnerabilities name it.",
    "What the words in files for AI coding tools ask a model to do, commands inside the text of a skill, and the scripts, programs and containers that hooks and MCP servers start. Also not a file that is downloaded first and run later, and the hooks and servers of tools other than Claude Code, except `.cursor/mcp.json`.",
    "Known vulnerabilities in a language itself, such as Go's standard library or Python. Of Node.js, only the versions that your Dockerfiles, workflows and version files name are compared. Also not dependency files with a name that the plugin does not know.",
    "What is inside the container images that you build or build on. The plugin reads only what your Dockerfiles say.",
    "Closed issues, pull requests and discussions on GitHub, which can tell everybody about a hole just like an open issue.",
    "Secrets in pull requests, in commit messages, and in the files that gitleaks skips, such as images and lockfiles.",
    "Personal data outside the selected email and phone columns of CSV and TSV files on the fetched default branch.",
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


@dataclass
class Summary:
    verdict: str
    new: int
    still_open: int
    not_rechecked: int
    file_gone: int
    gone: int
    newly_suppressed: int
    suppressed: int
    not_checked: dict

    @property
    def open(self):
        return self.new + self.still_open + self.not_rechecked + self.file_gone

    def headline(self, findings):
        exploited = [finding for finding in findings if finding.exploited]
        return (
            f"**{self.verdict}** · {self.open} open"
            f" ({self.new} new, {self.not_rechecked} not rechecked, {self.file_gone} file gone)"
            f" · {sum(self.not_checked.values())} not checked"
            f" · {self.newly_suppressed + self.suppressed} suppressed ({self.newly_suppressed} new)"
            + (f" · {len(exploited)} used in attacks ({sum(bool(f.newly_exploited) for f in exploited)} new)" if exploited else "")
        )


def summarize(comparison, units):
    return Summary(
        verdict=verdict(comparison, units),
        new=len(comparison.new), still_open=len(comparison.still_open), gone=len(comparison.gone),
        not_rechecked=len(comparison.not_rechecked), file_gone=len(comparison.file_gone),
        newly_suppressed=len(comparison.newly_suppressed), suppressed=len(comparison.suppressed),
        not_checked=dict(Counter(unit.check for unit in units if not unit.checked)),
    )


def breakdown(comparison, actions):
    return {"gone": dict(Counter(f.check for f in comparison.gone)), "actions": actions}


def preview(source, comparison, previous, summary, breakdown):
    findings = comparison.to_keep()
    lines = [
        f"Preview of `{plain(source.repository)}` · `{plain(source.branch)}` at `{source.commit[:7]}`",
        summary.headline(findings),
        _baseline(previous),
    ]
    lines += _change_lines(findings, summary, **breakdown)
    lines.append("Fresh checkup. Nothing was saved for comparison. Run without --preview to check again with full details.")
    return "\n".join(lines)


def _change_lines(findings, summary, gone, actions):
    kept = iter(findings)
    groups = {
        group: Counter(f.check for f in islice(kept, getattr(summary, group)))
        for group in Comparison.SAVED_GROUPS
    }
    changes = (
        ("new", groups["new"]), ("still open", groups["still_open"]), ("no longer found", gone),
        ("not rechecked", groups["not_rechecked"]), ("file gone", groups["file_gone"]),
        ("newly suppressed", groups["newly_suppressed"]), ("already suppressed", groups["suppressed"]),
        ("not checked", summary.not_checked),
    )
    counts = defaultdict(list)
    for label, group in changes:
        for name, count in group.items():
            counts[name].append(f"{count} {label}")
    lines = []
    for name, title in TITLES.items():
        if name in counts:
            lines.append(f"{title}: " + " · ".join(counts[name]))
    if actions:
        lines.append(f"Repository switch for GitHub Actions: {actions}.")
    return lines


def _valid_counts(counts):
    return isinstance(counts, dict) and all(name in TITLES and type(n) is int and n > 0 for name, n in counts.items())


def _act_now(confirmed, summary):
    def urgent(group):
        return Counter(f.check for f in group if result_for([f], False) == "Act now")

    kept = iter(confirmed)
    new = urgent(islice(kept, summary.new))
    still_open = urgent(kept)
    checks = []
    for name, title in TITLES.items():
        total = new[name] + still_open[name]
        if total:
            counts = f"{new[name]} new, {still_open[name]} still open" if summary.new and summary.still_open else total
            checks.append(f"{title} ({counts})")
    return "Act now: " + ", ".join(checks)


def last(record):
    advice = "Run a checkup without --last to save a summary."
    if record is None:
        raise SetupError(f"There is no saved checkup for this clone. {advice}")
    if "summary" not in record:
        raise SetupError(f"The last result has no saved summary. {advice}")
    try:
        summary = Summary(**record["summary"])
        gaps = summary.not_checked
        counts = [value for name, value in vars(summary).items() if name not in ("verdict", "not_checked")]
        if not all(type(n) is int and n >= 0 for n in counts):
            raise ValueError
        if not _valid_counts(gaps):
            raise ValueError
        if "breakdown" in record:
            details = record["breakdown"]
            if not isinstance(details, dict) or details.keys() != {"gone", "actions"}:
                raise ValueError
            if not _valid_counts(details["gone"]) or sum(details["gone"].values()) != summary.gone:
                raise ValueError
            if details["actions"] not in ("", "on", "off", "unknown", "not checked (no workflow files)"):
                raise ValueError
        findings = record["findings"]
        checked = summary.new + summary.still_open
        hidden = summary.newly_suppressed + summary.suppressed
        if len(findings) != summary.open + hidden:
            raise ValueError
        hidden_positions = range(checked, checked + hidden)
        file_gone_start = len(findings) - summary.file_gone
        for i, f in enumerate(findings):
            if f.check not in TITLES or f.suppressed is not (i in hidden_positions):
                raise ValueError
            if not f.suppressed and f.file_gone is not (i >= file_gone_start):
                raise ValueError
        incomplete = bool(summary.not_rechecked or summary.file_gone or gaps)
        confirmed = findings[:checked]
        if summary.verdict != result_for(confirmed, incomplete):
            raise ValueError
        if not all(isinstance(record[key], str) and record[key] for key in ("branch", "repository")):
            raise ValueError
        if not re.fullmatch(r"[0-9a-f]{40}([0-9a-f]{24})?", record["commit"]):
            raise ValueError
        at = datetime.fromisoformat(record["at"]).isoformat()
    except (KeyError, TypeError, ValueError):
        raise SetupError(f"The last summary could not be read. {advice}") from None
    lines = [
        f"Last saved checkup: {at} · `{plain(record['repository'])}` · `{plain(record['branch'])}` at `{record['commit'][:7]}`",
        "Nothing was refreshed. This result may be out of date.",
        summary.headline(findings),
        f"{summary.still_open} still open · {summary.gone} no longer found · {summary.newly_suppressed} newly suppressed",
    ]
    if summary.verdict == "Act now":
        lines.append(_act_now(confirmed, summary))
    if "breakdown" in record:
        lines += _change_lines(findings, summary, **record["breakdown"])
    else:
        if gaps:
            lines.append("Not checked: " + ", ".join(f"{TITLES[name]} ({n})" for name, n in gaps.items()))
        lines.append("This older summary lacks the full breakdown of changes by check and the saved Actions switch.")
    if gaps and summary.not_rechecked:
        lines.append("Not checked and Not rechecked can refer to the same file or setting.")
    return "\n".join(lines)


def render(source, checks, units, comparison, previous, versions, summary=None):
    missing = [unit for unit in units if not unit.checked]
    summary = summary or summarize(comparison, units)

    def section(title, findings, dates=False, note="", more="", brief=False):
        return _section(title, findings, {check.CHECK: check for check in checks}, dates, note, more, brief)

    lines = [
        f"# Security checkup: {source.repository}",
        "",
        summary.headline(comparison.to_keep()),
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
    title = TITLES[check.CHECK]
    mine = [unit for unit in units if unit.check == check.CHECK]
    if not mine:
        return f"- {title}: nothing to check{getattr(check, 'NOTHING_TO_CHECK', '')}"
    if hasattr(check, "coverage"):
        words = check.coverage(mine)
    else:
        words = _counted(check, mine) if hasattr(check, "COUNTED") else _files(mine)
    tool = f" ({check.TOOL} {versions[check.TOOL] or 'not installed'})" if check.TOOL else ""
    return f"- {title}{tool}: {words}"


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
