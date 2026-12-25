from __future__ import annotations

from . import history, settings, workflows
from .model import SEVERITIES, plain, verdict

NEVER_CHECKED = (
    "Vulnerabilities in your own code. Anthropic's Claude Security plugin looks for those (`/claude-security`).",
    "Secrets in pull requests, in commit messages, and in the files that gitleaks skips, such as images and lockfiles.",
    "The files you publish, and the settings of your account or organization on GitHub.",
)
FILES_SHOWN = 20
PLACES_SHOWN = 5


def render(source, checks, units, comparison, previous, versions):
    missing = [unit for unit in units if not unit.checked]
    lines = [
        f"# Security checkup: {source.repository}",
        "",
        f"**{verdict(comparison, units)}** · {len(comparison.open + comparison.not_rechecked + comparison.file_gone)} open"
        f" ({len(comparison.new)} new, {len(comparison.not_rechecked)} not rechecked, {len(comparison.file_gone)} file gone)"
        f" · {len(missing)} not checked"
        f" · {len(comparison.newly_suppressed + comparison.suppressed)} suppressed ({len(comparison.newly_suppressed)} new)",
        "",
        f"Looked at `{plain(source.branch)}` at `{source.commit[:7]}` ({source.date}). {_baseline(previous)}",
    ]
    lines += _section("New", comparison.new)
    lines += _section("Still open", comparison.still_open, dates=True)
    lines += _section("Not rechecked", comparison.not_rechecked, dates=True, note=_not_rechecked_note(comparison.not_rechecked))
    lines += _section("File gone", comparison.file_gone, dates=True, note=_file_gone_note(comparison.file_gone))
    lines += _section("No longer found", comparison.gone, note=_version_note(comparison.gone, checks, previous, versions))
    hidden = "Hidden by this repository's own settings, lists or comments for osv-scanner, zizmor, gitleaks or this plugin"
    lines += _section("Newly suppressed", comparison.newly_suppressed, note=f"{hidden}. Not listed as suppressed there before.")
    lines += _section("Suppressed", comparison.suppressed, note=f"{hidden}.")
    if missing:
        lines += ["", "## Not checked", ""] + _not_checked(missing)
    lines += ["", "## Checked", ""] + [_coverage(check, units, versions) for check in checks]
    lines += ["", "## Never checked by this plugin", ""] + [f"- {item}" for item in NEVER_CHECKED]
    return "\n".join(lines) + "\n"


def _baseline(previous):
    if previous is None:
        return "This is the first checkup, so there is nothing to compare with."
    return f"Compared with the checkup of {plain(previous['at'])[:10]}, which looked at `{plain(previous['commit'])[:7]}`."


def _section(title, findings, dates=False, note=""):
    if not findings:
        return []
    rows = {}
    for finding in sorted(findings, key=lambda f: (SEVERITIES.index(f.severity), f.check, f.place, f.subject)):
        rows.setdefault(_same_row(finding), []).append(finding)
    guesses = [key for key, group in rows.items() if group[0].subject == history.GUESS]
    left_out = [rows.pop(key) for key in guesses[FILES_SHOWN:]]
    lines = [_row(group, dates) for group in rows.values()]
    if left_out:
        lines.append(f"- **{left_out[0][0].severity}** `{history.GUESS}`: {sum(map(len, left_out))} more in {len(left_out)} other files")
    return ["", f"## {title}", ""] + ([note, ""] if note else []) + lines


def _same_row(finding):
    if finding.check != history.CHECK:
        return finding.check, finding.unit, finding.subject
    return finding.check, finding.subject, finding.place, finding.subject == history.GUESS or finding.detail


def _since(group, dates):
    return f", open since {min(f.first_seen for f in group)}" if dates else ""


def _row(group, dates):
    first = group[0]
    if first.check == settings.CHECK:
        text = f"- **{first.severity}** `{first.place}`: {first.label}"
    elif first.check == workflows.CHECK:
        places = _listed([f"`{f.place}`" for f in group], PLACES_SHOWN)
        text = f"- **{first.severity}** `{first.subject}` in {places}: {first.label}"
    elif first.check == history.CHECK:
        text = f"- **{first.severity}** `{first.subject}`: {_listed([f'`{f.detail}`' for f in group], PLACES_SHOWN)}"
    else:
        labels = _listed([f"{f.label} ({f.detail})" for f in group], PLACES_SHOWN)
        text = f"- **{first.severity}** `{first.subject}` in `{first.place}`: {labels}"
    return text + _since(group, dates) + (f" <{first.link}>" if first.link else "")


def _not_rechecked_note(findings):
    note = "Found in an earlier checkup, not always the last one. This run could not confirm that they are fixed, so they stay open."
    if any(f.check == history.CHECK for f in findings):
        note += " A secret can also be listed here because its commit is no longer on any branch or tag. GitHub can still show such a commit."
    if any(f.check == settings.CHECK for f in findings):
        note += " A setting can also be listed here because the repository no longer has it, for example since it was made private."
    return note


def _file_gone_note(findings):
    notes = []
    if any(f.check != settings.CHECK for f in findings):
        notes.append("The file they were found in is no longer among the files that this plugin checks. It may have been removed, renamed or replaced by something the plugin cannot read, so they stay open.")
    if any(f.check == settings.CHECK for f in findings):
        notes.append("A setting is listed here when the remote now has another address, so nobody looked at the earlier one again.")
    return " ".join(notes)


def _not_checked(units):
    rows = {}
    for unit in units:
        rows.setdefault((unit.check, unit.reason if unit.check == settings.CHECK else unit.name), []).append(unit)
    return [f"- {_names(group)}: {group[0].reason}" for group in rows.values()]


def _names(units):
    # Never shorten this list: a name that is left out would look as if it had been checked.
    return ", ".join(f"`{plain(unit.shown or unit.name)}`" for unit in units)


def _version_note(gone, checks, previous, versions):
    changed = [
        f"{check.TOOL} changed from {plain(previous['tools'].get(check.TOOL) or 'unknown')} to {versions[check.TOOL] or 'unknown'}"
        for check in checks
        if check is not settings and any(f.check == check.CHECK for f in gone) and previous["tools"].get(check.TOOL) != versions[check.TOOL]
    ]
    notes = [f"Since the last checkup, {' and '.join(changed)}. That can also make a problem disappear."] if changed else []
    if any(f.check == history.CHECK for f in gone):
        notes.append("A commit never changes, so a secret is listed here because gitleaks or git changed, not because it was fixed.")
    return " ".join(notes)


def _coverage(check, units, versions):
    mine = [unit for unit in units if unit.check == check.CHECK]
    if not mine:
        return f"- {check.TITLE}: nothing to check" + (" (the remote is not on GitHub)" if check is settings else "")
    tool = f"{check.TITLE} ({check.TOOL} {versions[check.TOOL] or 'not installed'})"
    if check is settings:
        return f"- {tool}: {_settings_coverage(mine)}"
    if mine[0].note:
        return f"- {tool}: {mine[0].note}"
    done = [f"`{plain(unit.name)}`" for unit in mine if unit.checked]
    names = f": {_listed(done, 20)}" if done else ""
    return f"- {tool}: {len(done)} of {len(mine)} files fully checked{names}"


def _settings_coverage(units):
    done = [unit for unit in units if unit.checked and not unit.not_here]
    absent = {}
    for unit in units:
        if unit.not_here:
            absent.setdefault(unit.not_here, []).append(unit)
    text = f"{len(done)} of {len(units)} settings checked" + (f": {_names(done)}" if done else "")
    return ". ".join([text, *(f"Not available: {_names(group)} ({reason})" for reason, group in absent.items()), *filter(None, [units[0].note])])


def _listed(items, limit):
    more = f" and {len(items) - limit} more" if len(items) > limit else ""
    return ", ".join(items[:limit]) + more
