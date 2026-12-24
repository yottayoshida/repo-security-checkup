from __future__ import annotations

from . import workflows
from .model import SEVERITIES, plain, verdict

NEVER_CHECKED = (
    "Vulnerabilities in your own code. Anthropic's Claude Security plugin looks for those (`/claude-security`).",
    "Secrets in the git history, the settings on GitHub, and the files you publish.",
)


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
    lines += _section("Not rechecked", comparison.not_rechecked, dates=True, note="Found in an earlier checkup, not always the last one. This run could not confirm that they are fixed, so they stay open.")
    lines += _section("File gone", comparison.file_gone, dates=True, note="The file they were found in is no longer among the files that this plugin checks. It may have been removed, renamed or replaced by something the plugin cannot read, so they stay open.")
    lines += _section("No longer found", comparison.gone, note=_version_note(comparison.gone, checks, previous, versions))
    hidden = "Hidden by this repository's own `osv-scanner.toml`, `zizmor.yml` or ignore comments"
    lines += _section("Newly suppressed", comparison.newly_suppressed, note=f"{hidden}. Not listed as suppressed there before.")
    lines += _section("Suppressed", comparison.suppressed, note=f"{hidden}.")
    if missing:
        lines += ["", "## Not checked", ""] + [f"- `{plain(unit.name)}`: {unit.reason}" for unit in missing]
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
        rows.setdefault((finding.check, finding.unit, finding.subject), []).append(finding)
    return ["", f"## {title}", ""] + ([note, ""] if note else []) + [_row(group, dates) for group in rows.values()]


def _row(group, dates):
    first = group[0]
    if first.check == workflows.CHECK:
        places = _listed([f"`{f.place}`" for f in group], 5)
        text = f"- **{first.severity}** `{first.subject}` in {places}: {first.label}"
    else:
        labels = _listed([f"{f.label} ({f.detail})" for f in group], 5)
        text = f"- **{first.severity}** `{first.subject}` in `{first.place}`: {labels}"
    if dates:
        text += f", open since {min(f.first_seen for f in group)}"
    return text + (f" <{first.link}>" if first.link else "")


def _version_note(gone, checks, previous, versions):
    changed = [
        f"{check.TOOL} changed from {plain(previous['tools'].get(check.TOOL) or 'unknown')} to {versions[check.TOOL] or 'unknown'}"
        for check in checks
        if any(f.check == check.CHECK for f in gone) and previous["tools"].get(check.TOOL) != versions[check.TOOL]
    ]
    return f"Since the last checkup, {' and '.join(changed)}. That can also make a problem disappear." if changed else ""


def _coverage(check, units, versions):
    mine = [unit for unit in units if unit.check == check.CHECK]
    if not mine:
        return f"- {check.TITLE}: nothing to check"
    done = [f"`{plain(unit.name)}`" for unit in mine if unit.checked]
    names = f": {_listed(done, 20)}" if done else ""
    return f"- {check.TITLE} ({check.TOOL} {versions[check.TOOL] or 'not installed'}): {len(done)} of {len(mine)} files fully checked{names}"


def _listed(items, limit):
    more = f" and {len(items) - limit} more" if len(items) > limit else ""
    return ", ".join(items[:limit]) + more
