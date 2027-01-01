from __future__ import annotations

import argparse
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

from repo_checkup import report, store, tools  # noqa: E402
from repo_checkup.model import SetupError, compare, place_of  # noqa: E402
from repo_checkup.source import Source, locate  # noqa: E402


def reported_checks():
    from repo_checkup import ai_files, changelogs, contacts, dependencies, exploited, history, install_scripts, issues, published, runtimes, settings, workflows

    return dependencies, exploited, install_scripts, runtimes, workflows, ai_files, contacts, history, published, changelogs, issues, settings


def main():
    parser = argparse.ArgumentParser(prog="checkup", description="Check the security of your own repository and compare with the last checkup.")
    parser.add_argument("--repo", default=".", type=os.path.expanduser, metavar="PATH", help="a folder inside the repository (default: the current folder)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--last", action="store_true", help="show the last saved summary without running a checkup")
    mode.add_argument("--preview", action="store_true", help="run the checks, including network requests, and show counts without saving a result")
    options = parser.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")
    try:
        if options.last:
            _, common_dir = locate(options.repo)
            print(report.last(store.load(common_dir)))
            return 0
        return checkup(options.repo, preview=options.preview)
    except SetupError as error:
        print(f"No checkup was made. {error}", file=sys.stderr)
        return 2
    except Exception as error:
        print(f"No checkup was made: internal error ({place_of(error)}). The last result was not changed.", file=sys.stderr)
        return 3


def checkup(repo_path, *, preview=False):
    root, common_dir = locate(repo_path)
    # Never take the lock after the remote was asked: another checkup could save a newer result in between, and this one would replace it.
    with store.only_one(common_dir):
        return _look_and_compare(Source(root, common_dir), preview)


def _look_and_compare(source, preview):
    from repo_checkup import exploited, install_scripts, published, settings

    reported = reported_checks()
    checks = tuple(check for check in reported if check is not exploited)
    previous = store.load(source.common_dir)
    now = datetime.now(timezone.utc)
    before = previous["findings"] if previous else []
    known_publishers = dict(previous.get("publishers", {})) if previous else {}
    units, findings = list(source.units), []
    for check in checks:
        with tempfile.TemporaryDirectory(prefix="repo-checkup-") as folder:
            earlier = [finding for finding in before if finding.check == check.CHECK]
            more = (known_publishers,) if check is published else ()
            more_units, more_findings = check.run(source, Path(folder).resolve(), earlier, *more)
            units += more_units
            findings += more_findings
    findings, scripts = install_scripts.leave_out_accepted(units, findings, previous)
    comparison = compare(before, units, findings, now.date().isoformat())
    units += exploited.mark(comparison, before, now.date())
    summary = report.summarize(comparison, units)
    breakdown = report.breakdown(comparison, settings.actions_status(units, findings))
    if preview:
        print(report.preview(source, comparison, previous, summary, breakdown))
        return 0
    versions = {check.TOOL: tools.version(check.TOOL) for check in checks if check.TOOL}
    print(report.render(source, reported, units, comparison, previous, versions, summary), end="")
    record = {
        "at": now.isoformat(timespec="seconds"), "repository": source.repository,
        "branch": source.branch, "commit": source.commit, "tools": versions, "scripts": scripts, "publishers": known_publishers,
        "summary": vars(summary), "breakdown": breakdown,
    }
    try:
        store.save(source.common_dir, record, comparison.to_keep())
    except OSError:
        then = "compare with an older one" if previous else "be a first one again"
        print(f"\nThis result could not be saved, so the next checkup will {then}.", file=sys.stderr)
        return 3
    try:
        store.remember(source.common_dir, source.root)
    except Exception as error:
        # Never let this end the checkup as a failure: the report is out and the result is saved.
        print(
            f"\nThis result is saved, but the repository could not be put on the list for reminders ({place_of(error)})."
            " Start Claude Code in the repository once to try again.",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
