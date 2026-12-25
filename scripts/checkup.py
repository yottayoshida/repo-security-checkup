from __future__ import annotations

import argparse
import sys
import tempfile
import traceback
from datetime import datetime, timezone
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

from repo_checkup import dependencies, history, published, report, settings, store, tools, workflows  # noqa: E402
from repo_checkup.model import SetupError, compare  # noqa: E402
from repo_checkup.source import Source  # noqa: E402

CHECKS = (dependencies, workflows, history, published, settings)


def main():
    parser = argparse.ArgumentParser(prog="checkup", description="Check the security of your own repository and compare with the last checkup.")
    parser.add_argument("--repo", default=".", metavar="PATH", help="a folder inside the repository (default: the current folder)")
    options = parser.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")
    try:
        return checkup(options.repo)
    except SetupError as error:
        print(f"No checkup was made. {error}", file=sys.stderr)
        return 2
    except Exception as error:
        # Never print the message or the traceback: they can quote a file that holds a secret.
        place = traceback.extract_tb(error.__traceback__)[-1]
        print(
            f"No checkup was made: internal error ({type(error).__name__} at {Path(place.filename).name}:{place.lineno})."
            " The last result was not changed.",
            file=sys.stderr,
        )
        return 3


def checkup(repo_path):
    source = Source(repo_path)
    previous = store.load(source.common_dir)
    now = datetime.now(timezone.utc)
    before = previous["findings"] if previous else []
    units, findings = list(source.units), []
    for check in CHECKS:
        with tempfile.TemporaryDirectory(prefix="repo-checkup-") as folder:
            earlier = [finding for finding in before if finding.check == check.CHECK]
            more_units, more_findings = check.run(source, Path(folder).resolve(), earlier)
            units += more_units
            findings += more_findings
    versions = {check.TOOL: tools.version(check.TOOL) for check in CHECKS}
    comparison = compare(before, units, findings, now.date().isoformat())
    print(report.render(source, CHECKS, units, comparison, previous, versions), end="")
    record = {
        "at": now.isoformat(timespec="seconds"), "repository": source.repository,
        "branch": source.branch, "commit": source.commit, "tools": versions,
    }
    try:
        store.save(source.common_dir, record, comparison.to_keep())
    except OSError:
        print("\nThis result could not be saved, so the next checkup will compare with an older one.", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
