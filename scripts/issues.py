from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

from repo_checkup import issues  # noqa: E402
from repo_checkup.model import SetupError, Unusable, place_of  # noqa: E402
from repo_checkup.source import locate, remote_of  # noqa: E402


def main():
    parser = argparse.ArgumentParser(prog="issues", description="Hand out the open issues of a public repository that nobody has read yet, and take the answers.")
    parser.add_argument("--repo", default=".", type=os.path.expanduser, metavar="PATH", help="a folder inside the repository (default: the current folder)")
    parser.add_argument("--answer", nargs="+", default=[], metavar="ANSWER", help="answers such as `12=hole:1a2b3c` or `12=no:1a2b3c`, with the code from the last line of the file")
    parser.add_argument("--again", nargs="+", default=[], type=int, metavar="NUMBER", help=f"hand out these issues once more, and no others (up to {issues.AT_ONCE})")
    options = parser.parse_args()
    if len(options.again) > issues.AT_ONCE:
        parser.error(f"--again takes up to {issues.AT_ONCE} numbers at a time")
    sys.stdout.reconfigure(encoding="utf-8")
    try:
        root, common_dir = locate(options.repo)
        return _take(common_dir, options.answer) if options.answer else _hand_out(common_dir, remote_of(root)[2], options.again)
    except (SetupError, Unusable) as error:
        print(f"No issue was read. {error}", file=sys.stderr)
        return 2
    except Exception as error:
        print(f"{'No answer was saved' if options.answer else 'No issue was read'}: internal error ({place_of(error)}).", file=sys.stderr)
        return 3


def _hand_out(common_dir, github, again):
    _, found = issues.open_issues(github)
    if found is None:
        print("Nothing to read: the repository is not public.")
        return 0
    groups, later = issues.hand_out(common_dir, found, again)
    missing = set(again) - {int(path.stem) for group in groups for path in group}
    if missing:
        print(f"Not handed out, because it is not an open issue here or too long to read: {', '.join(f'#{number}' for number in sorted(missing))}.")
    if not groups:
        print("Nothing to read." if again else "Nothing to read: no open issue is new or changed.")
        return 0
    print(f"To read now: {sum(map(len, groups))} issue(s) in {len(groups)} group(s), each group by a reader of its own.")
    for number, paths in enumerate(groups, 1):
        print(f"\nGroup {number}", *paths, sep="\n")
    if later:
        print(f"\n{later} more have to wait. Run this again after the answers.")
    return 0


def _take(common_dir, words):
    taken, refused = issues.take(common_dir, words)
    print(f"Saved: {len(taken)}." if taken else "Nothing was saved.")
    for what, why in refused:
        print(f"Not saved: {what}, because {why}.")
    return 1 if refused else 0


if __name__ == "__main__":
    sys.exit(main())
