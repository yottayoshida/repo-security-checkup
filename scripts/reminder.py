from __future__ import annotations

import json
import math
import os
import sys
import unicodedata
from contextlib import suppress
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

from repo_checkup import store  # noqa: E402
from repo_checkup.model import listed, place_of  # noqa: E402
from repo_checkup.source import git_path  # noqa: E402

DAYS = 30
SHOWN = 5


def main():
    try:
        # Never take the folder from the process: the hook leaves it first, because a chooser such as pyenv
        # picks the Python that a file in the current folder asks for, and that one may not be there.
        message = reminder(days_allowed(), json.load(sys.stdin.buffer)["cwd"])
    except Exception as error:
        message = f"The reminder for security checkups did not work: internal error ({place_of(error)})."
    if message:
        print(json.dumps({"systemMessage": message}))


def days_allowed():
    # Never rely on the default in plugin.json: Claude Code passes a setting on only when the user has set it.
    try:
        return float(os.environ.get("CLAUDE_PLUGIN_OPTION_REMIND_AFTER_DAYS", DAYS))
    except ValueError:
        return DAYS


def reminder(allowed, cwd):
    if not allowed > 0:
        return ""
    clones, lines = checked_clones(cwd)
    ages = [(days_since_checkup(common_dir), folder) for common_dir, folder in clones.items()]
    due = sorted((-days, folder) for days, folder in ages if days is not None and days >= allowed)
    if due:
        names = [f"{shown(folder)} ({in_words(-days)})" for days, folder in due]
        lines = [f"Security checkup due: {listed(names, SHOWN)}.", "Run /repo-security-checkup <folder>.", *lines]
    return "\n".join(lines)


def checked_clones(cwd):
    clones, checked, problems = {}, {}, []
    try:
        for common_dir, folder in store.clones():
            checked.setdefault(Path(os.path.realpath(common_dir)), []).append(folder)
    except OSError as error:
        problems = [f"The list for reminders could not be read ({place_of(error)})."]
    for common_dir, folders in checked.items():
        folder = next((place for place in (*folders, common_dir.parent) if belongs(place, common_dir)), None)
        if folder:
            clones[common_dir] = folder
    here = git_path(cwd, "--git-common-dir", timeout=3)
    # Never stop at a clone that is on the list when its data is elsewhere: only its folders lead to it, and this one can be the last that is left.
    if here and not (here in clones and belongs(here.parent, here)) and days_since_checkup(here) is not None:
        root = git_path(cwd, "--show-toplevel", timeout=3)
        if root:
            clones.setdefault(here, root)
            # Never try this when the list could not be read: the second problem would hide the first one.
            if root not in checked.get(here, []) and not problems:
                try:
                    store.remember(here, root)
                except OSError as error:
                    problems = [f"{shown(root)} could not be put on the list for reminders ({place_of(error)})."]
    return clones, problems


def belongs(folder, common_dir):
    # Never go by the path alone: another repository can be there now, and the checkup would be of that one.
    # Never ask git either: the list can hold hundreds of folders, and the hook has 10 seconds for all of them.
    data = folder / ".git"
    try:
        if data.is_file():
            data = folder / path_in(data).removeprefix("gitdir: ")
        shared = data / "commondir"
        data = data / path_in(shared) if shared.is_file() else data
        return data.is_dir() and os.path.realpath(data) == str(common_dir)
    except (OSError, ValueError):
        return False


def path_in(file):
    with file.open("rb") as text:
        return os.fsdecode(text.read(10_000).rstrip(b"\r\n"))


def days_since_checkup(common_dir):
    # Never let an error out of here: one clone that cannot be read would end the reminder for all others.
    try:
        last = store.load(common_dir)
        if last is None:
            return None
        days = (datetime.now(timezone.utc) - datetime.fromisoformat(last["at"])) / timedelta(days=1)
        return days if days > -1 else math.inf
    except Exception:
        return math.inf


def in_words(days):
    if days == math.inf:
        return "its last result cannot be read"
    return f"last one {int(days)} day{'' if int(days) == 1 else 's'} ago"


def shown(folder):
    # Never show the name of the repository that the last result holds: a folder from someone else can bring its own `.git`.
    with suppress(ValueError, RuntimeError):
        folder = Path("~", folder.relative_to(Path.home()))
    # Never use plain() here: it also replaces letters outside the basic plane, and the name could not be used for a checkup.
    return "".join(letter if letter.isprintable() or unicodedata.category(letter) == "Zs" else "?" for letter in str(folder))


if __name__ == "__main__":
    main()
