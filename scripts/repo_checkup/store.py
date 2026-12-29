from __future__ import annotations

import fcntl
import json
import os
import stat
import sys
import tempfile
from contextlib import contextmanager
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

from .model import Finding, SetupError, digest, read_json

# Never save this as 1 or 2 again: a plugin from before the publishers were saved, or were compared with the repository, would close the problems about them.
FORMAT = 3
CONTACTS_FORMAT = 4
FOLDER = "repo-security-checkup"
FILE = "last.json"
BUSY = (
    "Another checkup of this clone is running, maybe in another worktree or session. Wait for its report, or check again when it has ended."
    " In a large repository it can take more than half an hour. If it never ends, look for a process with `checkup.py` in its command that was stopped or hangs."
)
NOT_LOCKED = "The folder with the git data of this clone cannot be locked, so another checkup at the same time could replace the result of this one with an older one.\n"


@contextmanager
def only_one(folder, wait=False):
    # Never make a file for this: a checkup that was killed would leave it behind, and every later one would stop.
    handle = None
    try:
        try:
            handle = os.open(folder, os.O_RDONLY)
            fcntl.flock(handle, fcntl.LOCK_EX if wait else fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SetupError(BUSY) from None
        except OSError:
            print(NOT_LOCKED, file=sys.stderr)
        yield
    finally:
        if handle is not None:
            os.close(handle)


def load(common_dir):
    path = common_dir / FOLDER / FILE
    try:
        # Never open a pipe or a device: reading it would not end.
        text = path.read_text("utf-8") if stat.S_ISREG(path.stat().st_mode) else ""
    except (FileNotFoundError, NotADirectoryError):
        return None
    except (OSError, UnicodeDecodeError):
        text = ""
    try:
        data = read_json(text)
        if not (data["format"] in (1, 2, FORMAT, CONTACTS_FORMAT) and data["commit"] and isinstance(data["tools"], dict) and datetime.fromisoformat(data["at"]).tzinfo):
            raise ValueError
        if data["format"] == 2:
            data["publishers"] = {name: {**known, "compared": known["until"]} for name, known in data.get("publishers", {}).items()}
        if not (_is_list_of_texts(data.get("scripts", [])) and all(map(_is_known, data.get("publishers", {}).values()))):
            raise ValueError
        data["findings"] = [Finding(**item) for item in data["findings"]]
        return data
    except (ValueError, KeyError, TypeError, AttributeError):
        # Not a first run: starting over here would drop every problem that is still open.
        raise SetupError(f"The last result could not be read: {path}\nMove that file away to start over without it, in every worktree of this clone.") from None


def _is_list_of_texts(value):
    return isinstance(value, list) and all(isinstance(text, str) for text in value)


def _is_known(value):
    return (
        value.keys() == {"ids", "until", "level", "compared"} and _is_list_of_texts(value["ids"])
        and _is_list_of_texts([value["until"], value["compared"]]) and isinstance(value["level"], int)
    )


def save(common_dir, data, findings):
    items = [asdict(f) for f in findings]
    version = CONTACTS_FORMAT if any(item["check"] == "contacts" for item in items) else FORMAT
    write(common_dir / FOLDER, FILE, json.dumps({**data, "format": version, "findings": items}, indent=1))


def remember(common_dir, folder):
    # Never keep all clones in one file: when two checkups end together, one would write the list without the other.
    # Never keep only one folder of a clone either: it can be a worktree, and when that is deleted, nothing would lead to the clone any more.
    entry = json.dumps([str(common_dir), str(folder)])
    write(_list(), digest(entry), entry)


def clones():
    try:
        entries = sorted(_list().iterdir())
    except FileNotFoundError:
        return
    for entry in entries:
        try:
            common_dir, folder = map(Path, read_json(entry.read_text("utf-8")))
        except (OSError, ValueError, TypeError):
            continue
        yield common_dir, folder


def _list():
    # Never look at XDG_STATE_HOME: the shell of a checkup and the hook of a session can have different environments,
    # and the hook would then find an empty list and stay silent.
    state = os.environ.get("REPO_SECURITY_CHECKUP_TEST_STATE") or Path.home() / ".local" / "state"
    return Path(state) / FOLDER / "clones"


def write(folder, name, body):
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(dir=folder, prefix=".new-")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as file:
            file.write(body)
        os.replace(temporary, folder / name)
    except BaseException:
        os.unlink(temporary)
        raise
