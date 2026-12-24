from __future__ import annotations

import json
import os
import tempfile
from dataclasses import asdict

from .model import Finding, SetupError

FORMAT = 1
FOLDER = "repo-security-checkup"
FILE = "last.json"


def load(common_dir):
    path = common_dir / FOLDER / FILE
    try:
        text = path.read_text("utf-8")
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError):
        text = ""
    try:
        data = json.loads(text)
        if data["format"] != FORMAT:
            raise ValueError
        data["findings"] = [Finding(**item) for item in data["findings"]]
        return data
    except (ValueError, KeyError, TypeError):
        # Not a first run: starting over here would drop every problem that is still open.
        raise SetupError(f"The last result could not be read: {path}\nMove that file away to start over without it.") from None


def save(common_dir, data, findings):
    folder = common_dir / FOLDER
    folder.mkdir(mode=0o700, exist_ok=True)
    body = json.dumps({"format": FORMAT, **data, "findings": [asdict(f) for f in findings]}, indent=1)
    handle, temporary = tempfile.mkstemp(dir=folder, prefix=".new-")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as file:
            file.write(body)
        os.replace(temporary, folder / FILE)
    except BaseException:
        os.unlink(temporary)
        raise
