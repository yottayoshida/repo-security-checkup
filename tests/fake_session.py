from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from helpers import CHECKUP, CheckupTest

PLUGIN = CHECKUP.parent.parent
sys.path.insert(0, str(PLUGIN / "scripts"))

from repo_checkup import store  # noqa: E402


class ReminderTest(CheckupTest):
    def setUp(self):
        super().setUp()
        self.elsewhere = self.box / "elsewhere"
        self.elsewhere.mkdir()
        self.publish({"README.md": "x"})

    def new_clone(self, name):
        folder = self.box / name
        folder.parent.mkdir(parents=True, exist_ok=True)
        self._git("init", "-q", str(folder))
        return folder

    def data_of(self, folder):
        return Path(self._git("-C", str(folder), "rev-parse", "--path-format=absolute", "--git-common-dir")).resolve()

    def checked(self, folder, listed=True, **ago):
        at = (datetime.now(timezone.utc) - timedelta(**ago)).isoformat(timespec="seconds")
        store.save(self.data_of(folder), {"at": at, "commit": "0" * 40, "tools": {"git": "2"}, "repository": "NAME/FROM-THE-RESULT"}, [])
        if listed:
            with mock.patch.dict(os.environ, HOME=str(self.box)):
                store.remember(self.data_of(folder), folder)

    def start(self, cwd=None, source="startup", days=None, **settings):
        cwd = cwd or self.elsewhere
        settings.update({} if days is None else {"CLAUDE_PLUGIN_OPTION_REMIND_AFTER_DAYS": days})
        said = []
        for entry in json.loads((PLUGIN / "hooks" / "hooks.json").read_text("utf-8"))["hooks"]["SessionStart"]:
            if re.fullmatch(entry["matcher"], source):
                for hook in entry["hooks"]:
                    done = subprocess.run(
                        [hook["command"], *(arg.replace("${CLAUDE_PLUGIN_ROOT}", str(PLUGIN)) for arg in hook["args"])], timeout=hook["timeout"],
                        input=json.dumps({"cwd": str(cwd)}), capture_output=True, text=True, cwd=cwd, env={**os.environ, "HOME": str(self.box), **settings},
                    )
                    self.assertEqual((done.returncode, done.stderr), (0, ""))
                    said += [json.loads(done.stdout)] if done.stdout else []
        self.assertTrue(all(list(answer) == ["systemMessage"] for answer in said) and len(said) < 2)
        return said[0]["systemMessage"] if said else ""
