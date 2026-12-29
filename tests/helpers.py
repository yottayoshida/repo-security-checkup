from __future__ import annotations

import json
import os
import random
import re
import shutil
import string
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

CHECKUP = Path(__file__).resolve().parent.parent / "scripts" / "checkup.py"
TOOLS = ("git", "gh", "osv-scanner", "zizmor", "gitleaks", "curl")

VULNERABLE_CRATE = """\
version = 3

[[package]]
name = "time"
version = "0.1.42"
source = "registry+https://github.com/rust-lang/crates.io-index"
"""
FIXED_CRATE = VULNERABLE_CRATE.replace("0.1.42", "0.3.47")
RISKY_WORKFLOW = """\
name: risky
on: pull_request_target
permissions: {}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo hello
"""
SAFE_WORKFLOW = RISKY_WORKFLOW.replace("pull_request_target", "push")
LOG4SHELL = "CVE-2021-44228"
CURL = """\
#!/bin/sh
for last; do :; done
case "$last" in
  *known_exploited*) list=list ;;
  https://nodejs.org/dist/index.json) list=node-versions ;;
  */nodejs/Release/HEAD/schedule.json) list=node-schedule ;;
  *) exec "{real}" "$@" ;;
esac
echo "$*" >> "{folder}/asked"
[ -e "{folder}/$list" ] || exit 6
cat "{folder}/$list"
printf '200 ' >&2
"""


def known_exploited(*numbers, day=None):
    rows = [{"cveID": number} for number in (LOG4SHELL, *numbers)]
    day = day or datetime.now(timezone.utc).date()
    return {"dateReleased": f"{day}T17:48:01.1234Z", "count": len(rows), "vulnerabilities": rows}


def random_text(length):
    return "".join(random.choice(string.ascii_letters + string.digits) for _ in range(length))


def npm_lock(name="app"):
    return json.dumps({
        "name": name, "version": "1.0.0", "lockfileVersion": 3,
        "packages": {
            "": {"name": name, "version": "1.0.0", "dependencies": {"lodash": "4.17.15"}},
            "node_modules/lodash": {"version": "4.17.15", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"},
        },
    })


NPM_MANIFEST = json.dumps({"name": "app", "version": "1.0.0", "dependencies": {"lodash": "4.17.15"}})
BUN_LOCK = """\
{
  "lockfileVersion": 1,
  "workspaces": {
    "": {
      "name": "root",
    },
    "packages/member": {
      "name": "member",
    },
  },
  "packages": {
    "idna-uts46": ["idna-uts46@1.1.0", "", {}, "sha512-x"],
  }
}
"""
PNPM_LOCK = """\
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      lodash:
        specifier: 4.17.15
        version: 4.17.15
packages:
  lodash@4.17.15:
    resolution: {integrity: sha512-8xOcRHvCjnocdS5cpwXQXVzmmh5e5+saE2QGoeQmbKmRS6J3VQppPOIt0MnmE+4xlZoumy0GPG0D0MVIQbNA1A==}
snapshots:
  lodash@4.17.15: {}
"""


class Report:
    def __init__(self, done, saved):
        self.code, self.text, self.errors = done.returncode, done.stdout, done.stderr
        self.saved = saved

    def section(self, title):
        found = re.search(rf"^## {re.escape(title)}\n(.*?)(?=^## |\Z)", self.text, re.M | re.S)
        return found.group(1) if found else ""

    @property
    def verdict(self):
        return re.search(r"^\*\*(.+?)\*\*", self.text, re.M).group(1)


class CheckupTest(unittest.TestCase):
    maxDiff = None

    def setUp(self):
        # Never leave the made-up keys to chance: gitleaks passes over about 1 in 100 of them.
        random.seed(self.id())
        missing = [tool for tool in TOOLS if not shutil.which(tool)]
        self.assertFalse(missing, "these tests need the real tools")
        self.box = Path(tempfile.mkdtemp(prefix="checkup-test-")).resolve()
        self.addCleanup(shutil.rmtree, self.box, ignore_errors=True)
        self.remote = self.box / "owner" / "project.git"
        self.repo = self.box / "work"
        self._git("init", "-q", "--bare", "-b", "main", str(self.remote))
        self._git("init", "-q", "-b", "main", str(self.repo))
        self.git("remote", "add", "origin", str(self.remote))
        # Never let these tests ask for the real list: an entry that CISA adds would change what they expect.
        self.cisa = self.box / "cisa"
        self.cisa.mkdir()
        (self.cisa / "curl").write_text(CURL.format(real=shutil.which("curl"), folder=self.cisa), "utf-8")
        (self.cisa / "curl").chmod(0o755)
        self.exploited()

    def exploited(self, *numbers):
        (self.cisa / "list").write_text(json.dumps(known_exploited(*numbers)), "utf-8")

    def _git(self, *args, stdin=b""):
        settings = ("user.name=t", "user.email=t@example.com", "commit.gpgsign=false", "protocol.file.allow=always", f"core.excludesFile={os.devnull}")
        return subprocess.run(["git", *(word for setting in settings for word in ("-c", setting)), *args], check=True, capture_output=True, input=stdin).stdout.decode().strip()

    def git(self, *args, stdin=b""):
        return self._git("-C", str(self.repo), *args, stdin=stdin)

    def write(self, files):
        for path, text in files.items():
            target = self.repo / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, "utf-8")

    def publish(self, files=None, remove=()):
        self.write(files or {})
        for path in remove:
            (self.repo / path).unlink()
        self.git("add", "-A")
        self._publish_index()

    def publish_names(self, files):
        for name, text in files.items():
            blob = self.git("hash-object", "-w", "--stdin", stdin=text.encode())
            self.git("update-index", "-z", "--index-info", stdin=b"100644 " + blob.encode() + b"\t" + name + b"\0")
        self._publish_index()

    def _publish_index(self):
        self.git("commit", "-q", "--allow-empty", "-m", "change")
        self.git("push", "-q", "origin", "HEAD:main")
        self.git("fetch", "-q", "origin")

    def branch(self, name, files, start="main"):
        self.git("switch", "-q", "-c", name, start)
        self.write(files)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", name)
        self.git("push", "-q", "origin", name)
        self.git("switch", "-q", "main")

    def clone(self, *options):
        folder = self.box / f"clone-{random_text(6)}"
        self._git("clone", "-q", *options, f"file://{self.remote}", str(folder))
        return folder

    def gitleaks(self, repo, *options):
        report = self.box / f"{random_text(8)}.json"
        subprocess.run(["gitleaks", "git", str(repo), "--no-banner", "--redact", "-f", "json", "-r", str(report), *options], capture_output=True, cwd=self.box)
        return {hit["File"] for hit in json.loads(report.read_text("utf-8"))}

    def toolbox(self, *without, **stand_ins):
        folder = Path(tempfile.mkdtemp(dir=self.box))
        # Never put a link to git or a script that calls it here. When git is a guard that passes calls on to
        # the next git, the script makes the two call each other forever, and the guard saves the link as its own place.
        tools = [tool for tool in TOOLS if tool != "git"]
        for tool in tools:
            if tool.replace("-", "_") in stand_ins:
                (folder / tool).write_text(stand_ins[tool.replace("-", "_")], "utf-8")
                (folder / tool).chmod(0o755)
            elif tool not in without:
                (folder / tool).symlink_to(self.cisa / tool if tool == "curl" else shutil.which(tool))
        others = [place for place in os.environ["PATH"].split(os.pathsep) if not any(Path(place, tool).exists() for tool in tools)]
        return os.pathsep.join([str(folder), *others, "/usr/bin", "/bin"])

    def follow(self, advice, folder, command="git fetch"):
        written = re.search(rf"`({command} [^`]+)`", advice).group(1)
        return subprocess.run(written, shell=True, cwd=folder, check=True, capture_output=True, text=True).stdout.strip()

    def _call(self, repo, env):
        return {
            "args": [sys.executable, "-I", str(CHECKUP), "--repo", str(repo or self.repo)], "text": True, "cwd": self.box,
            "env": {
                **os.environ, "PATH": os.pathsep.join([str(self.cisa), os.environ["PATH"]]),
                "REPO_SECURITY_CHECKUP_TEST_STATE": str(self.box / ".local" / "state"), **env,
            },
        }

    def start_and_stop_at_the_remote(self):
        script = self.box / f"upload-{random_text(6)}"
        asked, go_on = script.with_suffix(".asked"), script.with_suffix(".go")
        script.write_text(f'#!/bin/sh\nmkdir "{asked}" 2>/dev/null && while [ -e "{asked}" ] && [ ! -e "{go_on}" ]; do sleep 0.1; done\nexec git-upload-pack "$@"\n', "utf-8")
        script.chmod(0o755)
        self.git("config", "remote.origin.uploadpack", str(script))
        running = subprocess.Popen(**self._call(None, {}), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        self.addCleanup(running.communicate)
        self.addCleanup(running.kill)
        while not asked.exists() and running.poll() is None:
            time.sleep(0.05)
        return running, go_on

    def check(self, repo=None, code=0, limit=240, **env):
        done = subprocess.run(**self._call(repo, env), capture_output=True, timeout=limit)
        self.assertEqual(done.returncode, code, done.stdout + done.stderr)
        path = self.repo / ".git" / "repo-security-checkup" / "last.json"
        return Report(done, path.read_text("utf-8") if path.exists() else "")
