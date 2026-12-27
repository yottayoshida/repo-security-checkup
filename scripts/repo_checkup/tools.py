from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from collections import namedtuple

COMMON_ENV = (
    "PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT",
    "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "SSL_CERT_FILE", "SSL_CERT_DIR",
    "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "all_proxy", "no_proxy",
    "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY",
)
GIT_ENV = ("SSH_AUTH_SOCK", "GIT_SSH", "GIT_SSH_COMMAND")
GH_ENV = ("GH_TOKEN", "GITHUB_TOKEN", "GH_CONFIG_DIR")

Result = namedtuple("Result", "code stdout stderr")
DID_NOT_RUN = Result(None, b"", "")
Answer = namedtuple("Answer", "status body redirect")
TOO_LARGE = -1


def find(name):
    path = shutil.which(name)
    return path if path and os.path.isabs(path) else None


def run(name, args, *, timeout, pass_env=(), extra_env=None, stdin=None):
    path = find(name)
    if not path:
        return DID_NOT_RUN
    env = {key: os.environ[key] for key in COMMON_ENV + tuple(pass_env) if key in os.environ}
    # Never leave this out: gh would send usage data, and who switched that off in the environment would not be heard here.
    env.update({"GH_TELEMETRY": "false", **(extra_env or {})})
    # Never start a tool from inside the repository: npm, cargo, rustup and others
    # read settings from the working directory, and some of those settings run code.
    with tempfile.TemporaryDirectory(prefix="repo-checkup-cwd-") as empty:
        try:
            done = subprocess.run([path, *args], cwd=empty, env=env, input=stdin, capture_output=True, timeout=timeout)
        except (subprocess.TimeoutExpired, OSError):
            return DID_NOT_RUN
    return Result(done.returncode, done.stdout, done.stderr.decode("utf-8", "replace"))


def git(args, *, timeout=60, stdin=None, extra_env=None):
    # Never use a bare repository that is committed inside a repository: its settings can name a program to run.
    args = ["-c", "safe.bareRepository=explicit", *args]
    return run("git", args, timeout=timeout, pass_env=GIT_ENV, extra_env={"GIT_TERMINAL_PROMPT": "0", **(extra_env or {})}, stdin=stdin)


def curl(address, *more, accept="application/json", limit, seconds=90):
    done = run("curl", [
        # Never move this one: only in the first place does it keep curl from reading the settings of the user.
        "-q", "--silent", "--globoff", "--proto", "=https", "--max-time", str(seconds), "--max-filesize", str(limit),
        "--user-agent", "repo-security-checkup", "--header", f"Accept: {accept}",
        "--write-out", "%{stderr}%{http_code} %{redirect_url}", *more, "--url", address,
    ], timeout=seconds + 10)
    if done.code == 63 or len(done.stdout) > limit:
        return Answer(TOO_LARGE, b"", "")
    status = re.search(r"(\d{3}) (\S*)$", done.stderr)
    return Answer(int(status.group(1)), done.stdout, status.group(2)) if done.code == 0 and status else Answer(0, b"", "")


def github_token():
    for key in ("GH_TOKEN", "GITHUB_TOKEN"):
        if os.environ.get(key):
            return os.environ[key]
    done = run("gh", ["auth", "token", "--hostname", "github.com"], timeout=20, pass_env=GH_ENV)
    return done.stdout.decode("utf-8", "replace").strip() or None if done.code == 0 else None


def batch_contents(output):
    contents, position = [], 0
    while position < len(output):
        end = output.find(b"\n", position)
        header = output[position:end].split()
        if end < 0 or len(header) != 3 or header[1] != b"blob":
            break
        size = int(header[2])
        contents.append(output[end + 1 : end + 1 + size])
        position = end + 1 + size + 1
    return contents


def version(name):
    if not find(name):
        return None
    found = re.search(r"\d+\.\d+(\.\d+)?", run(name, ["--version"], timeout=20).stdout.decode("utf-8", "replace"))
    return found.group(0) if found else "unknown version"
