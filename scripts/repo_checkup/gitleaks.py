from __future__ import annotations

import json
import os
import re
import secrets
import string
from collections import namedtuple

from . import tools

TOOL = "gitleaks"
GUESS = "generic-api-key"
FOUND = 77
ATTEMPTS = 3
LARGEST_REPORT = 100_000_000
OWN_GIT_SETTINGS_OFF = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "LC_ALL": "C"}

MISSING_TOOL = "gitleaks is not installed"
NAME_HIDDEN = "(name hidden, it looks like a secret)"

Hit = namedtuple("Hit", "commit file rule line last_line")


def planted_line():
    return "token = ghp_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))


def scan(args, folder, timeout, stdin=None):
    report = folder / f"{secrets.token_hex(8)}.json"
    # Never use exit code 1 for "found": gitleaks also ends with 1 when it could not start.
    fixed = ["--no-banner", "--no-color", "--redact=100", f"--exit-code={FOUND}", "--report-format=json", f"--report-path={report}"]
    for _ in range(ATTEMPTS):
        done = tools.run(TOOL, [*args, *fixed], timeout=timeout, extra_env=OWN_GIT_SETTINGS_OFF, stdin=stdin)
        # Never trust a run in which git said anything: gitleaks then stops before it has read everything, and ends as usual.
        # Never give up after the first one either: a guard around git can have something to say just once.
        clean = " ERR " not in done.stderr
        if clean:
            break
    if done.code != FOUND or not report.is_file() or report.stat().st_size > LARGEST_REPORT:
        return False, []
    try:
        # Never keep the other fields: the message, the match and the author can hold a secret, even when it is redacted elsewhere.
        hits = [Hit(item["Commit"], item["File"], item["RuleID"], int(item["StartLine"]), int(item["EndLine"])) for item in json.loads(report.read_bytes())]
    except (ValueError, KeyError, TypeError):
        return False, []
    return clean, hits


def names_that_hold_a_secret(names, folder):
    if not names:
        return set()
    names = sorted(names)
    # Never look at the name alone: many rules want a space or the end of the line after a key, not `.txt` or a slash.
    forms = [form for name in names for form in (name, re.sub(r"\.\w{1,8}(?=[./]|$)|/", " ", name), re.sub(r"[/.-]", " ", name))]
    lines = [re.sub(r"[\r\n]", " ", form) for form in forms] + [planted_line()]
    _, hits = scan(["stdin", "--ignore-gitleaks-allow"], folder, 60, "\n".join(lines).encode("utf-8", "replace") + b"\n")
    found = {hit.line for hit in hits}
    if len(lines) not in found:
        return set(names)
    return {names[(line - 1) // 3] for line in found if line < len(lines)}
