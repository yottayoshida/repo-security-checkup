from __future__ import annotations

import re
from urllib.parse import quote_from_bytes

from .manifests import REGISTRY

IGNORE_LIST = ".repo-security-checkup-ignore"
START = {
    "published": re.compile(f"({REGISTRY}):"),
    "ai-files": re.compile("ai:"),
    "changelogs": re.compile("unreleased-fix:"),
    "contacts": re.compile("contacts:"),
    "runtimes": re.compile("(old-runtime|ended-runtime|frozen-packages|trusted-certificate):|no-updates$"),
    "issues": re.compile("public-hole:"),
    "install-scripts": re.compile("(install-script|not-an-archive|bundled-packages|script-in-lockfile):"),
}


def hides_nothing(count, what):
    return f"{count} line(s) of `{IGNORE_LIST}` for {what} hide nothing now" if count else ""


def read(source, check, form, wanted):
    lines, note = source.lines(IGNORE_LIST)
    return parse(lines, check, form, wanted, note)


def parse(lines, check, form, wanted, note=""):
    # Never cut at a `#` inside a line: what is left of a path would be a folder, and hide everything in it.
    entries = [re.split(r"\s#", line)[0].strip() for line in lines]
    entries = [entry for entry in entries if _check_of(entry) == check]
    known = {entry for entry in entries if form.fullmatch(entry)}
    unused = sum(entry not in known for entry in entries)
    if unused:
        note = f"{unused} line(s) of `{IGNORE_LIST}` were not used: each must be {wanted}"
    return known, note


def quoted(path):
    return quote_from_bytes(path.encode("utf-8", "surrogateescape"), safe="/!$&'()*+,;=:@[]{}~")


def _check_of(entry):
    return next((check for check, start in START.items() if start.match(entry)), "settings")
