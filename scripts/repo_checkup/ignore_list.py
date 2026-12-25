from __future__ import annotations

import re

from .manifests import REGISTRY

IGNORE_LIST = ".repo-security-checkup-ignore"
ABOUT_A_PACKAGE = re.compile(f"({REGISTRY}):")


def read(source, about_packages, form, wanted):
    lines, note = source.lines(IGNORE_LIST)
    # Never cut at a `#` inside a line: what is left of a path would be a folder, and hide everything in it.
    entries = [re.split(r"\s#", line)[0].strip() for line in lines]
    entries = [entry for entry in entries if bool(ABOUT_A_PACKAGE.match(entry)) == about_packages]
    known = {entry for entry in entries if form.fullmatch(entry)}
    unused = sum(entry not in known for entry in entries)
    if unused:
        note = f"{unused} line(s) of `{IGNORE_LIST}` were not used: each must be {wanted}"
    return known, note
