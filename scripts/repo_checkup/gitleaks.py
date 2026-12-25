from __future__ import annotations

import codecs
import json
import os
import re
import secrets
import string
from collections import namedtuple
from pathlib import PurePath

from . import tools

TOOL = "gitleaks"
GUESS = "generic-api-key"
FOUND = 77
ATTEMPTS = 3
LARGEST_REPORT = 100_000_000
PIECE, OVERLAP = 80_000, 10_000
OWN_GIT_SETTINGS_OFF = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "LC_ALL": "C"}

MISSING_TOOL = "gitleaks is not installed"
NAME_HIDDEN = "(name hidden, it looks like a secret)"

# Never drop these endings: some rules only look at files that have them.
ENDINGS = re.compile(r"(?i)(nuget\.config|\.(?:php|tf|hcl|ya?ml))$")

Hit = namedtuple("Hit", "commit file rule line last_line")


def planted_line():
    return "token = ghp_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))


def scan(args, folder, timeout):
    report = folder / f"{secrets.token_hex(8)}.json"
    # Never use exit code 1 for "found": gitleaks also ends with 1 when it could not start.
    fixed = ["--no-banner", "--no-color", "--redact=100", f"--exit-code={FOUND}", "--report-format=json", f"--report-path={report}"]
    for _ in range(ATTEMPTS):
        done = tools.run(TOOL, [*args, *fixed], timeout=timeout, extra_env=OWN_GIT_SETTINGS_OFF)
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


def scan_files(files, folder):
    tree = folder / secrets.token_hex(8)
    tree.mkdir()
    planted, pieces, last_lines = planted_line().encode(), [], []
    for number, (path, line, body) in enumerate(piece for path, body in files for piece in _pieces(path, body)):
        # Never write a file under its own name or as it is: gitleaks passes over many names, and over what looks like
        # a picture or a program from its first bytes, without saying so. Hence the number, the empty line and the planted one.
        text = b"\n" + body + b"\n" + planted + b"\n"
        ending = ENDINGS.search(path)
        (tree / f"{number}{'-' + ending.group() if ending else ''}").write_bytes(text)
        pieces.append((path, line))
        last_lines.append(text.count(b"\n"))
    clean, hits = scan(["dir", str(tree), "--ignore-gitleaks-allow"], folder, 600)
    read, found = set(), []
    for hit in hits:
        number = int(re.match(r"\d+", PurePath(hit.file).name).group())
        if hit.line == last_lines[number]:
            read.add(number)
        else:
            path, line = pieces[number]
            found.append(hit._replace(file=path, line=line + hit.line - 1))
    return clean and len(read) == len(pieces), found


def _pieces(path, body):
    # Never hand over more at once: gitleaks cuts a longer file, and passes over a key that lies across the cut without saying so.
    for form in dict.fromkeys((body, _utf_8(body))):
        line = 0
        for start in range(0, max(len(form) - OVERLAP, 1), PIECE - OVERLAP):
            yield path, line, form[start : start + PIECE]
            line += form.count(b"\n", start, start + PIECE - OVERLAP)


def _utf_8(body):
    if body.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return body.decode("utf-16", "replace").encode("utf-8", "replace")
    return body


def names_that_hold_a_secret(names, folder):
    names = sorted(names)
    # Never look at the name alone: many rules want a space or the end of the line after a key, not `.txt` or a slash.
    forms = [form for name in names for form in (name, re.sub(r"\.\w{1,8}(?=[./]|$)|/", " ", name), re.sub(r"[/.-]", " ", name))]
    lines = "\n".join(re.sub(r"[\r\n]", " ", form) for form in forms)
    complete, hits = scan_files([("", lines.encode("utf-8", "replace"))], folder) if names else (True, [])
    return {names[(hit.line - 1) // 3] for hit in hits} if complete else set(names)
