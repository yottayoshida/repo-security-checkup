from __future__ import annotations

import csv
import hashlib
import io
import os
import re

from . import ignore_list, tools
from .ignore_list import IGNORE_LIST
from .model import Finding, Unit

CHECK = "contacts"
TITLE = "Possible contact exports"
TOOL = None
OWN_RULES = True
MAX_FILES = 200
MAX_SIZE = 1024 * 1024
MAX_TOTAL = 8 * MAX_SIZE
LOCAL = {"GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": "", "GIT_NO_REPLACE_OBJECTS": "1"}
UNREADABLE = "git could not read the file locally"
ENTRY = re.compile(r"contacts:[0-9a-f]{64}:(?:[0-9a-f]{40}|[0-9a-f]{64})")
WANTED = "a complete `contacts:` entry from the report"
EMAIL = re.compile(r"[^@\s,<>]+@[^@\s.,<>]+(?:\.[^@\s.,<>]+)+")
PHONE = re.compile(r"\+?[\d(). -]+")


def _phone(value):
    return PHONE.fullmatch(value) and 7 <= sum(c.isdecimal() for c in value) <= 15


COLUMNS = {
    **dict.fromkeys(("email", "emailaddress", "mailaddress", "contactemail", "メール", "メールアドレス", "電子メール", "電子メールアドレス"), EMAIL.fullmatch),
    **dict.fromkeys((
        "phone", "phonenumber", "telephone", "tel", "mobile", "mobilephone", "mobilenumber", "cell", "cellphone",
        "電話", "電話番号", "携帯", "携帯番号", "携帯電話", "携帯電話番号",
    ), _phone),
}


def _possible(text, delimiter):
    rows = filter(bool, csv.reader(io.StringIO(text, newline=""), delimiter=delimiter, strict=True))
    header = next(rows, [])
    columns = {}
    for index, word in enumerate(header):
        match = COLUMNS.get(re.sub(r"[\s._-]+", "", word.casefold()))
        if match:
            columns[index] = match
    found = False
    for row in rows:
        if len(row) != len(header):
            raise csv.Error
        if not found:
            found = any(match(row[index].strip()) for index, match in columns.items())
    return found


def _batch(source, paths, option):
    stdin = "".join(source.entries[path][1] + "\n" for path in paths).encode()
    done = tools.git(["-C", str(source.root), "cat-file", option], stdin=stdin, extra_env=LOCAL)
    return io.BytesIO(done.stdout if done.code == 0 else b"")


def _read(source, units):
    paths = [path for path, unit in units.items() if unit.checked]
    if not paths:
        return {}
    sizes = _batch(source, paths, "--batch-check")
    wanted = {}
    left = MAX_TOTAL
    for path in paths:
        blob = source.entries[path][1].encode()
        fields = sizes.readline().split()
        if len(fields) != 3 or fields[:2] != [blob, b"blob"] or not fields[2].isdigit():
            units[path].not_checked(UNREADABLE)
            continue
        size = int(fields[2])
        if size > MAX_SIZE:
            units[path].not_checked("it is larger than 1 MiB")
        elif path != IGNORE_LIST and size > left:
            units[path].not_checked("it would take the total over 8 MiB")
        else:
            wanted[path] = (blob, size)
            if path != IGNORE_LIST:
                left -= size
    if not wanted:
        return {}
    bodies = _batch(source, wanted, "--batch")
    texts = {}
    pending = iter(wanted)
    for path in pending:
        blob, size = wanted[path]
        header = bodies.readline().split()
        body = bodies.read(size)
        if header != [blob, b"blob", str(size).encode()] or bodies.read(1) != b"\n":
            # Never guess where the next blob starts after an incomplete reply.
            units[path].not_checked(UNREADABLE)
            for remaining in pending:
                units[remaining].not_checked(UNREADABLE)
            break
        if b"\0" in body:
            units[path].not_checked("it contains a NUL byte")
        elif body.startswith(b"version https://git-lfs.github.com/spec/"):
            units[path].not_checked("only a Git LFS pointer is available")
        else:
            try:
                texts[path] = body.decode("utf-8-sig")
            except UnicodeDecodeError:
                units[path].not_checked("it is not valid UTF-8")
    return texts


def run(source, folder, earlier=()):
    units, findings = {}, []
    for path, (_, blob) in source.entries.items():
        if not path.lower().endswith((".csv", ".tsv")):
            continue
        name = hashlib.sha256(os.fsencode(path)).hexdigest()
        reason = source.obstacle(path) if len(units) < MAX_FILES else f"only the first {MAX_FILES} CSV and TSV files are checked"
        units[path] = Unit(CHECK, CHECK, name, f"contact file {name[:12]}, blob {blob}", reason or "")
    if not units:
        return [], []
    if IGNORE_LIST in source.entries:
        units[IGNORE_LIST] = Unit(CHECK, CHECK, IGNORE_LIST, reason=source.obstacle(IGNORE_LIST) or "")
    texts = _read(source, units)
    entries, note = set(), ""
    if IGNORE_LIST in units:
        reason = units.pop(IGNORE_LIST).reason
        lines = (line.strip() for line in texts.pop(IGNORE_LIST, "").splitlines())
        if reason:
            note = f"`{IGNORE_LIST}` hides nothing for this check because {reason}"
        else:
            entries, note = ignore_list.parse(lines, CHECK, ENTRY, WANTED)
    next(iter(units.values())).note = note
    for path, text in texts.items():
        unit = units[path]
        try:
            if not _possible(text, "\t" if path.lower().endswith(".tsv") else ","):
                continue
        except csv.Error:
            unit.not_checked("it could not be read as CSV or TSV")
            continue
        blob = source.entries[path][1]
        entry = f"contacts:{unit.name}:{blob}"
        ignored = entry in entries
        findings.append(Finding(
            check=CHECK, unit=unit.name, part="", severity="medium", subject=CHECK, label="possible contact export",
            place=entry, keys=[blob], ignored=ignored, suppressed=ignored, detail=source.commit,
        ))
    return list(units.values()), findings


def row(group):
    finding = group[0]
    return f"{finding.label} `{finding.place}`. Find the blob privately with `git ls-tree -r --full-tree {finding.detail}`"


def coverage(units):
    count = f"{sum(unit.checked for unit in units)} of {len(units)} CSV and TSV files fully checked"
    return ". ".join(filter(None, [count, units[0].note]))
