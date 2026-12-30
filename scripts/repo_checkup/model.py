from __future__ import annotations

import hashlib
import json
import re
import traceback
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

SOURCE = "source"
UNNAMED = ""
SEVERITIES = ("critical", "high", "unknown", "medium", "low", "info")
URGENT = ("critical", "high")
PLACES_SHOWN = 5


def plain(value, limit=160):
    text = re.sub(r"[^\x20-\x7e\u00a0-\ud7ff\uf900-\ufffd]|[\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff`]", "?", str(value))
    return text if len(text) <= limit else text[: limit - 1] + "…"


def listed(items, limit):
    more = f" and {len(items) - limit} more" if len(items) > limit else ""
    return ", ".join(items[:limit]) + more


def own_rating(finding, group):
    return finding.severity if any(other.severity != finding.severity for other in group) else ""


def digest(text):
    # Never save the name of a file itself: it can hold a secret.
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def read_json(text):
    # Never leave this error to the callers: a file that is nested deeply enough would then end the whole checkup.
    try:
        return json.loads(text, parse_constant=_not_json)
    except RecursionError:
        raise ValueError from None


def _not_json(word):
    # Never accept NaN or Infinity, as Python does: npm cannot read such a lockfile, and then installs without it.
    raise ValueError(word)


def python_name(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def place_of(error):
    # Never add the message or the traceback: they can quote a file that holds a secret.
    last = traceback.extract_tb(error.__traceback__)[-1]
    return f"{type(error).__name__} at {Path(last.filename).name}:{last.lineno}"


class SetupError(Exception):
    pass


class Unusable(Exception):
    pass


@dataclass
class Unit:
    check: str
    group: str
    name: str
    shown: str = ""
    reason: str = ""
    missed: set = field(default_factory=set)
    seen: set = field(default_factory=set)
    ignored: set = field(default_factory=set)
    note: str = ""
    not_here: str = ""

    @property
    def checked(self):
        return not self.reason

    def not_checked(self, reason, missed=(), seen=()):
        self.reason, self.missed, self.seen = reason, set(missed), set(seen)
        return self

    def covers(self, part):
        # Never close a problem with this: a setting that the repository no longer has was not put right.
        if self.not_here:
            return False
        if not self.missed:
            return self.checked
        if part in self.missed:
            return False
        return part in self.seen or UNNAMED not in self.missed


@dataclass
class Finding:
    check: str
    unit: str
    part: str
    severity: str
    subject: str
    label: str
    place: str
    keys: list
    loose_keys: list = field(default_factory=list)
    ignore_keys: list = field(default_factory=list)
    ignored: bool = False
    detail: str = ""
    link: str = ""
    suppressed: bool = False
    first_seen: str = ""
    file_gone: bool = False
    # Never set this for something found in a file: the same text in another file is another problem.
    known_anywhere: bool = False
    exploited: list = field(default_factory=list)
    newly_exploited: bool = False


@dataclass
class Comparison:
    SAVED_GROUPS = ("new", "still_open", "newly_suppressed", "suppressed", "not_rechecked", "file_gone")

    new: list = field(default_factory=list)
    still_open: list = field(default_factory=list)
    newly_suppressed: list = field(default_factory=list)
    suppressed: list = field(default_factory=list)
    not_rechecked: list = field(default_factory=list)
    gone: list = field(default_factory=list)
    file_gone: list = field(default_factory=list)

    @property
    def open(self):
        return self.new + self.still_open

    def to_keep(self):
        return [finding for group in self.SAVED_GROUPS for finding in getattr(self, group)]


def compare(previous, units, findings, today):
    here = {(u.check, u.name): u for u in units}
    left = dict(enumerate(previous))
    matched = {}

    def match(attribute, allowed):
        by_key = defaultdict(list)
        for number, old in left.items():
            for key in getattr(old, attribute):
                by_key[old.check, key].append(number)
        for finding in findings:
            if id(finding) not in matched:
                alike = {number for key in getattr(finding, attribute) for number in by_key[finding.check, key] if number in left}
                first = min((number for number in alike if allowed(left[number], finding)), default=None)
                if first is not None:
                    matched[id(finding)] = left.pop(first)

    def same_file(old, finding):
        return old.unit == finding.unit

    def moved(old, finding):
        # Never let a hidden problem, or one that turned up later, stand in for an open one: nobody looked at that file again.
        same = finding.known_anywhere or not old.file_gone and (old.suppressed or not finding.suppressed)
        return same and (old.check, old.unit) not in here

    match("keys", same_file)
    hidden_before = {key for key, old in matched.items() if old.suppressed}
    match("loose_keys", same_file)
    match("keys", moved)

    result = Comparison()
    for finding in findings:
        old = matched.get(id(finding))
        finding.first_seen = old.first_seen if old else today
        finding.exploited = old.exploited if old else []
        if finding.suppressed:
            (result.suppressed if id(finding) in hidden_before else result.newly_suppressed).append(finding)
        elif old:
            result.still_open.append(finding)
        else:
            result.new.append(finding)

    for old in left.values():
        unit = here.get((old.check, old.unit))
        old.file_gone = unit is None
        if unit and unit.covers(old.part):
            if not old.suppressed:
                result.gone.append(old)
            continue
        ignored = unit is not None and not unit.ignored.isdisjoint(old.keys + old.ignore_keys)
        before, old.suppressed, old.ignored = old.suppressed, ignored or (old.suppressed and not old.ignored), ignored
        if old.suppressed:
            (result.suppressed if before else result.newly_suppressed).append(old)
        else:
            (result.not_rechecked if unit else result.file_gone).append(old)
    return result


def verdict(comparison, units):
    incomplete = comparison.not_rechecked or comparison.file_gone or any(not u.checked for u in units)
    return result_for(comparison.open, bool(incomplete))


def result_for(confirmed, incomplete):
    if any(f.exploited or f.severity in URGENT for f in confirmed):
        return "Act now"
    if confirmed:
        return "Review"
    if incomplete:
        return "Incomplete"
    return "Clear"
