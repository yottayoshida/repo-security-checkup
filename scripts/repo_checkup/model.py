from __future__ import annotations

import re
from dataclasses import dataclass, field

SOURCE = "source"
UNNAMED = ""
SEVERITIES = ("critical", "high", "unknown", "medium", "low", "info")
URGENT = ("critical", "high")


def plain(value, limit=160):
    text = re.sub(r"[^\x20-\x7e\u00a0-\ud7ff\uf900-\ufffd]|[\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff`]", "?", str(value))
    return text if len(text) <= limit else text[: limit - 1] + "…"


class SetupError(Exception):
    pass


@dataclass
class Unit:
    check: str
    group: str
    name: str
    reason: str = ""
    missed: set = field(default_factory=set)
    seen: set = field(default_factory=set)

    @property
    def checked(self):
        return not self.reason

    def not_checked(self, reason, missed=(), seen=()):
        self.reason, self.missed, self.seen = reason, set(missed), set(seen)
        return self

    def covers(self, part):
        if self.checked:
            return True
        if not self.missed or part in self.missed:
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
    detail: str = ""
    link: str = ""
    suppressed: bool = False
    first_seen: str = ""
    file_gone: bool = False


@dataclass
class Comparison:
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
        return self.open + self.newly_suppressed + self.suppressed + self.not_rechecked + self.file_gone


def compare(previous, units, findings, today):
    here = {(u.check, u.name): u for u in units}
    left = list(previous)
    matched = {}

    def match(attribute, allowed):
        for finding in findings:
            wanted = set(getattr(finding, attribute))
            for old in left if id(finding) not in matched else ():
                if old.check == finding.check and allowed(old, finding) and wanted & set(getattr(old, attribute)):
                    left.remove(old)
                    matched[id(finding)] = old
                    break

    def same_file(old, finding):
        return old.unit == finding.unit

    def moved(old, finding):
        # Never let a hidden problem, or one that turned up later, stand in for an open one: nobody looked at that file again.
        return (old.check, old.unit) not in here and not old.file_gone and (old.suppressed or not finding.suppressed)

    match("keys", same_file)
    hidden_before = {key for key, old in matched.items() if old.suppressed}
    match("loose_keys", same_file)
    match("keys", moved)

    result = Comparison()
    for finding in findings:
        old = matched.get(id(finding))
        finding.first_seen = old.first_seen if old else today
        if finding.suppressed:
            (result.suppressed if id(finding) in hidden_before else result.newly_suppressed).append(finding)
        elif old:
            result.still_open.append(finding)
        else:
            result.new.append(finding)

    for old in left:
        unit = here.get((old.check, old.unit))
        old.file_gone = unit is None
        if unit and unit.covers(old.part):
            if not old.suppressed:
                result.gone.append(old)
        elif old.suppressed:
            result.suppressed.append(old)
        else:
            (result.not_rechecked if unit else result.file_gone).append(old)
    return result


def verdict(comparison, units):
    if any(f.severity in URGENT for f in comparison.open):
        return "Act now"
    if comparison.open:
        return "Review"
    if comparison.not_rechecked or comparison.file_gone or any(not u.checked for u in units):
        return "Incomplete"
    if all(unit.check == SOURCE for unit in units):
        return "Nothing to check"
    return "Clear"
