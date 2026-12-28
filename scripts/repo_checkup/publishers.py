from __future__ import annotations

import re
from collections import namedtuple

from .model import PLACES_SHOWN, Unusable, digest, listed
from .registries import NOT_UNDERSTOOD

NEW, SKIPPED, REMOVED, UNKNOWN = "new-publisher", "workflow-skipped", "removed-version", "unknown-version"
SEVERITY = {NEW: "high", SKIPPED: "medium", REMOVED: "medium", UNKNOWN: "high"}
ENTRY = rf":{NEW}:[\w.~/?@+-]+|@[^:\s]+:(?:{SKIPPED}|{REMOVED}|{UNKNOWN})"

ACCOUNT = re.compile(r"\w[\w.~-]{0,38}", re.A)
VERSION = re.compile(r"[\w.+-]{1,64}", re.A)
DIGITS = 16

FIRST_LOOK = "This is the first checkup that looks at who published these, so none of it is counted as a problem, and nobody has looked at it"

Known = namedtuple("Known", "ids until level compared")
Publisher = namedtuple("Publisher", "key shown kind")
Problem = namedtuple("Problem", "subject entry shown label")
OURS = Publisher("", "a workflow of this repository", "here")
UNPROVEN = Publisher("", "a workflow that names this repository, without proof", "here")

LABEL = {
    "account": "this account published {}, and had not published the package before",
    "workflow": "a workflow of that other repository published {}, and had not published the package before",
    "somewhere": "a workflow published {}, and it is not known which repository on GitHub it belongs to",
    "unsaid": "the registry does not say who published {}",
    SKIPPED: "no workflow published it, although one published a version just before",
    UNPROVEN: "the registry has no proof of which workflow published it, although it has one for a version just before",
    REMOVED: "it was published and is gone again, and the registry does not say who published it",
    UNKNOWN: "the repository has no tag and no commit for it from the time when it was published",
}


class History:
    def __init__(self, name, publications, is_here):
        self.name, self.publishers, self.doubt, self.unsure = name, {}, "", set()
        self.live = [one for one in publications if not one.gone]
        self.gone = [one.version for one in publications if one.gone]
        for one in self.live:
            try:
                for publisher in _publishers(one, is_here):
                    self.publishers.setdefault(publisher, []).append(one.version)
            except Unusable as error:
                # Never stop here: whoever published this version could then hide every other one.
                self.doubt = str(error)
                if one.proven:
                    self.unsure.add(one.version)
        self.others = [publisher for publisher in self.publishers if publisher.kind != "here"]

    def first_look(self, note):
        if self.doubt:
            raise Unusable(self.doubt)
        ids = [digest(problem.entry) for problem in (*map(self._new, self.others), *map(self._removed, self.gone))]
        nameless = sum(publisher.kind in ("unsaid", "somewhere") for publisher in self.others)
        names = [f"`{publisher.shown}`" for publisher in self.others if publisher.kind in ("account", "workflow")]
        names += [publisher.shown for publisher in self.publishers if publisher.kind == "here"]
        names += [f"nobody that the registry names ({nameless} version(s))"] if nameless else []
        first = [one for before, one in zip(self.live, self.live[1:]) if _level(one) < _level(before)]
        by_hand, unproven = [one.version for one in first if one.workflow is None], [one.version for one in first if one.workflow is not None]
        notes = [f"no workflow published {shown(by_hand)}, although one published the version before"] if by_hand else []
        notes += [f"no proof of the workflow for {shown(unproven)}, although there is one for the version before"] if unproven else []
        notes += [f"{shown(self.gone)} published and gone again"] if self.gone else []
        notes += [note] if note else []
        return Known(ids, self.live[-1].at, _level(self.live[-1]), self.live[-1].at), f"`{self.name}` by {', '.join(names)}" + (f" ({'; '.join(notes)})" if notes else "")

    def problems(self, known, reported, ignored):
        ids = set(known.ids)
        found = [problem for problem in map(self._new, self.others) if digest(problem.entry) not in ids]
        if found and all(publisher.kind == "unsaid" for publisher in self.publishers):
            self.doubt, found = NOT_UNDERSTOOD, []
        until, held, last = known.until, 0, 0
        for one in self.live:
            problem, level = self._lower(one), _level(one)
            key, later = digest(problem.entry), one.at > until
            # Never compare a later one with what is left on the registry: a version that was removed since then would change what is expected.
            before = known.level if later else last
            lower = key in reported or later and level < max(before, held)
            if lower:
                found.append(problem)
            if lower and ignored.isdisjoint((key, digest(problem.shown))):
                # Never compare with the version before alone: the second one of the same attack would go unnoticed.
                held = max(held, before, level + 1)
            elif later:
                known = known._replace(until=one.at, level=level)
            last = level
        return found + [problem for problem in map(self._removed, self.gone) if digest(problem.entry) not in ids], known

    def to_compare(self, newest, compared, reported=()):
        left_out = self.unsure.union(self.publishers.get(OURS, ()))
        return [one for one in self.live if one.version not in left_out and (
            digest(entry(self.name, one.version, UNKNOWN)) in reported or one.at > compared and (one.version == newest or not _is_early(one.version))
        )]

    def unknown(self, one):
        return self._of(one.version, UNKNOWN, LABEL[UNKNOWN])

    def _new(self, publisher):
        head = f"{self.name}:{NEW}:"
        return Problem(NEW, head + publisher.key, head + publisher.shown, LABEL[publisher.kind].format(shown(self.publishers[publisher])))

    def _lower(self, one):
        return self._of(one.version, SKIPPED, LABEL[SKIPPED if one.workflow is None else UNPROVEN])

    def _removed(self, version):
        return self._of(version, REMOVED, LABEL[REMOVED])

    def _of(self, version, subject, label):
        return Problem(subject, entry(self.name, version, subject), f"{self.name}@{_short(VERSION, version)}:{subject}", label)


def entry(name, version, subject):
    return f"{name}@{version}:{subject}"


def _is_early(version):
    # Never look for the hyphen in the whole of it: what follows a plus sign says nothing about how finished it is.
    return "-" in version.partition("+")[0]


def _level(one):
    return 0 if one.workflow is None else 1 + one.proven


def _publishers(one, is_here):
    if one.account:
        yield Publisher(one.account.key, _short(ACCOUNT, one.account.name), "account")
    if one.workflow and is_here(one.workflow):
        yield OURS if one.proven else UNPROVEN
    elif one.workflow:
        yield Publisher(one.workflow, one.workflow, "workflow")
    elif one.workflow == "" or not one.account:
        # Never use one name for all of these: old packages have some from the start, and a later one would hide behind them.
        yield Publisher(f"?@{one.version}", f"?@{_short(VERSION, one.version)}", "unsaid" if one.workflow is None else "somewhere")


def _short(form, text):
    # Never show a longer or stranger one as it is: whoever publishes chooses it, and Claude reads the report.
    return text if form.fullmatch(text) else f"?{digest(text)[:DIGITS]}"


def shown(versions, limit=PLACES_SHOWN):
    return listed([f"`{_short(VERSION, version)}`" for version in reversed(versions)], limit)
