from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime
from math import inf
from threading import Lock

from . import manifests
from .model import SetupError, Unusable

SECONDS = 3 * 24 * 60 * 60
BLOBS_AT_ONCE = 1000
LARGEST = 200_000
BETWEEN_NAME_AND_NUMBER = re.compile(r"(^|[-_/@.])v?[-_/@.]*\Z", re.I)

UNREAD = "git could not read the older commits"


class Traces:
    def __init__(self, source, problem):
        self._source, self._problem = source, problem
        self._lock, self._tags, self._manifests = Lock(), None, {}

    def missing(self, registry, name, publications):
        # Never let two packages read the same commits at once: the second one can use what the first one found.
        with self._lock:
            if self._problem:
                raise Unusable(self._problem)
            try:
                return [one for one in publications if not self._has(registry, _plain(registry, name), one)]
            except SetupError:
                # Never try again for the next package: it would wait for git as long as this one did.
                self._problem = UNREAD
                raise Unusable(UNREAD) from None

    def _has(self, registry, name, one):
        until = datetime.fromisoformat(f"{one.at[:19]}+00:00").timestamp() + SECONDS
        numbers = {one.version, one.version.partition("+")[0]}
        if any(date <= until and is_for(_plain(registry, head), name) for number in numbers for head, date in self._tagged(number)):
            return True
        return any(self._committed(registry).get((said, number), inf) <= until for said in (name, None) for number in numbers)

    def _tagged(self, number):
        if self._tags is None:
            dates, tags = self._source.dates_of(set(self._source.remote_tags.values())), defaultdict(list)
            for tag, commit in self._source.remote_tags.items():
                if commit in dates:
                    for head, tagged in split_tag(tag):
                        tags[tagged].append((head, dates[commit]))
            self._tags = tags
        return self._tags.get(number, ())

    def _committed(self, registry):
        if registry not in self._manifests:
            self._manifests[registry] = self._read(registry)
        return self._manifests[registry]

    def _read(self, registry):
        [file_name] = manifests.FAMILIES[registry]
        dates, found = self._source.versions_of(file_name), {}
        # Never read a larger one: a single commit from years ago could fill the memory in every checkup.
        blobs = self._source.small_ones(dates, LARGEST) if dates else []
        for start in range(0, len(blobs), BLOBS_AT_ONCE):
            some = blobs[start : start + BLOBS_AT_ONCE]
            for blob, body in zip(some, self._source.contents(some)):
                try:
                    for name, number in manifests.versions(registry, body):
                        key = name and _plain(registry, name), number
                        found[key] = min(dates[blob], found.get(key, inf))
                except Exception:
                    # Never stop here: an example or a broken file from years ago would keep every package from being looked at.
                    continue
        return found


def split_tag(tag):
    return [(tag[:found.start()], tag[found.start():]) for found in re.finditer(r"(?<!\d)\d", tag)]


def is_for(head, name):
    said = BETWEEN_NAME_AND_NUMBER.sub("", head, count=1)
    return said in ("", name) or not said.startswith("@") and said.rpartition("/")[2] == name.rpartition("/")[2]


def _plain(registry, name):
    # Never take the two characters for one on npm: there they make two packages, which can belong to two people.
    return name.lower().replace("_", "-") if registry == "crates.io" else name.lower()
