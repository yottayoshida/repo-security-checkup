from __future__ import annotations

import json
import re
from collections import Counter, namedtuple
from dataclasses import replace
from itertools import accumulate
from urllib.parse import unquote

from . import ignore_list
from .manifests import LONGEST_NAME, NAMES
from .model import Finding, Unit, digest, listed, place_of, plain, read_json

CHECK = "install-scripts"
TITLE = "Install scripts"
TOOL = ""
OWN_RULES = True
FILES = ("package-lock.json", "npm-shrinkwrap.json")
NOTHING_TO_CHECK = " (only `package-lock.json` and `npm-shrinkwrap.json` say which packages run one)"

MARKED, NO_ARCHIVE, BUNDLED, WRITTEN = "install-script", "not-an-archive", "bundled-packages", "script-in-lockfile"
RULES = {
    MARKED: ("medium", "can run a script when it is installed"),
    NO_ARCHIVE: ("medium", "comes from git, a folder or an unusual address, so npm can run a script of it that the lockfile does not show"),
    BUNDLED: ("medium", "brings packages of its own, so npm can run a script of them that the lockfile does not show"),
    WRITTEN: ("high", "has a script written into the lockfile. npm runs it, but never writes one there itself"),
}

DIGITS = 16
NAME = NAMES["npm"].pattern
ENTRY = re.compile(rf"(?:{'|'.join(RULES)}):(?:{NAME}|\?)(?::[0-9a-f]{{{DIGITS}}})?", re.A)
WANTED = "a line as the report gives it with a problem, such as `install-script:sharp`"

VERSION = re.compile(r"\d{1,16}\.\d{1,16}\.\d{1,16}[\w.+-]{0,40}", re.A)
IN_CONFLICT = ("<" * 7, "=" * 7, ">" * 7)
DEEPEST = 100
NODE_MODULES = re.compile(r"(?:^|[\\/])node_modules[\\/]", re.I)
NPM = re.compile(rf"https://registry\.npmjs\.org/({NAME.replace('/', '(?:/|%2[fF])')})/-/[\w.~+-]+\.tgz", re.A)
# Never take every address of this form for an archive: npm reads those at the hosts below as git, whatever they end in.
WEB_ARCHIVE = re.compile(r"https?://([a-z0-9.-]+)(?::\d+)?/[\w.~@%+/-]*", re.A)
GIT_HOSTS = re.compile(r"(?:www\.)?(?:github\.com|gitlab\.com|bitbucket\.org|gist\.github\.com|git\.sr\.ht)")
LOCAL_ARCHIVE = re.compile(r"file:[^\s\\%?#]+\.(?:tgz|tar\.gz|tar)")
HOST = re.compile(r"(?:[^/\\]*[/\\]{2,}[^/\\]*)?")
CHANGES_WITH_THE_VERSION = re.compile(r"v?\d+\.\d+\.\d+[\w.+-]*|[0-9a-f]{40,}", re.A)

UNKNOWN = "which of its packages run a script is not known, because"
NOT_JSON = f"{UNKNOWN} it could not be read as JSON"
CONFLICT = f"{UNKNOWN} it holds the marks of a merge conflict, and npm then does not read it as it stands"
OTHER_FORM = f"{UNKNOWN} it is not in the form that npm 7 and later write"
UNKNOWN_PART = "a part of it is not in a form that this plugin knows, so a script can be missing"
UNSAID = "{} package(s) in it have no address and no checksum, and npm then leaves out whether they run a script"
FAILED = "this plugin failed to read it ({})"

FIRST_LOOK = "This is the first checkup that looks at this, so what was already there is not counted as a problem, and nobody has looked at it"
KNOWN = "Already there at the first checkup, and not counted as a problem"
NAMES_SHOWN = 20
VERSIONS_SHOWN = 5

Look = namedtuple("Look", "problems reasons missed seen")


def run(source, folder, earlier=()):
    entries, note = ignore_list.read(source, CHECK, ENTRY, WANTED)
    units = {path: Unit(CHECK, CHECK, path, path, source.obstacle(path) or "", ignored=entries) for path in _recognised(source)}
    findings = []
    for path, body in source.read(path for path, unit in units.items() if unit.checked).items():
        try:
            look = look_at(body)
        except Exception as error:
            # Never let one file end the whole checkup.
            units[path].not_checked(FAILED.format(place_of(error)))
            continue
        if look.reasons:
            units[path].not_checked("; ".join(look.reasons), look.missed, look.seen)
        findings += [_finding(path, entry, *problem, entries) for entry, problem in look.problems.items()]
    before = {(old.unit, old.place) for old in earlier}
    arrived = Counter(finding.place for finding in findings if (finding.unit, finding.place) not in before)
    for old in earlier:
        if old.unit in units or old.place not in entries:
            continue
        if arrived[old.place] and old.suppressed and not old.file_gone:
            # Never report this one again: the comparison takes it for the one that arrived in the other file.
            arrived[old.place] -= 1
            continue
        # Never leave these to the comparison: a line of the list is for the whole repository, and it has no file to look at any more.
        findings.append(replace(old, suppressed=True, ignored=True, file_gone=True))
    if units:
        idle = entries - {finding.place for finding in findings} if all(unit.checked for unit in units.values()) else ()
        idle_note = f"{len(idle)} line(s) of `{ignore_list.IGNORE_LIST}` for these packages hide nothing now" if idle else ""
        next(iter(units.values())).note = ". ".join(filter(None, [note, idle_note]))
    return list(units.values()), findings


def leave_out_accepted(units, findings, previous):
    units = [unit for unit in units if unit.check == CHECK]
    now = {finding.place for finding in findings if finding.check == CHECK and finding.subject != WRITTEN}
    first = previous is None or "scripts" not in previous
    accepted = now if first else set(previous["scripts"])
    if all(unit.checked for unit in units):
        # Never drop a name after a run that could not read everything: it would come back as a new problem.
        accepted = accepted & now
    if units and accepted:
        # Never shorten the first list: nobody would see the names that are left out, and they never come up again.
        names = listed([f"`{name}`" for name in sorted(accepted)], len(accepted) if first else NAMES_SHOWN)
        units[0].note = ". ".join(filter(None, [f"{FIRST_LOOK if first else KNOWN}: {names}", units[0].note]))
    return [finding for finding in findings if finding.check != CHECK or finding.place not in accepted], sorted(accepted)


def same_row(finding):
    return finding.check, finding.unit, finding.place


def row(group):
    return f"`{group[0].place}` in `{plain(group[0].unit)}`: {group[0].label}"


def _recognised(source):
    # Never go by the exact name: where the disk ignores upper and lower case, npm reads `NPM-Shrinkwrap.json` too.
    return [path for path in sorted(source.entries) if path.split("/")[-1].lower() in FILES and "node_modules" not in path.split("/")]


def _finding(path, entry, rule, name, versions, entries):
    severity, says = RULES[rule]
    shown = listed([f"`{version}`" for version in sorted(versions)], VERSIONS_SHOWN)
    ignored = entry in entries
    return Finding(
        check=CHECK, unit=path, part=name, severity=severity, subject=rule, place=entry, label=f"{shown} {says}".strip(),
        keys=[entry], ignore_keys=[entry], ignored=ignored, suppressed=ignored,
    )


def look_at(body):
    try:
        text = body.decode("utf-8-sig")
        data = read_json(text)
    except ValueError:
        return Look({}, [NOT_JSON], (), ())
    if all(mark in text for mark in IN_CONFLICT):
        # Never go by its being JSON: npm looks for these marks first, also inside a text, and puts two versions together.
        return Look({}, [CONFLICT], (), ())
    data = data if isinstance(data, dict) else {}
    packages = data.get("packages")
    packages = packages if isinstance(packages, dict) else {}
    problems, unsaid, seen, unknown = {}, set(), set(), False
    bundling, in_bundle = set(), []
    for key, item in packages.items():
        try:
            name, source, rules, said = _package(key, item)
        except (AttributeError, TypeError):
            unknown = True
            continue
        if said:
            seen.add(name)
        elif item.get("inBundle"):
            in_bundle.append((key, name))
        else:
            unsaid.add(name)
        if any(rule == BUNDLED for rule, _ in rules):
            bundling.add(key)
        for rule, content in rules:
            entry = ":".join(filter(None, [rule, *_shown(name, source, content)]))
            _, _, versions = problems.setdefault(entry, (rule, name, set()))
            version = str(item.get("version"))
            if VERSION.fullmatch(version):
                versions.add(version)
    for key, name in in_bundle:
        # Never trust the entry alone: npm does not, and fetches the package when nothing above it brings it along.
        above = accumulate(key.split("/node_modules/")[:-1][:DEEPEST], "{}/node_modules/{}".format)
        (seen if any(folder in bundling for folder in above) else unsaid).add(name)
    if data.get("lockfileVersion") not in (2, 3) or "" not in packages:
        return Look(problems, [OTHER_FORM], (), ())
    reasons = [UNKNOWN_PART] if unknown else []
    reasons += [UNSAID.format(len(unsaid))] if unsaid else []
    # Never name what is missing after an unknown part: it can be another copy of any package in this file.
    return Look(problems, reasons, () if unknown else unsaid, seen - unsaid)


def _package(key, item):
    if any(field.startswith("_") for field in item):
        # Never pass over these: npm never writes one, but takes the address from `_resolved` when `resolved` is not there.
        raise TypeError
    # Never go by the name of the entry alone: it can stand for another package than the one that npm fetches.
    address = item.get("resolved") if _is_set(item.get("resolved")) else ""
    from_npm = NPM.fullmatch(address)
    name = unquote(from_npm.group(1)) if from_npm else item["name"] if _is_set(item.get("name")) else NODE_MODULES.split(key)[-1]
    if not isinstance(name, str):
        raise TypeError
    if not NAMES["npm"].fullmatch(name) or len(name) > LONGEST_NAME:
        # Never show or save such a name: it can be any text.
        name = f"?{digest(name)}"
    # Never leave out the numbers in the host: they can be an address of another computer.
    host = HOST.match(address).group()
    source = "" if from_npm else host + CHANGES_WITH_THE_VERSION.sub("", address[len(host):])
    rules = [(WRITTEN, json.dumps(item["scripts"], sort_keys=True))] if item.get("scripts") else []
    own_code = _is_set(item.get("link")) or not (NODE_MODULES.search(key) or address or item.get("integrity"))
    if own_code:
        return name, source, rules, True
    as_archive = _is_archive(address) if address else VERSION.fullmatch(item.get("version") or "0.0.0")
    brings_more = item.get("bundleDependencies") or item.get("bundledDependencies") or _is_set(item.get("hasShrinkwrap"))
    found = {MARKED: _is_set(item.get("hasInstallScript")), NO_ARCHIVE: not as_archive, BUNDLED: brings_more}
    said = address or item.get("integrity") or found[MARKED]
    return name, source, rules + [(rule, "") for rule, there in found.items() if there], bool(said)


def _is_set(value):
    # Never leave this to Python: an empty list or object counts as true for npm.
    return value not in (None, False, "")


def _is_archive(address):
    web = WEB_ARCHIVE.fullmatch(address)
    return not GIT_HOSTS.fullmatch(web.group(1)) if web else LOCAL_ARCHIVE.fullmatch(address) is not None


def _shown(name, source, content):
    known = not name.startswith("?")
    if known and not source and not content:
        return name, ""
    # Never show or save the address itself: it can hold a token.
    return name if known else "?", digest(json.dumps([name, source, content]))[:DIGITS]
