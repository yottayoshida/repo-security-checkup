from __future__ import annotations

import posixpath
import re
from collections import namedtuple

from . import ignore_list
from .model import Finding, Unit, digest, listed, plain
from .source import NO_ANSWER, SYMLINK

CHECK = "changelogs"
TITLE = "Changelogs"
TOOL = ""
OWN_RULES = True
RULE = "unreleased-fix"
DIGITS = 16
ENTRY = re.compile(rf"{RULE}:[0-9a-f]{{{DIGITS}}}")
WANTED = f"a name as the report gives it with a problem, such as `{RULE}:0123456789abcdef`"
WHY_GONE = "A fix is listed here when it is under a version now, and also when its words changed. It is then under New as well, with another number."
NO_SECTION = "No section `Unreleased` in {}"
NO_RELEASE = "The fixes under Security in {} are not listed, because no earlier release was seen there, and no tag on the remote"

NAMED = re.compile(r"(changelog|changes|history|news|releases|release[-_]?notes)(\.(md|markdown|rst|txt))?", re.I)
MARKDOWN = (".md", ".markdown")
NOT_YOURS = {"node_modules", "vendor", "third_party"}
HEADING = re.compile(r" {0,3}(#{1,6})[ \t]+(.+)")
BOLD = re.compile(r" {0,3}\*\*([^*]+)\*\*:?\s*")
LEVEL_OF_BOLD, LEVEL_OF_ENTRY = 7, 8
LINE = re.compile(r"""([-=~^"'+*#_:.`])\1{2,}\s*""")
NOT_SHOWN = re.compile(r" {0,3}(?:\[[^\]]+\]:\s*(?:<|\w+://|[./#])|\.\.\s)")
FENCE = re.compile(r"\s*(?:(?:[-*+]|\d{1,9}[.)])\s+)?(`{3,}(?=[^`]*$)|~{3,})")
END_OF_FENCE = re.compile(r"\s*(`{3,}|~{3,})\s*")
BULLET = re.compile(r"\s*(?:[-*+]|\d{1,9}[.)])\s+")
UNRELEASED = re.compile(r"\bunreleased\b", re.I)
SECURITY = re.compile(r"\bsecurity\b", re.I)
ONLY_A_VERSION = re.compile(r"\W*(?:v|version\W+|release\W+)?\d+\.\d[\w.+-]*(?:[^\w.+-][\W\d]*)?", re.I)
RELEASE = re.compile(r"\d\.\d|^\W*\d|\b(?:v|version|release)\W*\d", re.I)
NOTHING = {"", "none", "nothing", "nothing yet", "no changes", "no changes yet", "n a", "not applicable", "tbd", "todo"}

Entry = namedtuple("Entry", "block number level lines")


def run(source, folder, earlier=()):
    entries, note = ignore_list.read(source, CHECK, ENTRY, WANTED)
    paths = {path for path in source.entries if _is_changelog(path) and not source.is_submodule(path)}
    units = {path: Unit(CHECK, CHECK, path, path, source.obstacle(path) or "", ignored=entries) for path in sorted(paths - _links(source, paths))}
    findings, unlisted = [], {NO_SECTION: [], NO_RELEASE: []}
    for path, body in source.read(path for path, unit in units.items() if unit.checked).items():
        fixes, reason = unreleased_fixes(body.decode("utf-8", "replace"), path.lower().endswith(MARKDOWN), bool(source.remote_tags))
        findings += [_finding(path, number, words, entries) for number, words in fixes]
        if reason == NO_RELEASE and source.remote_tips is None:
            units[path].not_checked(NO_ANSWER)
        elif reason:
            unlisted[reason].append(f"`{plain(path)}`")
    if units:
        idle = len(entries - {finding.place for finding in findings}) if all(unit.checked for unit in units.values()) else 0
        reasons = (reason.format(listed(names, 20)) for reason, names in unlisted.items() if names)
        next(iter(units.values())).note = ". ".join(filter(None, [note, *reasons, ignore_list.hides_nothing(idle, "changelogs")]))
    return list(units.values()), findings


def summed_up_as(_):
    return "a fix under Security is in no release yet"


def named(group):
    return f"`{group[0].place}`"


def same_row(finding):
    return finding.check, finding.unit, finding.place


def row(group):
    return f"`{group[0].place}`: {group[0].label}"


def unreleased_fixes(text, markdown=True, released=False):
    entries, has_section, releases = [], False, set()
    section = security = block = 0
    indent, blank = None, False
    lines = text.split("\n")
    lines = list(_without_comments(lines, _code(lines, markdown)))
    for number, (line, level, title) in enumerate(_outline(lines, markdown), 1):
        if level and (level <= section or not section or _is_version(title)):
            if level == LEVEL_OF_BOLD:
                continue
            # Never go by a version in a title above this level: a changelog may name one there, and all of its fixes would be left out.
            section = level if UNRELEASED.search(title) and level not in releases else 0
            has_section = has_section or bool(section)
            if not section and RELEASE.search(title):
                releases.add(level)
            security, indent = 0, None
        elif level:
            if not security or level <= security:
                security, block = level if SECURITY.search(title) else 0, number
            else:
                entries.append(Entry(block, number, level, [title]))
            indent = None
        elif security and line.strip():
            begins, bullet = len(line) - len(line.lstrip()), BULLET.match(line)
            if indent is None or begins <= indent and (blank or bullet):
                entries.append(Entry(block, number, LEVEL_OF_ENTRY, []))
                indent = begins
            entries[-1].lines.append(line[bullet.end():] if bullet else line)
        blank = not line.strip()
    fixes = {}
    for entry, following in zip(entries, [*entries[1:], None]):
        words = " ".join(" ".join(entry.lines).split())
        is_title = following and following.block == entry.block and following.level > entry.level
        if not is_title and re.sub(r"\W+", " ", words).strip().lower() not in NOTHING:
            # Never keep the same words twice: comparing thousands of equal ones with the last checkup would take hours.
            fixes.setdefault(words, entry.number)
    # Never report these before the first release: nobody uses the version with the hole then.
    reason = NO_SECTION if not has_section else NO_RELEASE if fixes and not releases and not released else ""
    return [] if reason else [(number, words) for words, number in fixes.items()], reason


def _outline(lines, markdown):
    # Never give an underline a fixed level outside of Markdown: in reStructuredText, every file has its own order.
    levels = {"=": 1, "-": 2} if markdown else {}
    for line, following in zip(lines, [*lines[1:], ""]):
        if LINE.fullmatch(line) or NOT_SHOWN.match(line):
            yield "", 0, ""
        elif LINE.fullmatch(following) and (following[0] in levels or not markdown) and _can_be_underlined(line):
            yield line, levels.setdefault(following[0], len(levels) + 1), line
        else:
            yield (line, *_heading(line))


def _can_be_underlined(line):
    return bool(re.match(r"\S", line)) and not HEADING.match(line) and not BULLET.match(line)


def _heading(line):
    found = HEADING.match(line)
    if found:
        return len(found.group(1)), found.group(2)
    found = BOLD.fullmatch(line)
    return (LEVEL_OF_BOLD, found.group(1)) if found else (0, "")


def _is_version(title):
    return ONLY_A_VERSION.fullmatch(re.sub(r"\]\([^)\]]*\)", "]", title))


def _code(lines, markdown):
    code, number, longest = set(), 0, {"`": [0], "~": [0]}
    for line in reversed(lines):
        found = END_OF_FENCE.fullmatch(line)
        for character, lengths in longest.items():
            lengths.append(max(lengths[-1], len(found.group(1)) if found and character in line else 0))
    if lines[0].strip() == "---":
        number = next((end + 1 for end, line in enumerate(lines[1:], 1) if line.strip() == "---"), 0)
        code.update(range(number))
    while number < len(lines):
        found = FENCE.match(lines[number])
        mark = found.group(1) if found else ""
        is_underline = mark and not markdown and number and _is_underline(lines[number - 1], lines[number], mark)
        # Never take the rest of the file for code when a fence has no end: every fix and version below would be left out without a word.
        if mark and not is_underline and longest[mark[0]][len(lines) - number - 1] >= len(mark):
            end = next(end for end in range(number + 1, len(lines)) if _ends(lines[end], mark))
            code.update(range(number, end + 1))
            number = end
        number += 1
    return code


def _is_underline(above, line, mark):
    return line.strip() == mark and _can_be_underlined(above) and len(mark) >= min(4, len(above.strip()))


def _ends(line, mark):
    found = END_OF_FENCE.fullmatch(line)
    return bool(found) and found.group(1).startswith(mark)


def _without_comments(lines, code):
    # Never take these out before the code is known: a `<!--` in code would hide everything up to the end of the next comment.
    last = max(((number, line.rfind("-->")) for number, line in enumerate(lines) if "-->" in line), default=(-1, -1))
    inside = False
    for number, line in enumerate(lines):
        if number in code and not inside:
            yield ""
            continue
        parts, position, ticks = [], 0, 0
        while True:
            if inside:
                end = line.find("-->", position)
                if end < 0:
                    break
                position, inside = end + len("-->"), False
            begin = line.find("<!--", position)
            if begin < 0:
                parts.append(line[position:])
                break
            ticks += line.count("`", position, begin)
            after = begin + len("<!--")
            inside = ticks % 2 == 0 and (number, after) <= last
            parts.append(line[position : begin if inside else after])
            position = after
        yield "".join(parts)


def _is_changelog(path):
    *folders, name = path.split("/")
    return bool(NAMED.fullmatch(name)) and NOT_YOURS.isdisjoint(folders)


def _links(source, paths):
    links, found = [path for path in paths if source.entries[path][0] == SYMLINK], set()
    for link, body in zip(links, source.contents([source.entries[link][1] for link in links]) if links else ()):
        target = posixpath.normpath(posixpath.join(posixpath.dirname(link), body.decode("utf-8", "surrogateescape")))
        # Never leave out a link to another link: two that name each other would both be gone, and nobody would have read anything.
        if target in paths and target not in links or any(path.startswith(f"{target}/") for path in source.entries):
            found.add(link)
    return found


def _finding(path, number, words, entries):
    # Never leave the path out of this: a line of the ignore list would then hide the same words in the changelog of another package.
    entry = f"{RULE}:{digest(f'{path}|{words}')[:DIGITS]}"
    return Finding(
        check=CHECK, unit=path, part="", severity="medium", subject=RULE, place=entry,
        # Never quote the changelog here: what it says about a hole that is still open for users would get into the saved result.
        label=f"line {number} of `{plain(path)}` lists a fix under Security that is in no release yet",
        keys=[entry], ignore_keys=[entry], ignored=entry in entries, suppressed=entry in entries,
    )
