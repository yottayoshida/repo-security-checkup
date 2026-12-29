from __future__ import annotations

import json
import posixpath
import re
from collections import defaultdict
from datetime import date, datetime, timedelta, timezone
from fnmatch import fnmatchcase

from . import ignore_list, tools
from .model import Finding, Unit, Unusable, listed, plain, read_json
from .source import is_folder, own_files

CHECK = "runtimes"
TITLE = "Versions outside lockfiles"
TOOL = ""
OWN_RULES = True

OLD, ENDED, FROZEN, CERTIFICATE, NO_UPDATES = "old-runtime", "ended-runtime", "frozen-packages", "trusted-certificate", "no-updates"
RULES = {
    OLD: ("medium", "Node.js is fixed to a version from before this security release"),
    ENDED: ("medium", "Node.js of this series gets no security updates any more"),
    FROZEN: ("low", "the packages of Debian or Ubuntu stay as they were on this day, without later security updates"),
    CERTIFICATE: ("low", "the image trusts this certificate, so whoever has its key can read and change what the image sends and gets"),
    NO_UPDATES: ("low", "images are fixed to a version or a digest, and neither Dependabot nor Renovate is set up to update them"),
}
ENTRY = re.compile(rf"{OLD}:\d+\.\d+\.\d+|{ENDED}:\d+|{FROZEN}:\d{{8}}|{CERTIFICATE}:\S+|{NO_UPDATES}")
WHY_GONE = "A problem is also listed here when the version, the day, the image or the certificate now comes from a variable or a name such as `lts`, or stands in a file that the plugin does not read. `Checked` counts the variables and names."
WANTED = f"a name as the report gives it with a problem, such as `{OLD}:24.1.0`"

DOCKERFILE = re.compile(r"(^|/)((docker|container)file([._-](?!([^/]*\.)?(dockerignore|mdx?|rst|adoc|html?)$)[^/]*)?|[^/]+\.(docker|container)file)$", re.I)
WORKFLOW = re.compile(r"^\.github/workflows/[^/]+\.ya?ml$|(^|/)action\.ya?ml$")
VERSION_FILE = re.compile(r"(^|/)\.(nvmrc|node-version)$")
TOOL_FILE = re.compile(r"(^|/)(\.tool-versions|\.?mise\.toml)$")
UPDATERS = re.compile(r"^(\.github/|\.gitlab/)?(renovate\.json5?|\.renovaterc(\.json5?)?)$")
DEPENDABOT = re.compile(r"^\.github/dependabot\.ya?ml$")
UPDATES_IMAGES = re.compile(r"""^[ \t]*(?:-[ \t]*)?package-ecosystem[ \t]*:[ \t]*["']?docker["']?[ \t]*(?:#|$)""", re.M)

FROM = re.compile(r"FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?", re.I)
NODE_IMAGE = re.compile(r"((docker\.io|mirror\.gcr\.io|public\.ecr\.aws/docker|\$\w+|\$\{\w+\})/|\$\{\w+\})?(library/)?node")
OTHER_IMAGE = re.compile(r"(?:COPY|ADD|RUN)\s+((?:--\S+\s+)+)", re.I)
TAKEN_FROM = re.compile(r"""\bfrom=([^\s,"']+)""")
IMAGE_IN_WORKFLOW = re.compile(r"""(?:(?:^|[\s{,])(?:container|image)[ \t]*:[ \t]*["']?(?:docker://)?|\bdocker://)([^\s"',{}]+)""")
NODE_ADDRESS = re.compile(r"\bnodejs\.org/(?:dist|download/release)/(?:latest-)?v?(?:(\d+\.\d+\.\d+)/|(\d+)\.x/|(\$))")
NODE_PACKAGES = re.compile(r"\bnodesource\.com/(?:setup_|node_|pub_)(?:(\d+)\.x|(\$))")
NODE_INSTALLED = re.compile(r"""\b(?:nvm|fnm)\s+install\s+(?:--\S+\s+)*["']?([^\s"';&|]+)""")
NODE_VARIABLE = re.compile(r"\bNODE_VERSION=[\"']?v?([^\s\"']+)")
NODE_IN_WORKFLOW = re.compile(r"""(?:^|[\s{,])["']?node-version["']?[ \t]*:[ \t]*(\S.*)""")
NODE_IN_TOOL_FILE = re.compile(r"""[ \t]*["']?(?:node|nodejs)["']?[ \t]*(?:=[ \t]*)?(?:\{[ \t]*version[ \t]*=[ \t]*)?["' \t]([^\s"'#]+)""")
NODE_TABLE = re.compile(r"""[ \t]*\[tools\.["']?(?:node|nodejs)["']?\]""")
VERSION_IN_TABLE = re.compile(r"""[ \t]*version[ \t]*=[ \t]*["']([^\s"'#]+)""")
VERSION = re.compile(r"v?(\d{1,6}(?:\.\d{1,6}){0,2})(?![\d.])")
EXACT = re.compile(r"\d+\.\d+\.\d+")
FIXED = re.compile(r"^v?\d+\.\d+\.\d+|(?:^|-)20\d{6}(?!\d)")
SNAPSHOT = re.compile(r"snapshot\.(?:debian\.org/archive|ubuntu\.com)/[\w-]+/(?:(\d{8})T\d{6}Z|\$)")
SETS = re.compile(r"(?:ARG|ENV)\s", re.I)
OLD_ENV = re.compile(r"^(ENV\s+\w{1,100})\s+([^\s=]+)$", re.I)
WORKDIR = re.compile(r"WORKDIR\s+[\"']?([^\s\"']+)", re.I)
VARIABLE = re.compile(r"""(?<!\w)(\w{1,100})=(["']?)([^\s"';&|]{1,200})\2(?![^\s;&|])""")
USED = re.compile(r"\$(?:(\w{1,100})|\{(\w{1,100})(?::?-([^{}$]{0,200}))?\})")
LONGEST_LINE, LEAST_ROOM = 5_000, 10_000
COPY = re.compile(r"(?:COPY|ADD)\s+((?:--\S+\s+)*)(.+)", re.I)
WILDCARD, MOST_COMPARED = re.compile(r"[*?]"), 1_000_000
EXTRA_CERTIFICATES = re.compile(r"\bNODE_EXTRA_CA_CERTS[= ][\"']?([/$][^\s\"']*)")
CERTIFICATE_NAME = re.compile(r"\.(crt|cer|pem)$", re.I)
TRUSTED = (
    "/usr/local/share/ca-certificates", "/usr/share/ca-certificates", "/etc/ssl/certs", "/etc/pki/ca-trust/source/anchors",
    "/usr/share/pki/ca-trust-source/anchors", "/etc/ca-certificates/trust-source/anchors",
)

VERSIONS = "https://nodejs.org/dist/index.json"
SCHEDULE = "https://raw.githubusercontent.com/nodejs/Release/HEAD/schedule.json"
LARGEST_LIST, SECONDS = 10_000_000, 30
KNOWN_RELEASE, KNOWN_SERIES = (18, 20, 6), 18
OLDEST = timedelta(days=90)
FROZEN_FOR = timedelta(days=30)

MISSING_TOOL = "curl is not installed"
NO_ANSWER = "the lists of the versions of Node.js could not be downloaded"
TOO_OLD = "the list of the versions of Node.js is too old to rely on"
NOT_UNDERSTOOD = "the lists of the versions of Node.js are not in a form that this plugin knows"
UNREAD_DOCKERFILE = "a Dockerfile could not be read, and none of the others has an image of a fixed version"
UNKNOWN_SERIES = "the lists do not name the series {} of Node.js"
NOT_COMPARED = "the version of Node.js in it was not compared: "
TOO_MANY_NAMES = "the certificates that it copies were not looked for, because the Dockerfiles copy too much to compare all of it"


class Pins:
    def __init__(self):
        self.node, self.dates, self.copies, self.extra, self.images = [], [], [], set(), []
        self.unread_versions = self.unread_days = self.unread_images = self.unread_certificates = 0

    def add_node(self, line, text, series=True):
        found = VERSION.match(text)
        if found:
            self.node.append((line, found.group(1), series))
        else:
            self.unread_versions += 1

    def add_day(self, line, text):
        try:
            self.dates.append((line, datetime.strptime(text, "%Y%m%d").date()))
        except ValueError:
            self.unread_days += 1


def run(source, folder, earlier=()):
    entries, note = ignore_list.read(source, CHECK, ENTRY, WANTED)
    units = {path: Unit(CHECK, "files", path, path, source.obstacle(path) or "", ignored=entries) for path in own_files(source, _read_as)}
    pins = {path: _read_as(path)(body.decode("utf-8", "replace")) for path, body in source.read(path for path, unit in units.items() if unit.checked).items()}
    today, problems = datetime.now(timezone.utc).date(), []
    releases, unread = _known_releases(today) if any(pin.node for pin in pins.values()) else ({}, "")
    certificates = Certificates(source) if any(pin.copies for pin in pins.values()) else None
    for path, pin in pins.items():
        old, unknown = _old_versions(pin, releases, today) if not unread else ([], {unread} if pin.node else ())
        trusted, all_compared = certificates.trusted_by(path, pin) if certificates else ({}, True)
        reasons = [NOT_COMPARED + "; ".join(sorted(unknown))] * bool(unknown) + [TOO_MANY_NAMES] * (not all_compared)
        if reasons:
            units[path].not_checked("; ".join(reasons), ({OLD, ENDED} if unknown else set()) | (set() if all_compared else {CERTIFICATE}))
        problems += [(path, *problem) for problem in old]
        problems += [(path, FROZEN, f"{day:%Y%m%d}", FROZEN, f"line {line}") for line, day in pin.dates if day < today - FROZEN_FOR]
        problems += [(path, CERTIFICATE, ignore_list.quoted(file), "", f"line {line}") for file, line in trusted.items()]
    dockerfiles = [path for path in units if DOCKERFILE.search(path)]
    if dockerfiles:
        # Never make this depend on a pinned image: when the last one goes, the problem would be listed as "file gone".
        units[NO_UPDATES] = Unit(CHECK, NO_UPDATES, NO_UPDATES, "updates of images", ignored=entries)
        images = [(path, line) for path in dockerfiles if path in pins for line in pins[path].images]
        if not _updates_images(source):
            problems += [(NO_UPDATES, NO_UPDATES, "", "", f"`{plain(path)}` line {line}") for path, line in images]
            if not images and any(path not in pins for path in dockerfiles):
                units[NO_UPDATES].not_checked(UNREAD_DOCKERFILE)
    findings = _findings(problems, entries)
    if units:
        idle = len(entries - {finding.place for finding in findings}) if all(unit.checked for unit in units.values()) else 0
        versions, days, images, copies = (sum(getattr(pin, f"unread_{name}") for pin in pins.values()) for name in ("versions", "days", "images", "certificates"))
        next(iter(units.values())).note = ". ".join(filter(None, [
            note,
            f"{versions} version(s) of Node.js in them come from a variable, a list or a name such as `lts`, and were not compared" if versions else "",
            f"{days} day(s) of packages in them come from a variable or are no real day, and were not compared" if days else "",
            f"{images} image(s) in them have a variable for a version, and nobody looked at whether something updates them" if images else "",
            f"{copies} line(s) in them copy or name a certificate with a variable, and nobody looked for it" if copies else "",
            ignore_list.hides_nothing(idle, "these files"),
        ]))
    return list(units.values()), findings


def coverage(units):
    files = [unit for unit in units if unit.group == "files"]
    done = [f"`{plain(unit.name)}`" for unit in files if unit.checked]
    return ". ".join(filter(None, [f"{len(done)} of {len(files)} files fully checked" + (f": {listed(done, 20)}" if done else ""), units[0].note]))


def same_row(finding):
    return finding.check, finding.place


def row(group):
    return f"`{group[0].place}`: {RULES[group[0].subject][1]}: {listed([finding.label for finding in group], 5)}"


def named(group):
    return f"`{group[0].place}`"


def summed_up_as(finding):
    return RULES[finding.subject][1]


def _findings(problems, entries):
    together = {}
    for path, rule, value, series, where in problems:
        together.setdefault((path, rule, value, series), []).append(where)
    findings = []
    for (path, rule, value, series), places in together.items():
        entry = f"{rule}:{value}" if value else rule
        findings.append(Finding(
            check=CHECK, unit=path, part=rule, severity=RULES[rule][0], subject=rule, place=entry,
            label=listed(places, 3) if rule == NO_UPDATES else f"`{plain(path)}` {listed(places, 3)}",
            # Never go by the first key alone: the next security release, or the end of the series, would look like the end of this problem, and like a new one.
            keys=[entry], loose_keys=[series] if series else [], ignore_keys=[entry], ignored=entry in entries, suppressed=entry in entries,
        ))
    return findings


def _read_as(path):
    if DOCKERFILE.search(path):
        return _dockerfile
    if WORKFLOW.search(path):
        return _workflow
    if VERSION_FILE.search(path):
        return _version_file
    return _tool_file if TOOL_FILE.search(path) else None


def _dockerfile(text):
    pins, values, room, stage, folders = Pins(), {}, LEAST_ROOM + len(text), "", {"": "/"}
    for number, line in _instructions(text):
        line = OLD_ENV.sub(r"\1=\2", line)
        sets, before = SETS.match(line), len(line)
        # Never use these for the line that sets them: in `ENV V=$V` the second one still has the value from above.
        here = {} if sets else {name: value for name, _, value in VARIABLE.findall(line)}
        # Never do this without an end: many lines with many short names would grow to gigabytes.
        if "$" in line and before <= LONGEST_LINE and room > 0:
            line = USED.sub(lambda used: _value(used, here, values), line)
            room -= max(0, len(line) - before)
        if sets:
            values.update((name, value) for name, _, value in VARIABLE.findall(line))
        found, others, moves, copied = FROM.match(line), OTHER_IMAGE.match(line), WORKDIR.match(line), COPY.match(line)
        if found:
            image, name = found.groups()
            if image.lower() not in folders:
                _image(pins, number, image)
            stage = (name or "").lower()
            folders[stage] = folders.get(image.lower(), "/")
        for image in TAKEN_FROM.findall(others.group(1)) if others else ():
            if image.lower() not in folders:
                _image(pins, number, image)
        for day in dict.fromkeys(SNAPSHOT.findall(line)):
            pins.add_day(number, day)
        for version in _node_versions(line) + NODE_VARIABLE.findall(line):
            pins.add_node(number, version)
        pins.extra |= set(EXTRA_CERTIFICATES.findall(line))
        if moves:
            folders[stage] = _inside(folders[stage], moves.group(1))
        if copied and "--from=" not in copied.group(1).lower():
            *froms, to = _words(copied.group(2)) or [""]
            to = _inside(folders[stage], to)
            pins.copies += [(number, word, to) for word in dict.fromkeys(froms)]
    named = {f"/{place}" for file in pins.extra for place in _with_folders(file.lstrip("/"))}
    pins.unread_certificates = sum("$" in file for file in pins.extra) + len({
        number for number, word, to in pins.copies if "$" in word and (_is_trusted(to) or to in named) or "$" in to and CERTIFICATE_NAME.search(word)
    })
    return pins


def _inside(folder, path):
    return posixpath.normpath("/" + posixpath.join(folder, path).lstrip("/"))


def _value(used, *known):
    name = used.group(1) or used.group(2)
    return next((values[name] for values in known if name in values), used.group() if used.group(3) is None else used.group(3))


def _node_versions(line):
    # Never count the same one twice: an address often holds the version in the folder and in the name of the file.
    return list(dict.fromkeys("".join(found) for pattern in (NODE_ADDRESS, NODE_PACKAGES, NODE_INSTALLED) for found in pattern.findall(line)))


def _node_tag(image):
    folder, slash, last = image.partition("@")[0].rpartition("/")
    last, _, tag = last.partition(":")
    return tag if NODE_IMAGE.fullmatch(folder + slash + last) else None


def _instructions(text):
    begin, parts = 0, []
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if line.startswith("#") or not line:
            continue
        begin = begin or number
        parts.append(line.rstrip("\\"))
        if not line.endswith("\\"):
            yield begin, " ".join(parts)
            begin, parts = 0, []
    if parts:
        yield begin, " ".join(parts)


def _words(text):
    if text.startswith("["):
        try:
            words = json.loads(text)
        except (ValueError, RecursionError):
            return []
        return [word for word in words if isinstance(word, str)] if isinstance(words, list) else []
    return [word.strip("\"'") for word in text.split()]


def _image(pins, line, image):
    if _node_tag(image) is not None:
        pins.add_node(line, _node_tag(image))
    if "@" in image or FIXED.search(image.rpartition("/")[2].partition(":")[2]):
        pins.images.append(line)
    elif "$" in image:
        pins.unread_images += 1


def _workflow(text):
    pins = Pins()
    for number, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        found = NODE_IN_WORKFLOW.search(line)
        tags = [tag for tag in map(_node_tag, IMAGE_IN_WORKFLOW.findall(line)) if tag is not None]
        for version in ([found.group(1).strip("\"'")] if found else []) + tags + _node_versions(line):
            # Never call an ended series a problem here: a library tries its code with old versions on purpose.
            pins.add_node(number, version, series=False)
    return pins


def _version_file(text):
    pins = Pins()
    for number, line in enumerate(text.splitlines(), 1):
        if line.strip() and not line.lstrip().startswith("#"):
            pins.add_node(number, line.strip())
            break
    return pins


def _tool_file(text):
    pins, in_table = Pins(), False
    for number, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("["):
            in_table = NODE_TABLE.match(line)
        found = (VERSION_IN_TABLE if in_table else NODE_IN_TOOL_FILE).match(line)
        if found:
            pins.add_node(number, found.group(1))
    return pins


class Certificates:
    def __init__(self, source):
        self.entries, self.names, self.within, self.room = source.entries, sorted(source.entries), defaultdict(list), MOST_COMPARED
        # Never leave out a link or a name that cannot be read: the problem would be closed, although nobody put it right.
        files = [file for file in self.names if CERTIFICATE_NAME.search(file) and not source.is_submodule(file)]
        # Never count an empty one: it keeps the place for a certificate that a developer puts there, and trusts nobody.
        empty = set(source.small_ones({source.entries[file][1] for file in files}, 0)) if files else set()
        for file in files:
            for place in _with_folders(file) if source.entries[file][1] not in empty else ():
                self.within[place].append(file)

    def trusted_by(self, path, pin):
        found, all_compared = {}, True
        for line, word, to in pin.copies if self.within else ():
            if not pin.extra and not _is_trusted(to) and not any(_is_in(to, place) for place in TRUSTED):
                continue
            # Never look only beside the Dockerfile: the file does not say from which folder above it the image is built.
            for folder in _with_folders(posixpath.dirname(path)):
                files, is_there = self._copied(word, folder, to)
                if self.room < 0:
                    all_compared = False
                    break
                # Never take every file that is copied beside the one in the variable: with `COPY . /app` that would be all test data.
                trusted = [file for file, places in files if any(place in pin.extra or _is_trusted(place) for place in places)]
                for file in trusted:
                    found.setdefault(file, line)
                # Never let `.` end the search: each of the folders is there, so only the first one would be looked at.
                if trusted or is_there and posixpath.normpath(word.lstrip("/")) != ".":
                    break
        return found, all_compared

    def _copied(self, word, folder, to):
        wanted, places = posixpath.normpath(posixpath.join(folder, word.lstrip("/"))), []
        if WILDCARD.search(word):
            self.room -= len(self.within)
            places = _alike(self.within, wanted) if self.room >= 0 else []
        elif wanted in self.within or wanted in self.entries or is_folder(self.names, wanted):
            places = [wanted]
        self.room -= sum(len(self.within.get(place, ())) for place in places)
        if self.room < 0:
            return [], False
        return [
            (file, (to, f"{to}/{posixpath.basename(file)}") if place == file else (posixpath.join(to, file if place == "." else file[len(place) + 1:]),))
            for place in places for file in self.within.get(place, ())
        ], bool(places)


def _is_trusted(path):
    return any(_is_in(folder, path) for folder in TRUSTED)


def _is_in(folder, path):
    return path == folder or path.startswith(f"{folder.rstrip('/')}/")


def _with_folders(file):
    while file:
        yield file
        file = posixpath.dirname(file)
    yield "."


def _alike(paths, pattern):
    # Never compare the whole path at once: a `*` of a Dockerfile ends at the next folder.
    patterns = pattern.split("/")
    return [path for path in paths if path.count("/") == len(patterns) - 1 and all(map(fnmatchcase, path.split("/"), patterns))]


def _updates_images(source):
    for path in source.files():
        if UPDATERS.search(path) or DEPENDABOT.search(path) and UPDATES_IMAGES.search(source.text(path)):
            return True
    return False


def _old_versions(pin, releases, today):
    problems, unknown = [], set()
    for line, version, series in pin.node:
        numbers = tuple(map(int, version.split(".")))
        end, security = releases.get(numbers[0], (None, ()))
        newest, where = max(security, default=numbers), (f"node {numbers[0]}", f"line {line} ({version})")
        if end is None:
            unknown.add(UNKNOWN_SERIES.format(numbers[0]))
        elif series and end < today:
            problems.append((ENDED, str(numbers[0]), *where))
        # Never ask for all three numbers: `24.1` never becomes 24.2, however often somebody builds again.
        elif numbers < newest[:len(numbers)]:
            problems.append((OLD, ".".join(map(str, newest)), *where))
    return problems, unknown


def _known_releases(today):
    try:
        return _releases(today), ""
    except Unusable as error:
        return {}, str(error)
    except Exception:
        # Never let a broken list end the whole checkup: the other problems would not be reported.
        return {}, NOT_UNDERSTOOD


def _releases(today):
    if not tools.find("curl"):
        raise Unusable(MISSING_TOOL)
    versions, schedule = (tools.curl(address, limit=LARGEST_LIST, seconds=SECONDS) for address in (VERSIONS, SCHEDULE))
    if versions.status != 200 or schedule.status != 200:
        raise Unusable(NO_ANSWER)
    security, newest = {}, date.min
    for release in read_json(versions.body):
        newest = max(newest, date.fromisoformat(release["date"]))
        if not isinstance(release["security"], bool):
            raise Unusable(NOT_UNDERSTOOD)
        number = release["version"][1:]
        # Never let a beta in: nobody who uses the stable version can go there.
        if release["security"] and EXACT.fullmatch(number):
            numbers = tuple(map(int, number.split(".")))
            security.setdefault(numbers[0], []).append(numbers)
    ends = {}
    for series, plan in read_json(schedule.body).items():
        # Never look for whole numbers only: the first series have names such as `v0.12`.
        number = int(series[1:].partition(".")[0])
        ends[number] = max(ends.get(number, date.min), date.fromisoformat(plan["end"]))
    if KNOWN_RELEASE not in security.get(KNOWN_SERIES, ()) or KNOWN_SERIES not in ends or newest > today + timedelta(days=1):
        raise Unusable(NOT_UNDERSTOOD)
    if newest < today - OLDEST:
        raise Unusable(TOO_OLD)
    return {series: (end, security.get(series, ())) for series, end in ends.items()}
