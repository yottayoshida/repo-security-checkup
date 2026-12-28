from __future__ import annotations

import hashlib
import posixpath
import re
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace

from . import archives, gitleaks, ignore_list, manifests, publishers, registries, tools, traces
from .model import UNNAMED, Finding, Unit, Unusable, digest, plain
from .source import NO_ANSWER, PARTIAL, SHALLOW, refs_missing

CHECK = "published"
TITLE = "Published packages"
TOOL = "curl"
OWN_RULES = True
COUNTED, LEFT_OUT = "packages", "Left out"

PRIVATE_FILE, STRAY, PROVENANCE = "private-file", "stray-file", "provenance"
FILES, PROOF, PUBLISHERS = "files", "proof", "publishers"

ENTRY = re.compile(
    rf"({manifests.REGISTRY}):(@[\w.~-]+/)?[\w.~-]+"
    rf"(:{PROVENANCE}|:{STRAY}:\S+|{publishers.ENTRY}|@[^:\s]+:{PRIVATE_FILE}:\S+|@[^:\s]+:(?!{STRAY}:|{PRIVATE_FILE}:)[a-z0-9-]+:\S+:\d+)"
)
WANTED = "a line as the report gives it with a problem, such as `npm:name:provenance`"

PRIVATE_NAMES = re.compile(
    r"(^|/)("
    r"\.env(\.(?!([^/]+\.)?(example|sample|template|dist|defaults?|schema)$)[^/]+)?$"
    r"|\.(npmrc|pypirc|netrc|git-credentials|htpasswd)$|_netrc$|id_(rsa|dsa|ecdsa|ed25519)$"
    r"|[^/]+\.(p12|pfx|jks|keystore|tfstate)$"
    r"|\.(git|ssh|aws|gnupg)/"
    r"|\.claude/settings\.local\.json$|CLAUDE\.local\.md$)"
)
WRITTEN_BY_TOOLS = re.compile(
    r"Cargo\.(toml|lock)|\.cargo_vcs_info\.json|PKG-INFO|setup\.cfg"
    r"|(.+/)?[^/]+\.egg-info/(PKG-INFO|SOURCES\.txt|dependency_links\.txt|entry_points\.txt|namespace_packages\.txt|requires\.txt|top_level\.txt|(not-)?zip-safe)"
)
VERSION_FILE = re.compile(r"""(?m)^[ \t]*(?:version[-_]file|versionfile_source|write_to)\s*=\s*["']([^"']+)["']""")

MISSING_TOOL = "{} is not installed"
UNFINISHED = "the checkup did not get to the end of it"
NOT_THERE, GONE = "not on the registry", "no longer on the registry"
ONLY_PUBLISHERS = "only who published it"
NOBODY_TO_ASK = "no manifest says any more that it is published, and nobody can be asked about it without a sign-in"
LOOK_YOURSELF = "whoever published a version can cause this, so look at the newest versions and who published them on the page of the registry"
ANOTHER_REPOSITORY = "the registry says that it comes from another repository"
NO_LINK = "the registry does not say which repository it comes from, so it may be a package of someone else"
NOT_COMPARED = "{} not compared with the tags and commits of the repository"
NOTHING_IN_COMMON = "none of its files is in the repository, so the files that do not belong there cannot be told apart"
NOT_LISTED = "git did not list everything that is on the remote"
MISSED_PLANTED = "gitleaks failed, or passed over some of its files"


def run(source, folder, earlier, known):
    entries, note = ignore_list.read(source, CHECK, ENTRY, WANTED)
    ignored = set(map(digest, entries))
    units, named, before = [], defaultdict(list), defaultdict(list)
    for manifest in manifests.declared(source):
        if manifest.name:
            named[f"{manifest.registry}:{manifest.name}"].append(manifest)
        else:
            unit = Unit(CHECK, manifest.registry, manifest.path, shown=manifest.path, not_here=manifest.left_out)
            units.append(unit.not_checked(manifest.unread) if manifest.unread else unit)
    for finding in earlier:
        before[finding.unit].append(finding)
    packages = []
    for place in sorted({*named, *before, *known}):
        registry, _, name = place.partition(":")
        manifest = min(named[place], key=lambda one: (one.left_out != "", one.unread != ""), default=None)
        if registry not in registries.REGISTRIES or not manifests.NAMES[registry].fullmatch(name):
            continue
        unit = Unit(CHECK, registry, place, shown=place, ignored=ignored)
        units.append(unit)
        # Never leave a package out while a problem of it is open, or once its publishers are known:
        # what the manifest says now does not take back what was published.
        if manifest and not before[place] and place not in known and (manifest.left_out or manifest.unread):
            unit.not_here = manifest.left_out
            unit.reason = manifest.unread
        else:
            packages.append(Package(registry, name, unit, before[place], manifest, publishers.Known(**known[place]) if place in known else None))
    # Never keep them in the order of their names: when the time runs out, the ones that matter most must have had their turn.
    packages.sort(key=lambda package: (not package.earlier, not package.whole, package.place.count("/") + (package.place != ""), package.name))
    findings = _look_at(source, folder, packages)
    known.update({package.unit.name: package.known._asdict() for package in packages if package.known is not None})
    if units:
        read = [f"`{package.unit.name}` {package.read} ({package.held} of them in the repository)" for package in packages if package.read]
        first = [package.first_look for package in packages if package.first_look]
        units[0].note = ". ".join(filter(None, [
            f"Files read: {', '.join(read)}" if read else "", f"{publishers.FIRST_LOOK}: {'; '.join(first)}" if first else "", note,
        ]))
    return units, findings


def _look_at(source, folder, packages):
    if not packages:
        return []
    problem = next((MISSING_TOOL.format(tool) for tool in (TOOL, gitleaks.TOOL) if not tools.find(tool)), "")
    home = None if problem else registries.Home(source)
    problem = problem or home.problem
    if problem:
        for package in packages:
            package.conclude(problem)
        return []
    contents = Contents(source)
    commits = traces.Traces(source, contents.problem)
    with ThreadPoolExecutor(4) as pool:
        return [finding for found in pool.map(lambda package: package.look(home, contents, commits, folder), packages) for finding in found]


class Contents:
    def __init__(self, source):
        self.submodules = [path for path in source.entries if source.is_submodule(path)]
        self.problem = SHALLOW if source.is_shallow() else PARTIAL if source.is_partial() else NO_ANSWER if source.remote_tips is None else ""
        if self.problem:
            return
        # Never add the branches that this clone remembers: one that was deleted on the remote is not public any more.
        tips = set(source.remote_tips)
        self._ids, self._format = source.objects_from(tips), source.object_format()
        missing = len(tips - self._ids)
        if not self._ids:
            self.problem = NOT_LISTED
        elif missing:
            self.problem = refs_missing(missing)
        elif any(oid not in self._ids for path, (_, oid) in source.entries.items() if not source.is_submodule(path)):
            self.problem = NOT_LISTED

    def hold(self, body):
        # Never compare names instead: a file that was changed but not committed has the name of one that was.
        pointer = b"version https://git-lfs.github.com/spec/v1\noid sha256:%s\nsize %d\n" % (hashlib.sha256(body).hexdigest().encode(), len(body))
        return not body or any(self._id(form) in self._ids for form in (body, body.replace(b"\r\n", b"\n"), pointer))

    def _id(self, body):
        return hashlib.new(self._format, b"blob %d\0" % len(body) + body).hexdigest()


class Package:
    def __init__(self, registry, name, unit, earlier, manifest, known):
        self.registry, self.name, self.unit, self.earlier = registry, name, unit, earlier
        self.known, self.first_look = known, ""
        self.manifest = manifest.text if manifest else ""
        self.place = posixpath.dirname(manifest.path) if manifest else ""
        self.reported = {key for finding in earlier if finding.part == PUBLISHERS for key in finding.keys}
        self.findings = {}
        self.read = self.held = 0
        old = {finding.part for finding in earlier} - {PUBLISHERS}
        self.whole = bool(old or manifest and not manifest.left_out and not manifest.unread)
        self.unread = manifest.unread if manifest and not self.whole else ""
        self.old_versions = sorted(old - {FILES, PROOF})
        # Never start a part as looked at: whatever is forgotten on the way must keep its problems open.
        inside = [PROOF, *([] if registry == "npm" else [FILES]), *self.old_versions] if self.whole else []
        self.parts = dict.fromkeys([*([] if registry == "pypi" else [PUBLISHERS]), *inside], UNFINISHED)

    @contextmanager
    def _looking_at(self, *parts, unexpected=UNFINISHED):
        reason = ""
        try:
            yield
        except Unusable as error:
            reason = str(error)
        except Exception:
            # Never let one broken package end the whole checkup: the other problems would not be reported.
            reason = unexpected
        self.parts.update(dict.fromkeys(parts, reason))

    def look(self, home, contents, commits, folder):
        release = None
        with self._looking_at(*self.parts, unexpected=registries.NOT_UNDERSTOOD):
            release = self._newest()
        if release:
            self.unit.shown = f"{self.unit.name} {release.version if self.whole else f'({ONLY_PUBLISHERS})'}"
            self.parts.update(dict.fromkeys(self.parts, UNFINISHED))
            if self.known is not None:
                self._see_who_published(release, home, commits)
            if self.whole and self._is_ours(release, home):
                if self.known is None and PUBLISHERS in self.parts:
                    self._see_who_published(release, home, commits)
                self._look_inside(release, contents, folder)
        if not self.unit.not_here:
            self.conclude(*dict.fromkeys(filter(None, self.parts.values())))
        return self.findings.values()

    def conclude(self, *reasons):
        if set(reasons) & registries.NOBODY_IS_TOLD and not (self.whole or self.earlier or self.unread):
            # Never list it as not checked: no manifest is left that could be put right.
            self.unit.not_here = NOBODY_TO_ASK
        else:
            caused = self.known is not None and self.parts.get(PUBLISHERS) in (registries.NOT_UNDERSTOOD, registries.TOO_LARGE)
            reason = "; ".join(filter(None, [self.unread, *reasons, LOOK_YOURSELF if caused else ""]))
            self.unit.not_checked(reason, {UNNAMED}, {part for part, problem in self.parts.items() if not problem})

    def _newest(self):
        release = registries.REGISTRIES[self.registry].newest(self.name)
        if release is None and self.earlier:
            self.unit.shown = f"{self.unit.name} ({GONE})"
        elif release is None:
            self.unit.not_here = NOT_THERE if self.known is None else GONE
        return release

    def _is_ours(self, release, home):
        others = [part for part in self.parts if part != PUBLISHERS or self.known is None]
        whose = ""
        with self._looking_at(*others, unexpected=registries.NOT_UNDERSTOOD):
            whose = home.owns(release)
            if whose == registries.ANOTHER and self.known is None and not self.earlier and not home.is_named_in(self.manifest):
                self.unit.not_here = ANOTHER_REPOSITORY
            elif whose != registries.HERE:
                raise Unusable(ANOTHER_REPOSITORY if whose == registries.ANOTHER else NO_LINK)
        return whose == registries.HERE

    def _see_who_published(self, release, home, commits):
        with self._looking_at(PUBLISHERS, unexpected=registries.NOT_UNDERSTOOD):
            history = publishers.History(self.unit.name, release.history(), home.is_here)
            if self.known is None:
                self.known, self.first_look = history.first_look(self._compare_all(history, release, commits))
            # Never explain this before the version is gone: what is known about it can still change until then.
            self._explain_removal(*(version for version in self.old_versions if version in history.gone))
            found, known = history.problems(self.known, self.reported, self.unit.ignored)
            self._add_all(found)
            unknown, compared, problem = self._compare_new(history, release, home, commits)
            self._add_all(unknown)
            if history.doubt:
                raise Unusable(history.doubt)
            # Never keep an earlier explanation for one of these: a key in it was taken for one while the version was still there.
            explained = {digest(one.entry.removesuffix(publishers.UNKNOWN) + publishers.REMOVED) for one in unknown}
            self.known = known._replace(compared=compared, ids=[key for key in known.ids if key not in explained])
            if problem:
                raise Unusable(problem)

    def _add_all(self, problems):
        for one in problems:
            self._add(PUBLISHERS, one.subject, publishers.SEVERITY[one.subject], one.entry, one.label, shown=one.shown, also=[one.shown])

    def _compare_all(self, history, release, commits):
        try:
            missing = commits.missing(self.registry, self.name, history.to_compare(release.version, ""))
        except Unusable as error:
            return f"nothing says which of them the repository has a tag or commit for, and later checkups will not say it either: {error}"
        return f"no tag or commit in the repository for {publishers.shown([one.version for one in missing])}" if missing else ""

    def _compare_new(self, history, release, home, commits):
        wanted, newest = history.to_compare(release.version, self.known.compared, self.reported), history.live[-1].at
        if not wanted:
            return [], newest, ""
        # Never shorten this list: nobody would look at a version that is left out.
        not_compared = NOT_COMPARED.format(publishers.shown([one.version for one in wanted], len(wanted)))
        try:
            if home.owns(release) == registries.HERE:
                return list(map(history.unknown, commits.missing(self.registry, self.name, wanted))), newest, ""
        except Unusable as error:
            return [], self.known.compared, f"{not_compared}: {error}"
        # Never close the ones that are open here: whoever publishes a version chooses which repository it names.
        still_open = [problem for problem in map(history.unknown, wanted) if digest(problem.entry) in self.reported]
        # Never say this about a package that no manifest names: one that was given to somebody else would never be Clear again.
        return still_open, self.known.compared, f"{not_compared}; {LOOK_YOURSELF}" if self.whole and len(still_open) < len(wanted) else ""

    def _explain_removal(self, *versions):
        for version in versions:
            removed, unknown = (digest(publishers.entry(self.unit.name, version, subject)) for subject in (publishers.REMOVED, publishers.UNKNOWN))
            # Never let a key explain why a version is gone that the repository does not know: whoever published it could have put the key there.
            if removed not in self.known.ids and {removed, unknown}.isdisjoint((self.reported | self.findings.keys()) - self.unit.ignored):
                self.known = self.known._replace(ids=[*self.known.ids, removed])

    def _look_inside(self, release, contents, folder):
        self.parts.update(dict.fromkeys([release.version, *(part for part in self.parts if part != PUBLISHERS)], UNFINISHED))
        with self._looking_at(PROOF, unexpected=registries.NOT_UNDERSTOOD):
            if not release.proven():
                self._add(PROOF, PROVENANCE, "low", f"{self.unit.name}:{PROVENANCE}", f"the registry does not show which workflow built {release.version}")
        files = []
        with self._looking_at(release.version):
            files = self._open(release, contents)
            self._find_secrets(release.version, [(path, body) for _, path, body, held in files if not held], folder)
        if FILES in self.parts:
            with self._looking_at(FILES):
                if not files:
                    raise Unusable(self.parts[release.version])
                self._find_strays([file[1:] for file in files if file[0]], contents, folder)
        self._repeat(release.version)
        for version in self.old_versions:
            if version != release.version:
                with self._looking_at(version):
                    if registries.has(self.registry, self.name, version):
                        self._repeat(version)
                    elif self.known is not None:
                        # Never leave this for the next run: the problem that explains why it was removed is closed by then.
                        self._explain_removal(version)

    def _open(self, release, contents):
        if contents.problem:
            raise Unusable(contents.problem)
        files, size = [], 0
        for archive in release.archives:
            for path, body in archives.unpack(registries.download(archive), archive.kind):
                if archive.kind == "tar" or archive.comparable:
                    path = path.partition("/")[2] or path
                size += len(body)
                files.append((archive.comparable, path, body, contents.hold(body)))
            if size > archives.LARGEST:
                raise Unusable(archives.TOO_LARGE)
        self.read, self.held = len(files), sum(held for *_, held in files)
        return files

    def _find_secrets(self, version, files, folder):
        found = {}
        files = list(dict.fromkeys(files))
        for path, _ in files:
            private = PRIVATE_NAMES.search(path)
            if private:
                found[PRIVATE_FILE, path[: private.end()], ""] = None
        complete, hits = gitleaks.scan_files(files, folder) if files else (True, [])
        for hit in hits:
            if hit.rule != gitleaks.GUESS:
                found[hit.rule, hit.file, f":{hit.line}"] = None
        hidden = gitleaks.names_that_hold_a_secret({path for _, path, _ in found}, folder)
        for kind, path, line in found:
            head = f"{self.unit.name}@{version}:{kind}:"
            self._add(version, kind, "high", f"{head}{ignore_list.quoted(path)}{line}", "", shown=f"{head}{gitleaks.NAME_HIDDEN}{line}" if path in hidden else "")
        if not complete:
            raise Unusable(MISSED_PLANTED)

    def _find_strays(self, files, contents, folder):
        if files and not any(held and body for _, body, held in files):
            raise Unusable(NOTHING_IN_COMMON)
        settings = next((body.decode("utf-8", "replace") for path, body, _ in files if path == "pyproject.toml"), "")
        written = set(map(posixpath.normpath, VERSION_FILE.findall(settings)))
        submodules = tuple(posixpath.relpath(path, self.place or ".") + "/" for path in contents.submodules)
        strays, others = set(), set()
        for path, _, held in files:
            if held or WRITTEN_BY_TOOLS.fullmatch(path) or path in written or path.startswith(submodules) or PRIVATE_NAMES.search(path):
                others.update(_folders(path))
            else:
                strays.add(path)
        hidden = gitleaks.names_that_hold_a_secret(strays, folder)
        head = f"{self.unit.name}:{STRAY}:"
        for path in sorted(strays):
            above = _folders(path)
            alone = next((one for one in above if one not in others), path)
            shown, place = (f"{head}{gitleaks.NAME_HIDDEN}",) * 2 if path in hidden else ("", f"{head}{ignore_list.quoted(alone)}")
            self._add(
                FILES, STRAY, "medium", f"{head}{ignore_list.quoted(path)}", "published, but in no commit on the remote", shown=shown, place=place,
                also=[f"{head}{ignore_list.quoted(one)}" for one in above],
            )

    def _add(self, part, subject, severity, entry, label, shown="", place="", also=()):
        shown = plain(shown or entry, 400)
        finding = Finding(
            check=CHECK, unit=self.unit.name, part=part, severity=severity, subject=plain(subject), label=label, place=plain(place, 400) or shown,
            detail=shown, keys=[digest(entry)], ignore_keys=list(map(digest, also)), link=registries.REGISTRIES[self.registry].page.format(self.name),
        )
        self.findings[finding.keys[0]] = self._hidden_or_not(finding)

    def _repeat(self, version):
        # Never look into a version again to see whether its problem is still there: what was published under it cannot change,
        # so a scan that finds less only shows that the tools did.
        for finding in self.earlier:
            if finding.part == version:
                self.findings.setdefault(finding.keys[0], self._hidden_or_not(finding))

    def _hidden_or_not(self, finding):
        ignored = not self.unit.ignored.isdisjoint(finding.keys + finding.ignore_keys)
        # Never change the finding that is passed in: it can be the saved one, which still says whether it was hidden before.
        return replace(finding, ignored=ignored, suppressed=ignored, first_seen="", file_gone=False)


def _folders(path):
    return [path[: slash.end()] for slash in re.finditer("/", path)]


def summed_up_as(finding):
    return None if finding.subject in (PROVENANCE, publishers.NEW, publishers.UNKNOWN) else finding.label


def same_row(finding):
    return finding.check, finding.subject, finding.place


def named(group):
    return f"`{group[0].place}` ({len(group)} files)" if len(group) > 1 else f"`{group[0].detail}`"


def row(group):
    return ": ".join(filter(None, [f"`{group[0].subject}`", named(group), group[0].label]))
