from __future__ import annotations

import os
import re
import secrets
from collections import namedtuple

from . import tools
from .gitleaks import GUESS, MISSING_TOOL, NAME_HIDDEN, OWN_GIT_SETTINGS_OFF, TOOL, names_that_hold_a_secret, planted_line, scan
from .model import PLACES_SHOWN, UNNAMED, Finding, Unit, digest, listed, plain
from .source import NO_ANSWER, PARTIAL, SHALLOW, refs_missing

CHECK = "secrets"
TITLE = "Secrets in the git history"
HISTORY = "git history"
SETTINGS = ".gitleaks.toml"
IGNORE_LIST = ".gitleaksignore"

EVERY_TIP = "--glob=refs/scan/*"
HIT_COMMITS = "--no-walk --glob=refs/hits/*"
TEXT = (b"100", b"120")

PRIVATE_KEY = "-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY"
KEY_BEGINS = re.compile(rb"(?i)%s(?: BLOCK)?-----" % PRIVATE_KEY.encode())
KEY_ENDS = re.compile(rb"(?i)KEY(?: BLOCK)?-----")

# A quoted key with a backslash can spell `path` in a way that the first half does not see.
READS_ANOTHER_FILE = re.compile(r"""(?i)(?<![\w-])["']?(?:path|url)["']?\s*=|["'][^"'\n]*\\[^"'\n]*["']\s*=""")

UNREADABLE = "git or gitleaks failed or ran out of time, so it was not read to the end (git must be 2.36 or later)"
BACKSLASH = "a file name in it ends with a backslash, and gitleaks skips such a file without saying so"
TOO_OLD = "a commit in it is dated 1970, so the checkup cannot tell whether gitleaks read to the end"

WHY_NOT_RECHECKED = "A secret can also be listed here because its commit is no longer on any branch or tag. GitHub can still show such a commit."
WHY_GONE = "A commit never changes, so a secret is listed here because gitleaks or git changed, not because it was fixed."

Version = namedtuple("Version", "commit path blob before is_merge")


def run(source, folder, earlier=()):
    lines, note = source.lines(IGNORE_LIST)
    notes = [note]
    unit = Unit(CHECK, CHECK, HISTORY, ignored=set(map(digest, lines)), note="not read")
    if not tools.find(TOOL):
        return [unit.not_checked(MISSING_TOOL)], []
    if source.is_shallow():
        return [unit.not_checked(SHALLOW)], []
    history = History(source, folder)
    done, hits = history.read(["--ignore-gitleaks-allow"])
    unread = history.problem if done and not history.broken else PARTIAL if source.is_partial() else UNREADABLE
    shown = hits
    if hits:
        shown, note = _shown(source, history, folder, hits)
        notes.append(note)
    if unread:
        unit.not_checked(unread)
    else:
        unit.not_checked(_unreached(source, history), {UNNAMED}, history.commits)
    unit.note = ". ".join(["not fully read" if unread else f"commits read: {len(history.commits)}", *filter(None, notes)])
    return [unit], _findings(unit, hits, shown, names_that_hold_a_secret({hit.file for hit in hits}, folder))


def _unreached(source, history):
    if history.missing:
        return refs_missing(history.missing)
    return NO_ANSWER if source.remote_tips is None else ""


class History:
    # Never run gitleaks in the repository itself: the attributes and settings there can hide
    # a file without a word, and a planted commit would have to be written into it.

    def __init__(self, source, folder):
        self.folder = folder
        self.bare = folder / "history.git"
        self.broken = False
        self.problem = ""
        self.stand_ins = {}
        self._git("init", "-q", "--bare", "--template=", "--initial-branch=nothing", f"--object-format={source.object_format()}")
        info = self.bare / "objects" / "info"
        info.mkdir(parents=True, exist_ok=True)
        (info / "alternates").write_bytes(os.fsencode(source.common_dir / "objects") + b"\n")
        tips, self.missing = self._tips([*(source.remote_tips or ()), *source.tracked_tips()])
        self._git("fast-import", "--quiet", stdin=(_planted() + _refs("scan/tip-", tips)).encode())
        self.planted = self._refs_named("planted").get("planted")
        self._add_stand_ins(list(self._versions()))
        order = self._git("rev-list", "--topo-order", EVERY_TIP).decode().split()
        self.commits = set(order) - {self.planted, *self.stand_ins}
        if order and order[-1] != self.planted:
            self.problem = TOO_OLD

    def _git(self, *args, stdin=None, fine=(0,)):
        done = tools.git(["--git-dir", str(self.bare), *args], timeout=300, stdin=stdin, extra_env=OWN_GIT_SETTINGS_OFF)
        self.broken |= done.code not in fine
        return done.stdout

    def _refs_named(self, pattern):
        listed = self._git("for-each-ref", "--format=%(refname:lstrip=2) %(objectname)", f"refs/scan/{pattern}").decode().split()
        return dict(zip(listed[::2], listed[1::2]))

    def _versions(self):
        commit = ""
        tokens = iter(self._git("log", "--format=%H", "--raw", "--no-abbrev", "-c", "-z", EVERY_TIP).split(b"\0"))
        for token in tokens:
            fields = token.strip().lstrip(b":").split()
            if b":" not in token:
                commit = token.decode() if fields else commit
                continue
            parents = token.count(b":")
            path = next(tokens, b"")
            if parents == 1 and fields[-1][:1] in (b"R", b"C"):
                path = next(tokens, b"")
            if path.endswith(b"\\"):
                self.problem = BACKSLASH
            if fields[parents][:3] in TEXT:
                before = [blob for mode, blob in zip(fields[:parents], fields[parents + 1 :]) if mode[:3] in TEXT]
                yield Version(commit, path, fields[-2], before, parents > 1)

    def _add_stand_ins(self, versions):
        # Never leave a private key to the diffs: gitleaks reads only the lines that a commit adds. When one key replaces
        # another, the lines that begin and end it stay as they were, and what is left does not look like a key.
        # Never let git show the merges with `--remerge-diff`: gitleaks takes its line about a conflict for a new commit.
        keys = self._private_keys(dict.fromkeys(version.blob for version in versions))
        lines, origins = [], []
        for version in versions:
            file = f"M 100644 {version.blob.decode()} {_quoted(version.path)}"
            old = {key for blob in version.before for key, _ in keys.get(blob, ())}
            key_lines = {line for key, line in keys.get(version.blob, ()) if key not in old}
            if key_lines:
                lines += _commit(f"stand-in-{len(origins):06}", 3 + len(origins), file)
                origins.append((version, key_lines))
            if version.is_merge:
                lines += _commit(f"stand-in-{len(origins):06}", 3 + len(origins), f"from {version.commit}^1", file)
                origins.append((version, None))
        self._git("fast-import", "--quiet", stdin="\n".join([*lines, ""]).encode())
        self.stand_ins = dict(zip(self._refs_named("stand-in-*").values(), origins))

    def _private_keys(self, blobs):
        tree = self._git("mktree", stdin=b"".join(b"100644 blob %s\t%s\n" % (blob, blob) for blob in blobs)).decode().strip()
        found = self._git("grep", "-l", "-i", "-z", "--text", "-E", "-e", PRIVATE_KEY, tree, fine=(0, 1)).split(b"\0")
        holders = [name.rpartition(b":")[2] for name in found if name]
        return {blob: list(_keys_in(text)) for blob, text in zip(holders, self._texts(holders))}

    def _texts(self, blobs):
        # Never ask for all of them at once: a large file with a key in it can have hundreds of versions.
        for start in range(0, len(blobs), 20):
            some = blobs[start : start + 20]
            texts = tools.batch_contents(self._git("cat-file", "--batch", stdin=b"".join(blob + b"\n" for blob in some)))
            self.broken |= len(texts) != len(some)
            yield from texts

    def _is_new(self, hit):
        version, lines = self.stand_ins[hit.commit]
        if lines is None:
            text, *before = [*self._texts([version.blob, *version.before])] or [b""]
            old = {line for old_text in before for line in old_text.split(b"\n")}
            lines = {number for number, line in enumerate(text.split(b"\n"), 1) if line not in old}
            self.stand_ins[hit.commit] = version, lines
        # Never drop a problem for having no line: some rules only look at the name of the file.
        return not hit.line or any(line in lines for line in range(hit.line, hit.last_line + 1))

    def name_stand_ins_too(self, settings):
        # Never pass on the settings as they are: people can only name the commit that the report names.
        def with_stand_ins(quoted):
            others = [stand_in for stand_in, (version, _) in self.stand_ins.items() if version.commit == quoted.group(2).lower()]
            return ", ".join([quoted.group(), *(f"'{other}'" for other in others)])

        return re.sub(r"""('{3}|"{3}|['"])([0-9a-fA-F]{40,64})\1""", with_stand_ins, settings)

    def _tips(self, wanted):
        # Never ask the repository itself whether it has them: a partial clone would go and fetch them.
        wanted = list(dict.fromkeys(wanted))
        asked = "".join(f"{tip}\n{tip}^{{commit}}\n" for tip in wanted)
        answers = self._git("cat-file", "--batch-check", stdin=asked.encode()).decode().splitlines()
        self.broken |= len(answers) != 2 * len(wanted)
        commits = [line.split()[0] for line in answers[1::2] if not line.endswith(" missing")]
        return list(dict.fromkeys(commits)), sum(line.endswith(" missing") for line in answers[::2])

    def read_again(self, hits, options):
        commits = dict.fromkeys([*(hit.commit for hit in hits), *self.stand_ins, self.planted])
        self._git("fast-import", "--quiet", stdin=_refs("hits/", commits).encode())
        return self.read(options, HIT_COMMITS, timeout=300)

    def read(self, options, selection=EVERY_TIP, timeout=900):
        # Never use `--no-prefix`: gitleaks drops the first folder of every name, whatever it is.
        top = f"x{secrets.token_hex(8)}/"
        log = f"--topo-order --text --no-diff-merges {selection} --src-prefix={top} --dst-prefix={top}"
        clean, hits = scan(["git", str(self.bare), "--platform=none", *options, f"--log-opts={log}"], self.folder, timeout)
        found = {hit.commit for hit in hits}
        own = []
        for hit in hits:
            if hit.commit in self.stand_ins:
                if not self._is_new(hit):
                    continue
                hit = hit._replace(commit=self.stand_ins[hit.commit][0].commit)
            if hit.commit not in ("", self.planted):
                own.append(hit._replace(file=hit.file[len(top):] if hit.file.startswith(top) else hit.file))
        return clean and self.planted in found and "" not in found, list(dict.fromkeys(own))


def _keys_in(text):
    # Never match a whole key with one expression: a short sample key would take the first line of the next key with it.
    for begin in KEY_BEGINS.finditer(text):
        end = KEY_ENDS.search(text, begin.end())
        yield text[begin.start() : end.end() if end else len(text)], text.count(b"\n", 0, begin.start()) + 1


def _commit(ref, date, *more):
    return [f"commit refs/scan/{ref}", f"committer planted <planted@example.invalid> {date} +0000", "data 0", *more, ""]


def _planted():
    text = planted_line()
    return "\n".join(["blob", "mark :1", f"data {len(text)}", text, *_commit("planted", 1, "M 100644 :1 planted.txt"), ""])


def _quoted(path):
    return '"' + "".join(chr(byte) if 32 <= byte < 127 and byte not in b'"\\' else f"\\{byte:03o}" for byte in path) + '"'


def _refs(prefix, commits):
    return "".join(f"reset refs/{prefix}{number}\nfrom {commit}\n\n" for number, commit in enumerate(commits))


def _shown(source, history, folder, hits):
    settings, problem = _settings(source, history, folder)
    if settings:
        done, shown = history.read_again(hits, [f"--config={settings}"])
        if done:
            return shown, ""
        problem = "with it, gitleaks failed or missed the planted problem. It needs `useDefault = true` under `[extend]`, and must not exclude everything or every GitHub token"
    done, shown = history.read_again(hits, [])
    if done:
        return shown, problem and f"`{SETTINGS}` was not used, so it hides nothing: {problem}"
    return hits, "What the settings and comments of this repository hide is listed as open, because gitleaks could not read those commits a second time"


def _settings(source, history, folder):
    if SETTINGS not in source.entries:
        return None, ""
    problem = source.obstacle(SETTINGS)
    if problem:
        return None, problem
    text = source.text(SETTINGS)
    if READS_ANOTHER_FILE.search(text):
        return None, "it has a `path` or `url` setting, which can make gitleaks read another file"
    copy = folder / "settings.toml"
    copy.write_text(history.name_stand_ins_too(text), "utf-8")
    return copy, ""


def _findings(unit, hits, shown, secret_names):
    places = {(hit.commit, hit.file, hit.line) for hit in shown}
    findings = []
    for hit in hits:
        # Never change this form: it is gitleaks' own, and people copy it from the report into `.gitleaksignore`.
        everywhere = f"{hit.file}:{hit.rule}:{hit.line}"
        keys, ignore_keys = [digest(f"{hit.commit}:{everywhere}")], [digest(everywhere)]
        ignored = not unit.ignored.isdisjoint(keys + ignore_keys)
        name = NAME_HIDDEN if hit.file in secret_names else hit.file
        findings.append(Finding(
            check=CHECK, unit=unit.name, part=hit.commit, severity="unknown" if hit.rule == GUESS else "high",
            subject=plain(hit.rule), label="", place=plain(name), detail=plain(f"{hit.commit}:{name}:{hit.rule}:{hit.line}", 400),
            keys=keys, ignore_keys=ignore_keys, ignored=ignored,
            suppressed=ignored or (hit.commit, hit.file, hit.line) not in places,
        ))
    return findings


# Never add named() here as the other checks have it: only guesses are summed up, and a folder of test data can hold thousands.
def summed_up_as(finding):
    # Never sum up the ones with a hidden name: nothing else in the report would say that there are such files.
    return "" if finding.subject == GUESS and finding.place != NAME_HIDDEN else None


def same_row(finding):
    return finding.check, finding.subject, finding.place, finding.subject == GUESS or finding.detail


def order(group):
    # Never count the files with a hidden name as one file: together they could push the file with the most guesses out of sight.
    return (group[0].place == NAME_HIDDEN, -len(_lines(group))) if group[0].subject == GUESS else ()


def row(group):
    lines = _lines(group)
    count = f"{len(lines)} line{'s' if len(lines) > 1 else ''}: " if group[0].subject == GUESS else ""
    return f"`{group[0].subject}`: {count}{listed(lines, PLACES_SHOWN)}"


def _lines(group):
    # Never count the findings themselves: two guesses that begin on one line and end on different ones are the same entry twice.
    return list({finding.keys[0]: f"`{finding.detail}`" for finding in group}.values())


def coverage(units):
    return units[0].note
