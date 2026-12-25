from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import string
from collections import namedtuple
from pathlib import Path

from . import tools
from .model import UNNAMED, Finding, Unit, plain

CHECK = "secrets"
TITLE = "Secrets in the git history"
TOOL = "gitleaks"
HISTORY = "git history"
SETTINGS = ".gitleaks.toml"
IGNORE_LIST = ".gitleaksignore"

GUESS = "generic-api-key"
FOUND = 77
ATTEMPTS = 3
LARGEST_REPORT = 100_000_000
EVERY_TIP = "--glob=refs/scan/*"
HIT_COMMITS = "--no-walk --glob=refs/hits/*"
TEXT = (b"100", b"120")
OWN_GIT_SETTINGS_OFF = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "LC_ALL": "C"}

PRIVATE_KEY = "-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY"
KEY_BEGINS = re.compile(rb"(?i)%s(?: BLOCK)?-----" % PRIVATE_KEY.encode())
KEY_ENDS = re.compile(rb"(?i)KEY(?: BLOCK)?-----")

# A quoted key with a backslash can spell `path` in a way that the first half does not see.
READS_ANOTHER_FILE = re.compile(r"""(?i)(?<![\w-])["']?(?:path|url)["']?\s*=|["'][^"'\n]*\\[^"'\n]*["']\s*=""")

MISSING_TOOL = "gitleaks is not installed"
SHALLOW = "this clone is shallow, so older commits are missing; run `git fetch --unshallow origin` and check again"
PARTIAL = "this clone leaves out file contents (a partial clone); check a full clone instead"
UNREADABLE = "git or gitleaks failed or ran out of time, so it was not read to the end (git must be 2.36 or later)"
BACKSLASH = "a file name in it ends with a backslash, and gitleaks skips such a file without saying so"
TOO_OLD = "a commit in it is dated 1970, so the checkup cannot tell whether gitleaks read to the end"
NO_ANSWER = "the remote did not answer, so its tags and newer commits were not looked at"
NAME_HIDDEN = "(name hidden, it looks like a secret)"

Hit = namedtuple("Hit", "commit file rule line last_line")
Version = namedtuple("Version", "commit path blob before is_merge")


def run(source, folder):
    ignored, notes = _ignore_list(source)
    unit = Unit(CHECK, CHECK, HISTORY, ignored=ignored, note="not read")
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
    return [unit], _findings(unit, hits, shown, _names_that_hold_a_secret({hit.file for hit in hits}, folder))


def _unreached(source, history):
    if history.missing:
        command = "git fetch origin '+refs/heads/*:refs/remotes/origin/*' --tags"
        return f"the remote has {history.missing} branch(es) or tag(s) that this clone does not have; run `{command}` and check again"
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
        clean, hits = _gitleaks(["git", str(self.bare), "--platform=none", *options, f"--log-opts={log}"], self.folder, timeout)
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
    text = _planted_line()
    return "\n".join(["blob", "mark :1", f"data {len(text)}", text, *_commit("planted", 1, "M 100644 :1 planted.txt"), ""])


def _quoted(path):
    return '"' + "".join(chr(byte) if 32 <= byte < 127 and byte not in b'"\\' else f"\\{byte:03o}" for byte in path) + '"'


def _refs(prefix, commits):
    return "".join(f"reset refs/{prefix}{number}\nfrom {commit}\n\n" for number, commit in enumerate(commits))


def _planted_line():
    return "token = ghp_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))


def _gitleaks(args, folder, timeout, stdin=None):
    report = folder / f"{secrets.token_hex(8)}.json"
    # Never use exit code 1 for "found": gitleaks also ends with 1 when it could not start.
    fixed = ["--no-banner", "--no-color", "--redact=100", f"--exit-code={FOUND}", "--report-format=json", f"--report-path={report}"]
    for _ in range(ATTEMPTS):
        done = tools.run(TOOL, [*args, *fixed], timeout=timeout, extra_env=OWN_GIT_SETTINGS_OFF, stdin=stdin)
        # Never trust a run in which git said anything: gitleaks then stops before it has read everything, and ends as usual.
        # Never give up after the first one either: a guard around git can have something to say just once.
        clean = " ERR " not in done.stderr
        if clean:
            break
    if done.code != FOUND or not report.is_file() or report.stat().st_size > LARGEST_REPORT:
        return False, []
    try:
        # Never keep the other fields: the message, the match and the author can hold a secret, even when it is redacted elsewhere.
        hits = [Hit(item["Commit"], item["File"], item["RuleID"], int(item["StartLine"]), int(item["EndLine"])) for item in json.loads(report.read_bytes())]
    except (ValueError, KeyError, TypeError):
        return False, []
    return clean, hits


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


def _ignore_list(source):
    if IGNORE_LIST not in source.entries:
        return set(), []
    problem = source.obstacle(IGNORE_LIST)
    if problem:
        return set(), [f"`{IGNORE_LIST}` was not used, so it hides nothing: {problem}"]
    lines = [line.strip() for line in source.text(IGNORE_LIST).splitlines()]
    return {_digest(line) for line in lines if line and not line.startswith("#")}, []


def _names_that_hold_a_secret(names, folder):
    if not names:
        return set()
    names = sorted(names)
    # Never look at the name alone: many rules want a space or the end of the line after a key, not `.txt` or a slash.
    forms = [form for name in names for form in (name, re.sub(r"\.\w{1,8}(?=[./]|$)|/", " ", name), re.sub(r"[/.-]", " ", name))]
    lines = [re.sub(r"[\r\n]", " ", form) for form in forms] + [_planted_line()]
    _, hits = _gitleaks(["stdin", "--ignore-gitleaks-allow"], folder, 60, "\n".join(lines).encode("utf-8", "replace") + b"\n")
    found = {hit.line for hit in hits}
    if len(lines) not in found:
        return set(names)
    return {names[(line - 1) // 3] for line in found if line < len(lines)}


def _findings(unit, hits, shown, secret_names):
    places = {(hit.commit, hit.file, hit.line) for hit in shown}
    findings = []
    for hit in hits:
        # Never change this form: it is gitleaks' own, and people copy it from the report into `.gitleaksignore`.
        everywhere = f"{hit.file}:{hit.rule}:{hit.line}"
        keys, ignore_keys = [_digest(f"{hit.commit}:{everywhere}")], [_digest(everywhere)]
        ignored = not unit.ignored.isdisjoint(keys + ignore_keys)
        name = NAME_HIDDEN if hit.file in secret_names else hit.file
        findings.append(Finding(
            check=CHECK, unit=unit.name, part=hit.commit, severity="unknown" if hit.rule == GUESS else "high",
            subject=plain(hit.rule), label="", place=plain(name), detail=plain(f"{hit.commit}:{name}:{hit.rule}:{hit.line}", 400),
            keys=keys, ignore_keys=ignore_keys, ignored=ignored,
            suppressed=ignored or (hit.commit, hit.file, hit.line) not in places,
        ))
    return findings


def _digest(text):
    # Never save the name itself for this: it can hold a secret.
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
