from __future__ import annotations

import os
import posixpath
import re
import unicodedata
from bisect import bisect_left
from collections import Counter
from math import inf
from pathlib import Path

from . import tools
from .model import SOURCE, SetupError, Unit, plain

FILE_MODES = ("100644", "100755")
SYMLINK = "120000"
SUBMODULE = "160000"
TAGS = "refs/tags/"
GITHUB_HOSTS = ("github.com", "www.github.com", "ssh.github.com")
URL = re.compile(r"[\w+.-]+://(?:[^/]*@)?([^/:@]+)(?::\d*)?(?:/(.*))?", re.S)
SCP_LIKE = re.compile(r"(?:[^/@]*@)?([^/:@]+):(?!//)(.*)", re.S)

# Never shorten this to `git fetch origin`: a clone that follows only some branches would not get the others.
FETCH = "git fetch origin '+refs/heads/*:refs/remotes/origin/*' --tags"
OUT_OF_DATE = f"the remote has other commits; run `{FETCH}` and check again"
SHALLOW = "this clone is shallow, so older commits are missing; run `git fetch --unshallow origin` and check again"
PARTIAL = "this clone leaves out file contents (a partial clone); check a full clone instead"
NOT_YOURS = {"node_modules", "vendor", "third_party"}
NO_ANSWER = "the remote did not answer, so its tags and newer commits were not looked at"


def git_path(start, flag, **options):
    done = tools.git(["-C", str(Path(start).resolve()), "rev-parse", "--path-format=absolute", flag], **options)
    return Path(os.fsdecode(done.stdout.rstrip(b"\n"))).resolve() if done.code == 0 and done.stdout.strip() else None


def locate(repo_path):
    if not tools.find("git"):
        raise SetupError("git is not installed.")
    root = git_path(repo_path, "--show-toplevel")
    if not root:
        raise SetupError("This is not a git repository with a working tree.")
    common_dir = git_path(root, "--git-common-dir")
    if not common_dir:
        raise SetupError("git could not find this repository's data.")
    return root, common_dir


class Source:
    # Never read the working tree: a branch or an unsaved edit would then decide
    # what is still open on the default branch.

    def __init__(self, root, common_dir):
        self.root, self.common_dir = root, common_dir
        self.host, self.repository, self.github = self._remote()
        self.branch, remote_commit, refs = self._default_branch()
        self.remote_tips = None if refs is None else list(refs.values())
        self.remote_tags = {ref[len(TAGS):]: tip for ref, tip in (refs or {}).items() if ref.startswith(TAGS)}
        ref = f"refs/remotes/origin/{self.branch}"
        found = self._git("rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")
        if found.code != 0:
            raise SetupError(f"This clone has no copy of `{plain(self.branch)}` from origin. Run `{FETCH}`, then check again.")
        self.commit = found.stdout.decode().strip()
        self.date = self._git("show", "-s", "--format=%cs", self.commit).stdout.decode().strip()
        self.entries = self._list_files()
        self._names_on_disk = Counter(map(_name_on_disk, self.entries))
        self.units = [self._freshness(remote_commit)]

    def _git(self, *args, **options):
        return tools.git(["-C", str(self.root), *args], **options)

    def _remote(self):
        done = self._git("remote", "get-url", "origin")
        if done.code != 0:
            raise SetupError("This repository has no remote named origin, so there is no default branch to check.")
        url = done.stdout.decode("utf-8", "replace").strip()
        host, name, github = read_address(url)
        return host, name or plain(self.root.name), github

    def _default_branch(self):
        done = self._git("ls-remote", "--symref", "origin", "HEAD", "refs/heads/*", "refs/tags/*", timeout=30)
        text = done.stdout.decode("utf-8", "replace") if done.code == 0 else ""
        branch = re.search(r"^ref: refs/heads/(\S+)\tHEAD$", text, re.M)
        commit = re.search(r"^([0-9a-f]{40,64})\tHEAD$", text, re.M)
        if branch and commit:
            tips = re.findall(r"^([0-9a-f]{40,64})\t(refs/.+?)(?:\^\{\})?$", text, re.M)
            return branch.group(1), commit.group(1), {ref: tip for tip, ref in tips}
        done = self._git("symbolic-ref", "--quiet", "refs/remotes/origin/HEAD")
        name = done.stdout.decode("utf-8", "replace").strip()
        prefix = "refs/remotes/origin/"
        if done.code != 0 or not name.startswith(prefix):
            raise SetupError("The remote did not answer and this clone does not record its default branch. Check the connection, then try again.")
        return name[len(prefix):], None, None

    def _freshness(self, remote_commit):
        unit = Unit(SOURCE, SOURCE, f"latest commit on {plain(self.branch)}")
        if remote_commit is None:
            return unit.not_checked("the remote did not answer, so newer commits may exist")
        if remote_commit != self.commit:
            return unit.not_checked(OUT_OF_DATE)
        return unit

    def _list_files(self):
        done = self._git("ls-tree", "-r", "-z", "--full-tree", self.commit)
        if done.code != 0:
            raise SetupError("git could not list the files of the default branch.")
        entries = {}
        for record in done.stdout.split(b"\0"):
            if record:
                meta, path = record.split(b"\t", 1)
                mode, _, oid = meta.decode().split()
                entries[os.fsdecode(path)] = (mode, oid)
        # Never rely on git for this: it refuses to check out such a name, but a commit can hold it.
        if any({"", ".", ".."} & set(path.split("/")) for path in entries):
            raise SetupError("The default branch holds a file whose name points outside the repository.")
        return entries

    def tracked_tips(self):
        done = self._git("for-each-ref", "--format=%(objectname)", "refs/remotes/origin")
        if done.code != 0:
            raise SetupError("git could not list the branches of the remote.")
        return done.stdout.decode().split()

    def objects_from(self, tips):
        done = self._git("rev-list", "--objects", "--no-object-names", "--ignore-missing", "--stdin", stdin=_lines(tips), timeout=300)
        return set(done.stdout.decode().split()) if done.code == 0 else set()

    def dates_of(self, commits):
        # Never ask git about no commit at all: it would answer for the one that is checked out.
        if not commits:
            return {}
        return {commit: _earlier(dates) for commit, *dates in map(str.split, self._log(commits, "--no-walk=unsorted", "--format=%H %at %ct"))}

    def versions_of(self, file_name):
        # Never use `-m`: what it shows is up to the settings of the user. Never leave out `--full-history` because the
        # answer stays the same: git does not promise that, and without it, it may pass over a branch whose merge kept nothing.
        lines = self._log(
            self.remote_tips, "--raw", "--full-history", "--diff-merges=separate", "--no-renames", "--no-abbrev", "--root", "--format=@%at %ct",
            "--", f":(glob)**/{file_name}", ":(exclude,glob)**/node_modules/**",
        )
        blobs, date = {}, 0
        for line in lines:
            if line.startswith("@"):
                date = _earlier(line[1:].split())
            elif line.startswith(":"):
                _, mode, _, blob, *_ = line.split()
                if mode in FILE_MODES:
                    blobs[blob] = min(date, blobs.get(blob, date))
        return blobs

    def _log(self, commits, *args):
        done = self._git("log", "--stdin", "--no-show-signature", *args, stdin=_lines(commits), timeout=300)
        if done.code != 0:
            raise SetupError("git could not read the older commits.")
        # Never use `splitlines`: the name of a file can hold characters that end a line for Python only.
        return list(filter(None, done.stdout.decode("utf-8", "replace").split("\n")))

    def small_ones(self, blobs, largest):
        done = self._git("cat-file", "--batch-check=%(objectname) %(objectsize)", stdin=_lines(blobs), timeout=300)
        sizes = [line.split() for line in done.stdout.decode().split("\n") if line]
        if done.code != 0 or any(size == "missing" for _, size in sizes):
            raise SetupError("git could not read a file of this repository. The clone may be incomplete.")
        return [blob for blob, size in sizes if int(size) <= largest]

    def contents(self, blobs):
        done = self._git("cat-file", "--batch", stdin=_lines(blobs), timeout=300)
        contents = tools.batch_contents(done.stdout)
        if done.code != 0 or len(contents) != len(blobs):
            raise SetupError("git could not read a file of this repository. The clone may be incomplete.")
        return contents

    def object_format(self):
        return self._git("rev-parse", "--show-object-format").stdout.decode().strip() or "sha1"

    def is_shallow(self):
        return self._git("rev-parse", "--is-shallow-repository").stdout.strip() != b"false"

    def is_partial(self):
        return self._git("config", "--get-regexp", r"^remote\..*\.promisor$").code == 0

    def obstacle(self, path):
        mode, _ = self.entries[path]
        if mode == SUBMODULE:
            return "a submodule; check it in its own repository"
        if mode == SYMLINK:
            return "a symbolic link"
        if mode not in FILE_MODES:
            return "not a regular file"
        if any("\ud800" <= character <= "\udfff" for character in path):
            return "its name is not valid UTF-8"
        if self._names_on_disk[_name_on_disk(path)] > 1:
            return "its name differs from that of another file only in upper and lower case, or in how accents are written"
        return None

    def is_submodule(self, path):
        return self.entries[path][0] == SUBMODULE

    def files(self):
        return [path for path in self.entries if not self.obstacle(path)]

    def read(self, paths):
        paths = list(paths)
        return dict(zip(paths, self.contents([self.entries[path][1] for path in paths])))

    def text(self, path):
        return self.read([path])[path].decode("utf-8", "replace")

    def lines(self, path):
        if path not in self.entries:
            return [], ""
        problem = self.obstacle(path)
        if problem:
            return [], f"`{path}` was not used, so it hides nothing: {problem}"
        lines = [line.strip() for line in self.text(path).splitlines()]
        return [line for line in lines if line and not line.startswith("#")], ""

    def export(self, paths, folder):
        for path, data in self.read(paths).items():
            target = Path(folder, path)
            target.parent.mkdir(parents=True, exist_ok=True)
            # Never overwrite: one file would then hide the content of another.
            with open(target, "xb") as file:
                file.write(data)


def own_files(source, wanted):
    paths = {path for path in source.entries if wanted(path) and NOT_YOURS.isdisjoint(path.split("/")) and not source.is_submodule(path)}
    return sorted(paths - _links_to_others(source, paths))


def _links_to_others(source, paths):
    links, found = {path for path in paths if source.entries[path][0] == SYMLINK}, set()
    names = sorted(source.entries) if links else []
    for link, body in zip(links, source.contents([source.entries[link][1] for link in links]) if links else ()):
        target = posixpath.normpath(posixpath.join(posixpath.dirname(link), body.decode("utf-8", "surrogateescape")))
        # Never leave out a link to another link: two that name each other would both be gone, and nobody would have read anything.
        if target in paths and target not in links or is_folder(names, target):
            found.add(link)
    return found


def is_folder(names, path):
    place = bisect_left(names, f"{path}/")
    return place < len(names) and names[place].startswith(f"{path}/")


def _lines(names):
    return "".join(f"{name}\n" for name in names).encode()


def _earlier(dates):
    # Never go by one of the two alone: a rebase changes the second one, and the first one can be the later of them.
    return min(map(int, dates), default=inf)


def refs_missing(count):
    return f"the remote has {count} branch(es) or tag(s) that this clone does not have; run `{FETCH}` and check again"


def github_name(text):
    found = re.fullmatch(r"[A-Za-z0-9_-]+/([A-Za-z0-9._-]+)", str(text))
    return found.group() if found and found.group(1) not in (".", "..") else ""


def read_address(url):
    # Never keep the whole address, nor any part of one that has an unknown form: it can carry a user name and a token.
    found = URL.fullmatch(url) or SCP_LIKE.fullmatch(url)
    if url.startswith("file://"):
        host, path = "", url[len("file://"):]
    elif found:
        host, path = found.group(1).lower(), found.group(2) or ""
    elif "://" in url:
        return "unknown", "", ""
    else:
        host, path = "", url
    if host and "@" in path:
        # Never show such a path, or cut it before this: it can be the second half of a password that holds a slash.
        return "unknown", "", ""
    path = re.sub(r"\.git/?$", "", re.split(r"[?#]", path)[0])
    name = plain("/".join(re.findall(r"[^/:@]+", path)[-2:]))
    return host, name, github_name(path.strip("/")) if host in GITHUB_HOSTS else ""


def _name_on_disk(path):
    return unicodedata.normalize("NFC", unicodedata.normalize("NFC", path).casefold())
