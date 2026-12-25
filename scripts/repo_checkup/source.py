from __future__ import annotations

import os
import re
import unicodedata
from collections import Counter
from pathlib import Path

from . import tools
from .model import SOURCE, SetupError, Unit, plain

FILE_MODES = ("100644", "100755")
SYMLINK = "120000"
SUBMODULE = "160000"
GITHUB_HOSTS = ("github.com", "www.github.com", "ssh.github.com")
URL = re.compile(r"[\w+.-]+://(?:[^/]*@)?([^/:@]+)(?::\d*)?(?:/(.*))?", re.S)
SCP_LIKE = re.compile(r"(?:[^/@]*@)?([^/:@]+):(?!//)(.*)", re.S)

OUT_OF_DATE = "the remote has other commits; run `git fetch origin` and check again"
SHALLOW = "this clone is shallow, so older commits are missing; run `git fetch --unshallow origin` and check again"
PARTIAL = "this clone leaves out file contents (a partial clone); check a full clone instead"
NO_ANSWER = "the remote did not answer, so its tags and newer commits were not looked at"


def git_path(start, flag, **options):
    done = tools.git(["-C", str(Path(start).resolve()), "rev-parse", "--path-format=absolute", flag], **options)
    return Path(os.fsdecode(done.stdout.rstrip(b"\n"))).resolve() if done.code == 0 and done.stdout.strip() else None


class Source:
    # Never read the working tree: a branch or an unsaved edit would then decide
    # what is still open on the default branch.

    def __init__(self, repo_path):
        if not tools.find("git"):
            raise SetupError("git is not installed.")
        self.root = git_path(repo_path, "--show-toplevel")
        if not self.root:
            raise SetupError("This is not a git repository with a working tree.")
        self.common_dir = git_path(self.root, "--git-common-dir")
        if not self.common_dir:
            raise SetupError("git could not find this repository's data.")
        self.host, self.repository, self.github = self._remote()
        self.branch, remote_commit, self.remote_tips = self._default_branch()
        ref = f"refs/remotes/origin/{self.branch}"
        found = self._git("rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")
        if found.code != 0:
            raise SetupError(f"This clone has no copy of `{plain(self.branch)}` from origin. Run `git fetch origin`, then check again.")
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
            return branch.group(1), commit.group(1), list({ref: tip for tip, ref in tips}.values())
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
        done = self._git("rev-list", "--objects", "--no-object-names", "--ignore-missing", "--stdin", stdin="".join(f"{tip}\n" for tip in tips).encode(), timeout=300)
        return set(done.stdout.decode().split()) if done.code == 0 else set()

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
        wanted = "".join(self.entries[path][1] + "\n" for path in paths).encode()
        done = self._git("cat-file", "--batch", stdin=wanted)
        contents = tools.batch_contents(done.stdout)
        if done.code != 0 or len(contents) != len(paths):
            raise SetupError("git could not read a file of the default branch. The clone may be incomplete.")
        return dict(zip(paths, contents))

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


def refs_missing(count):
    command = "git fetch origin '+refs/heads/*:refs/remotes/origin/*' --tags"
    return f"the remote has {count} branch(es) or tag(s) that this clone does not have; run `{command}` and check again"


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
