from __future__ import annotations

import io
import json
import sys
import tarfile
import tempfile
import zipfile
from datetime import date, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from fake_github import GH, GitHubTest
from helpers import CHECKUP

sys.path.insert(0, str(CHECKUP.parent))

from repo_checkup import published, registries, tools  # noqa: E402
from repo_checkup.model import compare, verdict  # noqa: E402
from repo_checkup.source import Source, locate  # noqa: E402

REFS = "https://github.com/Owner/project.git/info/refs?service=git-upload-pack"
HERE = "https://github.com/Owner/project"
CURL = """\
#!/bin/sh
[ "$1" = --version ] && echo "curl 9.9.9 (test)" && exit 0
for last; do :; done
echo "$last" >> "{folder}/asked"
name=$(printf %s "$last" | tr -c 'A-Za-z0-9' _)
[ -e "{folder}/$name.body" ] || exit 6
cat "{folder}/$name.body"
cat "{folder}/$name.status" >&2
"""


def tar(files, top="top/", links=()):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as archive:
        for path, body in files.items():
            item = tarfile.TarInfo(top + path)
            body = body.encode() if isinstance(body, str) else body
            item.size = len(body)
            archive.addfile(item, io.BytesIO(body))
        for path, target in dict(links).items():
            item = tarfile.TarInfo(top + path)
            item.type, item.linkname = tarfile.SYMTYPE, target
            archive.addfile(item)
    return out.getvalue()


def wheel(files, method=zipfile.ZIP_DEFLATED):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", method) as archive:
        for path, body in files.items():
            archive.writestr(path, body)
    return out.getvalue()


def by(version, account="me", workflow="", gone=False, proof=False, bare=False):
    return SimpleNamespace(version=version, account=account, workflow=workflow, gone=gone, proof=proof, bare=bare)


class PublishedTest(GitHubTest):
    def setUp(self):
        super().setUp()
        self.web, self.requests, self.saved, self.day, self.known, self.times = {}, [], [], date(2026, 1, 1), {}, {}
        self.year, self.tagged = 2099, set()
        self.show_repository()
        pause = mock.patch.object(registries, "SECONDS_BETWEEN_CRATES", 0)
        pause.start()
        self.addCleanup(pause.stop)

    def show_repository(self, status=200, head=None):
        head = head or self._git("--git-dir", str(self.remote), "rev-parse", "main")
        self.web[REFS] = (status, f"001e# service=git-upload-pack\n0000015b{head} HEAD\0caps\n".encode(), "")

    def publish(self, *args, **options):
        super().publish(*args, **options)
        if hasattr(self, "web"):
            self.show_repository()

    def put(self, address, body, status=200, redirect=""):
        self.web[address] = (status, body if isinstance(body, bytes) else json.dumps(body).encode(), redirect)

    def tag(self, *versions, form="v{}", commit=""):
        # Never call git for this: some of these versions are too long for the name of a file.
        commit = commit or (self.remote / "refs" / "heads" / "main").read_text("utf-8").strip()
        new = {form.format(version) for version in versions} - self.tagged
        with open(self.remote / "packed-refs", "a", encoding="utf-8") as file:
            file.writelines(f"{commit} refs/tags/{name}\n" for name in sorted(new))
        self.tagged |= new

    def time_of(self, version):
        # Never go by its place in the list: a version keeps its time when another one is removed.
        number = self.times.setdefault(version, len(self.times))
        return f"{self.year}-01-01T00:{number // 60:02}:{number % 60:02}.000"

    def crate(self, name="tool", version="1.0.0", files=None, link=HERE, proven=True, archive=None, history=None, unknown=()):
        history = history or [by(version, workflow="Owner/project" if proven else "")]
        self.tag(*(one.version for one in history if one.version not in unknown))
        rows = [{
            "num": one.version, "created_at": f"{self.time_of(one.version)}000Z",
            "trustpub_data": {"provider": "github", "repository": one.workflow} if one.workflow else None,
            "published_by": {"id": sum(map(ord, one.account)), "login": one.account, "name": "Real Name"} if one.account and not one.workflow else None,
        } for one in history][::-1]
        version = rows[0]["num"]
        about = {"name": name, "max_stable_version": version, "max_version": version, "repository": link, "homepage": None, "num_versions": len(rows)}
        self.put(f"https://crates.io/api/v1/crates/{name}", {"crate": about, "versions": rows})
        self.put(f"https://crates.io/api/v1/crates/{name}/{version}", {"version": {"num": version}})
        self.put(f"https://static.crates.io/crates/{name}/{name}-{version}.crate", archive or tar(files or {}, f"{name}-{version}/"))

    def npm(self, name="tool", version="1.0.0", files=None, link=HERE, proven=True, history=None, unknown=()):
        address, versions = f"https://registry.npmjs.org/{name.replace('/', '%2F')}", {}
        history = history or [by(version, workflow="Owner/project" if proven else "")]
        self.tag(*(one.version for one in history if one.version not in unknown))
        for one in history:
            made_by = {"name": one.account, "email": "me@mail.example"} if one.account else None
            if one.workflow and not one.proof:
                made_by = {"name": "GitHub Actions", "email": "robot@mail.example", "trustedPublisher": {"id": "github", "oidcConfigId": "x"}}
            source = f"git+https://github.com/{one.workflow}.git" if one.workflow else f"git+{link}.git" if link else None
            dist = {"tarball": f"https://registry.npmjs.org/{name}/-/{one.version}.tgz", **({"attestations": {"provenance": {"predicateType": "x"}}} if one.workflow and not one.bare else {})}
            versions[one.version] = {"name": name, "version": one.version, "repository": {"type": "git", "url": source} if source else None, "dist": dist, **({"_npmUser": made_by} if made_by else {})}
        current = [one.version for one in history if not one.gone][-1]
        latest = {**versions[current], "repository": {"type": "git", "url": f"git+{link}.git"} if link else None}
        times = {one.version: f"{self.time_of(one.version)}Z" for one in history}
        self.put(address, {
            "name": name, "time": {"created": "2026-01-01T00:00:00.000Z", "modified": "2026-01-02T00:00:00.000Z", **times},
            "versions": {one.version: versions[one.version] for one in history if not one.gone},
        })
        for asked in ("latest", current):
            self.put(f"{address}/{asked}", latest)
        self.put(latest["dist"]["tarball"], tar(files or {}, "package/"))

    def pypi(self, name="tool", version="1.0.0", source=None, wheels=(), links=None, proven=True):
        base, files = "https://files.pythonhosted.org/packages/", {}
        if source is not None:
            files[f"{name}-{version}.tar.gz"] = ("sdist", source if isinstance(source, bytes) else tar(source, f"{name}-{version}/"))
        for number, body in enumerate(wheels):
            files[f"{name}-{version}-py{number}-none-any.whl"] = ("bdist_wheel", body if isinstance(body, bytes) else wheel(body))
        urls = [{"filename": file, "url": base + file, "packagetype": kind} for file, (kind, _) in files.items()]
        about = {"name": name, "version": version, "home_page": None, "project_urls": {"Source": HERE} if links is None else links}
        self.put(f"https://pypi.org/pypi/{name}/json", {"info": about, "urls": urls})
        self.put(f"https://pypi.org/pypi/{name}/{version}/json", {"info": about})
        simple = [{"filename": file, "provenance": f"https://pypi.org/integrity/{file}" if proven else None} for file in files]
        self.put(f"https://pypi.org/simple/{name}/", {"files": simple})
        for file, (_, body) in files.items():
            self.put(base + file, body)

    def curl(self, name, args, **options):
        if name != "curl":
            return self._real_run(name, args, **options)
        self.requests.append(args)
        status, body, redirect = self.web.get(args[-1], (404, b'"not found"', ""))
        code = 63 if status == tools.TOO_LARGE else 0
        return tools.Result(code, body, f"{status} {redirect}") if status else tools.Result(6, b"", "000 ")

    def look(self, repo=None, without=(), changes=()):
        self._real_run, self.requests = tools.run, []
        find = tools.find
        before = self.saved
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(tools, "run", self.curl), mock.patch.object(
            tools, "find", lambda tool: None if tool in without else find(tool)
        ):
            source = Source(*locate(repo or self.repo))
            for name, value in dict(changes).items():
                setattr(source, name, value)
            units, findings = published.run(source, Path(folder).resolve(), before, self.known)
        self.day += timedelta(days=1)
        result = compare(before, units, findings, self.day.isoformat())
        self.saved = result.to_keep()
        named = {(unit.shown or unit.name).split(" ")[0]: unit for unit in units}
        return SimpleNamespace(
            units=named, compared=result, verdict=verdict(result, units), asked=[args[-1] for args in self.requests],
            problems={finding.detail: finding for finding in findings if not finding.suppressed},
            unread={name: unit.reason for name, unit in named.items() if unit.reason},
            left_out={name: unit.not_here for name, unit in named.items() if unit.not_here},
        )

    def write_answers(self):
        folder = self.box / "web"
        folder.mkdir(exist_ok=True)
        for address, (status, body, redirect) in self.web.items():
            name = "".join(letter if letter.isascii() and letter.isalnum() else "_" for letter in address)
            (folder / f"{name}.body").write_bytes(body)
            (folder / f"{name}.status").write_text(f"{status} {redirect}", "utf-8")
        return CURL.format(folder=folder)

    def checkup_with(self, script):
        return self.check(PATH=self.toolbox(gh=GH.format(folder=self.github), curl=script))
