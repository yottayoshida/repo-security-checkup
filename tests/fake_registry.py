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

from fake_github import GitHubTest
from helpers import CHECKUP

sys.path.insert(0, str(CHECKUP.parent))

from repo_checkup import published, registries, tools  # noqa: E402
from repo_checkup.model import compare, verdict  # noqa: E402
from repo_checkup.source import Source  # noqa: E402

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


class PublishedTest(GitHubTest):
    def setUp(self):
        super().setUp()
        self.web, self.requests, self.saved, self.day = {}, [], [], date(2026, 1, 1)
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

    def crate(self, name="tool", version="1.0.0", files=None, link=HERE, proven=True, archive=None):
        rows = [{"num": version, "trustpub_data": {"provider": "github"} if proven else None}]
        about = {"name": name, "max_stable_version": version, "max_version": version, "repository": link, "homepage": None}
        self.put(f"https://crates.io/api/v1/crates/{name}", {"crate": about, "versions": rows})
        self.put(f"https://crates.io/api/v1/crates/{name}/{version}", {"version": {"num": version}})
        self.put(f"https://static.crates.io/crates/{name}/{name}-{version}.crate", archive or tar(files or {}, f"{name}-{version}/"))

    def npm(self, name="tool", version="1.0.0", files=None, link=HERE, proven=True):
        quoted, file = name.replace("/", "%2F"), f"https://registry.npmjs.org/{name}/-/{version}.tgz"
        dist = {"tarball": file, **({"attestations": {"provenance": {"predicateType": "x"}}} if proven else {})}
        body = {"name": name, "version": version, "repository": {"type": "git", "url": f"git+{link}.git"} if link else None, "dist": dist}
        for asked in ("latest", version):
            self.put(f"https://registry.npmjs.org/{quoted}/{asked}", body)
        self.put(file, tar(files or {}, "package/"))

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
        return tools.Result(0, body, f"{status} {redirect}") if status else tools.Result(6, b"", "000 ")

    def look(self, repo=None, without=(), changes=()):
        self._real_run, self.requests = tools.run, []
        find = tools.find
        before = self.saved
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(tools, "run", self.curl), mock.patch.object(
            tools, "find", lambda tool: None if tool in without else find(tool)
        ):
            source = Source(repo or self.repo)
            for name, value in dict(changes).items():
                setattr(source, name, value)
            units, findings = published.run(source, Path(folder).resolve(), before)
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
