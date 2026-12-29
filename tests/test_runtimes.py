from __future__ import annotations

import json
import sys
import time
import tracemalloc
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest import mock

from helpers import CHECKUP, CheckupTest

sys.path.insert(0, str(CHECKUP.parent))

from repo_checkup import runtimes, tools  # noqa: E402

TODAY = datetime.now(timezone.utc).date()
WORKFLOW = ".github/workflows/ci.yml"
DIGEST = f"@sha256:{'0' * 64}"
SCHEDULE = {"v18": {"end": "2025-04-30"}, "v20": {"end": "2026-04-30"}, "v24": {"end": str(TODAY + timedelta(days=400))}, "v0.12": {"end": "2016-12-31"}, "v0.10": {"end": "2016-10-31"}}


def release(version, security=True, days=10):
    return {"version": f"v{version}", "date": str(TODAY - timedelta(days=days)), "security": security}


VERSIONS = [
    release("27.0.0-alpha.1", days=1), release("24.9.0-rc.1", days=1), release("24.3.0", security=False, days=2), release("24.2.0"),
    release("24.1.1", security=False), release("24.1.0"), release("20.20.2"), release("18.20.6", days=700),
]


def snapshot(days, address="snapshot.debian.org/archive/debian"):
    return f"http://{address}/{TODAY - timedelta(days=days):%Y%m%d}T000000Z"


class WithFiles:
    def look(self, files, ignore="", links=(), versions=VERSIONS, schedule=SCHEDULE, installed=True):
        asked = []

        def curl(address, **options):
            asked.append(address)
            answer = versions if address.endswith("index.json") else schedule
            return answer if isinstance(answer, tools.Answer) else tools.Answer(200, json.dumps(answer).encode(), "")

        source = SimpleNamespace(
            entries={**{path: ("100644", path) for path in files}, **{path: ("120000", target) for path, target in dict(links).items()}},
            files=lambda: list(files), obstacle=lambda path: None if path in files else "a symbolic link", is_submodule=lambda path: False, contents=lambda blobs: [blob.encode() for blob in blobs],
            read=lambda paths: {path: files[path].encode() for path in paths}, text=lambda path: files[path],
            small_ones=lambda blobs, largest: [blob for blob in blobs if len(files.get(blob, blob)) <= largest], lines=lambda path: (ignore.splitlines(), ""),
        )
        with mock.patch.object(tools, "curl", curl), mock.patch.object(tools, "find", lambda tool: installed):
            units, findings = runtimes.run(source, None)
        return SimpleNamespace(
            places=sorted({finding.place for finding in findings if not finding.suppressed}), findings=findings, asked=asked,
            unread={unit.name: unit.reason for unit in units if not unit.checked}, units={unit.name: unit for unit in units}, note=units[0].note if units else "",
        )

    def places(self, path, text, **more):
        return self.look({path: text, **more}).places


class AVersionOfNode(WithFiles, unittest.TestCase):
    def test_is_a_problem_when_a_later_security_release_of_its_series_is_out(self):
        for path, text in (
            ("Dockerfile", "FROM node:24.1.0"), ("a/Dockerfile", "from --platform=linux/arm64 docker.io/library/node:24.1.0-slim as base"), ("app.Dockerfile", "FROM node:24.1.1"),
            ("Dockerfile.dev", "FROM debian\nRUN curl https://nodejs.org/dist/v24.1.0/node-v24.1.0-linux-x64.tar.xz \\\n  | tar x"), ("Containerfile", "ARG NODE_VERSION=24.1.0"),
            ("Dockerfile", 'ENV NODE_VERSION="v24.1.0"'), (WORKFLOW, "        node-version: 24.1.0"), (WORKFLOW, "  - node-version: '24.1.0'  # why"), (WORKFLOW, '  node-version: "v24.0.0"'),
            (WORKFLOW, "  - run: curl https://nodejs.org/dist/v24.1.0/x"), (".nvmrc", "v24.1.0\n"), ("web/.node-version", "# why\n24.1.0"), (".tool-versions", "ruby 3.3\nnodejs 24.1.0"),
            ("mise.toml", '[tools]\nnode = "24.1.0"'), (".mise.toml", "node='24.1.0'"), ("mise.toml", '"node" = "24.1.0"'), ("mise.toml", 'node = { version = "24.1.0" }'),
            ("mise.toml", '[tools.node]\npostinstall = "x"\nversion = "24.1.0"'), ("Dockerfile", "FROM debian\nCOPY --from=node:24.1.0 /usr/local/bin/node /bin/"),
            ("Dockerfile", "FROM debian\nRUN --mount=type=bind,from=node:24.1.0-slim,target=/n true"), ("Dockerfile", "FROM debian\nENV NODE_VERSION 24.1.0"),
            ("Dockerfile", "FROM debian\nRUN . ~/.nvm/nvm.sh && nvm install 24.1.0 && nvm use 24.1.0"), ("Dockerfile", "FROM debian\nRUN fnm install --use '24.1.0'"),
            (WORKFLOW, "    container: node:24.1.0-slim"), (WORKFLOW, "      image: 'node:24.1.0'  # why"), (WORKFLOW, "    - uses: docker://node:24.1.0"), (WORKFLOW, "        with: { cache: npm, node-version: 24.1.0 }"),
            (WORKFLOW, "        with: {'node-version': '24.1.0', cache: npm}"), (".github/actions/setup/action.yml", "    - with:\n        node-version: 24.1.0"), ("action.yaml", "node-version: 24.1.0"),
            ("Dockerfile", "FROM node:24.1"), (".nvmrc", "24.1"), (WORKFLOW, "node-version: '24.1'"), ("Dockerfile", "FROM $REGISTRY/node:24.1.0"), ("Dockerfile", "FROM ${PREFIX}/library/node:24.1.0-slim"), ("Dockerfile", "FROM ${PREFIX}node:24.1.0"), ("Dockerfile", "FROM ${PREFIX:-}node:24.1.0"),
            ("Dockerfile", "FROM debian\nRUN --mount=from=node:24.1.0,source=/usr/local,target=/n true"), ("Dockerfile", 'FROM debian\nRUN --mount="type=bind,from=node:24.1.0" true'),
            ("action.yml", "runs:\n  using: docker\n  image: docker://node:24.1.0"), ("action.yml", "  image: 'docker://node:24.1.0'"), (WORKFLOW, "    container: {image: node:24.1.0}"), (WORKFLOW, "    container: { image: 'node:24.1.0' }"),
        ):
            self.assertEqual([place for place in self.places(path, text) if place != "no-updates"], ["old-runtime:24.2.0"], (path, text))

    def test_is_fine_from_the_newest_security_release_on(self):
        for version in ("24.2.0", "24.3.0", "24.10.0", "24.2", "24.3", "24"):
            self.assertEqual(self.places(".nvmrc", version), [], version)

    def test_is_a_problem_when_its_series_gets_no_security_updates_any_more(self):
        for path, text in (("Dockerfile", "FROM node:20-slim"), ("Dockerfile", f"FROM node:20{DIGEST}"), (".nvmrc", "20"), (".nvmrc", "v20.20.2"), (".tool-versions", "nodejs 20.1.0"),
                           ("Dockerfile", "RUN curl -fsSL https://deb.nodesource.com/setup_20.x | bash -"), ("Dockerfile", "RUN curl https://nodejs.org/dist/latest-v20.x/x"), ("Dockerfile", "RUN nvm install 20")):
            self.assertIn("ended-runtime:20", self.places(path, text), (path, text))
            self.assertNotIn("old-runtime", "".join(self.places(path, text)), (path, text))

    def test_of_the_first_series_has_ended_too(self):
        self.assertEqual(self.places(".nvmrc", "0.12.18"), ["ended-runtime:0"])

    def test_may_be_an_ended_one_in_a_workflow_but_not_one_without_its_last_security_release(self):
        self.assertEqual(self.places(WORKFLOW, "node-version: 20\nnode-version: 20.20.2\ncontainer: node:20\nrun: curl https://deb.nodesource.com/setup_20.x"), [])
        self.assertEqual(self.places(WORKFLOW, "node-version: 20.1.0"), ["old-runtime:20.20.2"])

    def test_is_read_from_a_variable_that_has_a_value_in_the_same_file(self):
        for text in ("ARG V=24.1.0\nFROM node:$V-slim", 'ARG V="24.1.0"\nFROM node:${V}', "ARG A=1 BASE=node:24.1.0-slim\nFROM --platform=a $BASE", "FROM debian\nENV V='24.1.0'\nRUN curl https://nodejs.org/dist/v$V/x",
                     "FROM debian\nRUN V=24.1.0; curl https://nodejs.org/dist/v$V/x", "FROM debian\nRUN V=24.1.0 \\\n && curl https://nodejs.org/dist/v${V}/x", "ARG W=24.1.0\nARG V=$W\nFROM node:$V",
                     "FROM debian\nARG V=24.1.0\nENV V=$V\nRUN curl https://nodejs.org/dist/v$V/x", "FROM debian\nENV V 24.1.0\nRUN curl https://nodejs.org/dist/v$V/x", "ARG V\nFROM node:${V:-24.1.0}", "FROM node:${V-24.1.0}-slim"):
            seen = self.look({"Dockerfile": text})
            self.assertEqual([place for place in seen.places if place != "no-updates"], ["old-runtime:24.2.0"], text)
            self.assertNotIn("not compared", seen.note, text)

    def test_is_counted_and_not_guessed_when_it_is_not_a_number(self):
        for path, text in (
            ("Dockerfile", "FROM node:$NODE-slim"), ("Dockerfile", "ARG V\nFROM node:$V"), ("Dockerfile", "ARG V=$W\nFROM node:$V"), ("Dockerfile", "FROM debian\nRUN V=20.1.0\nRUN curl https://nodejs.org/dist/v$V/x"),
            ("Dockerfile", "RUN curl https://nodejs.org/dist/${V}/x"), ("Dockerfile", "RUN curl https://deb.nodesource.com/setup_$V.x"), ("Dockerfile", "RUN nvm install $V"),
            (WORKFLOW, "container: node:${{ matrix.node }}"), (WORKFLOW, "with: { node-version: '${{ inputs.node }}' }"), ("Dockerfile", "FROM node:${NODE_VERSION}"), ("Dockerfile", "FROM node"), ("Dockerfile", "FROM node:lts-slim"), ("Dockerfile", "ENV NODE_VERSION=$V"),
            (WORKFLOW, "node-version: ${{ matrix.node }}"), (WORKFLOW, "node-version: [18.x, 20.x]"), (WORKFLOW, "node-version: lts/*"), (WORKFLOW, "node-version: 24.x"), (".nvmrc", "lts/iron"), ("mise.toml", 'node = ["20.1.0"]'),
        ):
            seen = self.look({path: text})
            self.assertEqual((seen.places, seen.asked), ([], []), (path, text))
            self.assertIn("1 version(s) of Node.js in them", seen.note, (path, text))

    def test_is_not_read_from_a_comment_or_another_name(self):
        for path, text in (("Dockerfile", "# FROM node:20.1.0"), ("Dockerfile", "FROM me/node:20.1"), ("Dockerfile", "FROM node-red:20"), (WORKFLOW, "# node-version: 24.1.0"),
                           (WORKFLOW, "node-version-file: .nvmrc"), ("Dockerfile.dockerignore", "FROM node:20"), ("node_modules/a/Dockerfile", "FROM node:20"), ("mise.toml", 'node_env = "20"'), ("mise.toml", '[tools.python]\nversion = "20.1.0"'), ("mise.toml", '[tools.node]\n[tools.go]\nversion = "20.1.0"'), ("docs/dockerfile.md", "FROM node:20.1.0"), ("Dockerfile.sample.html", "FROM node:20"), ("Dockerfile", "RUN curl https://deb.nodesource.com/setup_lts.x"),
                           (WORKFLOW, "image: me/node:20.1.0"), ("Dockerfile", "FROM $REGISTRY/me/node:20"), ("Dockerfile", "FROM $REGISTRY/my-node:20"), (WORKFLOW, "my-node-version: 20.1.0"), ("Dockerfile", "FROM debian AS node\nCOPY --from=node /a /b\nCOPY --from=0 /a /b")):
            self.assertEqual(self.places(path, text), [], (path, text))

    def test_is_not_checked_when_the_lists_cannot_be_relied_on(self):
        gone, page = tools.Answer(0, b"", ""), tools.Answer(200, b"<html>", "")
        old = [{**one, "date": str(TODAY - timedelta(days=91))} for one in VERSIONS]
        for change in (
            {"versions": gone}, {"schedule": gone}, {"versions": page}, {"schedule": page}, {"versions": old}, {"versions": []}, {"versions": VERSIONS[:-1]}, {"versions": [{"version": "v24.2.0"}]},
            {"versions": [{**one, "security": "yes"} for one in VERSIONS]}, {"versions": [*VERSIONS, release("24.4.0", days=-9)]}, {"schedule": {}}, {"schedule": {"v18": {}}}, {"schedule": {"v24": SCHEDULE["v24"]}}, {"installed": False},
        ):
            seen = self.look({".nvmrc": "24.1.0"}, **change)
            self.assertEqual((seen.places, set(seen.unread)), ([], {".nvmrc"}), change)
            self.assertFalse(seen.units[".nvmrc"].covers("old-runtime"))

    def test_is_the_only_part_of_a_file_that_is_not_checked_without_the_lists(self):
        for change in ({"versions": tools.Answer(0, b"", "")}, {"schedule": tools.Answer(404, b"{}", "")}):
            seen = self.look({"Dockerfile": f"FROM node:24\nRUN echo {snapshot(31)}", "a/Dockerfile": "FROM debian"}, **change)
            self.assertEqual(seen.unread, {"Dockerfile": runtimes.NOT_COMPARED + runtimes.NO_ANSWER}, change)
            self.assertTrue(seen.units["Dockerfile"].covers("frozen-packages"))
            self.assertEqual(len(seen.places), 1)

    def test_is_not_that_of_a_stage_with_the_name_node(self):
        self.assertEqual(self.look({"Dockerfile": "FROM debian AS Node\nFROM node\nCOPY --from=node /a /b"}).note, "")

    def test_is_not_checked_when_its_series_is_unknown(self):
        self.assertEqual(set(self.look({".nvmrc": "99.1.0"}).unread), {".nvmrc"})

    def test_is_not_checked_in_a_link_unless_what_it_leads_to_is_looked_at_itself(self):
        files = {"Dockerfile": "FROM debian", "docker/base": "FROM node:24.1.0"}
        for link, target, unread in (("web/Dockerfile", "../Dockerfile", set()), ("web/Dockerfile", "../docker/base", {"web/Dockerfile", "no-updates"}), (".nvmrc", "gone", {".nvmrc"})):
            self.assertEqual(set(self.look(files, links={link: target}).unread), unread, (link, target))

    def test_is_the_only_reason_to_ask_for_the_lists(self):
        self.assertEqual(self.look({"Dockerfile": "FROM python:3.12", WORKFLOW: "on: push"}).asked, [])
        self.assertEqual(self.look({".nvmrc": "24.1.0"}).asked, [runtimes.VERSIONS, runtimes.SCHEDULE])


class PackagesOfOneDay(WithFiles, unittest.TestCase):
    def test_are_a_problem_after_30_days(self):
        self.assertEqual(self.places("Dockerfile", f"FROM debian\nRUN echo {snapshot(29)}"), [])
        for address in ("snapshot.debian.org/archive/debian", "snapshot.debian.org/archive/debian-security", "snapshot.ubuntu.com/ubuntu"):
            self.assertEqual(self.places("Dockerfile", f"FROM debian\nRUN a \\\n  && echo {snapshot(31, address)} \\\n  {snapshot(31)}"), [f"frozen-packages:{TODAY - timedelta(days=31):%Y%m%d}"])

    def test_are_counted_when_the_day_comes_from_somewhere_else(self):
        address = "RUN echo http://snapshot.debian.org/archive/debian/"
        self.assertEqual(self.places("Dockerfile", f"FROM debian\nARG DAY={TODAY - timedelta(days=31):%Y%m%d}T000000Z\n{address}$DAY"), [f"frozen-packages:{TODAY - timedelta(days=31):%Y%m%d}"])
        for day in ("$DAY", "${DAY}/", "20269999T000000Z"):
            self.assertIn("1 day(s) of packages in them", self.look({"Dockerfile": f"FROM debian\n{address}{day}"}).note, day)

    def test_are_not_read_from_a_comment_or_an_impossible_day(self):
        self.assertEqual(self.places("Dockerfile", f"FROM debian\nRUN a \\\n# {snapshot(31)}\n b\nRUN echo http://snapshot.debian.org/archive/debian/20269999T000000Z"), [])


class ACertificate(WithFiles, unittest.TestCase):
    def test_is_a_problem_when_it_is_committed_and_an_image_trusts_it(self):
        for text in (
            "COPY proxy.pem /usr/local/share/ca-certificates/proxy.crt", "ADD --chown=0:0 proxy.pem other /etc/ssl/certs/", 'COPY ["proxy.pem", "/etc/pki/ca-trust/source/anchors/"]',
            "COPY *.pem /usr/local/share/ca-certificates", "COPY . /etc/ssl/certs", "COPY proxy.pem /opt/ca/\nENV NODE_EXTRA_CA_CERTS=/opt/ca/proxy.pem", "COPY proxy.pem /opt/all.crt\nENV NODE_EXTRA_CA_CERTS /opt/all.crt",
            "WORKDIR /etc\nWORKDIR ssl/certs\nCOPY proxy.pem .", "WORKDIR /app/\nCOPY proxy.pem ./\nENV NODE_EXTRA_CA_CERTS=/app/proxy.pem", "ENV D=/etc/ssl\nCOPY proxy.pem $D/certs/",
            "FROM b AS base\nWORKDIR /app\nFROM base\nENV NODE_EXTRA_CA_CERTS=/app/proxy.pem\nCOPY proxy.pem ./", "FROM b AS A\nFROM a AS c\nWORKDIR /etc/ssl\nFROM C\nWORKDIR certs\nCOPY proxy.pem .",
        ):
            self.assertEqual(self.places("a/Dockerfile", text, **{"a/proxy.pem": "x"}), ["trusted-certificate:a/proxy.pem"], text)
        self.assertEqual(self.places("a/b/Dockerfile", "COPY certs/ /etc/ssl/certs/", **{"certs/x.crt": "x", "certs/x.key": "x"}), ["trusted-certificate:certs/x.crt"])
        for text in ("COPY . /etc/ssl/certs/", "COPY ./ /etc/ssl/certs", "COPY / /etc/ssl/certs", "COPY c?rts/*.crt /etc/ssl/certs/", "COPY c?rts /etc/ssl/certs/", "COPY cert* /etc/ssl/certs/", "COPY certs /app/ca\nENV NODE_EXTRA_CA_CERTS=/app/ca/x.crt"):
            self.assertEqual(self.places("Dockerfile", text, **{"certs/x.crt": "x"}), ["trusted-certificate:certs/x.crt"], text)
        for text in ("COPY . /app\nENV NODE_EXTRA_CA_CERTS=/app/certs/x.crt", "COPY ./ /etc/ssl/certs/", "COPY / /etc/ssl/certs/", "WORKDIR /app\nCOPY . .\nENV NODE_EXTRA_CA_CERTS=/app/certs/x.crt"):
            self.assertEqual(self.places("docker/a/Dockerfile", text, **{"certs/x.crt": "x"}), ["trusted-certificate:certs/x.crt"], text)
        for text in ("COPY rootfs/ /", "COPY rootfs/etc /etc", "ADD rootfs /", "COPY rootfs/etc/ssl /etc/ssl/", "WORKDIR /etc\nCOPY rootfs/etc ./"):
            self.assertEqual(self.places("Dockerfile", text, **{"rootfs/etc/ssl/certs/x.crt": "x", "rootfs/etc/x.crt": "x"}), ["trusted-certificate:rootfs/etc/ssl/certs/x.crt"], text)

    def test_is_counted_when_a_variable_hides_which_one_it_is_or_where_it_goes(self):
        for text in ("COPY $CERT /etc/ssl/certs/", "COPY proxy.pem $DIR/", "COPY certs/*.crt ${DIR}", "COPY $CERT /opt/ca/\nENV NODE_EXTRA_CA_CERTS=/opt/ca/proxy.pem", "ENV NODE_EXTRA_CA_CERTS=$FILE", "ENV NODE_EXTRA_CA_CERTS /opt/$FILE", "COPY $CERT /opt/x.pem\nENV NODE_EXTRA_CA_CERTS=/opt/x.pem"):
            self.assertIn("1 line(s) in them copy or name a certificate with a variable", self.look({"Dockerfile": text}).note, text)
        for text in ("COPY $APP /app/", "COPY package.json $DIR/", "COPY . $DIR", "COPY --from=a $CERT /etc/ssl/certs/", "ARG CERT=proxy.pem\nCOPY $CERT /etc/ssl/certs/", "COPY $CERT /opt/\nENV NODE_EXTRA_CA_CERTS=/app/x.pem"):
            self.assertEqual(self.look({"Dockerfile": text}).note, "", text)

    def test_stays_a_problem_when_its_file_becomes_a_link(self):
        self.assertEqual(self.look({"Dockerfile": "COPY proxy.pem /etc/ssl/certs/"}, links={"proxy.pem": "other/ca.pem"}).places, ["trusted-certificate:proxy.pem"])

    def test_is_not_checked_when_there_are_too_many_names_to_compare(self):
        few, many = ("COPY " + " ".join(f"{letter}{number}*" for number in range(count)) + " /etc/ssl/certs/" for letter, count in (("a", 100), ("b", 2_000)))
        files = {"Dockerfile": few, "a/Dockerfile": many, **{f"certs/{number}.pem": "x" for number in range(2_000)}}
        seen = self.look(files)
        self.assertEqual(seen.unread, {"a/Dockerfile": runtimes.TOO_MANY_NAMES})
        self.assertFalse(seen.units["a/Dockerfile"].covers("trusted-certificate"))
        self.assertTrue(seen.units["a/Dockerfile"].covers("old-runtime"))
        seen = self.look({**files, "a/Dockerfile": f"FROM node:24.1.0\n{many}"}, versions=tools.Answer(0, b"", ""))
        self.assertEqual(seen.unread, {"a/Dockerfile": f"{runtimes.NOT_COMPARED}{runtimes.NO_ANSWER}; {runtimes.TOO_MANY_NAMES}"})
        self.assertFalse(seen.units["a/Dockerfile"].covers("trusted-certificate") or seen.units["a/Dockerfile"].covers("old-runtime"))

    def test_is_checked_however_many_files_go_where_nobody_trusts_them(self):
        files = {f"certs/{number}.pem": "x" for number in range(2_000)}
        seen = self.look({"Dockerfile": "COPY certs /app/\n" * 600 + "COPY certs/1.pem /etc/ssl/certs/", **files})
        self.assertEqual((seen.unread, seen.places), ({}, ["trusted-certificate:certs/1.pem"]))

    def test_is_fine_when_there_is_none_in_the_repository_or_nobody_trusts_it(self):
        copied = "COPY proxy.pem /etc/ssl/certs/"
        self.assertEqual(self.places("Dockerfile", copied), [])
        self.assertEqual(self.places("Dockerfile", copied, **{"proxy.pem": ""}), [])
        for text in ("COPY proxy.pem /app/", "COPY --from=base proxy.pem /etc/ssl/certs/", "# " + copied, "COPY proxy.pem /etc/ssl/certs-old/", "COPY . /app\nENV NODE_EXTRA_CA_CERTS=/app/ca.crt", "COPY sub/*.pem /etc/ssl/certs/", "COPY proxy.pem /srv/\nENV NODE_EXTRA_CA_CERTS=/app/ca.crt", "COPY . /", "COPY proxy.pem /etc/ssl/", "COPY", "COPY [1", 'COPY [{"a": 1}]'):
            self.assertEqual(self.places("Dockerfile", text, **{"proxy.pem": "x"}), [], text)
        self.assertEqual(self.places("Dockerfile", "COPY server.crt ca.crt /app/\nENV NODE_EXTRA_CA_CERTS=/app/ca.crt", **{"server.crt": "x", "ca.crt": "x"}), ["trusted-certificate:ca.crt"])
        self.assertEqual(self.places("Dockerfile", "FROM a\nWORKDIR /etc/ssl/certs\nFROM b\nCOPY x.crt ./", **{"x.crt": "x"}), [])
        self.assertEqual(self.places("a/Dockerfile", "COPY . /etc/ssl/certs/", **{"a/own.pem": "x", "other/x.pem": "x"}), ["trusted-certificate:a/own.pem"])
        for beside in ("a/certs/readme", "a/certs"):
            self.assertEqual(self.places("a/Dockerfile", "COPY certs /etc/ssl/certs/", **{beside: "x", "certs/x.crt": "x"}), [], beside)
        for text in ("COPY *.crt /etc/ssl/certs/", "COPY c*/none.crt /etc/ssl/certs/"):
            self.assertEqual(self.places("Dockerfile", text, **{"certs/x.crt": "x"}), [], text)


class ImagesOfAFixedVersion(WithFiles, unittest.TestCase):
    def test_are_a_problem_when_nothing_updates_them(self):
        for image in (f"debian:slim{DIGEST}", "python:3.12.1-slim", "ghcr.io/a/b:v1.2.3", f"localhost:5000/a{DIGEST}", "debian:bookworm-20240110-slim", "ubuntu:noble-20240114", "debian:20240110",
                      "python:${PY:-3.12.1}-slim", f"python:$PY{DIGEST}", "$REGISTRY/python:3.12.1"):
            self.assertEqual(self.places("Dockerfile", f"FROM {image} AS base\nFROM base"), ["no-updates"], image)
        self.assertEqual(self.places("Dockerfile", f"FROM a{DIGEST}", **{".github/dependabot.yml": "updates:\n  - package-ecosystem: npm\n  # - package-ecosystem: docker"}), ["no-updates"])

    def test_are_also_those_that_only_files_are_taken_from(self):
        for text in ("COPY --from=ghcr.io/a/uv:0.4.9 /uv /bin/", "COPY --chown=0:0 --from=a/uv:0.4.9 /uv /bin/", "RUN --mount=type=bind,from=a/uv:0.4.9,target=/x true"):
            self.assertEqual(self.places("Dockerfile", f"FROM debian\n{text}"), ["no-updates"], text)

    def test_are_counted_when_the_version_comes_from_a_variable(self):
        for text in ("ARG PY\nFROM python:$PY-slim", "FROM $BASE", "FROM debian\nCOPY --from=a/uv:$V /uv /bin/"):
            seen = self.look({"Dockerfile": text})
            self.assertEqual(seen.places, [], text)
            self.assertIn("1 image(s) in them", seen.note, text)

    def test_are_fine_when_something_updates_them(self):
        for path, text in ((".github/dependabot.yml", 'updates:\n  - package-ecosystem: "docker"'), (".github/dependabot.yaml", "  package-ecosystem: 'docker' # why"),
                           ("renovate.json", "{}"), (".github/renovate.json5", "{}"), (".renovaterc", "{}")):
            self.assertEqual(self.places("Dockerfile", f"FROM a{DIGEST}", **{path: text}), [], path)

    def test_are_a_problem_when_only_something_else_is_updated(self):
        for path, text in ((".github/dependabot.yml", "  - package-ecosystem: docker-compose"), ("examples/.github/renovate.json", "{}"), ("a/renovate.json", "{}"), ("a/.github/dependabot.yml", "- package-ecosystem: docker")):
            self.assertEqual(self.places("Dockerfile", f"FROM a{DIGEST}", **{path: text}), ["no-updates"], (path, text))

    def test_are_not_those_that_move_by_themselves(self):
        self.assertEqual(self.places("Dockerfile", "FROM debian:trixie-slim AS a\nFROM python:3.12-slim\nFROM scratch\nFROM A\nFROM me/a:$V\nFROM a:5000/b"), [])

    def test_have_one_place_in_the_report_that_stays_when_they_are_gone(self):
        self.assertTrue(self.look({"Dockerfile": "FROM debian"}).units["no-updates"].covers("no-updates"))

    def test_are_not_checked_when_the_only_dockerfile_with_one_could_not_be_read(self):
        unreadable = {"a/Dockerfile": "elsewhere"}
        self.assertFalse(self.look({"Dockerfile": "FROM debian"}, links=unreadable).units["no-updates"].covers("no-updates"))
        seen = self.look({"Dockerfile": f"FROM a{DIGEST}"}, links=unreadable)
        self.assertEqual((seen.places, set(seen.unread)), (["no-updates"], {"a/Dockerfile"}))
        self.assertEqual(set(self.look({"Dockerfile": "FROM a", "renovate.json": "{}"}, links=unreadable).unread), {"a/Dockerfile"})
        self.assertTrue(self.look({"Dockerfile": "FROM node:24"}, versions=tools.Answer(0, b"", "")).units["no-updates"].checked)


class ALineOfTheIgnoreList(WithFiles, unittest.TestCase):
    def test_hides_one_security_release_and_not_the_next(self):
        files = {".nvmrc": "24.1.0"}
        self.assertEqual(self.look(files, ignore="old-runtime:24.2.0  # a robot").places, [])
        self.assertEqual(self.look(files, ignore="old-runtime:24.2.0", versions=[release("24.4.0"), *VERSIONS]).places, ["old-runtime:24.4.0"])

    def test_is_named_when_it_hides_nothing_or_was_not_used(self):
        self.assertIn("1 line(s) of `.repo-security-checkup-ignore` for these files hide nothing now", self.look({".nvmrc": "24.2.0"}, ignore="old-runtime:24.2.0").note)
        self.assertIn("1 line(s) of `.repo-security-checkup-ignore` were not used", self.look({".nvmrc": "24.2.0"}, ignore="old-runtime:24").note)


class AFileMadeToTakeLong(WithFiles, unittest.TestCase):
    def test_does_not_fill_the_memory(self):
        tracemalloc.start()
        try:
            self.look({"Dockerfile": f"ARG A={'b' * 200}\n" + f"COPY {'$A' * 2_400} /x\n" * 300, "a.pem": "x"})
            self.assertLess(tracemalloc.get_traced_memory()[1], 50_000_000)
        finally:
            tracemalloc.stop()

    def test_is_read_in_a_short_time_also_when_there_are_many(self):
        certificates = {f"a/b{number % 50}/{number}.pem": "x" for number in range(2_000)}
        for files, links in (
            ({f"a/{number}/Dockerfile": "COPY " + " ".join(f"*{name}*" for name in range(400)) + " /etc/ssl/certs/" for number in range(100)}, {}),
            ({f"d/{number}": "x" for number in range(20_000)}, {f"d/Dockerfile.{number}": f"gone{number}" for number in range(5_000)}),
        ):
            start = time.process_time()
            self.look({**files, **certificates}, links=links)
            self.assertLess(time.process_time() - start, 10, len(links))

    def test_is_read_in_a_short_time(self):
        for path, text in (
            (WORKFLOW, "node-version:" + " " * 500_000 + "x"), (WORKFLOW, " " * 500_000 + "x"), ("mise.toml", "node" + " " * 500_000 + "="), ("Dockerfile", "FROM " + "--a " * 200_000),
            ("Dockerfile", "COPY" + " " * 500_000 + "--from=a b /etc/ssl/certs"), ("a/b/c/d/Dockerfile", "COPY " + " ".join(f"a{number}" for number in range(100_000)) + " /etc/ssl/certs/"),
            ("a/b/Dockerfile", "COPY " + " ".join(f"*a{number}*" for number in range(10_000)) + " /etc/ssl/certs/"), ("Dockerfile", f"ARG A={'b' * 200}\nRUN " + "$A" * 2_000_000), ("Dockerfile", "ENV " + "a" * 500_000),
            ("Dockerfile", "FROM a\n" + "ENV NODE_EXTRA_CA_CERTS=/a/b\nCOPY a.pem /c/\n" * 20_000), ("Dockerfile", "RUN a \\\n" * 100_000), ("a/b/c/Dockerfile", "ENV NODE_EXTRA_CA_CERTS=/a/b\n" + "COPY . /c/\n" * 20_000), ("Dockerfile", "COPY . /etc/ssl/certs/\n" * 20_000),
            ("Dockerfile", "".join(f"ENV NODE_EXTRA_CA_CERTS=/a/{number}\nCOPY $A /b/{number}\n" for number in range(20_000))), ("Dockerfile", "COPY " + "--a " * 200_000 + "/etc/ssl/certs"), ("Dockerfile", "ENV " + "NODE_VERSION=" * 50_000), (".nvmrc", "1" * 500_000 + "x"),
        ):
            start = time.process_time()
            self.look({path: text, **{f"a/b{number % 50}/{number}.pem": "x" for number in range(2_000)}})
            self.assertLess(time.process_time() - start, 10, (path, text[:20]))


class ACheckupWithPinnedVersions(CheckupTest):
    def lists(self, versions, schedule=SCHEDULE):
        (self.cisa / "node-versions").write_text(json.dumps(versions), "utf-8")
        (self.cisa / "node-schedule").write_text(json.dumps(schedule), "utf-8")

    def test_reports_them_once_and_keeps_the_date_when_the_next_security_release_comes(self):
        self.lists(VERSIONS)
        self.publish({"Dockerfile": f"FROM node:24.1.0-slim{DIGEST}\n", "web/.nvmrc": "24.1.0\n"})
        report = self.check()
        self.assertEqual(report.section("New").count("`old-runtime:24.2.0`"), 1)
        self.assertIn("`Dockerfile` line 1 (24.1.0), `web/.nvmrc` line 1 (24.1.0)", report.section("New"))
        self.assertIn("`no-updates`", report.section("New"))
        self.lists([release("24.4.0", days=1), *VERSIONS])
        report = self.check()
        self.assertEqual(report.section("New") + report.section("No longer found"), "")
        self.assertIn("`old-runtime:24.4.0`", report.section("Still open"))
        self.publish({"Dockerfile": f"FROM node:24.4.0-slim{DIGEST}\n", "web/.nvmrc": "24.4.0\n"})
        report = self.check()
        self.assertIn("`old-runtime:24.4.0`", report.section("No longer found"))
        self.assertIn("`no-updates`", report.section("Still open"))

    def test_keeps_a_version_open_when_its_series_ends_and_somebody_raised_it_too_little(self):
        self.lists(VERSIONS)
        self.publish({".nvmrc": "24.1.0\n"})
        self.assertIn("`old-runtime:24.2.0`", self.check().section("New"))
        self.publish({".nvmrc": "24.1.1\n"})
        self.lists(VERSIONS, {**SCHEDULE, "v24": {"end": str(TODAY - timedelta(days=1))}})
        report = self.check()
        self.assertEqual(report.section("New") + report.section("No longer found"), "")
        self.assertIn("`ended-runtime:24`", report.section("Still open"))

    def test_has_a_short_report_for_a_folder_of_test_certificates(self):
        self.publish({"Dockerfile": "FROM debian\nCOPY testdata /etc/ssl/certs/\n", **{f"testdata/{number}.pem": "x\n" for number in range(60)}})
        report = self.check().section("New")
        self.assertLess(report.count("\n"), 30)
        self.assertIn("more in", report)

    def test_is_never_clear_and_closes_nothing_without_the_lists(self):
        self.lists(VERSIONS)
        self.publish({".nvmrc": "24.1.0\n", "Dockerfile": "FROM debian:slim\n"})
        self.assertIn("`old-runtime:24.2.0`", self.check().section("New"))
        (self.cisa / "node-versions").unlink()
        report = self.check()
        self.assertIn("`old-runtime:24.2.0`", report.section("Not rechecked"))
        self.assertIn(runtimes.NO_ANSWER, report.section("Not checked"))
        self.assertNotEqual(report.verdict, "Clear")
