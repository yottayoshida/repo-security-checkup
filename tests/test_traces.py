from __future__ import annotations

import json
import os
import time
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest import mock

from fake_registry import HERE, PublishedTest, by
from test_publishers import CODE, ELSEWHERE, OURS, AboutPublishers

from repo_checkup import ignore_list, manifests, published, publishers, registries, traces  # noqa: E402
from repo_checkup.model import SetupError, digest  # noqa: E402

OLD = (by("1.0.0", "alice"), by("1.1.0", "alice"))
BUILT = by("1.1.1", workflow=OURS)
NEW = by("1.2.0", "alice")
UNKNOWN = "@1.2.0:unknown-version"
DAY = 24 * 60 * 60


def manifest(version, name="tool"):
    return json.dumps({"name": name, "version": version, "repository": HERE})


class ForVersions(AboutPublishers):
    def setUp(self):
        super().setUp()
        self.published_at = int(datetime(self.year, 1, 1, tzinfo=timezone.utc).timestamp())

    def on_day(self, written, committed=None):
        days = {"GIT_AUTHOR_DATE": written, "GIT_COMMITTER_DATE": written if committed is None else committed}
        return mock.patch.dict(os.environ, {name: f"@{self.published_at + round(day * DAY)} +0000" for name, day in days.items()})

    def new(self, *history, unknown=("1.2.0",), **options):
        return self.after(*OLD, *(history or [NEW]), unknown=unknown, **options)


class ForVersionsThatCanBeCompared(ForVersions):
    def after(self, *history, **options):
        found = super().after(*history, **options)
        self.assertEqual(found.unread, {})
        return found


class AVersionWithoutATagOrCommit(ForVersionsThatCanBeCompared, PublishedTest):
    def setUp(self):
        super().setUp()
        self.after(*OLD)

    def test_is_a_problem_until_a_tag_for_it_is_pushed(self):
        found = self.new()
        self.assertEqual((found.sections, found.verdict, found.unread), ({"new": [UNKNOWN]}, "Act now", {}))
        self.assertEqual(found.problems[f"npm:tool{UNKNOWN}"].severity, "high")
        self.assertEqual(self.new().sections, {"still_open": [UNKNOWN]})
        self.assertEqual(self.after(*OLD, NEW).sections, {"gone": [UNKNOWN]})

    def test_is_a_problem_until_a_commit_for_it_is_pushed(self):
        self.assertEqual(self.new().sections, {"new": [UNKNOWN]})
        self.publish({"package.json": manifest("1.2.0")})
        self.assertEqual(self.new().sections, {"gone": [UNKNOWN]})

    def test_is_a_problem_that_can_be_accepted_and_the_next_one_is_another(self):
        self.new()
        self.publish({ignore_list.IGNORE_LIST: f"npm:tool{UNKNOWN}  # built on my laptop\n"})
        found = self.new()
        self.assertEqual(found.sections, {"newly_suppressed": [UNKNOWN]})
        self.assertNotIn(ignore_list.IGNORE_LIST, found.note)
        found = self.new(NEW, by("1.3.0", "alice"), unknown=("1.2.0", "1.3.0"))
        self.assertEqual(found.sections, {"suppressed": [UNKNOWN], "new": ["@1.3.0:unknown-version"]})

    def test_is_a_removed_version_once_it_is_gone(self):
        self.new()
        self.assertEqual(self.new(by("1.2.0", gone=True)).sections, {"gone": [UNKNOWN], "new": ["@1.2.0:removed-version"]})

    def test_is_a_removed_version_also_when_it_had_a_private_file_unless_it_was_accepted(self):
        files, gone, removed = {**CODE, ".env": "KEY=1"}, by("1.2.0", gone=True), "@1.2.0:removed-version"
        self.assertIn("npm:tool@1.2.0:private-file:.env", self.new(files=files).problems)
        self.assertEqual(self.new(gone).sections, {"gone": [UNKNOWN], "new": [removed]})
        self.assertEqual(self.new(gone).sections, {"still_open": [removed]})
        self.publish({ignore_list.IGNORE_LIST: "npm:tool@1.3.0:unknown-version\n"})
        self.new(gone, by("1.3.0", "alice"), unknown=("1.3.0",), files=files)
        found = self.new(gone, by("1.3.0", gone=True)).sections
        self.assertEqual((found["still_open"], found.get("new")), ([removed], None))

    def test_is_a_removed_version_also_when_an_earlier_checkup_had_explained_that_already(self):
        self.known["npm:tool"]["ids"].append(digest("npm:tool@1.2.0:removed-version"))
        self.new()
        self.assertEqual(self.new(by("1.2.0", gone=True)).sections, {"gone": [UNKNOWN], "new": ["@1.2.0:removed-version"]})

    def test_is_a_problem_beside_the_ones_about_its_publisher(self):
        self.new(by("1.2.0", workflow=OURS))
        found = self.new(by("1.2.0", workflow=OURS), by("1.3.0", "bob"), unknown=("1.2.0", "1.3.0"))
        self.assertEqual(found.sections, {"new": [":new-publisher:bob", "@1.3.0:unknown-version", "@1.3.0:workflow-skipped"]})

    def test_is_no_problem_when_there_is_proof_that_a_workflow_of_this_repository_published_it(self):
        self.assertEqual(self.new(by("1.2.0", workflow=OURS)).sections, {})
        self.assertEqual(self.new(by("1.2.0", workflow=OURS), by("1.3.0", workflow=OURS, bare=True), unknown=("1.2.0", "1.3.0")).sections["new"], [
            "@1.3.0:unknown-version", "@1.3.0:workflow-skipped",
        ])

    def test_is_a_problem_when_a_workflow_of_another_repository_published_it(self):
        self.assertEqual(self.new(by("1.2.0", workflow="evil/tool")).sections, {"new": [":new-publisher:evil/tool", UNKNOWN]})
        self.assertIn(UNKNOWN, self.new(by("1.2.0", workflow="Owner/project/../../evil/tool")).sections["still_open"])

    def test_is_no_problem_when_it_is_an_early_one_that_nobody_gets_by_default(self):
        early = (by("1.2.0-0", "alice"), by("1.2.0-rc.1+x", "alice"))
        self.assertEqual(self.new(*early, by("1.2.0", "alice"), unknown=("1.2.0-0", "1.2.0-rc.1+x")).sections, {})
        self.assertEqual(self.new(*early, by("1.2.0", "alice"), by("1.3.0-0", "alice"), unknown=("1.3.0-0",)).sections, {"new": ["@1.3.0-0:unknown-version"]})

    def test_is_a_problem_when_only_the_part_after_a_plus_sign_has_a_hyphen(self):
        self.assertEqual(self.new(by("1.2.0+a-b", "alice"), by("1.3.0", "alice"), unknown=("1.2.0+a-b",)).sections, {"new": ["@1.2.0+a-b:unknown-version"]})
        self.tag("1.2.0")
        self.assertEqual(self.new(by("1.2.0+a-b", "alice"), by("1.3.0", "alice"), unknown=("1.2.0+a-b",)).sections, {"gone": ["@1.2.0+a-b:unknown-version"]})

    def test_is_no_problem_when_it_was_there_at_the_first_checkup(self):
        self.saved, self.known = [], {}
        found = self.new(*[by(f"1.{number}.0", "alice") for number in range(2, 9)], unknown=[f"1.{number}.0" for number in range(2, 9)])
        self.assertEqual((found.sections, found.unread), ({}, {}))
        self.assertIn("(no tag or commit in the repository for `1.8.0`, `1.7.0`, `1.6.0`, `1.5.0`, `1.4.0` and 2 more)", found.note)
        self.assertEqual(self.about(self.look()).sections, {})


class ATagOrCommitCounts(ForVersionsThatCanBeCompared, PublishedTest):
    def setUp(self):
        super().setUp()
        self.after(*OLD)

    def test_when_it_dates_from_three_days_after_the_version_at_the_latest(self):
        days = {"1.2.0": (2.9, 2.9), "1.3.0": (3.1, 3.1), "1.4.0": (-1, 30), "1.5.0": (30, -1)}
        commits = {}
        for version, (written, committed) in days.items():
            with self.on_day(written, committed):
                self.git("commit", "-q", "--allow-empty", "-m", version)
            commits[version] = self.git("rev-parse", "HEAD")
        self.publish()
        for version, commit in commits.items():
            self.tag(version, commit=commit)
        self.assertEqual(self.new(*(by(version, "alice") for version in days), unknown=()).sections, {"new": ["@1.3.0:unknown-version"]})

    def test_when_the_first_commit_with_the_number_is_not_later_than_that(self):
        for day, sections in ((4, {"new": [UNKNOWN]}), (2, {"gone": [UNKNOWN]})):
            with self.on_day(day):
                self.publish({"package.json": manifest("1.2.0")})
                self.publish({"package.json": manifest("1.3.0")})
            self.assertEqual(self.new().sections, sections)

    def test_on_any_branch_of_the_remote_and_on_no_other(self):
        self.git("switch", "-q", "-c", "mine")
        self.write({"package.json": manifest("1.2.0")})
        self.git("commit", "-q", "-am", "not pushed")
        self.git("tag", "v1.2.0")
        self.git("switch", "-q", "main")
        self.assertEqual(self.new().sections, {"new": [UNKNOWN]})
        self.git("push", "-q", "origin", "mine:release")
        self.git("fetch", "-q", "origin")
        self.assertEqual(self.new().sections, {"gone": [UNKNOWN]})

    def test_also_when_a_merge_did_not_keep_it_whatever_the_settings_of_git_are(self):
        # Never use a plain name here: one of these characters ends a line for Python, but not for git.
        self.branch("release", {"package.json": manifest("1.2.0"), "a\u2028@b\u2028:/package.json": "x"})
        self.git("merge", "-q", "-s", "ours", "-m", "merge", "release")
        self.git("push", "-q", "origin", "main")
        self.git("push", "-q", "origin", "--delete", "release")
        self.show_repository()
        for setting, value in (("log.diffMerges", "off"), ("log.showSignature", "true"), ("diff.renames", "copies"), ("color.ui", "always"), ("core.quotePath", "false")):
            self.git("config", setting, value)
        self.assertEqual(self.new().sections, {})

    def test_also_when_only_a_merge_has_it(self):
        self.branch("release", {"other": "x"})
        self.git("merge", "-q", "--no-ff", "--no-commit", "release")
        self.publish({"package.json": manifest("1.2.0")})
        self.publish({"package.json": manifest("1.3.0")})
        self.git("config", "log.diffMerges", "off")
        self.assertEqual(self.new().sections, {})

    def test_but_not_for_another_package_or_inside_installed_ones(self):
        self.publish({"other/package.json": manifest("1.2.0", "other"), "example/node_modules/tool/package.json": manifest("1.2.0")})
        self.branch("large", {"package.json": manifest("1.2.0") + " " * traces.LARGEST})
        self.tag("other@1.2.0", form="{}")
        self.assertEqual(self.new().sections, {"new": [UNKNOWN]})

    def test_also_beside_a_commit_without_a_date(self):
        tree, parent = self.git("rev-parse", "HEAD^{tree}"), self.git("rev-parse", "HEAD")
        body = f"tree {tree}\nparent {parent}\nauthor t <t@example.com>\ncommitter t <t@example.com>\n\nx\n".encode()
        broken = self._git("-C", str(self.repo), "hash-object", "-t", "commit", "-w", "--literally", "--stdin", stdin=body)
        self.git("push", "-q", "origin", f"{broken}:refs/heads/broken")
        self.git("fetch", "-q", "origin")
        self.tag("1.2.0", commit=broken)
        self.tag("1.3.0", commit=parent)
        self.assertEqual(self.new(NEW, by("1.3.0", "alice"), unknown=()).sections, {"new": [UNKNOWN]})

    def test_but_not_when_the_tag_is_not_for_a_commit(self):
        self.tag("1.2.0", commit=self.git("rev-parse", "HEAD:package.json"))
        self.assertEqual(self.new().sections, {"new": [UNKNOWN]})


class WhenTheRepositoryCannotBeCompared(ForVersions, PublishedTest):
    SHALLOW = {"is_shallow": lambda: True}
    NO_DATES = {"dates_of": mock.Mock(side_effect=SetupError)}

    def setUp(self):
        super().setUp()
        self.after(*OLD)

    def test_the_version_is_named_and_compared_the_next_time(self):
        for changes, reason in (
            (self.SHALLOW, published.SHALLOW), ({"is_partial": lambda: True}, published.PARTIAL), ({"remote_tips": None, "remote_tags": {}}, published.NO_ANSWER),
            (self.NO_DATES, traces.UNREAD), ({"versions_of": mock.Mock(side_effect=SetupError)}, traces.UNREAD),
            ({"versions_of": lambda name: {"1" * 40: 0}}, traces.UNREAD),
        ):
            with self.subTest(reason):
                found = self.new(changes=changes)
                self.assertEqual(found.sections, {})
                self.assertIn(f"`1.2.0` not compared with the tags and commits of the repository: {reason}", found.unread["npm:tool"])
        self.assertEqual(self.new().sections, {"new": [UNKNOWN]})
        found = self.new(changes=self.SHALLOW)
        self.assertEqual(found.sections, {"not_rechecked": [UNKNOWN]})

    def test_no_version_of_any_package_is_a_problem(self):
        self.publish({"other/package.json": manifest("1.0.0", "other")})
        self.npm("other", history=OLD, files=CODE)
        self.after(*OLD)
        self.npm("other", history=[*OLD, NEW], files=CODE, unknown=("1.2.0",))
        found = self.new(changes=self.NO_DATES)
        self.assertEqual((found.sections, {name: reason[-len(traces.UNREAD):] for name, reason in found.unread.items()}), ({}, dict.fromkeys(("npm:tool", "npm:other"), traces.UNREAD)))

    def test_new_publishers_are_reported_all_the_same(self):
        for error, section in ((ValueError, "new"), (SetupError, "still_open")):
            found = self.new(by("1.2.0", "bob"), changes={"dates_of": mock.Mock(side_effect=error)})
            self.assertEqual((found.sections, list(found.unread)), ({section: [":new-publisher:bob"]}, ["npm:tool"]))

    def test_a_private_file_does_not_explain_later_why_the_version_is_gone(self):
        files = {**CODE, ".env": "KEY=1"}
        self.assertIn("npm:tool@1.2.0:private-file:.env", self.new(files=files, changes=self.NO_DATES).problems)
        self.assertEqual(self.new(files=files).sections, {"new": [UNKNOWN]})
        self.assertEqual(self.new(by("1.2.0", gone=True)).sections, {"gone": [UNKNOWN], "new": ["@1.2.0:removed-version"]})

    def test_a_version_that_was_accepted_only_until_then_is_still_a_removed_version(self):
        files = {**CODE, ".env": "KEY=1"}
        self.new(files=files)
        self.publish({ignore_list.IGNORE_LIST: f"npm:tool{UNKNOWN}\n"})
        self.assertEqual(self.new(files=files, changes=self.SHALLOW).sections, {"newly_suppressed": [UNKNOWN]})
        self.publish(remove=[ignore_list.IGNORE_LIST])
        self.assertEqual(self.new(by("1.2.0", gone=True)).sections, {"new": ["@1.2.0:removed-version"]})

    def test_nothing_is_said_when_there_is_nothing_to_compare(self):
        self.after(*OLD, BUILT)
        self.publish(remove=["package.json"])
        found = self.after(*OLD, BUILT, by("1.2.0", workflow=OURS), unknown=("1.2.0",), changes=self.SHALLOW)
        self.assertEqual((found.unread, found.verdict), ({}, "Clear"))

    def test_what_is_known_about_the_publishers_goes_on(self):
        history = (*OLD, by("1.2.0", workflow=OURS), by("1.3.0", "alice"), by("1.4.0", "alice"))
        self.after(*history[:3])
        self.publish({ignore_list.IGNORE_LIST: "npm:tool@1.3.0:workflow-skipped\n"})
        self.assertEqual(self.after(*history, unknown=("1.4.0",), changes=self.SHALLOW).sections, {"newly_suppressed": ["@1.3.0:workflow-skipped"]})
        found = self.after(*history[:3], by("1.3.0", gone=True), history[4], unknown=("1.4.0",))
        self.assertEqual(found.sections, {"new": ["@1.3.0:removed-version", "@1.4.0:unknown-version"]})

    def test_a_workflow_that_is_gone_by_then_is_still_missed(self):
        self.after(*OLD, by("1.2.0", workflow=OURS), by("1.3.0", workflow=OURS, bare=True), unknown=("1.3.0",), changes=self.SHALLOW)
        found = self.after(*OLD, by("1.2.0", gone=True), by("1.3.0", workflow=OURS, bare=True), by("1.4.0", "alice"))
        self.assertIn("@1.4.0:workflow-skipped", found.sections["new"])

    def test_a_strange_version_is_named_by_a_number(self):
        found = self.new(by("1.2.0+`a\nb", "alice"), by("1.3.0", "alice"), unknown=("1.2.0+`a\nb", "1.3.0"), changes=self.SHALLOW)
        self.assertRegex(found.unread["npm:tool"], r"\A`1.3.0`, `\?[0-9a-f]{16}` not compared with ")

    def test_the_first_checkup_says_so(self):
        self.saved, self.known = [], {}
        self.assertIn(f"later checkups will not say it either: {published.SHALLOW}", self.new(changes=self.SHALLOW).note)
        self.assertEqual(self.new().sections, {})

    def test_a_version_with_proof_from_an_unknown_place_is_not_a_problem_yet(self):
        self.put("https://github.com/old/name", b"", 503)
        history = [by("1.2.0", workflow="old/name")]
        found = self.new(*history)
        self.assertEqual((found.sections, found.unread), ({}, {"npm:tool": registries.NO_NAME}))
        self.put("https://github.com/old/name", b"", 301, HERE)
        found = self.new(*history)
        self.assertEqual((found.sections, found.unread), ({}, {}))


class WhenTheRegistryNamesAnotherRepository(ForVersions, PublishedTest):
    def setUp(self):
        super().setUp()
        self.after(*OLD)

    def test_an_open_problem_stays_and_new_versions_wait(self):
        self.new()
        history = [NEW, by("1.3.0", "alice")]
        for link, reason in ((ELSEWHERE, published.ANOTHER_REPOSITORY), (None, published.NO_LINK)):
            found = self.new(link=link)
            self.assertEqual((found.sections, found.unread), ({"still_open": [UNKNOWN]}, {"npm:tool": reason}))
            found = self.new(*history, unknown=("1.2.0", "1.3.0"), link=link)
            self.assertEqual(found.sections, {"still_open": [UNKNOWN]})
            self.assertEqual(set(found.unread["npm:tool"].split("; ")), {reason, published.NOT_COMPARED.format("`1.3.0`, `1.2.0`"), published.LOOK_YOURSELF})
        self.assertEqual(self.new(*history, unknown=("1.2.0", "1.3.0")).sections, {"still_open": [UNKNOWN], "new": ["@1.3.0:unknown-version"]})

    def test_a_package_that_was_handed_over_is_not_compared(self):
        self.after(*OLD, BUILT)
        self.publish(remove=["package.json"])
        for link, sections in ((ELSEWHERE, {"new": [":new-publisher:bob", "@1.2.0:workflow-skipped"]}), (None, {"still_open": [":new-publisher:bob", "@1.2.0:workflow-skipped"]})):
            found = self.new(BUILT, by("1.2.0", "bob"), link=link, changes={"is_shallow": lambda: True})
            self.assertEqual((found.sections, found.unread), (sections, {}))

    def test_a_package_without_a_manifest_is_compared_while_the_registry_names_this_one(self):
        self.publish(remove=["package.json"])
        self.assertEqual(self.new().sections, {"new": [UNKNOWN]})

    def test_every_version_that_was_not_compared_is_named(self):
        versions = [f"1.{number}.0" for number in range(2, 9)]
        reason = self.new(*(by(version, "alice") for version in versions), unknown=versions, link=ELSEWHERE).unread["npm:tool"]
        self.assertEqual([version for version in versions if f"`{version}`" not in reason], [], reason)

    def test_it_is_not_checked_when_github_does_not_say_which_one_it_is(self):
        self.after(*OLD, BUILT)
        self.publish(remove=["package.json"])
        self.put(ELSEWHERE, b"", 503)
        found = self.new(BUILT, by("1.2.0", workflow=OURS, bare=True), link=ELSEWHERE)
        self.assertEqual((found.sections, found.unread), (
            {"new": ["@1.2.0:workflow-skipped"]}, {"npm:tool": f"`1.2.0` not compared with the tags and commits of the repository: {registries.NO_NAME}"},
        ))


class OnCratesIo(ForVersions, PublishedTest):
    def crates(self, *history, unknown=()):
        self.crate("my_tool", history=history, files=CODE, unknown=unknown)
        return self.about(self.look())

    def test_a_version_is_compared_with_the_crate_and_the_workspace(self):
        now = f'[package]\nname = "my_tool"\nversion = "1.0.0"\nrepository = "{HERE}"\n'
        self.publish({"Cargo.toml": now}, remove=["package.json"])
        self.crates(*OLD)
        crate = now.replace("my_tool", "my-tool")
        self.publish({"Cargo.toml": crate.replace("1.0.0", "1.2.0")})
        self.publish({"Cargo.toml": crate.replace('"1.0.0"', "{ workspace = true }") + '[workspace.package]\nversion = "1.3.0"\n'})
        self.publish({"Cargo.toml": now})
        numbers = ("1.2.0", "1.3.0", "1.4.0")
        self.assertEqual(self.crates(*OLD, *(by(number, "alice") for number in numbers), unknown=numbers).sections, {"new": ["crates.io:my_tool@1.4.0:unknown-version"]})


class ASavedResultOfBefore(ForVersions, PublishedTest):
    def test_is_read_and_the_comparison_starts_at_its_newest_version(self):
        self.npm(history=OLD, files=CODE, unknown=("1.1.0",))
        self.checkup_with(self.write_answers())
        path = self.repo / ".git" / "repo-security-checkup" / "last.json"
        saved = json.loads(path.read_text("utf-8"))
        self.assertEqual(saved["format"], 3)
        self.assertEqual(saved["publishers"]["npm:tool"].pop("compared"), saved["publishers"]["npm:tool"]["until"])
        path.write_text(json.dumps({**saved, "format": 2}), "utf-8")
        more = [f"1.3.{number}" for number in range(25)]
        self.npm(history=[*OLD, NEW, *(by(version, "alice") for version in more)], files=CODE, unknown=("1.1.0", "1.2.0", *more))
        report = self.checkup_with(self.write_answers())
        self.assertEqual(report.verdict, "Act now")
        self.assertIn(f"**high** `unknown-version`: `npm:tool{UNKNOWN}`: {publishers.LABEL[publishers.UNKNOWN]}", report.section("New"))
        self.assertNotIn("1.1.0", report.section("New"))
        self.assertEqual([version for version in more if f"`npm:tool@{version}:unknown-version`" not in report.section("New")], [])


class AManifestMadeToStopTheCheckup(unittest.TestCase):
    def test_is_given_up_at_once(self):
        for text in ("[package]\n" + "a." * 50 + "a = 1", "[" + "a." * 50 + "a]", '"""' + '\\"' * 50_000 + "\\", "'" * 3 + "x" * 100_000, '"\n' * 50_000):
            before = time.monotonic()
            with self.assertRaises(ValueError):
                manifests.versions("crates.io", text.encode())
            self.assertLess(time.monotonic() - before, 5)

    def test_is_read_when_a_long_text_ends_with_a_quote(self):
        for quote in ('"', "'"):
            for more in range(3):
                text = f'[package]\nname = "tool"\ndescription = {quote * 3}x {quote}y{quote * more}{quote * 3}\nversion = "1.2.0"\n'
                self.assertEqual(manifests.versions("crates.io", text.encode()), [("tool", "1.2.0")])

    def test_is_read_when_a_number_in_it_is_long(self):
        self.assertEqual(manifests.versions("npm", f'{{"name": "tool", "version": "1.2.0", "x": {"9" * 100_000}}}'.encode()), [("tool", "1.2.0")])


class TheNameOfATag(unittest.TestCase):
    def known(self, tag, name="@scope/my-tool", version="1.2.0", registry="npm", manifests=()):
        bodies = {str(number): body.encode() for number, body in enumerate(manifests)}
        source = SimpleNamespace(
            remote_tags={tag: "c"}, dates_of=lambda commits: dict.fromkeys(commits, 0), versions_of=lambda file: dict.fromkeys(bodies, 0), contents=lambda blobs: [bodies[blob] for blob in blobs], small_ones=lambda blobs, largest: list(blobs),
        )
        return not traces.Traces(source, "").missing(registry, name, [SimpleNamespace(version=version, at="2026-01-01T00:00:00.000Z")])

    def test_is_the_number_alone_or_after_the_name_of_the_package(self):
        for tag in (
            "1.2.0", "v1.2.0", "V1.2.0", "v.1.2.0", "my-tool-1.2.0", "my-tool-v1.2.0", "My-Tool/v1.2.0", "@scope/my-tool@1.2.0", "@scope/my-tool@v1.2.0",
            "packages/my-tool/1.2.0", "release/my-tool-v1.2.0",
        ):
            self.assertTrue(self.known(tag), tag)

    def test_can_have_the_other_line_in_it_only_for_a_crate(self):
        for registry, same in (("crates.io", True), ("npm", False)):
            self.assertEqual(self.known("my_tool-1.2.0", "my-tool", registry=registry), same)
        self.assertFalse(self.known("", "my-tool", manifests=[json.dumps({"name": "my_tool", "version": "1.2.0"})]))

    def test_is_nothing_else(self):
        for tag in ("other@1.2.0", "@other/my-tool@1.2.0", "my-tool-x@1.2.0", "not-my-tool-1.2.0", "11.2.0", "0.1.2.0", "v1.2.0-rc.1", "v1.2.0.1", "v1.2.00", "v1.2", "my-tool", "x1.2.0", ""):
            self.assertFalse(self.known(tag), tag)

    def test_can_hold_an_early_version(self):
        self.assertTrue(self.known("v2.0.0-beta.10", version="2.0.0-beta.10"))
        self.assertFalse(self.known("v2.0.0-beta.1", version="2.0.0-beta.10"))

    def test_does_not_matter_when_a_manifest_of_a_crate_has_the_number(self):
        def crate(text):
            return self.known("", "my-tool", registry="crates.io", manifests=["[broken", text])

        for text in (
            '[package]\nname = "my_tool"\nversion = "1.2.0"\n', "[package]\nversion = '1.2.0' # now\nname = 'my-tool'\n", '[workspace.package]\nversion = "1.2.0"\n',
            '[workspace.package]\nversion = "1.2.0"\n[package]\nname = "root"\nversion = { workspace = true }\n', '[package]\nname = "root"\nversion.workspace = true\n[workspace.package]\nversion = "1.2.0"\n',
            '\ufeff[package]\nname = "my-tool"\nversion = "1.2.0"\n',
        ):
            self.assertTrue(crate(text), text)
        for text in ('[package]\nname = "other"\nversion = "1.2.0"\n', '[package]\nname = "my-tool"\nversion = "1.2.1"\n', '[dependencies.my-tool]\nversion = "1.2.0"\n', '[package]\nname = "my-tool"\nversion.workspace = true\n'):
            self.assertFalse(crate(text), text)

    def test_does_not_matter_when_a_manifest_of_a_package_has_the_number(self):
        good = json.dumps({"name": "@scope/my-tool", "version": "1.2.0"})
        self.assertTrue(self.known("", manifests=["{", "[]", '{"name": 1, "version": [1]}', '{"name": null, "version": "1.2.0"}', "[" * 100_000, good]))
        self.assertFalse(self.known("", manifests=['{"name": null, "version": "1.2.0"}', '{"version": "1.2.0"}', json.dumps({"name": "my-tool", "version": "1.2.0"})]))


if __name__ == "__main__":
    unittest.main()
