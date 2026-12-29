from __future__ import annotations

import re
import sys
import time
import unittest
from types import SimpleNamespace

from helpers import CHECKUP, CheckupTest

sys.path.insert(0, str(CHECKUP.parent))

from repo_checkup import changelogs  # noqa: E402
from repo_checkup.changelogs import NO_RELEASE, NO_SECTION, unreleased_fixes  # noqa: E402

IGNORE_LIST = ".repo-security-checkup-ignore"
RELEASED = "\n## [1.0.0] - 2026-01-01\n\n### Security\n\n- An old fix.\n"
SECTION = "## Unreleased\n\n### Security\n\n"
OPEN = "# Changelog\n\n## [Unreleased]\n\n### Security\n\n- A path could leave the folder.\n" + RELEASED


def words(text, **options):
    return [words for _, words in unreleased_fixes(text, **options)[0]]


class AFixUnderSecurity(unittest.TestCase):
    def test_is_found_in_every_form_that_changelogs_use(self):
        for section in ("## [Unreleased]", "## Unreleased", "## [Unreleased] - 2026-xx-xx", "## main / unreleased", "## 1.1.0 (unreleased)", "# unreleased"):
            for title in ("### Security", "### Security:", "### 🔒 Security Fixes", "### Security (supply chain)", "**Security**", "**Security fixes**:", "**Security:**"):
                released = RELEASED.replace("\n## ", "\n# ") if section.startswith("# ") else RELEASED
                self.assertEqual(words(f"{section}\n\n{title}\n\n- One.\n{released}"), ["One."], (section, title))

    def test_is_found_below_underlined_headings(self):
        for text, markdown in (
            ("Changelog\n=========\n\nUnreleased\n----------\n\n### Security\n\n- One.\n\n1.0 (2026-01-01)\n----------------\n", True),
            ("Unreleased\r\n----------\r\n\r\n### Security\r\n\r\n- One.\r\n\r\n1.0\r\n---\r\n", True),
            ("=========\nChangelog\n=========\n\n1.1 (unreleased)\n================\n\nSecurity\n--------\n\n* One.\n\n1.0\n===\n", False),
            ("Changelog\n---------\n\nUnreleased\n==========\n\nSecurity\n~~~~~~~~\n\n- One.\n\nAdded\n~~~~~\n\n- Two.\n\n1.0\n===\n", False),
            ("Unreleased\n----------\n\nSecurity\n========\n\n- One.\n\n1.0\n---\n", False),
            ("Unreleased\n==========\n\nAdded\n~~~~~\n\n- Two.\n\nSecurity\n~~~~~~~~\n\n- One.\n\n1.0\n===\n", False),
            ("Unreleased\n==========\n\nAdded\n`````\n\n- Two.\n\nSecurity\n````````\n\n- One.\n\n1.0\n===\n", False),
            ("Unreleased\n==========\n\n**Security**\n\n- One.\n\n1.0\n===\n", False),
        ):
            self.assertEqual(unreleased_fixes(text, markdown=markdown)[0], [(text.split("\n").index(next(line for line in text.split("\n") if "One." in line)) + 1, "One.")], text)

    def test_is_counted_once_for_each_entry(self):
        for text, expected in (
            ("- One\n  goes on.\n- Two.\n", ["One goes on.", "Two."]), ("* One\ngoes on.\n\n* Two.\n", ["One goes on.", "Two."]), ("1. One.\n2) Two.\n", ["One.", "Two."]),
            ("- One:\n  - a part.\n  - a part.\n- Two.\n", ["One: a part. a part.", "Two."]), ("- One.\n\n  More of it.\n\n- Two.\n", ["One. More of it.", "Two."]),
            ("One\ngoes on.\n\nTwo.\n", ["One goes on.", "Two."]), ("- One.\n\n#### In the server\n\n- Two.\n", ["One.", "Two."]), ("- One.\r\n- Two.\r\n", ["One.", "Two."]),
            ("- One.\n---\n- Two.\n", ["One.", "Two."]), ("- One.\n- Two.\n- One.\n", ["One.", "Two."]), ("- One\n  two - three.\n", ["One two - three."]),
        ):
            self.assertEqual(words(f"{SECTION}{text}{RELEASED}"), expected, text)

    def test_can_be_a_line_in_bold_or_a_heading(self):
        for text, expected in (
            ("**One.**\n", ["One."]), ("#### One\n\n#### Two\n", ["One", "Two"]), ("#### One\n\n- Two.\n\n#### Three\n", ["Two.", "Three"]),
            ("#### In the server\n\n##### One\n\nTwo.\n", ["Two."]), ("#### One\n\n### Security\n\n- Two.\n", ["One", "Two."]), ("#### In the server\n\n- None.\n", []),
        ):
            self.assertEqual(words(f"{SECTION}{text}{RELEASED}"), expected, text)

    def test_is_found_at_its_line(self):
        self.assertEqual(unreleased_fixes(OPEN)[0], [(7, "A path could leave the folder.")])
        self.assertEqual(unreleased_fixes(OPEN.replace("# Changelog\n", "# Changelog\n<!-- a\nb\nc -->\n"))[0][0][0], 10)

    def test_is_not_open_when_a_release_has_it(self):
        self.assertEqual(words("## Unreleased\n\n### Added\n\n- One.\n" + RELEASED), [])
        self.assertEqual(words("## 1.1.0\n\n### Security\n\n- One.\n" + RELEASED), [])
        self.assertEqual(words("## Unreleased\n\n### Security\n\n### Fixed\n\n- One.\n" + RELEASED), [])
        self.assertEqual(words("## Unreleased\n\n**Security**\n\n**Fixed**\n\n- One.\n" + RELEASED), [])

    def test_is_not_one_from_a_version_that_was_skipped_long_ago(self):
        self.assertEqual(unreleased_fixes(RELEASED + "\n## 0.9.0 (unreleased)\n\n### Security\n\n- One.\n"), ([], NO_SECTION))

    def test_is_not_open_when_its_version_is_one_level_below_the_section(self):
        for heading in ("## 1.0.1", "## [1.0.1] - 2026-01-01", "## v1.0.1 (2026-01-01)", "## [1.0.1](https://example.com/a...b) (2026-01-01)", "1.0.1\n-----"):
            self.assertEqual(words(f"# Unreleased\n\n## Security\n\n- One.\n\n{heading}\n\n### Security\n\n- Two.\n"), ["One."], heading)
        self.assertEqual(words("# Unreleased\n\n## 2.0 for those who come from 1.x\n\n## Security\n\n- One.\n\n# 1.0\n"), ["One."])

    def test_is_found_below_a_title_that_names_a_version(self):
        self.assertEqual(unreleased_fixes("# Changelog of tool 2.0\n\n" + SECTION + "- One.\n\n## 2.0.0\n"), ([(7, "One.")], ""))
        self.assertEqual(words("---\nversion: 2.0\n---\n\n" + SECTION + "- One.\n\n## 2.0.0\n"), ["One."])

    def test_only_matters_after_a_release(self):
        self.assertEqual(unreleased_fixes(SECTION + "- One.\n"), ([], NO_RELEASE))
        self.assertEqual(unreleased_fixes(SECTION + "- One.\n\n## Links\n"), ([], NO_RELEASE))
        self.assertEqual(unreleased_fixes(SECTION + "- None.\n"), ([], ""))
        self.assertEqual(words(SECTION + "- One.\n", released=True), ["One."])
        for heading in ("## v5", "## 42", "## [2026-12-01]", "## Version 5", "## tool v5 (December)", "## Release 5", "## tool 1.2"):
            self.assertEqual(words(f"{SECTION}- One.\n\n{heading}\n"), ["One."], heading)

    def test_is_not_there_when_only_the_words_of_a_template_are(self):
        for text in ("<!-- - One. -->", "- None.", "- Nothing yet", "N/A", "-", "- TBD", "No changes.", "[unreleased]: https://example.com/a...b", "[1.0]: ./compare", ".. _unreleased: https://example.com"):
            self.assertEqual(words(f"{SECTION}{text}\n{RELEASED}"), [], text)
        self.assertEqual(words(f"```\n{SECTION}- One.\n```\n{RELEASED}"), [])

    def test_is_found_before_and_after_every_form_of_code(self):
        for code in ("- ```sh\n  # a\n  ```", "1. ~~~\n   a\n   ~~~", "```x```", "```\n~~~\n```", "~~~~\n```\n~~~\n~~~~", "```\na\n`````", "    ```", "```sh", "~~~ a `b`", "````\na\n```"):
            self.assertEqual(words(f"{SECTION}- One.\n\n### Added\n\n{code}\n{RELEASED}"), ["One."], code)
            self.assertEqual(words(f"## Unreleased\n\n### Added\n\n{code}\n\n### Security\n\n- One.\n{RELEASED}"), ["One."], code)

    def test_is_found_when_a_comment_begins_or_ends_in_code(self):
        for text in ("- Escape `<!--` in names.", "```\n<!--\n```", "- Two. <!-- a -->"):
            self.assertIn("One.", words(f"## Unreleased\n\n### Fixed\n\n{text}\n\n### Security\n\n- One.\n\n<!-- b -->\n{RELEASED}"), text)
        self.assertEqual(words(f"{SECTION}<!--\n```\n- Two.\n```\n- Two.\n--> \n- One.<!-- a --> <!-- b -->\n<!-- without an end\n{RELEASED}"), ["One. <!-- without an end"])

    def test_is_found_after_code_and_never_in_it(self):
        for code, markdown in (
            ("````\n```\n- Two.\n````", True), ("~~~\n```\n- Two.\n~~~", True), ("Run\n```\n- Two.\n```", True), ("Run this:\n```\n- Two.\n```", False),
            ("Run\n```sh\n- Two.\n```", False), ("<!--\n```\n- Two. -->\n```", True), ("<!-->", True),
        ):
            found = [text for _, text in unreleased_fixes(f"{SECTION}{code}\n\n- One.\n{RELEASED}", markdown)[0]]
            self.assertEqual([text for text in found if not text.startswith("Run")], ["One."], code)
        self.assertEqual(words(f"{SECTION}```\n~~~\n- One.\n{RELEASED}"), ["One."])

    def test_is_found_below_a_heading_with_a_line_under_it(self):
        self.assertEqual(words(f"## Unreleased\n---\n\n### Security\n---\n\n- One.\n\n{RELEASED}"), ["One."])

    def test_is_not_code_between_code_in_one_line_and_other_code(self):
        self.assertIn("One.", words(f"{SECTION}```x```\n\n- One.\n\n```\na\n```\n{RELEASED}"))

    def test_is_looked_for_in_a_short_time_also_in_a_file_made_to_take_long(self):
        for text in ("<!--" * 250_000, "## " * 300_000, "**" * 500_000, "- " * 500_000, "## Unreleased\n### Security\n" + "-\n" * 300_000, "#" * 1_000_000, " " * 1_000_000 + "-",
                     "```\n" * 250_001, "".join("`" * length + "a\n" for length in range(1000, 2, -1)) + "\n" * 500_000, "<!---->" * 150_000, "`<!--" * 200_000 + "-->", "<!--`" * 200_000, "[" * 1_000_000,
                     "".join("`" * length + "a\n" for length in range(1000, 2, -1)) + "```\n" * 120_000, "# " + "](" * 500_000, "# " + "1." * 500_000 + " x", "~~~a\n" * 200_000, "".join("`" * length + "\n" for length in range(1400, 2, -1)), "a\n---\n" * 150_000,
                     *(f"{SECTION}{long}\n" for long in ("-" * 1_000_000 + "a", " " * 1_000_000 + "a", "- a\n" + " " * 1_000_000 + "a", "a - " * 250_000, "`" * 1_000_000 + "a`", "#### a\n" * 100_000))):
            start = time.monotonic()
            unreleased_fixes(text + RELEASED)
            self.assertLess(time.monotonic() - start, 5, text[:20])


class AFileWithTheNameOfAChangelog(unittest.TestCase):
    def look(self, files, links=(), submodules=(), tags=(), answers=True):
        entries = {**{path: ("100644", path) for path in files}, **{path: ("120000", target) for path, target in dict(links).items()}, **{path: ("160000", path) for path in submodules}}
        source = SimpleNamespace(
            entries=entries, remote_tags=dict.fromkeys(tags, "0"), remote_tips=[] if answers else None, obstacle=lambda path: None if path in files else "not a file", is_submodule=lambda path: path in submodules,
            read=lambda paths: {path: files[path].encode() for path in paths}, contents=lambda blobs: [blob.encode() for blob in blobs], lines=lambda path: ([], ""),
        )
        units, findings = changelogs.run(source, None)
        return SimpleNamespace(units={unit.name: unit for unit in units}, findings=findings, note=units[0].note if units else "", unread={unit.name for unit in units if not unit.checked})

    def test_is_read_with_every_ending_that_changelogs_have(self):
        rst = "Unreleased\n==========\n\nSecurity\n--------\n\n- One.\n\n1.0\n===\n"
        self.assertEqual({finding.unit for finding in self.look({"HISTORY.rst": rst, "a/CHANGES": rst, "b/NEWS.txt": rst, "CHANGELOG.md": OPEN, "RELEASE.md": OPEN}).findings},
                         {"HISTORY.rst", "a/CHANGES", "b/NEWS.txt", "CHANGELOG.md"})

    def test_is_not_one_when_it_is_a_submodule(self):
        self.assertEqual(self.look({}, submodules=["news"]).units, {})

    def test_is_left_out_as_a_link_only_when_what_it_leads_to_is_looked_at_itself(self):
        files = {"CHANGELOG.md": OPEN, "docs/news/a.md": "", "other.md": ""}
        for link, target, unread in (("docs/changelog.md", "../CHANGELOG.md", set()), ("news", "docs/news", set()), ("docs/changelog.md", "../other.md", {"docs/changelog.md"}),
                                     ("news", "/etc/news", {"news"}), ("news", "../news", {"news"}), ("news", "gone.md", {"news"}), ("news", "news", {"news"})):
            seen = self.look(files, links={link: target})
            self.assertEqual((seen.unread, len(seen.findings)), (unread, 1), (link, target))
        self.assertEqual(self.look({}, links={"news": "history", "history": "news"}).unread, {"news", "history"})

    def test_has_problems_of_its_own_when_another_one_has_the_same_words(self):
        self.assertEqual(len({finding.place for finding in self.look({"a/CHANGELOG.md": OPEN, "b/CHANGELOG.md": OPEN}).findings}), 2)

    def test_is_named_when_its_fixes_are_not_listed(self):
        files = {"CHANGELOG.md": SECTION + "- One.\n"}
        self.assertIn("in `CHANGELOG.md` are not listed, because no earlier release was seen there, and no tag on the remote", self.look(files).note)
        seen = self.look(files, tags=["v1"])
        self.assertEqual((len(seen.findings), seen.note), (1, ""))

    def test_is_not_checked_when_only_the_tags_could_say_whether_there_is_a_release(self):
        self.assertEqual(self.look({"CHANGELOG.md": SECTION + "- One.\n"}, answers=False).unread, {"CHANGELOG.md"})
        self.assertEqual(self.look({"CHANGELOG.md": OPEN, "a/NEWS.md": SECTION, "b/NEWS.md": "## Next\n"}, answers=False).unread, set())


class AChangelog(CheckupTest):
    def test_with_a_fix_that_is_in_no_release_is_a_problem_until_there_is_one(self):
        self.publish({"CHANGELOG.md": OPEN, "packages/a/changes.md": "# Changes\n\n## 1.0.0\n", "node_modules/b/CHANGELOG.md": OPEN, "vendor/c/CHANGELOG.md": OPEN})
        report = self.check()
        entry = re.search(r"\*\*medium\*\* `(unreleased-fix:[0-9a-f]{16})`: line 7 of `CHANGELOG.md` lists a fix under Security", report.section("New")).group(1)
        self.assertEqual((report.verdict, report.section("New").count("unreleased-fix")), ("Review", 1))
        self.assertIn("2 of 2 files fully checked: `CHANGELOG.md`, `packages/a/changes.md`. No section `Unreleased` in `packages/a/changes.md`", report.section("Checked"))
        self.assertNotIn("leave the folder", report.text + report.errors + report.saved)

        self.publish({IGNORE_LIST: f"{entry}  # out next week\n"})
        report = self.check()
        self.assertIn(entry, report.section("Newly suppressed"))
        self.assertEqual(report.verdict, "Clear", report.text)

        self.publish({"CHANGELOG.md": OPEN.replace("## [Unreleased]", "## [Unreleased]\n\n## [1.0.1] - 2026-02-02")})
        report = self.check()
        self.assertNotIn("unreleased-fix", report.section("New") + report.section("Still open") + report.section("Suppressed"))
        self.assertIn("1 line(s) of `.repo-security-checkup-ignore` for changelogs hide nothing now", report.section("Checked"))

    def test_that_cannot_be_read_is_not_said_to_be_fine(self):
        self.publish({"CHANGELOG.md": OPEN, "docs/a.md": ""})
        (self.repo / "docs" / "changelog.md").symlink_to("../CHANGELOG.md")
        self.publish()
        self.assertEqual(self.check().section("New").count("unreleased-fix"), 1)
        self.git("rm", "-q", "--cached", "CHANGELOG.md")
        (self.repo / "CHANGELOG.md").unlink()
        (self.repo / "CHANGELOG.md").symlink_to("other.md")
        self.publish()
        report = self.check()
        self.assertIn("`CHANGELOG.md`", report.section("Not checked"))
        self.assertIn(": a symbolic link", report.section("Not checked"))
        self.assertIn("unreleased-fix", report.section("Not rechecked"))
