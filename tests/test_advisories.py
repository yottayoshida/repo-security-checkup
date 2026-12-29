from __future__ import annotations

import sys
import time
from datetime import datetime, timedelta, timezone

from fake_github import DRAFTS, GOOD, NOT_ADMIN, NOT_FOUND, REPORTS, REPOSITORY, RIGHTS, GitHubTest, SettingsTest, private
from helpers import CHECKUP, random_text

sys.path.insert(0, str(CHECKUP.parent))

from repo_checkup import advisories, ignore_list  # noqa: E402

ONE, TWO = "GHSA-2222-2222-2222", "GHSA-3333-3333-3333"
DRAFT, REPORT = "unpublished-advisory", "unanswered-report"
MORE = 'Link: <https://api.github.com/x>; rel="next"\r\n'


def advisory(*fixed_in, days=1, name=ONE, package="tool"):
    changed = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"id": name, "changed": changed, "fixed_in": [{"name": package, "versions": versions} for versions in fixed_in]}


def drafts(*items, more=RIGHTS):
    return {DRAFTS: (200, list(items), more)}


class ADraftOfAnAdvisory(SettingsTest):
    def state(self, *items, tags=(), more=RIGHTS):
        seen = self.look(drafts(*items, more=more), tags=tags)
        return "problem" if f"{DRAFT}:{ONE}" in seen.problems else "not checked" if DRAFT in seen.unread else "fine"

    def test_is_a_problem_when_the_version_with_the_fix_is_out(self):
        for fixed_in, tag in (("1.2.3", "v1.2.3"), ("1.2.3", "1.2.3"), (">= 1.2.3, < 2.0.0", "v1.2.3"), ("= v1.2.3", "v1.2.3"), ("1.1.9, 1.2.3", "v1.2.3"), ("v2.0.0-rc.1", "v2.0.0-rc.1")):
            self.assertEqual(self.state(advisory(fixed_in), tags=["v0.9.0", tag]), "problem", (fixed_in, tag))
        self.assertEqual(self.state(advisory(None, "1.2.3"), tags=["v1.2.3"]), "problem")

    def test_is_fine_while_somebody_works_on_the_fix(self):
        for fixed_in, tag in (("1.2.3", "v1.2.2"), ("2.3", "v1.2.3"), ("1.2.3", "v11.2.3"), ("1.2.3", "v1.2.3-rc.1"), ("1.2.3", "v1.2.3rc1"), ("1.2.3", "v1.2.30"), (None, "v1.2.3"), ("", "v1.2.3"), ("next", "next")):
            self.assertEqual(self.state(advisory(fixed_in), tags=[tag]), "fine", (fixed_in, tag))

    def test_is_fine_when_the_tag_is_for_a_version_that_still_has_the_hole(self):
        for fixed_in, tag in ((">= 1.2.3, < 2.0.0", "v2.0.0"), ("> 1.2.2", "v1.2.2"), ("<=1.2.2", "v1.2.2"), ("<v1.2.2", "v1.2.2"), (">  \t 1.2.2", "v1.2.2")):
            self.assertEqual(self.state(advisory(fixed_in), tags=[tag]), "fine", (fixed_in, tag))

    def test_only_goes_by_the_tags_of_the_same_package(self):
        for package, tag, state in (
            ("tool", "tool-v1.2.3", "problem"), ("tool", "packages/tool@1.2.3", "problem"), ("@scope/tool", "@scope/tool@1.2.3", "problem"), ("My_Tool", "my-tool-v1.2.3", "problem"),
            ("example.com/a/tool", "tool/v1.2.3", "problem"), (None, "v1.2.3", "problem"), ("com.example:tool", "tool-1.2.3", "problem"), ("com.example:tool", "other-1.2.3", "fine"), ("tool", "release-1.2.3", "problem"), ("tool", "releases/v1.2.3", "problem"),
            ("tool", "other-v1.2.3", "fine"), ("tool", "@scope/tool@1.2.3", "fine"), ("tool", "my-tool-v1.2.3", "fine"), (None, "other-v1.2.3", "fine"),
        ):
            self.assertEqual(self.state(advisory("1.2.3", package=package), tags=[tag]), state, (package, tag))

    def test_is_a_problem_when_nobody_changed_it_for_30_days(self):
        self.assertEqual([self.state(advisory("1.2.3", days=days)) for days in (29, 31)], ["fine", "problem"])

    def test_is_not_called_fine_when_the_tags_or_a_part_of_it_are_unknown(self):
        self.assertEqual(self.state(advisory("1.2.3"), tags=None), "not checked")
        self.assertIn("the remote did not answer", self.look(drafts(advisory("1.2.3")), tags=None).units[DRAFT].reason)
        self.assertFalse(self.look(drafts(advisory("1.2.3")), tags=None).units[DRAFT].covers(ONE))
        self.assertEqual(self.state(advisory("1.2.3", days=31), tags=None), "problem")
        self.assertEqual(self.look(drafts(), tags=None).unread, set())
        for change in ({"changed": None}, {"changed": "yesterday"}, {"fixed_in": "1.2.3"}, {"fixed_in": None}, {"fixed_in": ["1.2.3"]}, {"id": None}, {"id": "GHSA-2222"}, {"id": f"{ONE} and more"}):
            self.assertEqual(self.state({**advisory("1.2.3"), **change}), "not checked", change)
        self.assertEqual(self.state("text"), "not checked")

    def test_is_looked_at_in_a_short_time_also_when_somebody_wrote_a_long_text(self):
        for text in ("1" * 200_000, "1." * 100_000, "1.1-" * 50_000, "<" + " " * 200_000 + "x", "< " * 100_000):
            start = time.monotonic()
            self.look(drafts(advisory(text)), tags=["v1.2.3"])
            self.assertLess(time.monotonic() - start, 5, text[:8])

    def test_has_a_link_to_its_own_page(self):
        finding = self.look(drafts(advisory("1.2.3")), tags=["v1.2.3"]).problems[f"{DRAFT}:{ONE}"]
        self.assertEqual((finding.link, finding.severity), (f"https://github.com/Owner/project/security/advisories/{ONE}", "medium"))
        self.assertIn("`v1.2.3`", finding.label)


class AReportOfAVulnerability(SettingsTest):
    def test_is_a_problem_until_somebody_accepts_or_closes_it(self):
        seen = self.look({REPORTS: (200, [{"id": ONE}, {"id": TWO}], RIGHTS)})
        self.assertEqual({place: finding.severity for place, finding in seen.problems.items()}, {f"{REPORT}:{ONE}": "medium", f"{REPORT}:{TWO}": "medium"})
        self.assertEqual(self.look({REPORTS: (200, [], RIGHTS)}).problems, {})


class AnEmptyList(SettingsTest):
    def unread(self, answers):
        return self.look(answers).unread & {DRAFT, REPORT}

    def test_only_means_that_there_is_none_for_an_admin_whose_sign_in_may_see_them(self):
        self.assertEqual(self.unread({}), set())
        self.assertEqual(self.unread({DRAFTS: (200, [], "X-Oauth-Scopes: repository_advisories:read\r\n")}), set())
        for rights in ("", "X-Oauth-Scopes: \r\n", "X-Oauth-Scopes: public_repo, read:org\r\n", "X-Accepted-Oauth-Scopes: repo\r\n"):
            self.assertEqual(self.unread({DRAFTS: (200, [], rights), REPORTS: (200, [], rights)}), {DRAFT, REPORT}, rights)
        self.assertEqual(self.unread(NOT_ADMIN), {DRAFT, REPORT})
        self.assertEqual(self.unread({"": (200, {**REPOSITORY, "permissions": None})}), {DRAFT, REPORT})

    def test_is_not_taken_for_a_whole_one_when_there_is_more(self):
        self.assertEqual(self.unread({**drafts(more=RIGHTS + MORE), REPORTS: NOT_FOUND}), {DRAFT, REPORT})

    def test_says_why_it_is_not_enough(self):
        self.assertEqual(self.look(NOT_ADMIN).units[DRAFT].reason, advisories.MAY_HIDE)

    def test_does_not_matter_in_a_private_repository(self):
        self.assertLessEqual({DRAFT, REPORT}, self.look({"": private()}).not_here)


class SomebodyWhoSeesOnlySomeAdvisories(SettingsTest):
    def test_still_gets_the_problems_with_those(self):
        seen = self.look({**NOT_ADMIN, **drafts(advisory("1.2.3"))}, tags=["v1.2.3"])
        self.assertIn(f"{DRAFT}:{ONE}", seen.problems)
        self.assertIn(DRAFT, seen.unread)
        self.assertFalse(seen.units[DRAFT].covers(TWO))


class ACheckupWithAdvisories(GitHubTest):
    def test_never_shows_or_saves_what_an_advisory_says(self):
        mark = random_text(20)
        self.git("tag", "v1.2.3")
        self.git("push", "-q", "origin", "v1.2.3")
        report = self.checkup({**drafts({**advisory(f"{mark} 1.2.3 {mark}", package=mark), "summary": mark}), REPORTS: (200, [{"id": TWO, "summary": mark}], RIGHTS)})
        self.assertIn(f"`{DRAFT}:{ONE}`: the version with the fix has the tag `v1.2.3`", report.section("New"))
        self.assertIn(f"`{REPORT}:{TWO}`", report.section("New"))
        self.assertNotIn(mark, report.text + report.errors + report.saved)
        asked = [line for line in self.asked() if "security-advisories" in line]
        self.assertEqual(len(asked), 2)
        for line in asked:
            self.assertRegex(line, r"--jq \[\.\[\] \| \{id: \.ghsa_id")
            self.assertNotRegex(line, "summary|description")

        report = self.checkup({DRAFTS: GOOD[DRAFTS]})
        self.assertIn(ONE, report.section("No longer found"))
        self.assertIn(TWO, report.section("Still open"))

        report = self.checkup({"": NOT_ADMIN[""], REPORTS: (200, [])})
        self.assertIn(TWO, report.section("Not rechecked"))

    def test_stays_open_with_a_fix_in_a_changelog_when_the_remote_does_not_answer(self):
        self.publish({"CHANGELOG.md": "## Unreleased\n\n### Security\n\n- One.\n"})
        self.git("tag", "v1.2.3")
        self.git("push", "-q", "origin", "v1.2.3")
        answers = drafts(advisory("1.2.3"), advisory("9.9.9", name=TWO))
        new = self.checkup(answers).section("New")
        self.assertIn(f"`{DRAFT}:{ONE}`", new)
        self.assertIn("`unreleased-fix:", new)
        self.git("config", "core.sshCommand", "false")
        report = self.checkup(answers)
        self.assertIn(f"`{DRAFT}:{ONE}`", report.section("Not rechecked"))
        self.assertIn("`unreleased-fix:", report.section("Not rechecked"))
        self.assertEqual(report.section("No longer found"), "")

    def test_cannot_be_accepted_in_a_file_that_everybody_can_read(self):
        self.publish({ignore_list.IGNORE_LIST: f"{REPORT}:{ONE}\n{REPORT}\n{DRAFT}\n"})
        report = self.checkup({REPORTS: (200, [{"id": ONE}], RIGHTS)})
        self.assertIn(f"{REPORT}:{ONE}", report.section("New"))
        self.assertIn("3 line(s) of `.repo-security-checkup-ignore` were not used", report.section("Checked"))
