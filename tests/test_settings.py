from __future__ import annotations

import re
import sys
import unittest

from fake_github import (
    ACTIONS, ALERT_LIST, ALERTS, ALL, BRANCH, DRAFTS, GOOD, HOOK, HOOKS, IMMUTABLE, ISSUES, KEYS, NO_ALERTS, NOT_ADMIN, NOT_FOUND, OFF, PEOPLE, POLICY, PROTECTION, READER, RELEASES, REPORTS,
    REPOSITORY, RULE, RULES, RUNNERS, SCANNING, UNPROTECTED, UPGRADE, WORKFLOW, WRITER, GitHubTest, SettingsTest, policy, private, protected, rule,
)
from helpers import CHECKUP, SAFE_WORKFLOW, random_text

sys.path.insert(0, str(CHECKUP.parent))

from repo_checkup import ignore_list, settings, tools  # noqa: E402
from repo_checkup.model import compare  # noqa: E402
from repo_checkup.source import read_address  # noqa: E402


class ASetting(SettingsTest):
    def test_is_checked_when_github_says_that_it_is_fine(self):
        seen = self.look()
        self.assertEqual((set(seen.units), seen.problems, seen.unread, seen.not_here), (ALL, {}, set(), set()))

    def test_is_a_problem_when_github_says_that_it_is_not(self):
        problems = self.look(OFF).problems
        self.assertEqual({place: finding.severity for place, finding in problems.items()}, {
            "force-push": "medium", "workflow-token": "medium", "workflow-approval": "low", "fork-approval": "low",
            "self-hosted-runners:6": "high", "secret-scanning": "medium", "push-protection": "medium",
            "dependabot-alerts": "medium", "private-reporting": "low", "security-policy": "low", "deploy-keys:8": "medium", "webhooks:9": "medium",
            "no-review": "low", "replaceable-releases": "low", "actions-disabled": "low",
        })

    def test_that_is_a_problem_has_a_link_to_the_page_where_it_can_be_changed(self):
        links = {place: finding.link.removeprefix("https://github.com/Owner/project/") for place, finding in self.look(OFF).problems.items()}
        self.assertEqual(links, {
            "force-push": "settings/branches", "workflow-token": "settings/actions", "workflow-approval": "settings/actions", "fork-approval": "settings/actions",
            "self-hosted-runners:6": "settings/actions/runners", "secret-scanning": "settings/security_analysis", "push-protection": "settings/security_analysis",
            "dependabot-alerts": "settings/security_analysis", "private-reporting": "settings/security_analysis", "security-policy": "security/policy",
            "deploy-keys:8": "settings/keys", "webhooks:9": "settings/hooks/9", "no-review": "settings/branches", "replaceable-releases": "settings", "actions-disabled": "settings/actions",
        })

    def test_is_not_checked_after_any_other_answer(self):
        hidden = {**REPOSITORY, "security_and_analysis": None}
        for answer in (NOT_FOUND, (403, {"message": "Forbidden"}), (429, {}), (500, "<html>"), (200, "<html>"), (200, ""), (200, None), (200, "null"), (200, {}), (200, 3), (0, "")):
            for repository in (hidden, {**REPOSITORY, "security_and_analysis": {}}, {**REPOSITORY, "security_and_analysis": {name: {"status": "new"} for name in SCANNING}}):
                with self.subTest(answer=answer, shown=repository["security_and_analysis"]):
                    seen = self.look({**dict.fromkeys(GOOD, answer), "": (200, repository)})
                    self.assertEqual((seen.unread, seen.problems, seen.not_here), (ALL, {}, set()))

    def test_is_not_checked_when_only_the_text_of_the_answer_is_fine(self):
        shown = {**REPOSITORY, "security_and_analysis": None}
        for status in (202, 403, 500):
            seen = self.look({**{path: (status, answer[1]) for path, answer in GOOD.items()}, "": (200, shown)})
            self.assertEqual((seen.unread, seen.problems), (ALL, {}), status)

    def test_is_checked_when_its_list_is_empty(self):
        self.assertEqual(self.look({KEYS: (200, []), HOOKS: (200, [])}).unread, set())


class NoSettingIsChecked(SettingsTest):
    def reasons(self, **options):
        seen = self.look(**options)
        self.assertEqual((seen.unread, seen.problems), (ALL, {}))
        return {unit.reason for unit in seen.units.values()}

    def test_without_gh(self):
        self.assertEqual(self.reasons(installed=False), {settings.MISSING_TOOL})

    def test_without_a_sign_in(self):
        self.assertEqual(self.reasons(gh=lambda *args, **options: tools.Result(4, b"", "")), {settings.SIGNED_OUT})
        self.assertEqual(self.reasons(answers={"": (401, {"message": "Bad credentials"})}), {settings.SIGNED_OUT})

    def test_when_the_repository_is_not_shown(self):
        self.assertEqual(self.reasons(answers={"": NOT_FOUND}), {settings.UNSEEN})

    def test_when_github_does_not_answer(self):
        for answer in ((0, ""), (429, {}), (403, {"message": "API rate limit exceeded"})):
            self.assertEqual(self.reasons(answers={"": answer}), {settings.NO_ANSWER})

    def test_when_the_answer_does_not_say_which_repository_it_is_about(self):
        for change in ({"id": None}, {"full_name": "../x"}, {"full_name": "Owner/.."}, {"default_branch": None}):
            self.assertEqual(self.reasons(answers={"": (200, {**REPOSITORY, **change})}), {"GitHub gave an answer that this plugin does not know (HTTP 200)"})

    def test_when_the_remote_may_be_another_github(self):
        self.assertEqual(self.reasons(host="github.example.com", github=""), {settings.NOT_GITHUB})
        self.assertEqual(self.asked, [])

    def test_and_none_is_expected_on_another_kind_of_host(self):
        for host in ("", "gitlab.com", "bitbucket.org", "codeberg.org"):
            self.assertEqual(self.look(host=host, github="").units, {})


class ForcePushes(SettingsTest):
    def state(self, protection, bypass=(), rules=None):
        listed = [{"type": "deletion", "ruleset_id": 1}] + [{"type": "non_fast_forward", "ruleset_id": number} for number, _ in enumerate(bypass, 10)]
        answers = {f"rulesets/{number}": (200, {"current_user_can_bypass": skip} if skip else {}) for number, skip in enumerate(bypass, 10)}
        seen = self.look({**answers, PROTECTION: protection, RULES: rules or (200, listed)})
        if "force-push" in seen.not_here:
            return "not here"
        if "force-push" in seen.unread:
            self.assertNotIn("force-push", seen.problems)
            return "not checked"
        return " ".join(f"{place}: {finding.label}" for place, finding in seen.problems.items()) or "fine"

    def protected(self, allowed, for_admins):
        return 200, {"allow_force_pushes": {"enabled": allowed}, "enforce_admins": {"enabled": for_admins}}

    def test_are_fine_when_something_stops_them_for_everybody(self):
        self.assertEqual(self.state(self.protected(False, True)), "fine")
        for protection in (UNPROTECTED, NOT_FOUND, self.protected(True, True), self.protected(False, False)):
            for bypass in (["never"], ["pull_requests_only"], ["always", "never"], ["never", "always"], [None, "never"]):
                self.assertEqual(self.state(protection, bypass), "fine", (protection, bypass))

    def test_are_a_problem_when_nothing_stops_them(self):
        for protection in (UNPROTECTED, self.protected(True, True), self.protected(True, False)):
            self.assertEqual(self.state(protection), "force-push: the rule that blocks force pushes to `main` is off")

    def test_are_a_problem_when_you_can_skip_what_stops_them(self):
        blocked = "force-push:bypass: the rule that blocks force pushes to `main` does not apply to you"
        self.assertEqual(self.state(self.protected(False, False)), blocked)
        for bypass in (["always"], ["exempt"], ["always", "exempt"]):
            self.assertEqual(self.state(UNPROTECTED, bypass), blocked)

    def test_are_not_checked_when_a_part_of_the_answer_is_missing(self):
        for protection in (NOT_FOUND, UPGRADE, (200, {}), self.protected(None, True), self.protected(False, None)):
            self.assertEqual(self.state(protection), "not checked", protection)
        for bypass in ([None], ["always", None], ["sometimes"]):
            self.assertEqual(self.state(UNPROTECTED, bypass), "not checked", bypass)
        for rules in (UPGRADE, NOT_FOUND, (200, {}), (200, [{}]), (200, [{"type": "non_fast_forward"}]), (200, [], 'Link: <https://x>; rel="next"\r\n')):
            self.assertEqual(self.state(UNPROTECTED, rules=rules), "not checked", rules)
        rule = [{"type": "non_fast_forward", "ruleset_id": 1}]
        for skip in ("never", "always"):
            seen = self.look({PROTECTION: UNPROTECTED, RULES: (200, rule), "rulesets/1": (403, {"current_user_can_bypass": skip})})
            self.assertEqual((seen.unread, seen.problems), ({"force-push"}, {}), skip)

    def test_are_not_checked_for_the_reason_that_fits(self):
        rule, more = [{"type": "non_fast_forward", "ruleset_id": 1}], 'Link: <https://x>; rel="next"\r\n'
        for answers, reason in (
            ({PROTECTION: NOT_FOUND}, settings.NOT_SHOWN), ({PROTECTION: (0, None)}, settings.NO_ANSWER), ({RULES: (500, "")}, "HTTP 500"), ({RULES: (200, [], more)}, settings.TOO_MANY),
            ({RULES: (200, rule), "rulesets/1": (0, None)}, settings.NO_ANSWER), ({RULES: (200, rule), "rulesets/1": NOT_FOUND}, settings.NOT_SHOWN), ({RULES: (200, rule), "rulesets/1": (200, {})}, "HTTP 200"),
        ):
            self.assertIn(reason, self.look({**GOOD, PROTECTION: UNPROTECTED, "rulesets/1": (200, {}), **answers}).units["force-push"].reason)

    def test_cannot_be_stopped_in_a_private_repository_on_the_free_plan(self):
        self.assertEqual(self.state(UPGRADE, rules=UPGRADE), "not here")

    def test_are_looked_up_for_the_branch_with_exactly_that_name(self):
        self.look({"": (200, {**REPOSITORY, "default_branch": "a/../b#{branch}"})})
        asked = "\n".join(self.asked)
        self.assertIn("repos/Owner/project/branches/a%2F..%2Fb%23%7Bbranch%7D/protection", asked)
        self.assertIn("repos/Owner/project/rules/branches/a%2F..%2Fb%23%7Bbranch%7D?per_page=100", asked)


class SomebodyWhoIsNotAnAdmin(SettingsTest):
    def test_still_gets_every_setting_that_github_shows(self):
        seen = self.look(NOT_ADMIN)
        self.assertEqual((seen.problems, seen.unread), ({}, {
            "actions-disabled", "workflow-token", "workflow-approval", "fork-approval", "self-hosted-runners", "secret-scanning", "push-protection", "deploy-keys", "webhooks", "replaceable-releases",
            "unpublished-advisory", "unanswered-report"}))

    def test_has_the_same_problems_as_an_admin(self):
        off = {RULE: rule(None), BRANCH: protected(False), ALERT_LIST: NO_ALERTS}
        self.assertEqual(set(self.look({**NOT_ADMIN, **off}).problems), {"force-push", "dependabot-alerts", "no-review"})
        self.assertIn("force-push", self.look({**NOT_ADMIN, RULE: rule({"allowsForcePushes": True, "requiredApprovingReviewCount": 1})}).problems)

    def test_is_not_told_that_a_branch_has_no_protection_when_that_may_only_be_hidden(self):
        hidden = [{"type": "FORBIDDEN"}]
        for answers in (
            {RULE: rule(None)}, {RULE: rule(None), BRANCH: NOT_FOUND}, {RULE: rule(None), BRANCH: (200, {})}, {RULE: rule(None, errors=hidden), BRANCH: protected(False)}, {RULE: NOT_FOUND, BRANCH: protected(False)},
            {RULE: (200, {"data": {"repository": {"defaultBranchRef": None}}}), BRANCH: protected(False)}, {RULE: rule({}), BRANCH: protected(False)},
            {RULE: rule({"allowsForcePushes": False, "requiredApprovingReviewCount": 1}, errors=hidden)},
        ):
            seen = self.look({**NOT_ADMIN, **answers})
            self.assertEqual(({"force-push", "no-review"} - seen.unread, seen.problems), (set(), {}), answers)

    def test_is_not_told_that_alerts_are_off_when_they_are_only_hidden(self):
        for answer in (NOT_FOUND, (403, {"message": "You are not authorized to perform this operation."}), (0, ""), (200, {}), (200, 3), (404, NO_ALERTS[1])):
            seen = self.look({**NOT_ADMIN, ALERT_LIST: answer})
            self.assertIn("dependabot-alerts", seen.unread, answer)
            self.assertEqual(seen.problems, {}, answer)

    def test_gets_the_reason_that_fits(self):
        limited = (200, {"data": None, "errors": [{"type": "RATE_LIMITED"}]})
        for name, answers, reason in (
            ("force-push", {RULE: (0, "")}, settings.NO_ANSWER), ("no-review", {RULE: (0, "")}, settings.NO_ANSWER), ("force-push", {RULE: limited}, settings.NO_ANSWER),
            ("force-push", {RULE: rule(None), BRANCH: (0, "")}, settings.NO_ANSWER), ("force-push", {RULE: rule(None)}, settings.NOT_SHOWN), ("no-review", {RULE: rule(None, errors=[{"type": "FORBIDDEN"}])}, settings.NOT_SHOWN),
            ("dependabot-alerts", {ALERT_LIST: (0, "")}, settings.NO_ANSWER), ("dependabot-alerts", {ALERT_LIST: NOT_FOUND}, settings.NOT_SHOWN),
            ("no-review", {RULE: rule({"allowsForcePushes": False, "requiredApprovingReviewCount": 0}), PEOPLE: (0, "")}, settings.NO_ANSWER),
        ):
            self.assertEqual(self.look({**NOT_ADMIN, **answers}).units[name].reason, reason, (name, answers))

    def test_is_not_held_to_a_rule_that_leaves_out_admins(self):
        seen = self.look({**NOT_ADMIN, PROTECTION: (200, {"allow_force_pushes": {"enabled": False}, "enforce_admins": {"enabled": False}})})
        self.assertNotIn("force-push", seen.unread | {place.split(":")[0] for place in seen.problems})

    def test_hears_that_a_free_plan_has_no_rules_for_a_branch(self):
        private_one = {**NOT_ADMIN[""][1], "visibility": "private"}
        seen = self.look({**NOT_ADMIN, "": (200, private_one), RULES: UPGRADE, RULE: rule(None), BRANCH: protected(False)})
        self.assertLessEqual({"force-push", "no-review"}, seen.not_here)


class AnAdminWithATokenThatSeesLess(SettingsTest):
    def test_is_not_told_that_force_pushes_are_stopped(self):
        shown = {**NOT_ADMIN, "": (200, REPOSITORY), PROTECTION: (403, {"message": "Resource not accessible by personal access token"})}
        seen = self.look(shown)
        self.assertIn("force-push", seen.unread)
        self.assertNotIn("force-push", self.look(NOT_ADMIN).unread)


class AChangeWithoutAReview(SettingsTest):
    def state(self, protection=UNPROTECTED, rules=(200, []), people=(200, {"people": 2})):
        return self.state_of("no-review", {**GOOD, PROTECTION: protection, RULES: rules, PEOPLE: people})

    def reviews(self, count):
        return 200, {"allow_force_pushes": {"enabled": False}, "enforce_admins": {"enabled": True}, **({} if count is None else {"required_pull_request_reviews": {"required_approving_review_count": count}})}

    def pull_request(self, *counts):
        return 200, [{"type": "pull_request", "ruleset_id": 1, "parameters": {"required_approving_review_count": count}} for count in counts]

    def test_is_a_problem_when_nothing_asks_for_an_approval(self):
        for protection in (UNPROTECTED, self.reviews(None), self.reviews(0)):
            for rules in ((200, []), self.pull_request(0), (200, [{"type": "deletion"}])):
                self.assertEqual(self.state(protection, rules), "problem", (protection, rules))

    def test_is_fine_when_one_rule_asks_for_an_approval(self):
        for protection, rules in ((self.reviews(1), (200, [])), (self.reviews(2), (500, "")), (UNPROTECTED, self.pull_request(0, 1)), (NOT_FOUND, self.pull_request(1))):
            self.assertEqual(self.state(protection, rules, (500, "")), "fine", (protection, rules))

    def test_is_fine_when_a_rule_asks_the_owners_of_a_file_or_a_team(self):
        owners = 200, {"allow_force_pushes": {"enabled": False}, "enforce_admins": {"enabled": True}, "required_pull_request_reviews": {"required_approving_review_count": 0, "require_code_owner_reviews": True}}
        self.assertEqual(self.state(owners), "fine")
        for asks, state in (({"require_code_owner_review": True}, "fine"), ({"required_reviewers": [{"minimum_approvals": 1}]}, "fine"), ({"required_reviewers": [{"minimum_approvals": 0}]}, "problem"),
                            ({"require_code_owner_review": False, "required_reviewers": []}, "problem")):
            rules = 200, [{"type": "pull_request", "ruleset_id": 1, "parameters": {"required_approving_review_count": 0, **asks}}]
            self.assertEqual(self.state(rules=rules), state, asks)
        given = {"allowsForcePushes": False, "requiredApprovingReviewCount": 0}
        for by_owners, state in ((True, "fine"), (False, "problem")):
            self.assertEqual(self.state_of("no-review", {**NOT_ADMIN, RULE: rule({**given, "requiresCodeOwnerReviews": by_owners})}), state)

    def test_is_fine_when_there_is_nobody_else_to_approve_it(self):
        self.assertEqual(self.state(people=(200, {"people": 1})), "fine")
        self.assertEqual(self.state(people=(200, {"people": 1}, AList.more)), "not checked")

    def test_is_not_checked_when_a_part_of_the_answer_is_missing(self):
        for protection in (NOT_FOUND, (200, {}), self.reviews("1"), self.reviews(True)):
            self.assertEqual(self.state(protection), "not checked", protection)
        for rules in (NOT_FOUND, (200, {}), (200, [{}]), self.pull_request(None), (200, [{"type": "pull_request"}]), (200, [], AList.more)):
            self.assertEqual(self.state(rules=rules), "not checked", rules)
        for people in (NOT_FOUND, (200, {}), (200, 2), (200, {"people": True}), (200, {"people": "2"}), (200, {"people": 0})):
            self.assertEqual(self.state(people=people), "not checked", people)

    def test_cannot_be_stopped_in_a_private_repository_on_the_free_plan(self):
        self.assertEqual(self.state(UPGRADE, UPGRADE), "not here")


class GitHubActions(SettingsTest):
    def test_one_read_covers_every_workflow_even_in_a_private_repository(self):
        files = ((".github/workflows/build.yml", "100644"), (".github/workflows/test.yaml", "100755"))
        seen = self.look({"": private(), ACTIONS: OFF[ACTIONS]}, files=files)
        self.assertEqual(set(seen.problems), {"actions-disabled"})
        self.assertEqual([line for line in self.asked if line.endswith(ACTIONS)], [
            "api --hostname github.com --include --method GET repos/Owner/project/actions/permissions",
        ])

    def test_other_files_do_not_trigger_a_read(self):
        files = (
            ("action.yml", "100644"), (".github/actions/build/action.yaml", "100644"), (".github/dependabot.yml", "100644"),
            (".github/workflows/sub/ci.yml", "100644"), (".github/workflows/ci.yml.bak", "100644"),
            (".github/workflows/link.yml", "120000"), (".github/workflows/module.yaml", "160000"),
        )
        seen = self.look({ACTIONS: OFF[ACTIONS]}, files=files)
        self.assertEqual((seen.not_here, seen.unread, seen.problems), ({"actions-disabled"}, set(), {}))
        self.assertFalse(any(line.endswith(ACTIONS) for line in self.asked))

    def test_only_a_boolean_in_a_successful_response_answers_the_question(self):
        for value in (None, 0, 1, "false", "true", [], {}):
            self.assertEqual(self.state_of("actions-disabled", {ACTIONS: (200, {"enabled": value})}), "not checked", value)
        for status in (202, 403, 404, 500):
            self.assertEqual(self.state_of("actions-disabled", {ACTIONS: (status, {"enabled": False})}), "not checked", status)

    def test_a_failed_gh_command_cannot_confirm_that_actions_is_off(self):
        def failed(tool, args, **options):
            result = self.gh(tool, args, **options)
            return result._replace(code=1) if args[-1].endswith(ACTIONS) else result

        seen = self.look({ACTIONS: OFF[ACTIONS]}, gh=failed)
        self.assertEqual((seen.unread, seen.problems), ({"actions-disabled"}, {}))


class AReleaseThatCanBeReplaced(SettingsTest):
    def state(self, setting, releases):
        return self.state_of("replaceable-releases", {**GOOD, IMMUTABLE: setting, RELEASES: releases})

    def test_is_a_problem_until_the_setting_is_on(self):
        self.assertEqual(self.state((200, {"enabled": False}), (200, {"releases": 1})), "problem")
        self.assertEqual(self.state((200, {"enabled": True}), (200, {"releases": 1})), "fine")

    def test_does_not_exist_before_the_first_release(self):
        self.assertEqual(self.state((200, {"enabled": False}), (200, {"releases": 0})), "fine")
        self.assertEqual(self.state((200, {"enabled": False}), (200, {"releases": 0}, AList.more)), "not checked")

    def test_is_not_checked_when_a_part_of_the_answer_is_missing(self):
        for releases in (NOT_FOUND, (200, {}), (200, []), (0, "")):
            self.assertEqual(self.state((200, {"enabled": False}), releases), "not checked", releases)
        for setting in (NOT_FOUND, (0, ""), (500, ""), (200, {}), (200, {"enabled": None})):
            self.assertEqual(self.state(setting, (200, {"releases": 1})), "not checked", setting)


class TheSecurityPolicy(SettingsTest):
    def reason(self, answer):
        seen = self.look({POLICY: answer})
        self.assertEqual((seen.unread, seen.problems), ({"security-policy"}, {}), answer)
        return seen.units["security-policy"].reason

    def test_is_not_checked_when_an_error_comes_with_the_answer(self):
        for errors in ([{"type": "NOT_FOUND"}], [{"message": "Something went wrong"}], [{"type": ["x"]}], [], ["x"], {}, [{}], "x", None):
            for value in (True, False, None):
                self.reason(policy(value, errors=errors))

    def test_is_not_checked_for_the_reason_that_fits(self):
        hidden = {"type": "NOT_FOUND", "path": ["repository"], "message": "Could not resolve to a Repository with the name 'Owner/rate-limiter'."}
        for errors, reason in (([hidden], settings.NOT_SAID), ([{}, {"type": "FORBIDDEN"}], settings.NOT_SAID), ([{"type": "RATE_LIMITED"}], settings.NO_ANSWER),
                               ([{"message": "Something went wrong while executing your query."}], settings.NO_ANSWER)):
            self.assertEqual(self.reason((200, {"data": {"repository": None}, "errors": errors})), reason)
        for answer, reason in (((0, ""), settings.NO_ANSWER), ((403, {"message": "You have exceeded a secondary rate limit"}), settings.NO_ANSWER),
                               ((403, {"message": "Resource not accessible"}), settings.NOT_SAID), ((502, "<html>"), "HTTP 502"), (policy(None), "HTTP 200"),
                               (policy("yes"), "HTTP 200"), ((200, {"data": None}), "HTTP 200")):
            self.assertIn(reason, self.reason(answer))


class ASettingThatDependsOnTheRepository(SettingsTest):
    def test_is_not_available_outside_a_public_repository_when_it_only_matters_there(self):
        for visibility in ("private", "internal"):
            seen = self.look({**OFF, "": private(visibility=visibility)})
            self.assertEqual(seen.not_here - {"secret-scanning", "push-protection"}, set(settings.ONLY_IF_PUBLIC))
            self.assertNotIn("isSecurityPolicyEnabled", " ".join(self.asked))
        self.assertIn("fork-approval", self.look({**OFF, "": private(visibility=None)}).unread)

    def test_is_not_available_only_when_this_sign_in_could_have_seen_it(self):
        scanning = {"secret-scanning", "push-protection"}
        self.assertEqual(self.look({"": private()}).not_here & scanning, scanning)
        for changes in (
            {WORKFLOW: NOT_FOUND}, {WORKFLOW: (200, {})}, {"": private(visibility="internal")}, {"": private(visibility="public")},
            {"": private(permissions={"admin": False, "push": True})}, {"": private(permissions=None)},
        ):
            seen = self.look({**GOOD, "": private(), **changes})
            self.assertEqual((scanning & seen.unread, scanning & seen.not_here), (scanning, set()), changes)

    def test_is_not_checked_in_an_archived_repository(self):
        seen = self.look({"": (200, {**REPOSITORY, "archived": True})})
        self.assertEqual((seen.unread, seen.not_here, seen.problems), (ALL, set(), {}))


class AList(SettingsTest):
    more = 'Link: <https://api.github.com/x?page=2>; rel="next"\r\n'

    def test_is_not_checked_when_there_is_more_than_one_page(self):
        for name, path, body in (("deploy-keys", KEYS, [READER, WRITER]), ("webhooks", HOOKS, [HOOK]), ("self-hosted-runners", RUNNERS, {"total_count": 0, "runners": []})):
            seen = self.look({**GOOD, path: (200, body, self.more)})
            self.assertEqual(seen.unread, {name})
        self.assertEqual(set(self.look({KEYS: (200, [WRITER], self.more)}).problems), {"deploy-keys:8"})

    def test_of_runners_is_not_checked_when_it_is_shorter_than_its_own_count(self):
        self.assertEqual(self.look({RUNNERS: (200, {"total_count": 1, "runners": []})}).unread, {"self-hosted-runners"})

    def test_is_not_checked_when_it_holds_something_unknown(self):
        for path, item in ((KEYS, {"id": 1, "title": "x"}), (KEYS, {"title": "x", "read_only": False}), (KEYS, "x"), (HOOKS, {"id": 1, "active": True}), (HOOKS, {**HOOK, "config": {"url": "https://x"}})):
            seen = self.look({**GOOD, path: (200, [item])})
            self.assertEqual((len(seen.unread), seen.problems), (1, {}), item)

    def test_is_not_checked_when_a_key_has_the_number_of_something_else(self):
        for number in ("8", "GHSA-2222-2222-2222", None):
            self.assertIn("deploy-keys", self.look({KEYS: (200, [{**READER, "id": number}])}).unread, number)

    def test_leaves_out_what_is_switched_off(self):
        off = {**HOOK, "active": False, "config": {"url": "http://example.com", "insecure_ssl": "1"}}
        seen = self.look({KEYS: (200, [{**WRITER, "enabled": False}]), HOOKS: (200, [off])})
        self.assertEqual((seen.problems, seen.unread), ({}, set()))

    def test_has_a_problem_when_a_webhook_uses_plain_http(self):
        self.assertIn("plain http", self.look({HOOKS: (200, [{**HOOK, "config": {"url": "http://example.com", "insecure_ssl": "0"}}])}).problems["webhooks:9"].label)


class AnAddress(unittest.TestCase):
    def test_on_github_is_recognised_in_every_form(self):
        word = "a#b?c@d"
        for url in (
            "https://github.com/Owner/my.repo_1", "https://github.com/Owner/my.repo_1.git", "https://github.com/Owner/my.repo_1/", f"https://{word}@github.com/Owner/my.repo_1.git",
            f"https://user:{word}@github.com/Owner/my.repo_1", "git@github.com:Owner/my.repo_1.git", "github.com:Owner/my.repo_1", "git@github.com:/Owner/my.repo_1.git",
            "ssh://git@github.com/Owner/my.repo_1.git", "ssh://git@ssh.github.com:443/Owner/my.repo_1.git", "https://GitHub.com/Owner/my.repo_1", "https://www.github.com/Owner/my.repo_1",
        ):
            self.assertEqual(read_address(url)[1:], ("Owner/my.repo_1", "Owner/my.repo_1"), url)

    def test_elsewhere_or_of_another_form_is_not_taken_for_github(self):
        for url, host in (
            ("https://evil.example/github.com/o/r", "evil.example"), ("https://github.com.evil.example/o/r", "github.com.evil.example"), ("https://github.com/a/b/c", "github.com"),
            ("https://github.com/o", "github.com"), ("https://github.com/o/..", "github.com"), ("https://github.com/o/..git", "github.com"), ("https://github.com/o/r%2Fx", "github.com"),
            ("git@github-work:o/r.git", "github-work"), ("https://github.com@evil.example/o/r", "evil.example"), ("/home/github.com/o/r", ""), ("file:///home/github.com/o/r.git", ""), ("../github.com/o/r", ""),
        ):
            self.assertEqual(read_address(url)[::2], (host, ""), url)

    def test_never_gives_away_a_token(self):
        for word in ("FIRST", "x/FIRST", "FIRST@x", "FIRST#x", "x?FIRST", "1/FIRST#x", "ab/FIRST?x"):
            for url in (f"https://{word}@github.com", f"https://user:{word}@github.com/", f"https://user:{word}@github.com/o/r", f"https://github.com/o/r?t={word}", f"user:{word}@github.com:o/r"):
                self.assertNotIn("first", " ".join(read_address(url)).lower(), url)


class ALineOfTheIgnoreList(SettingsTest):
    def test_does_not_hide_by_name_what_can_grow(self):
        for name in settings.NUMBERED:
            seen = self.look(OFF, ignore=name)
            self.assertFalse([place for place, finding in seen.problems.items() if finding.suppressed])
            self.assertIn("1 line(s) of `.repo-security-checkup-ignore` were not used", seen.units["force-push"].note)

    def test_does_not_turn_not_checked_into_checked(self):
        self.assertIn("force-push", self.look({PROTECTION: NOT_FOUND}, ignore="force-push").unread)

    def test_also_hides_what_was_found_before_the_repository_was_renamed(self):
        before = self.look({PROTECTION: UNPROTECTED})
        old = before.problems["force-push"]
        old.unit = "owner/old-name force-push"
        now = self.look(ignore="force-push")
        result = compare([old], now.units.values(), now.problems.values(), "2026-01-01")
        self.assertEqual((result.newly_suppressed, result.file_gone), ([now.problems["force-push"]], []))

    def test_that_accepts_an_exception_does_not_accept_that_the_rule_is_gone(self):
        mine = {PROTECTION: (200, {"allow_force_pushes": {"enabled": False}, "enforce_admins": {"enabled": False}})}
        for answers, suppressed in ((mine, True), ({PROTECTION: UNPROTECTED}, False)):
            problems = self.look(answers, ignore="force-push:bypass").problems
            self.assertEqual([finding.suppressed for finding in problems.values()], [suppressed])


class ACheckupOnGitHub(GitHubTest):
    def test_is_clear_when_every_setting_is_fine(self):
        report = self.checkup()
        self.assertEqual(report.verdict, "Clear", report.text)
        self.assertIn("GitHub settings (gh 9.9.9): 16 of 17 settings checked", report.section("Checked"))
        self.assertIn("Not available: `actions-disabled` (the default branch has no workflow files)", report.section("Checked"))
        self.assertIn("covers only runners that are registered with this repository itself right now", report.section("Checked"))

    def test_only_reads_and_only_from_github(self):
        self.checkup(OFF)
        self.assertGreater(len(self.asked()), 8)
        queries = [line for line in self.asked() if line.endswith("graphql")]
        self.assertEqual(len(queries), 2)
        self.assertIn(
            "api --hostname github.com --include -f query=query($owner:String!,$name:String!){repository(owner:$owner,name:$name){isSecurityPolicyEnabled}} "
            "-f owner=Owner -f name=project graphql", queries,
        )
        for line in queries:
            self.assertRegex(line, r"^api --hostname github\.com --include -f query=query\(.* -f owner=Owner -f name=project graphql$")
        for line in set(self.asked()) - set(queries):
            self.assertRegex(line, r"^api --hostname github\.com --include --method GET (--jq [\[{].*[\]}] )?repos/Owner/project\b")
        self.assertEqual(set((self.github / "telemetry").read_text("utf-8").split()), {"telemetry:false"})

    def test_never_takes_more_out_of_a_list_than_it_needs(self):
        self.checkup({**GOOD, ALERTS: NOT_FOUND, ALERT_LIST: (200, {"alerts": 1})})
        asked = {line.split("project/")[1]: line for line in self.asked() if "--jq" in line}
        self.assertEqual({path: re.search(r"--jq (.*) repos/", line).group(1) for path, line in asked.items()}, {
            ALERT_LIST: "{alerts: length}", PEOPLE: '{people: [.[] | select(.type == "User")] | length}', RELEASES: "{releases: [.[] | select(.draft | not)] | length}",
            DRAFTS: "[.[] | {id: .ghsa_id, changed: .updated_at, fixed_in: [.vulnerabilities[]? | {name: .package.name, versions: .patched_versions}]}]", REPORTS: "[.[] | {id: .ghsa_id}]",
        })

    def test_never_shows_or_saves_what_a_key_or_an_address_holds(self):
        mark = random_text(20)
        hook = {**HOOK, "config": {"url": f"http://{mark}.example.com/{mark}?{mark}", "insecure_ssl": "0", "secret": mark}}
        report = self.checkup({KEYS: (200, [{**WRITER, "key": f"ssh-ed25519 {mark}", "added_by": mark}]), HOOKS: (200, [hook]), RUNNERS: (200, {"total_count": 1, "runners": [{"id": 6, "name": mark}]})})
        self.assertEqual(len(re.findall(r"`(?:deploy-keys:8|webhooks:9|self-hosted-runners:6)`", report.section("New"))), 3)
        self.assertNotIn(mark, report.text + report.errors + report.saved)

    def test_names_every_key_and_every_setting_that_was_not_checked(self):
        keys = [{**WRITER, "id": number} for number in range(100, 130)]
        report = self.checkup({**dict.fromkeys(GOOD, (500, "")), "": GOOD[""], KEYS: (200, keys), ISSUES: GOOD[ISSUES]})
        self.assertEqual(len(set(re.findall(r"`deploy-keys:\d+`", report.section("New")))), 30)
        rows = report.section("Not checked").strip().splitlines()
        self.assertEqual((len(rows), len(re.findall(r"`[a-z-]+`", rows[0]))), (1, 13), rows)
        self.assertIn("13 not checked", report.text)

    def test_asks_about_the_repository_by_the_name_that_it_has_now(self):
        renamed = {**REPOSITORY, "full_name": "Owner/renamed"}
        self.answer({**GOOD, "": (200, renamed), POLICY: policy(False)}, "Owner/renamed")
        report = self.checkup({"": (200, renamed)})
        self.assertIn("https://github.com/Owner/renamed/security/policy", report.section("New"))
        self.assertEqual(report.section("Not checked"), "")

    def test_says_which_settings_the_repository_does_not_have(self):
        report = self.checkup({"": private(), PROTECTION: UPGRADE, RULES: UPGRADE})
        self.assertEqual(report.verdict, "Clear", report.text)
        self.assertIn("5 of 17 settings checked", report.section("Checked"))
        self.assertIn("Not available: `fork-approval`, `self-hosted-runners`, `private-reporting`, `security-policy`, `replaceable-releases`, `unpublished-advisory`, `unanswered-report` (they only matter in a public repository", report.section("Checked"))
        self.assertIn("Not available: `force-push`, `no-review`, `secret-scanning`, `push-protection` (a private repository on this plan", report.section("Checked"))


class ActionsOnTheDefaultBranch(GitHubTest):
    def test_stays_open_until_github_confirms_that_actions_is_on(self):
        path = ".github/workflows/ci.yaml"
        self.publish({path: SAFE_WORKFLOW})
        report = self.checkup({ACTIONS: OFF[ACTIONS]})
        self.assertEqual(report.verdict, "Review", report.text)
        self.assertIn("`actions-disabled`", report.section("New"))
        mark = random_text(20)
        report = self.checkup({ACTIONS: (403, {"message": mark})})
        self.assertIn("`actions-disabled`", report.section("Not checked"))
        self.assertIn("`actions-disabled`", report.section("Not rechecked"))
        self.assertNotIn(mark, report.text + report.errors + report.saved)
        self.publish(remove=[path])
        self.write({path: SAFE_WORKFLOW})
        report = self.checkup(GOOD)
        self.assertIn("`actions-disabled`", report.section("Not rechecked"))
        self.assertEqual(sum(line.endswith(ACTIONS) for line in self.asked()), 2)
        self.publish({path: SAFE_WORKFLOW})
        report = self.checkup()
        self.assertIn("`actions-disabled`", report.section("No longer found"))
        self.assertIn("17 of 17 settings checked", report.section("Checked"))
        self.assertIn("whether a job ran or passed", report.section("Checked"))

    def test_can_be_off_on_purpose(self):
        self.publish({".github/workflows/ci.yml": SAFE_WORKFLOW, ignore_list.IGNORE_LIST: "actions-disabled\n"})
        report = self.checkup({ACTIONS: OFF[ACTIONS]})
        self.assertIn("`actions-disabled`", report.section("Newly suppressed"))
        self.assertNotIn("`actions-disabled`", report.section("New"))
        report = self.checkup({ACTIONS: NOT_FOUND})
        self.assertIn("`actions-disabled`", report.section("Suppressed"))
        self.assertIn("`actions-disabled`", report.section("Not checked"))


class ASettingThatWasOff(GitHubTest):
    off = {PROTECTION: UNPROTECTED}

    def test_is_open_until_a_run_sees_that_it_is_fine(self):
        self.assertIn("`force-push`", self.checkup(self.off).section("New"))
        report = self.checkup({PROTECTION: NOT_FOUND})
        self.assertIn("`force-push`", report.section("Not rechecked"))
        self.assertEqual(report.verdict, "Incomplete")
        self.assertIn("`force-push`", self.checkup(self.off).section("Still open"))
        self.assertIn("`force-push`", self.checkup(GOOD).section("No longer found"))

    def test_is_not_said_to_be_gone_because_of_another_version_of_gh(self):
        self.checkup(self.off)
        report = self.checkup(GOOD, version="9.9.10")
        self.assertIn("gh 9.9.10", report.section("Checked"))
        self.assertNotIn("9.9.9", report.section("No longer found"))

    def test_stays_open_when_the_repository_no_longer_has_it(self):
        for answers in ({"": private(), PROTECTION: UPGRADE, RULES: UPGRADE}, {"": (200, {**REPOSITORY, "archived": True})}):
            self.checkup({**GOOD, **self.off, RUNNERS: OFF[RUNNERS]})
            report = self.checkup(answers)
            self.assertIn("`force-push`", report.section("Not rechecked"))
            self.assertIn("`self-hosted-runners:6`", report.section("Not rechecked"))
            self.assertIn("since it was made private", report.section("Not rechecked"))
            self.assertEqual((report.section("No longer found"), report.verdict), ("", "Incomplete"))

    def test_stays_open_when_the_repository_is_renamed(self):
        self.checkup(self.off)
        self.answer({**GOOD, **self.off, "": (200, {**REPOSITORY, "full_name": "Owner/renamed"})}, "Owner/renamed")
        self.move("git@github.com:Owner/renamed.git")
        self.answer({"": (0, None)}, "Owner/renamed")
        self.assertIn("`force-push`", self.checkup().section("File gone"))
        self.answer({"": (200, {**REPOSITORY, "full_name": "Owner/renamed"})}, "Owner/renamed")
        report = self.checkup()
        self.assertIn("`force-push`", report.section("Still open"))
        self.assertEqual((report.section("File gone"), report.section("New")), ("", ""))

    def test_is_not_closed_or_replaced_by_that_of_another_repository(self):
        self.checkup(self.off)
        self.move("git@github.com:Owner/other.git")
        for answers, new in ((self.off, 1), ({}, 0)):
            self.answer({**GOOD, "": (200, {**REPOSITORY, "id": 43, "full_name": "Owner/other"}), **answers}, "Owner/other")
            report = self.checkup()
            self.assertIn("Owner/project/settings/branches", report.section("File gone"))
            self.assertIn("the remote now has another address", report.section("File gone"))
            self.assertEqual(report.section("New").count("Owner/other/settings/branches"), new)

    def test_is_kept_when_the_answers_do_not_say_which_key_is_missing(self):
        self.checkup({KEYS: (200, [WRITER, {**WRITER, "id": 80}])})
        report = self.checkup({KEYS: (200, [{**WRITER, "read_only": True}], AList.more)})
        self.assertIn("`deploy-keys:8`", report.section("No longer found"))
        self.assertIn("`deploy-keys:80`", report.section("Not rechecked"))


class TheIgnoreList(GitHubTest):
    def test_hides_a_setting_that_is_off_on_purpose_and_keeps_counting_it(self):
        self.checkup(OFF)
        self.publish({ignore_list.IGNORE_LIST: "# why\ndependabot-alerts  # Renovate does this\ndeploy-keys:8\n"})
        report = self.checkup()
        self.assertEqual(set(re.findall(r"`([a-z-]+(?::\d+)?)`: ", report.section("Newly suppressed"))), {"dependabot-alerts", "deploy-keys:8"})
        self.assertNotIn("dependabot-alerts", report.section("Still open"))
        self.assertIn("`dependabot-alerts`", self.checkup(dict.fromkeys(GOOD, NOT_FOUND)).section("Suppressed"))
        self.publish({ignore_list.IGNORE_LIST: ""})
        self.assertIn("`dependabot-alerts`", self.checkup({**GOOD, **OFF}).section("Still open"))

    def test_says_what_it_did_not_use_without_repeating_it(self):
        self.publish({ignore_list.IGNORE_LIST: "no-such-setting\ndeploy-keys\nwebhooks:9\nforce-push\n"})
        report = self.checkup({**GOOD, PROTECTION: NOT_FOUND})
        self.assertIn("2 line(s) of", report.section("Checked"))
        self.assertIn("hide nothing now: `webhooks:9`", report.section("Checked"))
        self.assertNotIn("no-such-setting", report.text)


class ARepositoryElsewhere(GitHubTest):
    def test_has_no_settings_to_check(self):
        self.move(str(self.remote))
        report = self.checkup()
        self.assertIn("GitHub settings: nothing to check (the remote is not on GitHub)", report.section("Checked"))
        self.assertEqual(report.verdict, "Clear")
        self.assertEqual(self.asked(), [])
