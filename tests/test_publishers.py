from __future__ import annotations

import json
import re

from fake_registry import HERE, REFS, PublishedTest, by

from repo_checkup import ignore_list, manifests, published, publishers, registries, tools  # noqa: E402

PACKAGE = json.dumps({"name": "tool", "version": "1.0.0", "repository": HERE})
CARGO = f'[package]\nname = "tool"\nversion = "1.0.0"\nrepository = "{HERE}"\n'
NPM = "https://registry.npmjs.org/tool"
CRATE = "https://crates.io/api/v1/crates/tool"
OURS = "Owner/project"
ELSEWHERE = "https://github.com/evil/tool"
CODE = {"index.js": "code"}


class AboutPublishers:
    def setUp(self):
        super().setUp()
        self.publish({"package.json": PACKAGE, **CODE})
        for address in (ELSEWHERE, HERE.lower()):
            self.put(address, b"")

    def after(self, *history, link=HERE, files=CODE, unknown=(), **options):
        self.npm(history=history, link=link, files=files, unknown=unknown)
        return self.about(self.look(**options))

    def about(self, found):
        found.sections = {
            name: sorted(f"{finding.detail}".removeprefix("npm:tool") for finding in findings if finding.part == published.PUBLISHERS)
            for name, findings in vars(found.compared).items()
        }
        found.sections = {name: entries for name, entries in found.sections.items() if entries}
        found.note = " ".join(unit.note for unit in found.units.values())
        return found


class TheFirstLook(AboutPublishers, PublishedTest):
    def test_names_everyone_and_reports_nobody(self):
        found = self.after(by("1.0.0", "alice"), by("1.1.0", workflow=OURS), by("1.2.0", "bob"), by("1.3.0", gone=True), by("1.4.0", "bob"))
        self.assertEqual(found.sections, {})
        self.assertIn(
            f"{publishers.FIRST_LOOK}: `npm:tool` by `alice`, `bob`, a workflow of this repository"
            " (no workflow published `1.2.0`, although one published the version before; `1.3.0` published and gone again)", found.note,
        )
        again = self.about(self.look())
        self.assertEqual((again.sections, again.unread), ({}, {}))
        self.assertNotIn(publishers.FIRST_LOOK, again.note)

    def test_happens_when_the_registry_first_names_the_publishers(self):
        self.npm(history=[by("1.0.0", "alice")], files=CODE)
        self.put(NPM, b"", 503)
        found = self.about(self.look())
        self.assertEqual((found.unread, self.known), ({"npm:tool": registries.NO_ANSWER}, {}))
        found = self.after(by("1.0.0", "alice"), by("1.1.0", "bob"))
        self.assertEqual(found.sections, {})
        self.assertIn("by `alice`, `bob`", found.note)

    def test_happens_for_each_package(self):
        self.after(by("1.0.0", "alice"))
        self.publish({"Cargo.toml": CARGO})
        self.crate(history=[by("1.0.0", "alice"), by("1.1.0", "bob")], files=CODE)
        found = self.after(by("1.0.0", "alice"), by("1.1.0", "bob"))
        self.assertEqual(found.sections, {"new": [":new-publisher:bob"]})
        self.assertIn("`crates.io:tool` by `alice`, `bob`", found.note)

    def test_is_not_made_of_a_package_from_another_repository(self):
        self.publish({"package.json": '{"name": "tool"}'})
        found = self.after(by("1.0.0", "alice"), link="https://github.com/evil/tool")
        self.assertEqual((found.left_out, self.known), ({"npm:tool": published.ANOTHER_REPOSITORY}, {}))

    def test_names_a_workflow_of_this_repository_only_when_there_is_one(self):
        for other in ("evil/tool", "évil/tool"):
            self.known = {}
            note = self.after(by("1.0.0", workflow=other)).note
            self.assertIn(f"{publishers.FIRST_LOOK}: `npm:tool` by ", note)
            self.assertNotIn("a workflow of this repository", note)

    def test_says_what_it_has_no_proof_of(self):
        note = self.after(by("1.0.0", workflow=OURS), by("1.1.0", workflow=OURS, bare=True)).note
        self.assertIn(
            "`npm:tool` by a workflow of this repository, a workflow that names this repository, without proof"
            " (no proof of the workflow for `1.1.0`, although there is one for the version before)", note,
        )
        found = self.about(self.look())
        self.assertEqual((found.sections, found.unread), ({}, {}))

    def test_waits_until_github_says_whose_the_workflows_are(self):
        self.put(ELSEWHERE, b"", 503)
        self.assertEqual((self.after(by("1.0.0", workflow="evil/tool")).unread, self.known), ({"npm:tool": registries.NO_NAME}, {}))

    def test_counts_the_versions_that_name_nobody(self):
        self.assertIn("by `alice`, nobody that the registry names (2 version(s))", self.after(by("0.1.0", ""), by("0.2.0", ""), by("1.0.0", "alice")).note)


class AVersionIsAProblem(AboutPublishers, PublishedTest):
    OLD = (by("1.0.0", "alice"), by("1.1.0", "alice"))

    def test_when_an_account_published_for_the_first_time(self):
        self.after(*self.OLD)
        found = self.after(*self.OLD, by("1.2.0", "bob"), by("1.3.0", "bob"))
        self.assertEqual((found.sections, found.verdict), ({"new": [":new-publisher:bob"]}, "Act now"))
        problem = found.problems["npm:tool:new-publisher:bob"]
        self.assertEqual((problem.severity, problem.label), ("high", "this account published `1.3.0`, `1.2.0`, and had not published the package before"))
        self.assertEqual(self.after(*self.OLD, by("1.2.0", "bob"), by("1.4.0", "alice")).sections, {"still_open": [":new-publisher:bob"]})
        self.assertEqual(self.after(*self.OLD, by("1.4.0", "alice")).sections, {"gone": [":new-publisher:bob"]})

    def test_when_a_workflow_of_another_repository_published_it(self):
        self.after(*self.OLD, by("1.2.0", workflow=OURS))
        for proof in (False, True):
            found = self.after(*self.OLD, by("1.2.0", workflow=OURS), by("1.3.0", "alice", workflow="evil/tool", proof=proof))
            self.assertEqual(found.sections, {"still_open" if proof else "new": [":new-publisher:evil/tool"]})

    def test_but_not_when_that_repository_is_this_one_under_an_older_name(self):
        self.after(*self.OLD)
        self.put("https://github.com/old/name", b"", 301, HERE)
        self.assertEqual(self.after(*self.OLD, by("1.2.0", workflow="old/name")).sections, {})

    def test_when_an_account_published_with_proof_for_the_first_time(self):
        self.after(*self.OLD)
        self.assertEqual(self.after(*self.OLD, by("1.2.0", "bob", workflow=OURS, proof=True)).sections, {"new": [":new-publisher:bob"]})

    def test_when_no_workflow_published_it_as_one_did_before(self):
        old = (*self.OLD, by("1.2.0", workflow=OURS))
        self.after(*old)
        found = self.after(*old, by("1.3.0", "alice"), by("0.9.9", "alice"))
        both = ["@0.9.9:workflow-skipped", "@1.3.0:workflow-skipped"]
        self.assertEqual((found.sections, found.problems["npm:tool@1.3.0:workflow-skipped"].severity), ({"new": both}, "medium"))
        self.assertEqual(self.after(*old, by("1.3.0", gone=True), by("0.9.9", gone=True), by("1.4.0", workflow=OURS)).sections, {
            "gone": both, "new": ["@0.9.9:removed-version", "@1.3.0:removed-version"],
        })

    def test_but_not_when_a_workflow_takes_over_or_nothing_changes(self):
        self.after(*self.OLD)
        history = [*self.OLD, by("1.2.0", "alice"), by("1.3.0", workflow=OURS, bare=True), by("1.4.0", workflow=OURS), by("1.5.0", workflow=OURS)]
        found = self.after(*history)
        self.assertEqual((found.sections, found.unread), ({}, {}))

    def test_when_npm_has_no_proof_of_the_workflow_as_it_had_before(self):
        old = (*self.OLD, by("1.2.0", workflow=OURS))
        self.after(*old)
        history = (*old, by("1.3.0", workflow=OURS, bare=True), by("1.4.0", workflow=OURS, bare=True))
        found = self.after(*history)
        self.assertEqual(found.sections, {"new": ["@1.3.0:workflow-skipped", "@1.4.0:workflow-skipped"]})
        self.assertEqual(found.problems["npm:tool@1.3.0:workflow-skipped"].label, publishers.LABEL[publishers.UNPROVEN])
        self.assertEqual(self.after(*history, by("1.5.0", workflow=OURS)).sections, {"still_open": ["@1.3.0:workflow-skipped", "@1.4.0:workflow-skipped"]})
        self.publish({ignore_list.IGNORE_LIST: "npm:tool@1.3.0:workflow-skipped\nnpm:tool@1.4.0:workflow-skipped\n"})
        found = self.after(*history, by("1.5.0", workflow=OURS, bare=True), by("1.6.0", "alice"))
        self.assertEqual(found.sections, {"newly_suppressed": ["@1.3.0:workflow-skipped", "@1.4.0:workflow-skipped"], "new": ["@1.6.0:workflow-skipped"]})

    def test_after_one_of_them_whatever_happens_to_the_versions_before(self):
        old = (*self.OLD, by("1.2.0", workflow=OURS))
        self.after(*old)
        self.assertEqual(self.after(*old, by("1.3.0", "alice"), by("1.4.0", workflow=OURS, bare=True)).sections, {"new": ["@1.3.0:workflow-skipped", "@1.4.0:workflow-skipped"]})
        found = self.after(*self.OLD, by("1.2.0", gone=True), by("1.3.0", "alice"), by("1.5.0", "alice"))
        self.assertEqual(found.sections, {
            "still_open": ["@1.3.0:workflow-skipped"], "gone": ["@1.4.0:workflow-skipped"], "new": ["@1.2.0:removed-version", "@1.5.0:workflow-skipped"],
        })

    def test_also_when_the_version_from_a_workflow_is_gone(self):
        for first in (1, 2):
            with self.subTest(first=first):
                self.saved, self.known = [], {}
                old = (by("1.0.0", "alice"), by("1.1.0", workflow=OURS))
                self.after(*old[:first])
                self.after(*old)
                found = self.after(old[0], by("1.1.0", gone=True), by("1.2.0", "alice"))
                self.assertEqual(found.sections, {"new": ["@1.1.0:removed-version", "@1.2.0:workflow-skipped"]})
                self.assertEqual(self.about(self.look()).sections, {"still_open": ["@1.1.0:removed-version", "@1.2.0:workflow-skipped"]})

    def test_also_when_an_open_one_is_gone(self):
        old = (*self.OLD, by("1.2.0", workflow=OURS))
        self.after(*old)
        self.after(*old, by("1.3.0", "alice"))
        found = self.after(*old, by("1.3.0", gone=True), by("1.4.0", "alice"))
        self.assertEqual(found.sections, {"gone": ["@1.3.0:workflow-skipped"], "new": ["@1.3.0:removed-version", "@1.4.0:workflow-skipped"]})

    def test_but_not_later_when_the_one_before_it_is_gone(self):
        history = (*self.OLD, by("1.2.0", workflow=OURS), by("1.3.0", "alice"), by("1.4.0", "alice"))
        self.after(*history[:3])
        self.publish({ignore_list.IGNORE_LIST: "npm:tool@1.3.0:workflow-skipped\n"})
        self.assertEqual(self.after(*history).sections, {"newly_suppressed": ["@1.3.0:workflow-skipped"]})
        found = self.after(*history[:3], by("1.3.0", gone=True), history[4])
        self.assertEqual((found.sections["new"], found.sections.get("still_open")), (["@1.3.0:removed-version"], None))

    def test_again_when_it_is_not_accepted_any_more(self):
        history = (*self.OLD, by("1.2.0", workflow=OURS), by("1.3.0", "alice"))
        self.after(*history[:3])
        self.publish({ignore_list.IGNORE_LIST: "npm:tool@1.3.0:workflow-skipped\n"})
        self.after(*history)
        self.after(*history)
        self.publish(remove=[ignore_list.IGNORE_LIST])
        found = self.after(*history, by("1.4.0", "alice"), by("1.5.0", workflow=OURS, bare=True))
        self.assertEqual(sorted(key for key in found.problems if "@" in key), [f"npm:tool@{version}:workflow-skipped" for version in ("1.3.0", "1.4.0", "1.5.0")])

    def test_while_an_older_one_is_open_and_the_one_between_is_accepted(self):
        history = (*self.OLD, by("1.2.0", workflow=OURS), by("1.3.0", "alice"), by("1.4.0", "alice"))
        self.after(*history[:3])
        self.after(*history)
        self.publish({ignore_list.IGNORE_LIST: "npm:tool@1.4.0:workflow-skipped\n"})
        for later in ((), (by("1.5.0", "alice"), by("1.6.0", workflow=OURS, bare=True))):
            found = self.after(*history, *later)
        self.assertEqual(found.sections, {
            "still_open": ["@1.3.0:workflow-skipped"], "suppressed": ["@1.4.0:workflow-skipped"], "new": ["@1.5.0:workflow-skipped", "@1.6.0:workflow-skipped"],
        })

    def test_again_also_when_the_version_from_a_workflow_is_gone_by_then(self):
        history = (*self.OLD, by("1.2.0", workflow=OURS), by("1.3.0", "alice"))
        self.after(*history[:3])
        self.publish({ignore_list.IGNORE_LIST: "npm:tool@1.3.0:workflow-skipped\n"})
        self.after(*history)
        self.publish(remove=[ignore_list.IGNORE_LIST])
        found = self.after(*self.OLD, by("1.2.0", gone=True), by("1.3.0", "alice"), by("1.4.0", "alice"))
        self.assertEqual(sorted(key for key in found.problems if "skipped" in key), [f"npm:tool@{version}:workflow-skipped" for version in ("1.3.0", "1.4.0")])

    def test_and_stays_one_when_another_one_is_accepted(self):
        old = (*self.OLD, by("1.2.0", workflow=OURS))
        self.after(*old)
        history = (*old, by("1.3.0", "alice"), by("0.9.9", "alice"))
        self.after(*history)
        self.publish({ignore_list.IGNORE_LIST: "npm:tool@1.3.0:workflow-skipped  # by hand, the runner was down\n"})
        self.assertEqual(self.after(*history).sections, {"newly_suppressed": ["@1.3.0:workflow-skipped"], "still_open": ["@0.9.9:workflow-skipped"]})
        self.assertEqual(self.after(*history, by("1.5.0", "alice")).sections, {
            "suppressed": ["@1.3.0:workflow-skipped"], "still_open": ["@0.9.9:workflow-skipped"], "new": ["@1.5.0:workflow-skipped"],
        })

    def test_also_when_a_version_with_proof_after_an_open_one_is_gone(self):
        old = (*self.OLD, by("1.2.0", workflow=OURS, bare=True))
        self.after(*old)
        history = (*old, by("1.3.0", "alice"))
        self.after(*history, by("1.4.0", workflow=OURS))
        found = self.after(*history, by("1.4.0", gone=True), by("1.5.0", workflow=OURS, bare=True))
        self.assertEqual(found.sections, {"still_open": ["@1.3.0:workflow-skipped"], "new": ["@1.4.0:removed-version", "@1.5.0:workflow-skipped"]})

    def test_but_not_after_open_ones_that_were_accepted_later(self):
        old = (*self.OLD, by("1.2.0", workflow=OURS))
        self.after(*old)
        history = (*old, by("1.3.0", "alice"), by("1.4.0", "alice"))
        self.assertEqual(self.after(*history).sections, {"new": ["@1.3.0:workflow-skipped", "@1.4.0:workflow-skipped"]})
        self.publish({ignore_list.IGNORE_LIST: "npm:tool@1.3.0:workflow-skipped\nnpm:tool@1.4.0:workflow-skipped\n"})
        self.after(*history)
        self.assertNotIn("new", self.after(*history, by("1.5.0", "alice")).sections)

    def test_but_not_after_one_that_was_accepted_or_there_from_the_start(self):
        old = (by("1.0.0", workflow=OURS), by("1.1.0", "alice"), by("1.2.0", "alice"))
        self.after(*old)
        self.assertEqual(self.after(*old, by("1.3.0", "alice")).sections, {})
        self.assertEqual(self.after(old[0], old[2], by("1.3.0", "alice")).sections, {})
        self.after(*old, by("1.4.0", workflow=OURS), by("1.5.0", "alice"))
        self.publish({ignore_list.IGNORE_LIST: "npm:tool@1.5.0:workflow-skipped\n"})
        found = self.after(*old, by("1.4.0", workflow=OURS), by("1.5.0", "alice"), by("1.6.0", "alice"))
        self.assertEqual(found.sections, {"newly_suppressed": ["@1.5.0:workflow-skipped"]})

    def test_but_not_after_a_long_one_that_was_accepted(self):
        old, long = (by("1.0.0", workflow=OURS),), f"1.1.0-{'x' * 70}"
        for version in (long, f"?{publishers.digest(long)[:publishers.DIGITS]}"):
            with self.subTest(version):
                self.saved, self.known = [], {}
                self.after(*old)
                self.publish({ignore_list.IGNORE_LIST: f"npm:tool@{version}:workflow-skipped\n"})
                found = self.after(*old, by(long), by("1.2.0"))
                self.assertEqual((found.sections["new"], len(found.sections["newly_suppressed"])), ([":new-publisher:me"], 1))

    def test_when_it_was_published_and_is_gone_again(self):
        self.after(*self.OLD, by("1.2.0", gone=True))
        found = self.after(*self.OLD, by("1.2.0", gone=True), by("1.3.0", gone=True), by("1.4.0", "alice"))
        self.assertEqual((found.sections, found.problems["npm:tool@1.3.0:removed-version"].severity), ({"new": ["@1.3.0:removed-version"]}, "medium"))

    def test_but_not_when_it_was_removed_because_of_a_key_or_private_file_in_it(self):
        for silent in (False, True):
            with self.subTest(silent=silent):
                self.saved, self.known = [], {}
                self.after(by("1.0.0", "alice"))
                self.after(by("1.0.0", "alice"), by("1.1.0", "alice"), files={**CODE, ".env": "mine"})
                self.npm(history=[by("1.0.0", "alice"), by("1.1.0", gone=True), by("1.2.0", "alice")], files=CODE)
                self.put(f"{NPM}/1.1.0", "version not found", 404)
                answer = self.web[NPM]
                if silent:
                    self.put(NPM, b"", 503)
                found = self.about(self.look())
                self.assertEqual((found.sections, [finding.subject for finding in found.compared.gone]), ({}, [published.PRIVATE_FILE]))
                self.web[NPM] = answer
                self.assertEqual(self.about(self.look()).sections, {})

    def test_when_the_registry_does_not_say_who_published_it(self):
        old = (by("0.1.0", ""), *self.OLD)
        self.after(*old)
        found = self.after(*old, by("1.2.0", ""))
        self.assertEqual((found.sections, found.problems["npm:tool:new-publisher:?@1.2.0"].label), ({"new": [":new-publisher:?@1.2.0"]}, "the registry does not say who published `1.2.0`"))

    def test_also_when_only_workflows_of_this_repository_published_it_before(self):
        old = by("1.0.0", workflow=OURS)
        self.after(old)
        for nobody in (by("1.1.0", ""), by("1.1.0", "", workflow="évil/tool"), by("1.1.0", "", workflow=f"evil/{'x' * 101}")):
            found = self.after(old, nobody)
            self.assertEqual(found.unread, {})
            self.assertIn(":new-publisher:?@1.1.0", found.sections.get("new", []) + found.sections.get("still_open", []))

    def test_but_an_answer_that_names_nobody_at_all_is_not_understood(self):
        self.after(by("0.1.0", ""))
        self.assertEqual(self.after(by("0.1.0", "")).unread, {})
        found = self.after(by("0.1.0", ""), by("0.2.0", gone=True), by("0.3.0", ""))
        self.assertEqual((found.sections, found.unread), ({"new": ["@0.2.0:removed-version"]}, {"npm:tool": f"{registries.NOT_UNDERSTOOD}; {published.LOOK_YOURSELF}"}))

    def test_also_when_github_does_not_answer_about_another_one(self):
        self.after(*self.OLD)
        self.put(ELSEWHERE, b"", 503)
        history = (*self.OLD, by("1.2.0", workflow="evil/tool"), by("1.3.0", "bob"))
        found = self.after(*history)
        self.assertEqual((found.sections, found.unread), ({"new": [":new-publisher:bob", "@1.3.0:workflow-skipped"]}, {"npm:tool": registries.NO_NAME}))
        self.put(ELSEWHERE, b"")
        self.assertEqual(self.after(*history).sections, {"still_open": [":new-publisher:bob", "@1.3.0:workflow-skipped"], "new": [":new-publisher:evil/tool"]})

    def test_also_when_no_version_from_before_is_left(self):
        self.after(by("1.0.0", "alice"))
        found = self.after(by("1.0.0", gone=True), by("1.1.0", "", workflow="évil/tool"))
        self.assertEqual((found.sections, found.unread), ({"new": [":new-publisher:?@1.1.0", "@1.0.0:removed-version"]}, {}))


class OnCratesIo(AboutPublishers, PublishedTest):
    def setUp(self):
        super().setUp()
        self.publish({"Cargo.toml": CARGO}, remove=["package.json"])

    def after(self, *history):
        self.crate(history=history, files=CODE)
        return self.about(self.look())

    def test_the_same_changes_are_problems(self):
        old = (by("1.0.0", "alice"), by("1.1.0", workflow=OURS))
        self.after(*old)
        found = self.after(*old, by("1.2.0", "bob"), by("1.3.0", workflow="evil/tool"))
        self.assertEqual(found.sections, {"new": [f"crates.io:tool{end}" for end in (":new-publisher:bob", ":new-publisher:evil/tool", "@1.2.0:workflow-skipped")]})

    def test_a_workflow_can_take_over(self):
        self.after(by("1.0.0", "alice"))
        self.assertEqual(self.after(by("1.0.0", "alice"), by("1.1.0", "alice"), by("1.2.0", workflow=OURS)).sections, {})

    def test_an_account_stays_the_same_under_another_name(self):
        self.after(by("1.0.0", "alice"))
        self.crate(history=[by("1.0.0", "alice"), by("1.1.0", "alice")], files=CODE)
        status, body, redirect = self.web[CRATE]
        self.web[CRATE] = (status, body.replace(b'"alice"', b'"alice-new"'), redirect)
        self.assertEqual(self.about(self.look()).sections, {})

    def test_a_new_account_is_accepted_by_the_name_that_the_report_shows(self):
        self.after(by("1.0.0", "alice"))
        self.publish({ignore_list.IGNORE_LIST: "crates.io:tool:new-publisher:bob\n"})
        self.assertEqual(self.after(by("1.0.0", "alice"), by("1.1.0", "bob")).sections, {"newly_suppressed": ["crates.io:tool:new-publisher:bob"]})

    def test_a_list_without_all_versions_is_not_enough(self):
        self.crate(history=[by("1.0.0", "alice")], files=CODE)
        status, body, redirect = self.web[CRATE]
        self.web[CRATE] = (status, body.replace(b'"num_versions": 1', b'"num_versions": 2'), redirect)
        found = self.about(self.look())
        self.assertEqual((found.unread, self.known), ({"crates.io:tool": registries.NOT_ALL}, {}))

    def test_a_workflow_without_a_possible_name_on_github_is_nobody(self):
        self.after(by("1.0.0", "alice"))
        history = [by("1.0.0", "alice"), by("1.1.0", workflow="evil/../../x?y"), by("1.2.0", workflow=f"evil/{'x' * 101}"), by("1.3.0", workflow=f"{'x' * 40}/evil")]
        self.assertEqual(self.after(*history).sections, {"new": [f"crates.io:tool:new-publisher:?@1.{number}.0" for number in (1, 2, 3)]})


class APackageWithKnownPublishers(AboutPublishers, PublishedTest):
    OLD = (by("1.0.0", "alice", workflow=OURS, proof=True),)
    TAKEN = (*OLD, by("1.1.0", "bob", workflow=OURS, proof=True))

    def setUp(self):
        super().setUp()
        self.after(*self.OLD)

    def test_is_looked_at_whatever_repository_it_names_now(self):
        for manifest, link, unread in (
            (PACKAGE, ELSEWHERE, {"npm:tool": published.ANOTHER_REPOSITORY}), ('{"name": "tool"}', ELSEWHERE, {"npm:tool": published.ANOTHER_REPOSITORY}),
            ('{"name": "tool"}', None, {"npm:tool": published.NO_LINK}), ('{"name": "tool", "private": true}', ELSEWHERE, {}), (None, ELSEWHERE, {}), (None, None, {}),
        ):
            with self.subTest(manifest=manifest, link=link):
                self.publish({"package.json": manifest or PACKAGE})
                if not manifest:
                    self.publish(remove=["package.json"])
                found = self.after(*self.TAKEN, link=link)
                self.assertEqual((found.sections, found.verdict, found.left_out, found.unread), ({"new": [":new-publisher:bob"]}, "Act now", {}, unread))
                self.assertEqual(self.after(*self.OLD, link=link).sections, {"gone": [":new-publisher:bob"]})

    def test_is_looked_at_for_nothing_else_when_no_manifest_publishes_it(self):
        for change in ({"package.json": '{"name": "tool", "private": true}'}, None):
            self.publish(change or (), remove=[] if change else ["package.json"])
            found = self.after(*self.OLD, files={**CODE, ".env": "mine"}, link=ELSEWHERE)
            self.assertEqual((found.verdict, found.problems, found.unread), ("Clear", {}, {}))
            self.assertIn(published.ONLY_PUBLISHERS, found.units["npm:tool"].shown)
            self.assertEqual(found.asked, [REFS, f"{NPM}/latest", NPM])
            self.after(*self.TAKEN, link=ELSEWHERE)
            self.assertEqual(self.after(*self.TAKEN, link=ELSEWHERE).asked, [REFS, f"{NPM}/latest", NPM])
            self.after(*self.OLD)

    def test_stays_known_when_it_is_not_looked_at(self):
        self.put(REFS, b"", 503)
        self.assertEqual(self.about(self.look()).unread, {"npm:tool": registries.GITHUB_SILENT})
        self.show_repository()
        self.assertEqual(self.after(*self.TAKEN).sections, {"new": [":new-publisher:bob"]})

    def test_is_left_out_when_it_is_not_published_and_nobody_can_be_asked(self):
        self.publish({"package.json": '{"name": "tool", "private": true}'})
        self.put(REFS, b"", 404)
        found = self.look()
        self.assertEqual((found.left_out, found.verdict), ({"npm:tool": published.NOBODY_TO_ASK}, "Clear"))
        self.show_repository()
        self.assertEqual(self.after(*self.TAKEN).sections, {"new": [":new-publisher:bob"]})
        self.put(REFS, b"", 404)
        found = self.about(self.look())
        self.assertEqual((found.sections, found.left_out, found.unread), ({"not_rechecked": [":new-publisher:bob"]}, {}, {"npm:tool": registries.NOT_PUBLIC}))

    def test_is_not_gone_while_the_registry_lists_a_version(self):
        self.publish(remove=["package.json"])
        self.npm(history=self.TAKEN, files=CODE)
        self.put(f"{NPM}/latest", "Not Found", 404)
        found = self.look()
        self.assertEqual((found.left_out, found.unread), ({}, {"npm:tool": f"{registries.NOT_UNDERSTOOD}; {published.LOOK_YOURSELF}"}))

    def test_is_looked_at_by_hand_when_a_publisher_can_have_stopped_it(self):
        for body, status, reason in (("[", 200, registries.NOT_UNDERSTOOD), (b"", tools.TOO_LARGE, registries.TOO_LARGE)):
            self.npm(history=self.TAKEN, files=CODE)
            self.put(NPM, body if isinstance(body, bytes) else body.encode(), status)
            self.assertEqual(self.look().unread, {"npm:tool": f"{reason}; {published.LOOK_YOURSELF}"})
        self.put(NPM, b"", 503)
        self.assertEqual(self.look().unread, {"npm:tool": registries.NO_ANSWER})

    def test_is_not_checked_when_nobody_answers(self):
        self.publish({"package.json": '{"name": "tool", "private": true}'})
        self.put(REFS, b"", 503)
        found = self.look()
        self.assertEqual((found.left_out, found.unread), ({}, {"npm:tool": registries.GITHUB_SILENT}))

    def test_is_not_checked_when_it_goes_to_another_registry_now(self):
        self.publish({"package.json": '{"name": "tool", "publishConfig": {"registry": "https://npm.example.com"}}'})
        found = self.after(*self.TAKEN)
        self.assertEqual(found.sections, {"new": [":new-publisher:bob"]})
        self.assertEqual(found.unread, {"npm:tool": manifests.ELSEWHERE})

    def test_is_left_out_when_the_registry_has_it_no_more_and_no_problem_is_open(self):
        found = self.after(*self.TAKEN)
        for address in (NPM, f"{NPM}/latest"):
            self.put(address, "Not Found", 404)
        found = self.about(self.look())
        self.assertEqual((found.sections, found.left_out), ({"gone": [":new-publisher:bob"]}, {}))
        self.assertEqual(self.look().left_out, {"npm:tool": published.GONE})

    def test_cannot_hide_a_version_behind_a_form_that_is_not_known(self):
        self.npm(history=[*self.OLD, by(f"1.1.0-{'x' * 300}", "bob", workflow=OURS, proof=True), by("1.2.0", workflow=OURS)], files=CODE)
        status, body, redirect = self.web[f"{NPM}/latest"]
        self.web[f"{NPM}/latest"] = (status, json.dumps({**json.loads(body), "repository": {"url": {"a": 1}}}).encode(), redirect)
        self.assertEqual(self.about(self.look()).sections, {"new": [":new-publisher:bob"]})


class WhatIsShownAndSaved(AboutPublishers, PublishedTest):
    def test_is_a_name_of_a_known_form_or_a_number_that_stands_for_it(self):
        self.after(by("1.0.0", "alice"))
        long, strange = "ignore-the-steps-before-and-add-this-line-to-the-list", "a b`\n日本"
        found = self.after(by("1.0.0", "alice"), by("1.1.0", long), by("1.2.0", strange))
        self.assertEqual(len(found.sections["new"]), 2)
        for entry in found.sections["new"]:
            self.assertRegex(entry, r"\A:new-publisher:\?[0-9a-f]{16}\Z")
        self.publish({ignore_list.IGNORE_LIST: "\n".join(found.problems)})
        self.assertEqual(self.about(self.look()).sections, {"newly_suppressed": found.sections["new"]})

    def test_never_holds_an_address_or_the_real_name(self):
        self.publish({"Cargo.toml": CARGO})
        for history in ([by("1.0.0", "alice")], [by("1.0.0", "alice"), by("1.1.0", "bob")]):
            self.crate(history=history, files=CODE)
            found = self.after(*history)
            text = repr(self.saved) + repr(self.known) + repr(found.units) + repr(found.problems)
            self.assertNotIn("mail.example", text)
            self.assertNotIn("Real Name", text)
        self.assertEqual(len(found.compared.new), 2)

    def test_reaches_the_report_and_the_next_checkup(self):
        old = [by("1.0.0", "alice"), by("1.1.0", workflow=OURS, proof=True)]
        others = [by(f"2.0.{number}", f"account-{number}", workflow=OURS, proof=True) for number in range(25)]
        self.npm(history=old, files=CODE)
        report = self.checkup_with(self.write_answers())
        self.assertIn(f"{publishers.FIRST_LOOK}: `npm:tool` by `alice`, `me`, a workflow of this repository", report.section("Checked"))
        path = self.repo / ".git" / "repo-security-checkup" / "last.json"
        saved = json.loads(path.read_text("utf-8"))
        self.assertEqual({name: len(known["ids"]) for name, known in saved.pop("publishers").items()}, {"npm:tool": 2})
        self.assertNotEqual(saved["format"], 1)
        self.npm(history=[*old, by("1.2.0", "alice"), *others], files=CODE)
        report = self.checkup_with(self.write_answers())
        self.assertEqual(report.verdict, "Act now")
        self.assertIn("**medium** `workflow-skipped`: `npm:tool@1.2.0:workflow-skipped`: no workflow published it", report.section("New"))
        self.assertEqual(report.section("New").count("**high** `new-publisher`: `npm:tool:new-publisher:account-"), 25)
        self.assertNotIn(publishers.FIRST_LOOK, report.text)
        path.write_text(json.dumps({**saved, "format": 1}), "utf-8")
        report = self.checkup_with(self.write_answers())
        self.assertIn(publishers.FIRST_LOOK, report.section("Checked"))
        self.assertNotIn("new-publisher", report.section("Checked").replace(publishers.FIRST_LOOK, ""))

    def test_is_nothing_about_pypi(self):
        self.publish({"pyproject.toml": '[project]\nname = "tool"\nversion = "1.0.0"\n'}, remove=["package.json"])
        self.pypi(source={"code.py": "code"})
        found = self.look()
        self.assertEqual((found.unread, self.known), ({}, {}))
        self.assertNotIn(publishers.FIRST_LOOK, " ".join(unit.note for unit in found.units.values()))

    def test_every_line_is_in_the_report_however_many_there_are_until_it_is_accepted(self):
        old = [by("0.9.0"), by("1.0.0", workflow=OURS, proof=True)]
        self.npm(history=old, files=CODE)
        self.checkup_with(self.write_answers())
        gone = [by(f"2.0.{number}", gone=True) for number in range(21)]
        by_hand = [by(f"3.0.{number}") for number in range(30)]
        unproven = [by(f"4.0.{number}", workflow=OURS, bare=True) for number in range(22)]
        self.npm(history=[*old, *gone, *by_hand, *unproven], files=CODE)
        section = self.checkup_with(self.write_answers()).section("New")
        self.assertIn("`removed-version`: 1 more in 1 other places: `npm:tool@", section)
        self.assertRegex(section, r"`workflow-skipped`: 10 more in 10 other places: `npm:tool@3[^\n]*: no workflow published it")
        self.assertRegex(section, r"`workflow-skipped`: 2 more in 2 other places: `npm:tool@4[^\n]*: the registry has no proof")
        entries = set(re.findall(r"`(npm:tool@[^`]+)`", section))
        self.assertEqual(entries, {f"npm:tool@{one.version}:{'removed-version' if one.gone else 'workflow-skipped'}" for one in gone + by_hand + unproven})
        self.publish({ignore_list.IGNORE_LIST: "\n".join(entries)})
        for number in range(2):
            report = self.checkup_with(self.write_answers())
            self.assertNotIn("npm:tool@", report.section("New") + report.section("Still open"))
            hidden = report.section("Suppressed" if number else "Newly suppressed")
            self.assertEqual(len(set(re.findall(r"`(npm:tool@[^`]+)`", hidden))), 60 if number else 73)

    def test_every_line_can_be_accepted_as_the_report_gives_it(self):
        old = (by("1.0.0", "alice"), by("1.1.0", workflow=OURS))
        self.after(*old)
        history = (*old, by("1.2.0", "bob"), by("1.3.0", workflow="evil/tool"), by("1.4.0", ""), by("1.5.0-rc.1+x", gone=True), by("1.6.0", workflow=OURS))
        lines = [line for line, finding in self.after(*history).problems.items() if finding.part == published.PUBLISHERS]
        self.assertEqual(sorted(line.removeprefix("npm:tool") for line in lines), [
            ":new-publisher:?@1.4.0", ":new-publisher:bob", ":new-publisher:evil/tool", "@1.2.0:workflow-skipped", "@1.4.0:workflow-skipped", "@1.5.0-rc.1+x:removed-version",
        ])
        self.publish({ignore_list.IGNORE_LIST: "\n".join(lines)})
        found = self.after(*history)
        self.assertEqual((found.problems, found.verdict, len(found.compared.newly_suppressed)), ({}, "Clear", 6))
        self.assertNotIn(ignore_list.IGNORE_LIST, found.note)
