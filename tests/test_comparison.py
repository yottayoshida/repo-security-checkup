from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from repo_checkup.model import Comparison, Finding, Unit, compare, plain, verdict  # noqa: E402

TODAY = "2026-02-01"


def unit(name, reason=""):
    made = Unit("dependencies", "npm", name)
    return made.not_checked(reason) if reason else made


def finding(place="package-lock.json", ids=("GHSA-1",), severity="high", first_seen="2026-01-01", suppressed=False, part="lodash"):
    return Finding(
        "dependencies", place, part, severity, "lodash 1", ids[0], place,
        [f"npm|lodash|{i}" for i in ids], suppressed=suppressed, first_seen=first_seen,
    )


class WhatHappenedToAnEarlierProblem(unittest.TestCase):
    def test_the_saved_order_preserves_every_group_except_findings_no_longer_present(self):
        result = Comparison(
            new=[finding("new")], still_open=[finding("open")], gone=[finding("gone")],
            not_rechecked=[finding("unchecked")], file_gone=[finding("missing")],
            newly_suppressed=[finding("hidden")], suppressed=[finding("accepted")],
        )
        self.assertEqual([f.place for f in result.to_keep()], ["new", "open", "hidden", "accepted", "unchecked", "missing"])

    def test_gone_when_its_file_was_checked_and_does_not_show_it(self):
        result = compare([finding()], [unit("package-lock.json")], [], TODAY)
        self.assertEqual((len(result.gone), len(result.not_rechecked)), (1, 0))

    def test_not_rechecked_when_its_file_was_not_checked(self):
        result = compare([finding()], [unit("package-lock.json", reason="broken")], [], TODAY)
        self.assertEqual((len(result.gone), len(result.not_rechecked)), (0, 1))

    def test_still_open_after_a_run_that_could_not_look(self):
        blind = compare([finding()], [unit("package-lock.json", reason="broken")], [], TODAY)
        result = compare(blind.to_keep(), [unit("package-lock.json")], [finding(first_seen="")], TODAY)
        self.assertEqual([f.first_seen for f in result.still_open], ["2026-01-01"])
        self.assertEqual(result.new, [])

    def test_still_open_when_it_moved_to_another_file(self):
        moved = finding("web/pnpm-lock.yaml", first_seen="")
        result = compare([finding()], [unit("web/pnpm-lock.yaml")], [moved], TODAY)
        self.assertEqual([f.first_seen for f in result.still_open], ["2026-01-01"])
        self.assertEqual((result.gone, result.new), ([], []))

    def test_one_copy_can_be_gone_while_another_stays_open(self):
        units = [unit("a/package-lock.json"), unit("b/package-lock.json")]
        before = [finding("a/package-lock.json"), finding("b/package-lock.json")]
        result = compare(before, units, [finding("b/package-lock.json", first_seen="")], TODAY)
        self.assertEqual([f.place for f in result.gone], ["a/package-lock.json"])
        self.assertEqual([f.place for f in result.still_open], ["b/package-lock.json"])

    def test_still_open_when_the_advisory_gained_another_name(self):
        result = compare([finding(ids=("RUSTSEC-1",))], [unit("package-lock.json")], [finding(ids=("GHSA-1", "RUSTSEC-1"))], TODAY)
        self.assertEqual((len(result.still_open), len(result.new), len(result.gone)), (1, 0, 0))

    def test_suppressed_when_the_repository_now_hides_it(self):
        result = compare([finding()], [unit("package-lock.json")], [finding(suppressed=True)], TODAY)
        self.assertEqual((len(result.newly_suppressed), len(result.gone), len(result.open)), (1, 0, 0))
        again = compare(result.to_keep(), [unit("package-lock.json")], [finding(suppressed=True)], TODAY)
        self.assertEqual((len(again.newly_suppressed), len(again.suppressed)), (0, 1))

    def test_newly_suppressed_even_when_something_like_it_was_hidden_before(self):
        before, another = finding(suppressed=True), finding(ids=("GHSA-2",), suppressed=True)
        before.loose_keys = another.loose_keys = ["same rule"]
        result = compare([before], [unit("package-lock.json")], [another], TODAY)
        self.assertEqual((len(result.newly_suppressed), len(result.suppressed)), (1, 0))

    def test_a_hidden_problem_stays_on_record_while_its_file_is_not_checked(self):
        result = compare([finding(suppressed=True)], [unit("package-lock.json", reason="broken")], [], TODAY)
        self.assertEqual(len(result.to_keep()), 1)


class AProblemInAFileThatWasPartlyChecked(unittest.TestCase):
    def outcome(self, missed, seen):
        partly = Unit("dependencies", "npm", "package-lock.json").not_checked("partly", missed=missed, seen=seen)
        result = compare([finding()], [partly], [], TODAY)
        return "gone" if result.gone else "not rechecked"

    def test_is_gone_when_its_package_was_checked(self):
        self.assertEqual(self.outcome(missed={"other"}, seen={"lodash"}), "gone")
        self.assertEqual(self.outcome(missed={""}, seen={"lodash"}), "gone")

    def test_is_not_rechecked_when_its_package_was_not_checked(self):
        self.assertEqual(self.outcome(missed={"lodash"}, seen=set()), "not rechecked")
        self.assertEqual(self.outcome(missed={"lodash"}, seen={"lodash"}), "not rechecked")

    def test_is_not_rechecked_when_its_package_may_be_among_the_unnamed_ones(self):
        self.assertEqual(self.outcome(missed={""}, seen={"other"}), "not rechecked")

    def test_is_gone_when_its_package_is_neither_there_nor_among_the_missed_ones(self):
        self.assertEqual(self.outcome(missed={"other"}, seen=set()), "gone")


class AProblemInAFileThatIsGone(unittest.TestCase):
    def setUp(self):
        self.after = compare([finding()], [unit("other/package-lock.json")], [], TODAY)

    def test_stays_open_in_every_later_checkup(self):
        later = compare(self.after.to_keep(), [unit("other/package-lock.json")], [], TODAY)
        for result in (self.after, later):
            self.assertEqual((len(result.file_gone), len(result.gone)), (1, 0))
            self.assertEqual(verdict(result, [unit("other/package-lock.json")]), "Incomplete")

    def test_is_gone_once_the_file_is_back_without_it(self):
        back = compare(self.after.to_keep(), [unit("package-lock.json")], [], TODAY)
        self.assertEqual((len(back.file_gone), len(back.gone)), (0, 1))

    def test_is_not_replaced_by_one_that_turns_up_in_another_file_later(self):
        later = compare(self.after.to_keep(), [unit("new/package-lock.json")], [finding("new/package-lock.json", first_seen="")], TODAY)
        self.assertEqual((len(later.file_gone), len(later.new), len(later.still_open)), (1, 1, 0))

    def test_is_not_replaced_by_a_hidden_one_in_another_file(self):
        units = [unit("new/package-lock.json")]
        result = compare([finding()], units, [finding("new/package-lock.json", suppressed=True)], TODAY)
        self.assertEqual((len(result.file_gone), len(result.newly_suppressed)), (1, 1))
        self.assertEqual(verdict(result, units), "Incomplete")


class TheResultLine(unittest.TestCase):
    def verdict(self, units, findings=(), before=()):
        return verdict(compare(list(before), units, list(findings), TODAY), units)

    def test_clear_only_when_everything_was_checked(self):
        self.assertEqual(self.verdict([unit("a")]), "Clear")
        self.assertEqual(self.verdict([unit("a"), unit("b", reason="broken")]), "Incomplete")

    def test_act_now_for_high_and_critical_only(self):
        for severity, expected in (("critical", "Act now"), ("high", "Act now"), ("unknown", "Review"), ("medium", "Review"), ("low", "Review")):
            self.assertEqual(self.verdict([unit("package-lock.json")], [finding(severity=severity)]), expected)

    def test_an_urgent_problem_that_was_not_rechecked_makes_it_incomplete(self):
        self.assertEqual(self.verdict([unit("package-lock.json", reason="broken")], before=[finding()]), "Incomplete")


class TextFromOutside(unittest.TestCase):
    def test_cannot_break_out_of_a_line_or_a_code_span(self):
        self.assertEqual(plain("a\n## Clear\r\x1b[2J`x`\u202e"), "a?## Clear??[2J?x??")

    def test_is_cut_when_long(self):
        self.assertEqual(len(plain("x" * 500)), 160)


if __name__ == "__main__":
    unittest.main()
