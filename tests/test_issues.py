from __future__ import annotations

import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from fake_github import GH, ISSUES, GitHubTest, open_issues, response
from helpers import CHECKUP

sys.path.insert(0, str(CHECKUP.parent))

from repo_checkup import issues, settings, store, tools  # noqa: E402

IGNORE_LIST = ".repo-security-checkup-ignore"
HOLE = "The guard can be passed with `--flag=x`."


def comment(body, by="OWNER", login="owner"):
    return {"body": body, "author": login and {"login": login}, "authorAssociation": by}


def issue(number, body=HOLE, *comments, title="A title", by="OWNER", login="owner", total=None):
    return {**comment(body, by, login), "number": number, "title": title, "comments": {"totalCount": len(comments) if total is None else total, "nodes": list(comments)}}


class WithIssues:
    def setUp(self):
        self.common_dir = Path(tempfile.mkdtemp(prefix="checkup-test-")).resolve()
        self.addCleanup(shutil.rmtree, self.common_dir, ignore_errors=True)
        self.saved = self.common_dir / "repo-security-checkup"

    def ask(self, answers, what, installed=True):
        left = [answers] if isinstance(answers, tuple) else list(answers)

        def run(tool, args, **options):
            answer = left.pop(0) if len(left) > 1 else left[0]
            return answer if isinstance(answer, tools.Result) else tools.Result(int(answer[0] // 100 != 2), response(*answer), "")

        with mock.patch.object(tools, "run", run), mock.patch.object(tools, "find", lambda tool: installed):
            return what()

    def look(self, *found, answers=None, ignore="", github="Owner/project", host="github.com", installed=True):
        source = SimpleNamespace(host=host, github=github, repository="Owner/project", common_dir=self.common_dir, lines=lambda path: (ignore.splitlines(), ""))
        units, findings = self.ask(answers or open_issues(*found), lambda: issues.run(source, None), installed)
        unit = units[0] if units else None
        return SimpleNamespace(unit=unit, findings=findings, holes=[int(finding.part) for finding in findings if not finding.suppressed], reason=unit and unit.reason, note=unit and unit.note)

    def hand_out(self, *found, again=()):
        return self.ask(open_issues(*found), lambda: issues.hand_out(self.common_dir, issues.open_issues("Owner/project")[1], again))

    def codes(self, *found):
        return {int(path.stem): path.read_text("utf-8").split()[-1] for group in self.hand_out(*found)[0] for path in group}

    def answer(self, *found, **told):
        codes = self.codes(*found)
        return issues.take(self.common_dir, [f"{number[1:]}={answer}:{codes[int(number[1:])]}" for number, answer in told.items()])


class AnOpenIssue(WithIssues, unittest.TestCase):
    def test_is_a_problem_when_it_tells_everybody_about_a_hole(self):
        found = issue(12), issue(15, "Please add colours.")
        self.assertEqual(self.answer(*found, _12="hole", _15="no"), (["12", "15"], []))
        seen = self.look(*found)
        self.assertEqual((seen.holes, seen.reason), ([12], ""))
        self.assertRegex(seen.findings[0].place, r"^public-hole:12:[0-9a-f]{6}$")
        self.assertEqual(seen.findings[0].link, "https://github.com/Owner/project/issues/12")
        self.assertIn("2 of 2 read. no such text was seen in #15", issues.coverage([seen.unit]))

    def test_is_counted_whatever_the_answer_is(self):
        self.assertEqual(issues.coverage([self.look().unit]), "0 of 0 read")
        self.assertEqual(issues.coverage([self.look(issue(12)).unit]), "0 of 1 read")
        self.answer(issue(12), _12="hole")
        self.assertEqual(issues.coverage([self.look(issue(12)).unit]), "1 of 1 read")
        self.assertEqual(issues.coverage([self.look(answers=(502, "")).unit]), "none of them read")

    def test_is_not_checked_before_somebody_read_it(self):
        seen = self.look(issue(12), issue(15))
        self.assertEqual(seen.holes, [])
        self.assertIn("#12, #15", seen.reason)
        self.assertFalse(seen.unit.covers("12"))
        self.assertTrue(seen.unit.covers("14"))

    def test_is_not_checked_any_more_when_its_writer_or_a_maintainer_changed_it(self):
        before = issue(12, HOLE, comment("One."), comment("Two.", "NONE", "reporter"), by="NONE", login="reporter")
        self.answer(before, _12="hole")
        self.assertEqual(self.look(before).holes, [12])
        for changed in (
            issue(12, HOLE + ".", comment("One."), comment("Two.", "NONE", "reporter"), by="NONE", login="reporter"), {**before, "title": "Another"},
            issue(12, HOLE, comment("One!"), comment("Two.", "NONE", "reporter"), by="NONE", login="reporter"), issue(12, HOLE, comment("One."), comment("Two!", "NONE", "reporter"), by="NONE", login="reporter"),
            issue(12, HOLE, comment("One."), by="NONE", login="reporter"), issue(12, HOLE, comment("One."), comment("Two.", "NONE", "reporter"), comment("Three.", "MEMBER", "other"), by="NONE", login="reporter"),
        ):
            seen = self.look(changed)
            self.assertEqual((seen.holes, seen.unit.covers("12")), ([], False), changed)

    def test_cannot_be_closed_by_the_comment_of_somebody_else(self):
        found = issue(12, by="NONE", login="reporter")
        self.answer(found, _12="hole")
        for by, login in (("NONE", "stranger"), ("CONTRIBUTOR", "stranger"), ("NONE", None)):
            seen = self.look(issue(12, HOLE, comment("This is fixed.", by, login), by="NONE", login="reporter"))
            self.assertEqual(seen.holes, [12], (by, login))
            self.assertIn("1 comment(s) by other people were not read", seen.note)
        self.assertNotIn("by other people", self.look(issue(12, HOLE, comment("One."), total=101)).note)

    def test_of_a_deleted_account_does_not_take_the_comments_of_another_one_for_its_own(self):
        found = issue(12, HOLE, comment("This is fixed.", "NONE", None), by="NONE", login=None)
        self.assertNotIn("fixed", self.hand_out(found)[0][0][0].read_text("utf-8"))

    def test_is_not_checked_when_it_is_too_long_or_has_too_many_comments(self):
        for found in (issue(12, "a" * 20_000), issue(12, HOLE, comment("a" * 20_000)), issue(12, HOLE, comment("One."), total=101)):
            self.assertEqual(self.hand_out(found), ([], 0))
            seen = self.look(found)
            self.assertIn("too long to read, or have too many comments: #12", seen.reason)
            self.assertFalse(seen.unit.covers("12"))

    def test_is_read_on_every_page_of_the_list(self):
        pages = [open_issues(*(issue(number) for number in range(start, start + 50)), more=start < 101) for start in (1, 51, 101)]
        self.assertIn(", #100, #101, ", self.look(answers=pages).reason)
        self.assertIn(", #150.", self.look(answers=pages).reason)

    def test_is_not_checked_when_github_does_not_give_the_whole_list(self):
        page, cut = open_issues(issue(1), more=True), open_issues(issue(1), errors=[{"message": "timeout"}])
        for answers, reason in (
            (page, issues.TOO_MANY), (cut, settings.NO_ANSWER), ((502, ""), settings.NO_ANSWER), ((200, "<html>"), settings.NO_ANSWER), ((200, {"data": None}), settings.NO_ANSWER), ([page, (502, "")], settings.NO_ANSWER),
            ((200, {"data": {"repository": None}, "errors": [{"type": "NOT_FOUND"}]}), settings.UNSEEN), ((401, {}), settings.SIGNED_OUT), ([tools.Result(4, b"", "")], settings.SIGNED_OUT),
            (open_issues({"number": 1}), issues.NOT_UNDERSTOOD), (open_issues({**issue(1), "body": None}), issues.NOT_UNDERSTOOD), (open_issues({**issue(1), "number": "../x"}), issues.NOT_UNDERSTOOD),
            ((200, {"data": {"repository": {}}}), issues.NOT_UNDERSTOOD), (open_issues(more=True), issues.NOT_UNDERSTOOD), (open_issues(more=None), issues.NOT_UNDERSTOOD),
        ):
            seen = self.look(answers=answers)
            self.assertEqual((seen.reason, seen.holes, seen.unit.covers("1")), (reason, [], False), answers)
        self.assertEqual(self.look(installed=False).reason, settings.MISSING_TOOL)
        self.assertEqual(self.look(github=None, host="ssh.example.com").reason, settings.NOT_GITHUB)

    def test_is_only_looked_at_in_a_public_repository(self):
        for visibility in ("PRIVATE", "INTERNAL"):
            seen = self.look(answers=open_issues(issue(1), visibility=visibility))
            self.assertEqual((seen.reason, issues.coverage([seen.unit]), seen.unit.covers("1")), ("", issues.NOT_PUBLIC, False))
        self.assertIsNone(self.look(host=next(iter(settings.ELSEWHERE))).unit)

    def test_has_to_be_read_again_when_the_question_changed(self):
        self.answer(issue(12), _12="no")
        self.assertEqual(self.look(issue(12)).reason, "")
        other = self.common_dir / "reader.md"
        other.write_text("Another question.", "utf-8")
        with mock.patch.object(issues, "READER", other):
            self.assertIn("#12", self.look(issue(12)).reason)

    def test_is_not_checked_when_the_answers_cannot_be_read(self):
        self.answer(issue(12), _12="hole")
        good = (self.saved / "issues.json").read_text("utf-8")
        for text in ("", "[]", "{", '{"format": 1, "answers": []}', '{"format": 1, "answers": {"12": "hole"}}', '{"format": 1, "answers": {"12": {"answer": "maybe"}}}', good.replace('"format": 1', '"format": 2')):
            (self.saved / "issues.json").write_text(text, "utf-8")
            seen = self.look(issue(12))
            self.assertIn(issues.BROKEN, seen.reason, text)
            self.assertFalse(seen.unit.covers("12"))


class AnAnswer(WithIssues, unittest.TestCase):
    def test_counts_only_with_the_code_from_the_end_of_the_file(self):
        found = issue(12), issue(15), issue(16)
        codes = self.codes(*found)
        taken, refused = issues.take(self.common_dir, [f"12=hole:{codes[15]}", "15=no:zzzzzz", "99=no:123456", "rm -rf", f"12=hole:{codes[12]}x", f"16=no:{codes[16]}"])
        self.assertEqual(taken, ["16"])
        self.assertCountEqual([what for what, _ in refused], ["#12", "an answer", "#99", "an answer", "an answer"])
        self.assertNotIn("rm -rf", str(refused))
        self.assertIn("#12, #15", self.look(*found).reason)

    def test_is_not_taken_when_there_is_another_one_beside_it(self):
        codes = self.codes(issue(12), issue(15))
        for one, other in ((codes[12], codes[12]), ("000000", codes[12]), ("000000", "111111")):
            both = [f"12=hole:{one}", f"12=no:{other}"]
            for words in (both, both[::-1]):
                self.assertEqual(issues.take(self.common_dir, words), ([], [("#12", issues.TWO_ANSWERS)]))
        self.assertIn("#12", self.look(issue(12), issue(15)).reason)
        self.assertEqual(issues.take(self.common_dir, [f"15=no:{codes[15]}", "15=no:000000"]), (["15"], []))

    def test_is_forgotten_when_another_reader_gives_two_different_ones(self):
        codes = self.codes(issue(12), issue(15))
        self.answer(issue(12), issue(15), _12="no", _15="no")
        issues.take(self.common_dir, ["12=hole:000000", "12=no:111111"])
        self.assertEqual(self.look(issue(12), issue(15)).reason, "")
        issues.take(self.common_dir, [f"12=hole:{codes[12]}", f"12=no:{codes[12]}"])
        seen = self.look(issue(12), issue(15))
        self.assertIn("#12", seen.reason)
        self.assertNotIn("#15", seen.reason)

    def test_is_forgotten_when_the_issue_is_handed_out_again(self):
        found = issue(12), issue(15)
        self.answer(*found, _12="no", _15="no")
        self.hand_out(*found, again=[12])
        seen = self.look(*found)
        self.assertIn("#12", seen.reason)
        self.assertNotIn("#15", seen.reason)

    def test_of_one_round_is_taken_while_another_one_is_open(self):
        first, second = self.codes(issue(12), issue(15)), self.codes(issue(12), issue(15))
        self.assertEqual(issues.take(self.common_dir, [f"12=hole:{first[12]}"]), (["12"], []))
        self.assertEqual(issues.take(self.common_dir, [f"15=no:{second[15]}"]), (["15"], []))
        self.assertEqual(self.look(issue(12), issue(15)).holes, [12])

    def test_counts_for_the_text_that_was_read_and_not_for_a_later_one(self):
        codes = self.codes(issue(12))
        issues.take(self.common_dir, [f"12=no:{codes[12]}"])
        self.assertIn("#12", self.look(issue(12, HOLE + " And more.")).reason)

    def test_removes_the_text_from_the_disk(self):
        codes = self.codes(issue(12), issue(15))
        issues.take(self.common_dir, [f"12=no:{codes[12]}"])
        self.assertEqual([path.name for path in self.saved.rglob("*.txt")], ["15.txt"])
        issues.take(self.common_dir, [f"15=no:{codes[15]}"])
        self.assertEqual(list((self.saved / "issues").iterdir()), [])

    def test_is_saved_on_a_disk_that_cannot_be_locked(self):
        codes = self.codes(issue(12))
        with mock.patch.object(store.fcntl, "flock", side_effect=OSError), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(issues.take(self.common_dir, [f"12=hole:{codes[12]}"]), (["12"], []))
        self.assertEqual(self.look(issue(12)).holes, [12])

    def test_waits_for_another_one_and_not_for_a_checkup(self):
        codes, ended = self.codes(issue(12)), []
        with store.only_one(self.common_dir):
            with store.only_one(self.saved):
                other = threading.Thread(target=lambda: ended.append(issues.take(self.common_dir, [f"12=no:{codes[12]}"])))
                other.start()
                other.join(0.3)
                self.assertEqual(ended, [])
            other.join(10)
            self.assertEqual(ended, [(["12"], [])])

    def test_can_be_changed_by_a_later_one(self):
        first, second = self.codes(issue(12)), self.codes(issue(12))
        issues.take(self.common_dir, [f"12=no:{first[12]}"])
        issues.take(self.common_dir, [f"12=hole:{second[12]}"])
        self.assertEqual(self.look(issue(12)).holes, [12])


class TheFileOfAnIssue(WithIssues, unittest.TestCase):
    def test_holds_all_of_it_and_the_code_last(self):
        path = self.hand_out(issue(12, "Body\r\n<!-- hidden -->\x1b[2K\u202e\U000e0041 end", comment("From a maintainer."), comment("From a stranger.", "NONE", "x"), title="Title"))[0][0][0]
        lines = path.read_text("utf-8").splitlines()
        self.assertEqual(path.name, "12.txt")
        self.assertEqual(lines[1:3] + lines[4:6], [issues.LINE, "Title", "Body", "<!-- hidden -->?[2K?? end"])
        self.assertIn("From a maintainer.", lines)
        self.assertNotIn("From a stranger.", lines)
        self.assertRegex(lines[-1], r"^CODE [0-9a-f]{6}$")
        self.assertNotIn(lines[-1].split()[1], (path.parent / "marks.json").read_text("utf-8"))

    def test_has_no_line_that_a_reader_could_cut(self):
        text = "a" * 1_000 + "\n" + "b" * 2_500 + "\n" + "c" * 5
        lines = self.hand_out(issue(12, text, title="Title"))[0][0][0].read_text("utf-8").splitlines()
        self.assertEqual([(line[0], len(line)) for line in lines[4:-2]], [("a", 1_000), ("b", 1_000), ("b", 1_000), ("b", 500), ("c", 5)])

    def test_is_in_a_group_of_its_own_when_somebody_else_wrote_the_issue(self):
        found = [issue(number, by="CONTRIBUTOR" if number in (3, 7) else "MEMBER") for number in range(1, 15)]
        groups, later = self.hand_out(*found)
        self.assertEqual([[int(path.stem) for path in group] for group in groups], [[1, 2, 4, 5, 6, 8, 9, 10, 11, 12], [13, 14], [3], [7]])
        self.assertEqual(later, 0)

    def test_is_there_for_fifty_issues_at_once(self):
        groups, later = self.hand_out(*map(issue, range(1, 61)))
        self.assertEqual((sum(map(len, groups)), later), (50, 10))

    def test_is_not_there_for_one_that_was_read(self):
        self.answer(issue(12), issue(15), _12="no", _15="no")
        self.assertEqual(self.hand_out(issue(12), issue(15)), ([], 0))
        self.assertEqual([path.name for path in self.hand_out(issue(12), issue(15), issue(16), again=[12])[0][0]], ["12.txt"])

    def test_is_thrown_away_after_a_day(self):
        old, new = (self.hand_out(issue(12))[0][0][0].parent for _ in range(2))
        beside = self.saved / "issues" / "something-else"
        beside.mkdir()
        for folder in (old, beside):
            os.utime(folder, (time.time() - 90_000,) * 2)
        self.answer(issue(15), _15="no")
        self.assertEqual({path for path in (old, new, beside) if path.exists()}, {new, beside})


class ALineOfTheIgnoreList(WithIssues, unittest.TestCase):
    def test_hides_one_issue_until_its_text_changes(self):
        self.answer(issue(12), _12="hole")
        place = self.look(issue(12)).findings[0].place
        self.assertEqual(self.look(issue(12), ignore=f"{place}  # fixed soon").holes, [])
        changed = issue(12, HOLE + " And more.")
        self.answer(changed, _12="hole")
        seen = self.look(changed, ignore=place)
        self.assertEqual(seen.holes, [12])
        self.assertIn(f"1 line(s) of `{IGNORE_LIST}` for open issues hide nothing now", seen.note)
        self.assertIn(f"1 line(s) of `{IGNORE_LIST}` were not used", self.look(issue(12), ignore="public-hole:12").note)

    def test_still_hides_it_when_a_new_version_of_the_plugin_asks_another_question(self):
        self.answer(issue(12), _12="hole")
        place, other = self.look(issue(12)).findings[0].place, self.common_dir / "reader.md"
        other.write_text("Another question.", "utf-8")
        with mock.patch.object(issues, "READER", other):
            self.answer(issue(12), _12="hole")
            self.assertEqual([finding.place for finding in self.look(issue(12), ignore=place).findings if finding.suppressed], [place])


class ACheckupWithOpenIssues(GitHubTest):
    def issues(self, *args, code=0):
        call = self._call(None, {"PATH": self.toolbox(gh=GH.format(folder=self.github))})
        call["args"][2:3] = [str(CHECKUP.parent / "issues.py")]
        done = subprocess.run(**{**call, "args": [*call["args"], *args]}, capture_output=True, timeout=60)
        self.assertEqual(done.returncode, code, done.stdout + done.stderr)
        return done.stdout + done.stderr

    def answers(self, **told):
        files = {int(Path(line).stem): Path(line) for line in self.issues().splitlines() if line.endswith(".txt")}
        return [f"{number[1:]}={answer}:{files[int(number[1:])].read_text('utf-8').split()[-1]}" for number, answer in told.items()]

    def test_is_clear_only_when_somebody_read_all_of_them(self):
        self.assertEqual(self.checkup().verdict, "Clear")
        self.answer({ISSUES: open_issues(issue(12, "Please add colours."))})
        report = self.checkup()
        self.assertEqual(report.verdict, "Incomplete")
        self.assertIn("`open issues`", report.section("Not checked"))
        self.assertIn("Saved: 1.", self.issues("--answer", *self.answers(_12="no")))
        self.assertIn("Nothing to read", self.issues())
        self.assertEqual(self.checkup().verdict, "Clear")

    def test_lists_each_hole_until_its_issue_is_closed(self):
        found = issue(12, title="How to get past the guard"), issue(15)
        self.answer({ISSUES: open_issues(*found)})
        self.issues("--answer", *self.answers(_12="hole", _15="hole"))
        report = self.checkup()
        self.assertRegex(report.section("New"), r"`public-hole:12:[0-9a-f]{6}`.*issues/12>\n.*`public-hole:15:[0-9a-f]{6}`.*issues/15>")
        self.assertNotIn("How to get", report.text + report.saved)
        self.answer({ISSUES: open_issues(issue(12, HOLE + " More."), found[1])})
        report = self.checkup()
        self.assertIn("`public-hole:12:", report.section("Not rechecked"))
        self.assertIn("`public-hole:15:", report.section("Still open"))
        self.issues("--answer", *self.answers(_12="hole"))
        self.assertIn("`public-hole:12:", self.checkup().section("Still open"))
        self.answer({ISSUES: open_issues(found[1])})
        report = self.checkup()
        self.assertIn("`public-hole:12:", report.section("No longer found"))
        self.assertIn("Closing it takes nothing back", report.section("No longer found"))

    def test_says_which_answers_it_did_not_take(self):
        self.answer({ISSUES: open_issues(issue(12))})
        said = self.issues("--answer", "12=no:000000", "$(touch x)", code=1)
        self.assertIn("Nothing was saved.", said)
        self.assertIn("Not saved: #12", said)
        self.assertNotIn("touch", said)
        self.answer({ISSUES: (502, "")})
        self.assertRegex(self.issues(code=2), "^No issue was read. GitHub did not answer")

    def test_hands_out_again_only_what_was_asked_for(self):
        self.answer({ISSUES: open_issues(issue(12), issue(15), issue(16, "a" * 20_000))})
        self.issues("--answer", *self.answers(_12="no", _15="no"))
        said = self.issues("--again", "15", "16", "99")
        self.assertIn("too long to read: #16, #99.", said)
        self.assertRegex(said, r"To read now: 1 issue\(s\)[^#]*/15\.txt\n$")
        self.assertIn("up to 50 numbers", self.issues("--again", *map(str, range(51)), code=2))

