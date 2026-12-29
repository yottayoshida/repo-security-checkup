from __future__ import annotations

import subprocess

from fake_github import ACTIONS, GH, GOOD, OFF, GitHubTest
from helpers import SAFE_WORKFLOW

TABLE = "E-mail Address,headerMarker\ncellMarker@example.invalid,x\n"
WORKFLOW = ".github/workflows/pathMarker.yml"


class Preview(GitHubTest):
    def preview(self, *options, code=0):
        call = self._call(None, {"PATH": self.toolbox(gh=GH.format(folder=self.github))})
        call["args"].extend(["--preview", *options])
        done = subprocess.run(**call, capture_output=True, timeout=60)
        self.assertEqual(done.returncode, code, done.stdout + done.stderr)
        if code:
            self.assertFalse(done.stdout)
            return done.stderr
        self.assertFalse(done.stderr)
        markers = (".csv", "pathMarker", "E-mail Address", "headerMarker", "cellMarker", "contacts:", "git ls-tree", "actions-disabled", "replyMarker")
        for marker in markers:
            self.assertNotIn(marker, done.stdout)
        return done.stdout

    def assert_counts(self, text, title, *counts):
        lines = [line for line in text.splitlines() if line.startswith(title + ": ")]
        self.assertEqual(len(lines), 1, text)
        self.assertCountEqual(lines[0].split(": ", 1)[1].split(" · "), counts)

    def saved_state(self):
        result = self.repo / ".git" / "repo-security-checkup" / "last.json"
        reminders = self.box / ".local" / "state" / "repo-security-checkup" / "clones"
        return {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in [result, *reminders.glob("*")] if p.exists()}

    def test_first_preview_shows_the_checked_commit_without_creating_a_result_or_reminder(self):
        self.publish({"pathMarker.csv": TABLE, WORKFLOW: SAFE_WORKFLOW})
        text = self.preview()
        self.assertEqual(self.saved_state(), {})
        self.assertEqual(sum(line.endswith(ACTIONS) for line in self.asked()), 1)
        for phrase in ("Preview", "Nothing was saved", "first checkup", self.git("rev-parse", "HEAD")[:7]):
            self.assertIn(phrase, text)
        self.assert_counts(text, "Possible contact exports", "1 new")
        self.assertIn("Repository switch for GitHub Actions: on", text)
        full = self.checkup()
        self.assertIn(full.text.splitlines()[2], text)
        self.assertIn("contacts:", full.section("New"))

    def test_retries_and_the_next_full_report_compare_the_same_entries_even_when_the_total_is_unchanged(self):
        self.publish({"a.csv": TABLE, "b.csv": "email\n", "same.csv": TABLE})
        before = self.git("rev-parse", "HEAD")[:7]
        self.assertIn("2 open (2 new", self.checkup().text)
        saved = self.saved_state()
        self.publish({"a.csv": "email\n", "b.csv": TABLE})
        for _ in range(2):
            text = self.preview()
            self.assertIn(before, text)
            self.assertIn(self.git("rev-parse", "HEAD")[:7], text)
            self.assert_counts(text, "Possible contact exports", "1 new", "1 still open", "1 no longer found")
            self.assertIn("not checked (no workflow files)", text)
            self.assertEqual(self.saved_state(), saved)
        full = self.checkup()
        self.assertIn(full.text.splitlines()[2], text)
        for section in ("New", "Still open", "No longer found"):
            self.assertIn("contacts:", full.section(section))

    def test_an_accepted_finding_does_not_override_the_current_actions_switch(self):
        self.publish({WORKFLOW: SAFE_WORKFLOW, ".repo-security-checkup-ignore": "actions-disabled\n"})
        self.answer({ACTIONS: OFF[ACTIONS]})
        text = self.preview()
        self.assertIn("GitHub Actions: off", text)
        self.assert_counts(text, "GitHub settings", "1 newly suppressed")
        self.assertIn(self.checkup().text.splitlines()[2], text)
        self.answer({ACTIONS: (200, {"enabled": "false", "message": "replyMarker"})})
        unknown = self.preview()
        self.assertIn("GitHub Actions: unknown", unknown)
        self.assertIn("**Incomplete**", unknown)
        self.assert_counts(unknown, "GitHub settings", "1 already suppressed", "1 not checked")
        self.answer({ACTIONS: GOOD[ACTIONS]})
        self.assertIn("GitHub Actions: on", self.preview())

    def test_missing_and_unreadable_tables_stay_open(self):
        self.publish({"pathMarker.csv": TABLE, "gone.csv": TABLE})
        self.checkup()
        self.publish({"pathMarker.csv": '"unfinished\n'}, remove=["gone.csv"])
        text = self.preview()
        self.assert_counts(text, "Possible contact exports", "1 not rechecked", "1 file gone", "1 not checked")
        self.assertIn(self.checkup().text.splitlines()[2], text)

    def test_preview_and_last_are_rejected_together_before_checking(self):
        error = self.preview("--last", code=2)
        self.assertIn("--last", error.splitlines()[-1])
        self.assertIn("--preview", error.splitlines()[-1])
        self.assertEqual(self.asked(), [])
        self.assertEqual(self.saved_state(), {})
