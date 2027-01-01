from __future__ import annotations

import json
import re
import subprocess
import unittest

from fake_github import ACTIONS, GH, GOOD, KEYS, NOT_FOUND, OFF, RUNNERS, WRITER, GitHubTest
from helpers import SAFE_WORKFLOW, TOOLS, CheckupTest

WORKFLOW = ".github/workflows/pathMarker.yml"
TABLE = "email\ncellMarker@example.invalid\n"


def server(package):
    return json.dumps({"example": {"command": f"npx {package}"}})


class SavedResult:
    def setUp(self):
        super().setUp()
        self.result = self.repo / ".git" / "repo-security-checkup" / "last.json"
        self.reminders = self.box / ".local" / "state" / "repo-security-checkup" / "clones"

    def last(self, repo=None, code=0, **env):
        call = self._call(repo, env)
        call["args"].append("--last")
        done = subprocess.run(**call, capture_output=True, timeout=15)
        self.assertEqual(done.returncode, code, done.stdout + done.stderr)
        self.assertFalse(done.stdout if code else done.stderr)
        return done.stderr if code else done.stdout


class LastCheckup(SavedResult, CheckupTest):
    def test_act_now_distinguishes_new_from_still_open_even_when_totals_match(self):
        high = {
            "check": "settings", "unit": "pathMarker", "part": "", "severity": "high",
            "subject": "subjectMarker", "label": "labelMarker", "place": "", "keys": ["keyMarker"],
        }
        medium = {**high, "severity": "medium"}
        marked = {**high, "check": "dependencies", "severity": "low", "exploited": ["listMarker"]}
        saved = {
            "format": 3, "at": "2026-01-01T00:00:00+00:00", "repository": "owner/project",
            "branch": "main", "commit": "a" * 40, "tools": {},
            "summary": {
                "verdict": "Act now", "new": 2, "still_open": 1, "not_rechecked": 1,
                "file_gone": 1, "gone": 0, "newly_suppressed": 0, "suppressed": 1, "not_checked": {},
            },
            "breakdown": {"gone": {}, "actions": ""},
        }
        self.result.parent.mkdir()

        def read(first, last):
            saved["findings"] = [first, marked, last, {**high, "suppressed": True}, high, {**high, "file_gone": True}]
            text = json.dumps(saved)
            self.result.write_text(text, "utf-8")
            output = self.last()
            self.assertEqual(self.result.read_text("utf-8"), text)
            self.assertFalse(self.reminders.exists())
            self.assertNotIn("Marker", output)
            return output

        first = read(high, medium)
        prefix = "Act now: Dependencies (1 new, 0 still open), GitHub settings"
        self.assertIn(f"{prefix} (1 new, 0 still open)", first.splitlines())
        self.assertIn(f"{prefix} (0 new, 1 still open)", read(medium, high).splitlines())
        self.assertEqual(read(high, medium), first)
        del saved["breakdown"]
        older = read(high, medium)
        self.assertIn(f"{prefix} (1 new, 0 still open)", older.splitlines())
        self.assertIn("older summary", older)
        for new in (0, 3):
            saved["summary"].update(new=new, still_open=3 - new)
            self.assertIn("Act now: Dependencies (1), GitHub settings (1)", read(high, medium).splitlines())

    def test_lists_every_saved_check_in_report_order(self):
        saved = {
            "format": 3, "at": "2026-01-01T00:00:00+00:00", "repository": "owner/project",
            "branch": "main", "commit": "a" * 40, "tools": {}, "findings": [],
            "summary": {
                "verdict": "Incomplete", "new": 0, "still_open": 0, "not_rechecked": 0,
                "file_gone": 0, "gone": 0, "newly_suppressed": 0, "suppressed": 0,
                "not_checked": {
                    "ai-files": 7, "changelogs": 4, "contacts": 6, "dependencies": 8, "exploited": 5,
                    "install-scripts": 10, "issues": 9, "published": 3, "runtimes": 13, "secrets": 11,
                    "settings": 12, "source": 1, "workflows": 2,
                },
            },
            "breakdown": {"gone": {}, "actions": ""},
        }
        self.result.parent.mkdir()
        self.result.write_text(json.dumps(saved), "utf-8")
        self.assertEqual([line for line in self.last().splitlines() if line.endswith(" not checked")], [
            "Latest commit: 1 not checked",
            "Dependencies: 8 not checked",
            "Used in attacks: 5 not checked",
            "Install scripts: 10 not checked",
            "Versions outside lockfiles: 13 not checked",
            "GitHub Actions: 2 not checked",
            "Files for AI coding tools: 7 not checked",
            "Possible contact exports: 6 not checked",
            "Secrets in the git history: 11 not checked",
            "Published packages: 3 not checked",
            "Changelogs: 4 not checked",
            "Open issues: 9 not checked",
            "GitHub settings: 12 not checked",
        ])

    def test_repeats_the_saved_comparison_even_when_the_open_count_did_not_change(self):
        self.publish({".mcp.json": server("one"), "other/.mcp.json": server("same")})
        self.assertIn("2 open (2 new", self.check().text)
        self.publish({".mcp.json": server("two")})
        full = self.check()
        self.assertIn("2 open (1 new", full.text)
        self.assertIn("unpinned-package", full.section("No longer found"))
        self.publish({"README.md": "later"})
        saved = json.loads(full.saved)
        last = self.last()
        self.assertIn(saved["at"], last)
        self.assertIn("owner/project", last)
        self.assertIn("main", last)
        self.assertIn(saved["commit"][:7], last)
        self.assertIn("Nothing was refreshed", last)
        self.assertIn(full.text.splitlines()[2], last)
        self.assertIn("1 still open", last)
        self.assertIn("1 no longer found", last)
        self.assertIn("Files for AI coding tools: 1 new · 1 still open · 1 no longer found", last)
        self.assertNotIn("Repository switch", last)
        self.assertNotIn("can refer to the same", last)
        self.assertNotIn(".mcp.json", last)
        self.assertEqual(self.last(), last)
        self.assertIn("2 open (0 new", self.check().text)

    def test_reports_gaps_and_suppressions_without_listing_files(self):
        self.publish({f"{name}/.mcp.json": server(name) for name in ("gone", "broken", "hidden")})
        ignore = re.search(r"`(ai:hidden/[^\s`]+)`", self.check().section("New")).group(1)
        self.publish({"broken/.mcp.json": "{", ".repo-security-checkup-ignore": ignore}, remove=["gone/.mcp.json"])
        full = self.check()
        self.assertEqual(full.verdict, "Incomplete")
        last = self.last()
        self.assertIn(full.text.splitlines()[2], last)
        self.assertIn("2 open (0 new, 1 not rechecked, 1 file gone)", last)
        self.assertIn("1 not checked", last)
        self.assertIn("Files for AI coding tools: 1 not rechecked · 1 file gone · 1 newly suppressed · 1 not checked", last)
        self.assertIn("Not checked and Not rechecked can refer to the same file or setting.", last)
        self.assertNotIn(".mcp.json", last)
        for a, b in ((0, 1), (1, 2)):
            saved = json.loads(full.saved)
            kept = saved["findings"]
            kept[a], kept[b] = kept[b], kept[a]
            self.result.write_text(json.dumps(saved), "utf-8")
            self.last(code=2)
        self.result.write_text(full.saved, "utf-8")
        self.assertEqual(self.last(), last)

    def test_from_a_linked_worktree_contacts_nothing_and_leaves_both_files_alone(self):
        self.publish({"README.md": "first"})
        self.check()
        other = self.box / "other"
        self.git("worktree", "add", "-q", str(other), "-b", "other")
        note = self.box / "called"
        spy = f'#!/bin/sh\necho "$0" >> "{note}"\nexit 1\n'
        path = self.toolbox(**{tool.replace("-", "_"): spy for tool in TOOLS if tool != "git"})
        self.git("remote", "set-head", "origin", "main")
        self.git("config", "remote.origin.uploadpack", f'echo git >> "{note}"; exit 1')

        def state():
            return {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in [self.result, *self.reminders.iterdir()]}

        before = state()
        self.assertIn("**Clear**", self.last(other, PATH=path))
        self.assertEqual(state(), before)
        self.assertFalse(note.exists())
        self.check(PATH=path)
        self.assertIn("git", note.read_text("utf-8").splitlines())
        self.assertIn("gitleaks", note.read_text("utf-8"))

    def test_shows_the_previous_save_until_the_running_check_finishes(self):
        self.publish({"README.md": "first"})
        self.check()
        first = self.last()
        self.publish({"README.md": "second"})
        running, go_on = self.start_and_stop_at_the_remote()
        try:
            self.assertEqual(self.last(), first)
        finally:
            go_on.touch()
        self.assertEqual((running.communicate(timeout=240)[1], running.returncode), ("", 0))
        self.assertIn(self.git("rev-parse", "HEAD")[:7], self.last())

    def test_a_missing_or_old_result_gives_advice_and_can_be_replaced_normally(self):
        self.assertIn("without --last", self.last(code=2))
        self.assertFalse(self.result.exists())
        self.assertFalse(self.reminders.exists())
        self.publish({".mcp.json": server("one")})
        old = json.loads(self.check().saved)
        del old["summary"]
        self.result.write_text(json.dumps(old), "utf-8")
        self.assertIn("without --last", self.last(code=2))
        self.assertEqual(self.result.read_text("utf-8"), json.dumps(old))
        self.assertIn("unpinned-package", self.check().section("Still open"))
        self.assertIn("1 still open", self.last())

    def test_rejects_a_verdict_that_disagrees_with_the_saved_findings(self):
        for files, expected in (
            ({"README.md": "first"}, "Clear"),
            ({".mcp.json": server("one")}, "Review"),
            ({"AGENTS.md": "\u200b" * 8}, "Act now"),
        ):
            self.publish(files)
            full = self.check()
            self.assertEqual(full.verdict, expected)
            saved = json.loads(full.saved)
            for wrong in ("Clear", "Incomplete", "Review", "Act now"):
                if wrong != expected:
                    with self.subTest(expected=expected, wrong=wrong):
                        saved["summary"]["verdict"] = wrong
                        self.result.write_text(json.dumps(saved), "utf-8")
                        self.assertIn("without --last", self.last(code=2))
            self.result.write_text(full.saved, "utf-8")
            self.assertIn(full.text.splitlines()[2], self.last())

    def test_bad_saved_data_cannot_claim_a_clear_result_or_supply_report_text(self):
        self.publish({"broken/.mcp.json": "{"})
        saved = self.check().saved
        data = json.loads(saved)
        summary = data["summary"]
        wrong = ({"verdict": "Clear"}, {"verdict": "invented"}, {"new": -1}, {"new": True}, {"not_checked": {"invented": 1}}, {"gone": "invented"})
        for broken in (None, {}, *({**summary, **changes} for changes in wrong)):
            self.result.write_text(json.dumps({**data, "summary": broken}), "utf-8")
            self.assertNotIn("invented", self.last(code=2))
        for key in ("branch", "repository", "commit", "at"):
            self.result.write_text(json.dumps({k: v for k, v in data.items() if k != key}), "utf-8")
            self.last(code=2)
        self.result.write_text("{", "utf-8")
        self.assertIn("could not be read", self.last(code=2))
        self.result.write_text(saved, "utf-8")
        self.assertIn("**Incomplete**", self.last())


class LastGitHubCheckup(SavedResult, GitHubTest):
    def test_the_same_gap_count_can_mean_the_switch_was_on_or_unknown(self):
        self.publish({WORKFLOW: SAFE_WORKFLOW})
        on = json.loads(self.checkup({KEYS: NOT_FOUND}).saved)
        first = self.last()
        self.assertIn("Repository switch for GitHub Actions: on.", first)
        self.answer({KEYS: GOOD[KEYS], ACTIONS: (200, {"enabled": "replyMarker"})})
        asked = self.asked()
        for _ in range(2):
            self.assertEqual(self.last(PATH=self.toolbox(gh=GH.format(folder=self.github))), first)
        self.assertEqual(self.asked(), asked)
        unknown = json.loads(self.checkup().saved)
        self.assertEqual(on["summary"], unknown["summary"])
        last = self.last()
        self.assertIn("Repository switch for GitHub Actions: unknown.", last)
        self.assertIn("GitHub settings: 1 not checked", last)
        self.assertNotIn("replyMarker", last)
        self.assertEqual(unknown["breakdown"], {"gone": {}, "actions": "unknown"})
        self.publish(remove=[WORKFLOW])
        self.checkup()
        self.assertIn("Repository switch for GitHub Actions: not checked (no workflow files).", self.last())

    def test_remembers_which_check_no_longer_found_a_problem(self):
        self.publish({"pathMarker.csv": TABLE})
        self.checkup()
        self.publish({"pathMarker.csv": "email\n"})
        contacts = json.loads(self.checkup().saved)
        last = self.last()
        self.assertIn("Possible contact exports: 1 no longer found", last)
        self.assertNotIn("GitHub settings:", last)
        self.assertNotIn("pathMarker", last)
        self.assertEqual(contacts["breakdown"]["gone"], {"contacts": 1})
        self.checkup({KEYS: (200, [WRITER])})
        settings = json.loads(self.checkup({KEYS: GOOD[KEYS]}).saved)
        self.assertEqual(contacts["summary"], settings["summary"])
        self.assertIn("GitHub settings: 1 no longer found", self.last())
        self.assertNotIn("Possible contact exports:", self.last())
        del settings["breakdown"]
        self.result.write_text(json.dumps(settings), "utf-8")
        older = self.last()
        self.assertIn("1 no longer found", older)
        self.assertIn("older summary", older)
        self.assertNotIn("GitHub settings:", older)
        self.assertNotIn("Repository switch", older)
        self.assertIn("**Clear**", self.checkup().text)
        self.assertIn("no workflow files", self.last())

    def test_a_hidden_switch_does_not_supply_a_later_unreadable_answer(self):
        self.publish({WORKFLOW: SAFE_WORKFLOW, ".repo-security-checkup-ignore": "actions-disabled\n"})
        self.checkup({ACTIONS: OFF[ACTIONS]})
        self.assertIn("GitHub settings: 1 newly suppressed", self.last())
        self.assertIn("Repository switch for GitHub Actions: off.", self.last())
        self.checkup({ACTIONS: NOT_FOUND})
        last = self.last()
        self.assertIn("GitHub settings: 1 already suppressed · 1 not checked", last)
        self.assertIn("Repository switch for GitHub Actions: unknown.", last)

    def test_only_confirmed_urgent_findings_explain_act_now(self):
        self.publish({"removed/AGENTS.md": "\u202e", "AGENTS.md": "\u200b" * 8, "hidden/AGENTS.md": "\u200b" * 8})
        first = self.checkup({RUNNERS: OFF[RUNNERS]})
        ignore = re.search(r"`(ai:hidden/[^\s`]+)`", first.section("New")).group(1)
        self.publish({"new/AGENTS.md": "\u200b" * 8, "pathMarker.csv": TABLE, ".repo-security-checkup-ignore": ignore}, remove=["removed/AGENTS.md"])
        self.checkup({KEYS: (200, [WRITER])})
        last = self.last()
        self.assertIn("Files for AI coding tools: 1 new · 1 still open · 1 file gone · 1 newly suppressed", last)
        self.assertIn("Possible contact exports: 1 new", last)
        self.assertIn("GitHub settings: 1 new · 1 still open", last)
        self.assertIn(
            "Act now: Files for AI coding tools (1 new, 1 still open), GitHub settings (0 new, 1 still open)",
            last.splitlines(),
        )

    def test_invalid_breakdowns_neither_supply_text_nor_replace_the_save(self):
        self.checkup({KEYS: (200, [WRITER])})
        full = self.checkup({KEYS: GOOD[KEYS]})
        saved = json.loads(full.saved)
        valid = saved["breakdown"]
        bad_counts = ([], {}, {"invented": 1}, {"settings": True}, {"settings": 1.0}, {"settings": 2},
                      {"settings": 1, "contacts": 0}, {"settings": 2, "contacts": -1})
        for broken in (
            None, [], {}, {"actions": "on"}, {"gone": {}}, {**valid, "extra": "invented"},
            {**valid, "actions": "invented"}, {**valid, "actions": []}, *({**valid, "gone": value} for value in bad_counts),
        ):
            with self.subTest(broken=broken):
                text = json.dumps({**saved, "breakdown": broken})
                self.result.write_text(text, "utf-8")
                self.assertNotIn("invented", self.last(code=2))
                self.assertEqual(self.result.read_text("utf-8"), text)
        self.result.write_text(full.saved, "utf-8")
        self.assertIn("GitHub settings: 1 no longer found", self.last())


if __name__ == "__main__":
    unittest.main()
