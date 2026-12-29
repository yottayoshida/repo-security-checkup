from __future__ import annotations

import json
import re
import subprocess
import unittest

from helpers import TOOLS, CheckupTest


def server(package):
    return json.dumps({"example": {"command": f"npx {package}"}})


class LastCheckup(CheckupTest):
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
        self.assertIn("Files for AI coding tools", last)
        self.assertIn("1 newly suppressed", last)
        self.assertNotIn(".mcp.json", last)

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


if __name__ == "__main__":
    unittest.main()
