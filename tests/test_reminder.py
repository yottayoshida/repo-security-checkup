from __future__ import annotations

import json
import os
import re
import shutil
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from fake_session import PLUGIN, ReminderTest

import reminder

UNREADABLE = "its last result cannot be read"


class AReminder(ReminderTest):
    def test_comes_from_the_day_that_the_last_checkup_is_old_enough(self):
        self.assertEqual(self.start(self.repo), "")
        self.assertFalse((self.box / ".local" / "state").exists())
        self.checked(self.repo, days=29, hours=23)
        self.assertEqual(self.start(), "")
        self.checked(self.repo, days=30)
        self.assertEqual(self.start(), "Security checkup due: ~/work (last one 30 days ago).\nRun /repo-security-checkup <folder>.")

    def test_comes_in_any_folder(self):
        self.write({"src/deep/a.txt": "x"})
        self.git("worktree", "add", "-q", str(self.box / "tree"))
        self.checked(self.repo, days=45)
        for folder in (self.elsewhere, self.repo, self.repo / "src" / "deep", self.box / "tree", self.new_clone("other")):
            with self.subTest(folder.name):
                self.assertEqual(self.start(folder).splitlines()[0], "Security checkup due: ~/work (last one 45 days ago).")

    def test_comes_in_a_folder_that_asks_for_a_python_that_is_not_there(self):
        self.checked(self.repo, days=45)
        chooser = self.box / "bin" / "python3"
        chooser.parent.mkdir()
        chooser.write_text(f"""#!/bin/sh
folder=$PWD
while [ "$folder" != / ] && [ ! -e "$folder/.python-version" ]; do folder=$(dirname "$folder"); done
[ "$(cat "$folder/.python-version")" = "the one of this user" ] && exec "{shutil.which("python3")}" "$@"
exit 1
""")
        chooser.chmod(0o755)
        (self.box / ".python-version").write_text("the one of this user")
        (self.elsewhere / ".python-version").write_text("3.99.0")
        self.assertIn("~/work (last one 45 days ago)", self.start(PATH=f"{chooser.parent}:{os.environ['PATH']}"))

    def test_comes_when_a_session_starts_or_resumes_but_not_in_the_middle_of_one(self):
        self.checked(self.repo, days=45)
        self.assertEqual([source for source in ("startup", "resume", "clear", "compact", "fork") if self.start(source=source)], ["startup", "resume"])

    def test_comes_everywhere_after_one_session_in_a_clone_that_is_not_on_the_list(self):
        self.checked(self.repo, days=45)
        self.repo = self.repo.rename(self.box / "moved")
        self.assertEqual(self.start(), "")
        self.assertIn("~/moved (last one 45 days ago)", self.start(self.repo))
        self.assertIn("~/moved (last one 45 days ago)", self.start())

    def test_names_a_clone_once_when_its_old_place_leads_to_the_new_one(self):
        self.checked(self.repo, days=45)
        moved = self.repo.rename(self.box / "moved")
        self.repo.symlink_to(moved)
        for folder in (self.elsewhere, moved, self.elsewhere):
            self.assertEqual(self.start(folder).count("45 days ago"), 1)

    def test_comes_in_the_clone_itself_when_the_list_cannot_be_written(self):
        self.checked(self.repo, listed=False, days=45)
        (self.box / ".local").mkdir()
        (self.box / ".local" / "state").write_text("not a folder")
        self.assertIn("The list for reminders could not be read (NotADirectoryError at ", self.start())
        (self.box / ".local" / "state").unlink()
        (self.box / ".local" / "state").mkdir(mode=0o500)
        self.assertEqual(self.start(), "")
        said = self.start(self.repo)
        self.assertIn("~/work (last one 45 days ago)", said)
        self.assertIn("~/work could not be put on the list for reminders (PermissionError at ", said)
        self.checked(self.repo, listed=False, days=1)
        self.assertTrue(self.start(self.repo).startswith("~/work could not be put on the list"))

    def test_comes_in_the_clone_itself_when_the_list_cannot_be_read(self):
        self.checked(self.repo, days=45)
        self.checked(self.new_clone("other"), days=40)
        folder = self.box / ".local" / "state" / "repo-security-checkup" / "clones"
        self.addCleanup(folder.chmod, 0o700)
        folder.chmod(0o000)
        self.assertTrue(self.start().startswith("The list for reminders could not be read (PermissionError at "))
        said = self.start(self.repo)
        self.assertIn("due: ~/work (last one 45 days ago).", said)
        self.assertIn("The list for reminders could not be read (PermissionError at ", said)
        self.assertNotIn("could not be put on the list", said)
        folder.chmod(0o400)
        self.assertEqual(self.start(), "")
        said = self.start(self.repo)
        self.assertIn("due: ~/work (last one 45 days ago).", said)
        self.assertIn("~/work could not be put on the list for reminders (PermissionError at ", said)
        folder.chmod(0o700)
        for place in (self.repo, self.elsewhere):
            self.assertEqual(self.start(place).splitlines()[0], "Security checkup due: ~/work (last one 45 days ago), ~/other (last one 40 days ago).")

    def test_names_another_folder_that_was_checked_before_one_that_was_not(self):
        for number in range(4):
            tree = self.box / f"tree-{number}"
            self.git("worktree", "add", "-q", "--detach", str(tree))
            self.checked(tree, days=45)
        for _ in range(3):
            named = re.search(r"due: ~/(tree-\d) \(last one 45 days ago\)\.", self.start())
            self.assertTrue(named, self.start())
            shutil.rmtree(self.box / named.group(1))
        self.assertIn("due: ~/tree-", self.start())

    def test_still_comes_after_the_worktree_that_was_checked_last_is_deleted(self):
        apart, tree = self.box / "apart", self.box / "tree"
        self._git("init", "-q", "--separate-git-dir", str(self.box / "apart.git"), str(apart))
        self._git("-C", str(apart), "commit", "-q", "--allow-empty", "-m", "x")
        self._git("-C", str(apart), "worktree", "add", "-q", str(tree))
        self.checked(apart, days=46)
        self.checked(tree, days=45)
        self.assertEqual(self.start().count("days ago"), 1)
        shutil.rmtree(tree)
        self.assertIn("due: ~/apart (last one 45 days ago).", self.start())
        self.new_clone("tree")
        self.assertIn("due: ~/apart (last one 45 days ago).", self.start())
        shutil.rmtree(apart)
        self.assertEqual(self.start(), "")

    def apart_with(self, *trees):
        apart = self.box / "apart"
        self._git("init", "-q", "--separate-git-dir", str(self.box / "apart.git"), str(apart))
        self._git("-C", str(apart), "commit", "-q", "--allow-empty", "-m", "x")
        for tree in trees:
            self._git("-C", str(apart), "worktree", "add", "-q", "--detach", str(tree))
        return apart

    def test_still_comes_for_a_worktree_that_was_put_on_the_list_by_a_session_in_it(self):
        tree, moved = self.box / "tree", self.box / "moved"
        apart = self.apart_with(tree)
        self.checked(apart, days=46)
        self.checked(tree, listed=False, days=45)
        self._git("-C", str(apart), "worktree", "move", str(tree), str(moved))
        self.assertIn("due: ~/apart (last one 45 days ago).", self.start(moved))
        shutil.rmtree(apart)
        self.assertIn("due: ~/moved (last one 45 days ago).", self.start())

    def test_comes_for_every_way_in_which_a_folder_can_name_its_data(self):
        odd, linked = self.box / "odd", self.box / "linked"
        self._git("init", "-q", "--separate-git-dir", str(self.box / "a\nb.git"), str(odd))
        self._git("-C", str(self.apart_with(linked)), "commit", "-q", "--allow-empty", "-m", "x")
        data = Path((linked / ".git").read_text().removeprefix("gitdir: ").strip())
        (linked / ".git").unlink()
        (linked / ".git").symlink_to(data)
        for folder in (odd, linked):
            with self.subTest(folder.name):
                self.checked(folder, days=45)
                self.assertIn(f"due: ~/{folder.name} (last one 45 days ago).", self.start())
                self.checked(folder, days=0)

    def test_comes_in_a_folder_on_the_list_also_when_that_cannot_be_seen_from_its_files(self):
        self.checked(self.apart_with(), days=45)
        with mock.patch.dict(os.environ, HOME=str(self.box)), mock.patch.object(reminder, "belongs", return_value=False):
            self.assertEqual(reminder.checked_clones(self.box / "apart"), ({self.box / "apart.git": self.box / "apart"}, []))

    def test_never_asks_git_about_the_folders_on_the_list(self):
        trees = [self.box / f"tree-{number}" for number in range(3)]
        apart = self.apart_with(*trees)
        self.checked(self.repo, days=45)
        for folder in (apart, *trees):
            self.checked(folder, days=45)
        shutil.rmtree(apart)
        self.assertEqual(self.clones_and_questions(), (2, 0))
        shutil.rmtree(self.box / "apart.git")
        self.assertEqual(self.clones_and_questions(), (1, 0))

    def clones_and_questions(self):
        with mock.patch.dict(os.environ, HOME=str(self.box)), mock.patch.object(reminder, "git_path", wraps=reminder.git_path) as asked:
            found, _ = reminder.checked_clones(self.elsewhere)
        return len(found), sum(call.args[0] != self.elsewhere for call in asked.call_args_list)

    def test_comes_for_the_folders_on_the_list_when_git_does_not_answer(self):
        trees = [self.box / f"tree-{number}" for number in range(4)]
        self.checked(self.apart_with(*trees), days=45)
        for tree in trees:
            self.checked(tree, days=45)
        shutil.rmtree(self.box / "apart")
        slow = self.box / "bin" / "git"
        slow.parent.mkdir()
        slow.write_text("#!/bin/sh\nexec sleep 30\n")
        slow.chmod(0o755)
        self.assertRegex(self.start(trees[0], PATH=f"{slow.parent}:{os.environ['PATH']}"), r"due: ~/tree-\d \(last one 45 days ago\)\.")

    def test_never_names_a_folder_where_another_repository_is_now(self):
        self.git("worktree", "add", "-q", str(self.box / "tree"))
        self.checked(self.box / "tree", days=45)
        self.assertIn("due: ~/tree (last one", self.start())
        shutil.rmtree(self.box / "tree")
        self.new_clone("tree")
        self.assertIn("due: ~/work (last one", self.start())
        self.git("worktree", "prune")
        other = self.new_clone("other")
        self._git("-C", str(other), "commit", "-q", "--allow-empty", "-m", "x")
        shutil.rmtree(self.box / "tree")
        self._git("-C", str(other), "worktree", "add", "-q", str(self.box / "tree"))
        self.assertIn("due: ~/work (last one", self.start())

    def test_names_a_folder_in_which_a_checkup_can_run(self):
        super_project = self.new_clone("super")
        self._git("-C", str(super_project), "submodule", "add", "-q", str(self.remote), "part")
        apart = self.box / "apart"
        self._git("init", "-q", "--separate-git-dir", str(self.box / "apart.git"), str(apart))
        self.git("worktree", "add", "-q", str(self.box / "tree"))
        folders = {"~/super/part": super_project / "part", "~/apart": apart, "~/tree": self.box / "tree", "~/my work/日本\u3000𠮷🔒": self.new_clone("my work/日本\u3000𠮷🔒")}
        for name, folder in folders.items():
            with self.subTest(name):
                self.checked(folder, days=45)
                self.assertIn(f"due: {name} (last one", self.start())
                self.checked(folder, days=0)
        self.checked(self.box / "tree", days=45)
        shutil.rmtree(self.box / "tree")
        self.assertIn("due: ~/work (last one", self.start())
        self.checked(self.repo, days=0)
        for folder in (super_project / "part", apart):
            self.checked(folder, days=45)
        self._git("-C", str(super_project), "submodule", "deinit", "-q", "-f", "part")
        apart = apart.rename(self.box / "apart-moved")
        self.assertEqual(self.start(), "")
        self.assertIn("due: ~/apart-moved (last one", self.start(apart))
        self.assertIn("due: ~/apart-moved (last one", self.start())

    def test_says_so_when_a_last_result_cannot_be_read(self):
        other = self.new_clone("other")
        self.checked(other, days=45)
        self.checked(self.repo, days=1)
        path = self.data_of(self.repo) / "repo-security-checkup" / "last.json"
        whole = json.loads(path.read_text("utf-8"))
        ahead = (datetime.now(timezone.utc) + timedelta(days=2)).isoformat()
        bad = [{**whole, "at": at} for at in (None, 5, "yesterday", "2026-12-01T00:00:00", ahead)]
        path.unlink()
        os.mkfifo(path)
        self.assertIn(UNREADABLE, self.start())
        path.unlink()
        for body in ("", "[]", "[" * 100_000, '{"format": 99}', *map(json.dumps, bad)):
            with self.subTest(body[:60]):
                path.write_text(body, "utf-8")
                self.assertEqual(self.start().splitlines()[0], f"Security checkup due: ~/work ({UNREADABLE}), ~/other (last one 45 days ago).")

    def test_names_the_oldest_first_and_counts_the_rest(self):
        for days in (33, 39, 31, 36, 34, 38, 35):
            self.checked(self.new_clone(f"clone-{days}"), days=days)
        names = [f"~/clone-{days} (last one {days} days ago)" for days in (39, 38, 36, 35, 34)]
        self.assertEqual(self.start().splitlines()[0], f"Security checkup due: {', '.join(names)} and 2 more.")

    def test_waits_as_long_as_the_settings_screen_says(self):
        manifest = json.loads((PLUGIN / ".claude-plugin" / "plugin.json").read_text("utf-8"))
        days = manifest["userConfig"]["remind_after_days"]["default"]
        self.checked(self.repo, days=days - 1)
        self.assertEqual(self.start(), "")
        self.checked(self.repo, days=days)
        self.assertIn(f"(last one {days} days ago)", self.start())

    def test_follows_the_number_of_days_in_the_settings(self):
        self.checked(self.repo, days=8)
        self.assertEqual({days: bool(self.start(days=days)) for days in ("7", "8", "9", "7.5", "0", "-1", "often")}, {
            "7": True, "8": True, "9": False, "7.5": True, "0": False, "-1": False, "often": False,
        })
        self.checked(self.repo, days=1)
        self.assertIn("(last one 1 day ago)", self.start(days="1"))
        self.checked(self.repo, days=45)
        self.assertEqual({days: bool(self.start(days=days)) for days in ("0", "often")}, {"0": False, "often": True})

    def test_does_not_come_for_a_clone_that_is_gone(self):
        other = self.new_clone("other")
        for folder in (self.repo, other):
            self.checked(folder, days=45)
        self.assertIn("~/other", self.start())
        shutil.rmtree(other)
        shutil.rmtree(self.repo / ".git")
        (self.repo / ".git").write_text("gitdir: ../elsewhere")
        self.assertEqual(self.start(), "")

    def test_never_shows_a_text_from_the_last_result_or_what_could_steer_the_terminal(self):
        self.checked(self.new_clone("a\x1b[31m\n\u202eb"), days=45)
        self.assertEqual(self.start().splitlines()[0], "Security checkup due: ~/a?[31m??b (last one 45 days ago).")

    def test_is_not_stopped_by_a_broken_entry_in_the_list(self):
        self.checked(self.repo, days=45)
        for number, body in enumerate((b"", b"{}", b"5", b"[1, 2]", b"\xff", b'["a"]', b"[" * 100_000)):
            (self.box / ".local" / "state" / "repo-security-checkup" / "clones" / str(number)).write_bytes(body)
        self.assertIn("due: ~/work (last one", self.start())


class ACheckup(ReminderTest):
    def test_puts_the_repository_on_the_list_and_ends_the_reminder(self):
        self.check()
        self.assertEqual(self.start(), "")
        self.assertIn("due: ~/work (last one 0 days ago)", self.start(days="0.00000001"))
        self.checked(self.repo, listed=False, days=45)
        self.assertIn("due: ~/work (last one 45 days ago)", self.start())
        self.check()
        self.assertEqual(self.start(), "")

    def test_is_still_a_checkup_when_the_list_cannot_be_written(self):
        blocked = self.box / "file"
        blocked.write_text("not a folder")
        report = self.check(REPO_SECURITY_CHECKUP_TEST_STATE=str(blocked))
        self.assertEqual(report.verdict, "Clear")
        self.assertTrue(report.saved)
        self.assertNotIn("No checkup was made", report.errors)
        self.assertIn("could not be put on the list for reminders (NotADirectoryError at ", report.errors)

    def test_takes_the_folder_as_the_reminder_writes_it(self):
        self._git("-C", str(self.new_clone("my work/日本")), "commit", "-q", "--allow-empty", "-m", "x")
        errors = {folder: self.check(folder, code=2, HOME=str(self.box)).errors for folder in ("~/my work/日本", "~/no such folder")}
        self.assertIn("no remote named origin", errors["~/my work/日本"])
        self.assertIn("not a git repository", errors["~/no such folder"])


if __name__ == "__main__":
    unittest.main()
