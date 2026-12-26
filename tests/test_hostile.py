from __future__ import annotations

import json
import unittest

from helpers import CheckupTest, npm_lock


class HostileNames(CheckupTest):
    def test_cannot_point_outside_the_temporary_copy(self):
        blob = self.git("hash-object", "-w", "--stdin", stdin=b"requests==2.19.0\n")
        inner = self.tree(b"100644 requirements.txt", blob)
        self.git("push", "-q", "origin", self.git("commit-tree", self.tree(b"40000 ..", inner), "-m", "x") + ":refs/heads/main")
        self.git("fetch", "-q", "origin")
        self.assertIn("points outside the repository", self.check(code=2).errors)

    def tree(self, entry, oid):
        return self.git("hash-object", "-t", "tree", "--literally", "-w", "--stdin", stdin=entry + b"\0" + bytes.fromhex(oid))

    def test_cannot_hide_a_file_behind_one_that_differs_only_in_case(self):
        self.publish_names({b"App/requirements.txt": "requests==2.19.0\n"})
        self.assertIn("requests 2.19.0", self.check().section("New"))
        self.publish_names({b"app/requirements.txt": "certifi==2026.4.22\n"})
        report = self.check()
        self.assertIn("requests 2.19.0", report.section("Not rechecked"))
        self.assertIn("`App/requirements.txt`: its name differs", report.section("Not checked"))
        self.assertIn("`app/requirements.txt`: its name differs", report.section("Not checked"))

    def test_that_are_not_text_do_not_stop_the_checkup(self):
        self.publish_names({b"caf\xe9/requirements.txt": "requests==2.19.0\n", b"ok/requirements.txt": "requests==2.19.0\n"})
        report = self.check()
        self.assertIn("`ok/requirements.txt`", report.section("New"))
        self.assertIn("`caf?/requirements.txt`: its name is not valid UTF-8", report.section("Not checked"))


class HostileContents(CheckupTest):
    def test_a_repository_inside_the_repository_cannot_run_a_program(self):
        note = self.box / "it-ran"
        inside = self.repo / "examples" / "fixture"
        self._git("init", "-q", "--bare", str(inside))
        for key, value in (
            ("core.bare", "false"), ("core.worktree", "."), ("core.sshCommand", f"touch '{note}'; false"),
            ("remote.origin.url", "ssh://x@127.0.0.1/x"),
        ):
            self._git("config", "--file", str(inside / "config"), key, value)
        self.check(repo=inside, code=2)
        self.assertFalse(note.exists())

    def test_a_comment_cannot_hide_the_requirement_below_it(self):
        self.publish({"requirements.txt": "# a note \\\nrequests==2.19.0\n"})
        self.assertIn("requests 2.19.0", self.check().section("New"))

    def test_a_requirement_that_only_pip_can_see_is_not_called_checked(self):
        for hidden in ("# a note\x0crequests==2.19.0\n", "requests==2.33.1 ; python_version < '3'\n# a note\u2028requests==2.19.0\n"):
            self.publish({"requirements.txt": hidden})
            report = self.check()
            self.assertIn("osv-scanner did not see 1 pinned package(s)", report.section("Not checked"))
            self.assertEqual(report.verdict, "Incomplete")

    def test_an_odd_entry_in_a_lockfile_neither_stops_the_checkup_nor_hides_the_rest(self):
        npm = json.loads(npm_lock())
        npm["packages"]["node_modules/x"] = None
        deep = npm_lock()[:-1] + ', "x": ' + "[" * 6000 + "]" * 6000 + "}"
        pipfile = {"_meta": {}, "default": {"requests": {"version": "==2.19.0"}, "x": None}, "develop": {}}
        self.publish({"npm/package-lock.json": json.dumps(npm), "deep/package-lock.json": deep, "python/Pipfile.lock": json.dumps(pipfile),
                      "nothing/package-lock.json": "null", "none/Pipfile.lock": "null"})
        report = self.check()
        for vulnerable in ("lodash 4.17.15` in `npm/package-lock.json", "lodash 4.17.15` in `deep/package-lock.json", "requests 2.19.0` in `python/Pipfile.lock"):
            self.assertIn(vulnerable, report.section("New"))
        for path in ("nothing/package-lock.json", "none/Pipfile.lock"):
            self.assertIn(f"`{path}`", report.section("Not checked"))
        for path in ("npm/package-lock.json", "python/Pipfile.lock"):
            self.assertRegex(report.section("Not checked"), rf"`{path}`: [^\n]*the rest was checked")

    def test_long_runs_of_blanks_do_not_stall_the_checkup(self):
        blanks = "\n" * 20000
        self.publish({
            "Cargo.toml": f"[dependencies]{blanks}x = 1\n", "empty/Cargo.toml": f"[dependencies]{blanks}[features]\n", "pyproject.toml": f"[project]{blanks}dependencies = ['x']\n",
            "setup.cfg": f"[options]{blanks}install_requires = x\n", "Pipfile": f"[packages]{blanks}x = '*'\n",
            "requirements.txt": "x" + " " * 20000 + "!\n", "other.lock": "x" + " " * 20000 + "!\n",
        })
        listed = self.check(limit=120).section("Not checked")
        for name in ("Cargo.toml", "requirements.txt", "other.lock"):
            self.assertIn(f"`{name}`", listed)


if __name__ == "__main__":
    unittest.main()
