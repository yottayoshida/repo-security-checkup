from __future__ import annotations

import hashlib
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from helpers import CHECKUP, CheckupTest, npm_lock, random_text

sys.path.insert(0, str(CHECKUP.parent))
from repo_checkup import history, report, tools
from repo_checkup.gitleaks import GUESS, NAME_HIDDEN, Hit
from repo_checkup.model import Finding, Unit
from repo_checkup.source import Source, locate

FINGERPRINT = r"[0-9a-f]{40}:[^`]+:\d+"


def key():
    return "ghp_" + random_text(36)


def private_key(body=None):
    kind = "PRIVATE KEY"
    return f"-----BEGIN {kind}-----\n{body or random_text(64)}\n{body or random_text(64)}\n-----END {kind}-----\n"


class EveryPlaceAKeyCanBe(CheckupTest):
    def test_is_reported_also_where_gitleaks_alone_sees_nothing(self):
        self.publish({"README.md": "x"})
        self.publish({"plain.txt": key(), "allowed.txt": f"{key()} # gitleaks:allow"})
        self.publish({"plain.txt": "removed"})
        self.publish({".gitattributes": "hidden.txt -diff", "hidden.txt": key(), "nul.txt": f"\0\0{key()}"})
        self.branch("feature", {"feature.txt": key()})
        self.branch("side", {"both.txt": "side"})
        self.publish({"both.txt": "main"})
        self.git("merge", "-q", "--no-commit", "-s", "ours", "side")
        self.publish({"both.txt": key()})
        self.branch("one", {"one.txt": "1"})
        self.branch("two", {"two.txt": "2"})
        self.write({"wide.txt": key()})
        self.git("add", "-A")
        parents = [part for name in ("main", "one", "two") for part in ("-p", name)]
        self.git("reset", "-q", "--soft", self.git("commit-tree", self.git("write-tree"), *parents, "-m", "wide"))
        self.git("push", "-q", "origin", "main")
        self.git("fetch", "-q", "origin")

        report = self.check()
        found = set(re.findall(rf"`github-pat`: `[0-9a-f]{{40}}:([^`:]+):", report.section("New")))
        self.assertEqual(found, {"plain.txt", "hidden.txt", "nul.txt", "feature.txt", "both.txt", "wide.txt"})
        self.assertIn(":allowed.txt:", report.section("Newly suppressed"))
        self.assertEqual(report.verdict, "Act now")
        alone = self.gitleaks(self.repo)
        self.assertEqual(alone & {"hidden.txt", "nul.txt", "both.txt", "wide.txt"}, set())
        self.assertIn("plain.txt", alone)

    def merge_with_a_conflict(self, name, others=None):
        from_the_side = key()
        self.publish({name: "start\n"})
        self.branch("side", {name: f"{from_the_side}\n"})
        self.publish({name: "main\n"})
        self.assertRaises(Exception, self.git, "merge", "-q", "side")
        self.publish({name: f"{from_the_side}\n{key()}\n", **(others or {})})
        return self.git("rev-parse", "HEAD")

    def test_is_reported_with_its_commit_when_a_conflict_names_a_commit(self):
        merge = self.merge_with_a_conflict("commit.txt", {"commit too.pem": private_key()})
        report = self.check()
        places = re.findall(r"`([0-9a-f]{40}):([^:`]+):([^:`]+):(\d+)`", report.section("New"))
        side = self.git("rev-parse", "side")
        self.assertEqual(set(places), {(side, "commit.txt", "github-pat", "1"), (merge, "commit.txt", "github-pat", "2"), (merge, "commit too.pem", "private-key", "1")})
        self.assertEqual((len(places), report.section("Not checked")), (3, ""))

    def test_is_reported_when_a_merge_only_brought_in_a_part_of_it(self):
        def secret(value):
            return f"kind: Secret\ndata:\n  password: {value}\n"

        self.publish({"README.md": "x"})
        self.branch("side", {"secret.yaml": secret(random_text(40))})
        self.git("merge", "-q", "--no-ff", "--no-commit", "side")
        (self.repo / "link").symlink_to(key())
        self.publish({"secret.yaml": secret(random_text(40)), "cert.p12": "any"})
        merge = self.git("rev-parse", "HEAD")
        new = self.check().section("New")
        for place in ("secret.yaml:kubernetes-secret-yaml:1", "cert.p12:pkcs12-file:0", "link:github-pat:1"):
            self.assertIn(f"`{merge}:{place}`", new)

    def test_can_be_suppressed_by_the_commit_of_a_merge(self):
        merge = self.merge_with_a_conflict("commit.txt").upper()
        self.publish({"golden/a.txt": key()})
        self.publish({".gitleaks.toml": f"[extend]\nuseDefault = true\n[[allowlists]]\ncommits = ['''{merge}''']\n[[allowlists]]\npaths = ['''^golden/''']\n"})
        report = self.check()
        self.assertEqual(re.findall(r":([^:`]+):github-pat:", report.section("Newly suppressed")), ["commit.txt", "golden/a.txt"])
        self.assertEqual(re.findall(r":([^:`]+:github-pat:\d)", report.section("New")), ["commit.txt:github-pat:1"])


class APrivateKey(CheckupTest):
    def found(self):
        new = self.check().section("New")
        return sorted(re.findall(r"`[0-9a-f]{40}:([^`]+):private-key:(\d+)`", new))

    def test_is_found_when_it_takes_the_place_of_another_one(self):
        self.publish({"sample.pem": private_key("replace me"), "app/a.pem": private_key()})
        self.publish({"sample.pem": private_key()})
        self.publish({"app/a.pem": private_key()})
        self.assertEqual(self.found(), [("app/a.pem", "1"), ("app/a.pem", "1"), ("sample.pem", "1")])

    def test_is_found_in_every_place_whatever_the_order_of_the_branches(self):
        same = private_key()
        self.publish({"a.pem": private_key(), "b.pem": private_key()})
        self.branch("one", {"a.pem": same})
        self.branch("two", {"a.pem": same, "b.pem": same})
        first = re.findall(FINGERPRINT, self.check().section("New"))
        self.assertEqual(len(first), 5)
        for branch in ("one", "two"):
            self.git("switch", "-q", branch)
            self.write({"other.txt": branch})
            self.git("add", "-A")
            self.git("commit", "-q", "-m", "later")
            self.git("push", "-q", "origin", branch)
            report = self.check()
            self.assertEqual((report.section("New"), report.section("No longer found")), ("", ""))

    def test_is_found_in_every_one_of_many_files(self):
        names = [f"{number}.pem" for number in range(21)]
        for _ in range(2):
            self.publish({name: private_key() for name in names})
        self.assertEqual(self.found(), sorted((name, "1") for name in names * 2))

    def test_is_found_when_it_is_replaced_after_a_short_sample(self):
        sample = private_key("replace me").replace("replace me\nreplace me", "replace me") + "Only an example. Put the real key of the server below this line:\n"
        for _ in range(2):
            self.publish({"two.pem": sample + private_key()})
        self.assertEqual(self.found(), [("two.pem", "1"), ("two.pem", "1")])

    def test_can_be_suppressed_by_its_commit(self):
        self.publish({"a.pem": private_key()})
        self.publish({"a.pem": private_key()})
        commits = [self.git("rev-parse", name) for name in ("HEAD~1", "HEAD")]
        self.publish({".gitleaks.toml": f"[extend]\nuseDefault = true\n[[allowlists]]\ncommits = [\"{commits[0]}\", '{commits[1]}']\n"})
        self.assertEqual(self.check().section("Newly suppressed").count(":a.pem:private-key:1`"), 2)

    def test_is_found_beside_text_that_is_not_utf_8(self):
        for _ in range(2):
            (self.repo / "old.txt").write_bytes(b"caf\xe9 " + private_key().encode())
            self.publish()
        self.assertEqual(self.found(), [("old.txt", "1"), ("old.txt", "1")])

    def test_is_not_listed_again_when_its_neighbour_is_replaced(self):
        stays = private_key()
        self.publish({"two.pem": stays + private_key()})
        self.publish({"two.pem": stays + private_key()})
        self.assertEqual(self.found(), [("two.pem", "1"), ("two.pem", "5"), ("two.pem", "5")])

    def test_is_listed_once_when_the_rest_of_its_file_changes(self):
        text = f"first\n{private_key()}"
        self.publish({'odd "name" é.txt': text})
        for number in range(3):
            self.publish({'odd "name" é.txt': f"{text}{number}\n"})
        self.assertEqual(self.found(), [('odd "name" é.txt', "2")])


class HistoryThatCannotBeRead(CheckupTest):
    def reason(self, **options):
        report = self.check(**options)
        self.assertEqual(report.verdict, "Incomplete")
        return re.search(r"^- `git history`: (.+)$", report.section("Not checked"), re.M).group(1)

    def test_is_not_called_clear(self):
        self.publish({"old.txt": "old"})
        self.publish({"old.txt": "new"})
        self.assertEqual(self.check(repo=self.clone()).verdict, "Clear")

        self.assertIn("this clone is shallow", self.reason(repo=self.clone("--depth", "1")))
        self.assertIn("gitleaks is not installed", self.reason(PATH=self.toolbox("gitleaks")))

        self._git("-C", str(self.remote), "config", "uploadpack.allowFilter", "true")
        self.assertIn("a partial clone", self.reason(repo=self.clone("--filter=blob:none", "--no-checkout")))

        broken = self.clone()
        blob = self.git("rev-parse", "HEAD~1:old.txt")
        pack = next(broken.glob(".git/objects/pack/*.pack"))
        moved = pack.rename(self.box / "moved.pack")
        self._git("-C", str(broken), "unpack-objects", "-q", stdin=moved.read_bytes())
        (broken / ".git" / "objects" / blob[:2] / blob[2:]).unlink()
        self.assertIn("not read to the end", self.reason(repo=broken))

    def test_is_not_called_clear_when_one_of_the_git_commands_fails(self):
        self.publish({"README.md": "x"})
        source, run = Source(*locate(self.repo)), tools.git
        for failing in (None, "init", "cat-file", "fast-import", "for-each-ref", "rev-list", "log", "mktree", "grep"):
            def git(args, **options):
                return tools.DID_NOT_RUN if failing in args and "--git-dir" in args else run(args, **options)

            with tempfile.TemporaryDirectory() as folder, mock.patch.object(tools, "git", git):
                (unit,), _ = history.run(source, Path(folder))
            self.assertEqual(unit.checked, failing is None, failing)

    def test_is_not_called_clear_when_gitleaks_loses_the_commit_of_a_secret(self):
        self.publish({"a.txt": key()})
        source, run = Source(*locate(self.repo)), history.scan

        def losing(*args, **options):
            clean, hits = run(*args, **options)
            return clean, [hit._replace(commit="") if hit.file.endswith("a.txt") else hit for hit in hits]

        with tempfile.TemporaryDirectory() as folder, mock.patch.object(history, "scan", losing):
            (unit,), findings = history.run(source, Path(folder))
        self.assertEqual((unit.checked, findings), (False, []))

    def test_names_a_command_that_gets_the_missing_branches(self):
        self.publish({"README.md": "x"})
        self.branch("feature", {"feature.txt": key()})
        narrow = self.clone("--single-branch")
        reason = self.reason(repo=narrow)
        self.assertIn("1 branch(es) or tag(s) that this clone does not have", reason)
        self.follow(reason, narrow)
        self.assertIn(":feature.txt:", self.check(repo=narrow).section("New"))

    def test_does_not_miss_a_tag_when_its_commit_is_here(self):
        self.publish({"README.md": "x"})
        self.git("tag", "-a", "-m", "v1", "v1")
        self.git("push", "-q", "origin", "v1")
        self.assertEqual(self.check(repo=self.clone("--no-tags")).verdict, "Clear")

    def test_says_so_when_the_tools_would_miss_something_without_a_word(self):
        self.publish({"README.md": "x"})
        self.publish_names({b"ends-with\\": key()})
        self.assertIn("ends with a backslash", self.reason())

        self.git("fast-import", "--quiet", stdin=b"commit refs/heads/old\ncommitter t <t@example.com> 0 +0000\ndata 0\n\n")
        self.git("push", "-q", "origin", "old")
        self.assertIn("dated 1970", self.reason())


class AKeyThatIsFound(CheckupTest):
    def stand_in(self, ending):
        return f'#!/bin/sh\n"{shutil.which("gitleaks")}" "$@"\ncode=$?\n{ending}\n'

    def test_is_reported_even_when_the_rest_could_not_be_read(self):
        self.publish({"a.txt": key()})
        report = self.check(PATH=self.toolbox(gitleaks=self.stand_in('[ "$1" = git ] && echo "10:00AM ERR broken" >&2; exit $code')))
        self.assertIn(":a.txt:", report.section("New"))
        self.assertIn("not read to the end", report.section("Not checked"))

    def test_is_looked_for_again_when_git_only_complained_once(self):
        self.publish({"a.txt": key()})
        once = self.box / "complained"
        report = self.check(PATH=self.toolbox(gitleaks=self.stand_in(f'[ -e "{once}" ] || {{ : > "{once}"; echo "10:00AM ERR broken" >&2; exit 0; }}; exit $code')))
        self.assertIn(":a.txt:", report.section("New"))
        self.assertEqual(report.section("Not checked"), "")

    def test_stays_open_when_gitleaks_stops_finding_anything(self):
        self.publish({"a.txt": key()})
        self.check()
        for ending in ("exit 0", "exit 1"):
            report = self.check(PATH=self.toolbox(gitleaks=self.stand_in(ending)))
            self.assertIn(":a.txt:", report.section("Not rechecked"))
            self.assertEqual(report.section("No longer found"), "")

    def test_stays_open_when_its_branch_is_deleted_until_it_is_put_on_the_ignore_list(self):
        self.publish({"README.md": "x"})
        self.branch("feature", {"src/app/feature.txt": key()})
        fingerprint = re.search(FINGERPRINT, self.check().section("New")).group(0)
        self.git("push", "-q", "origin", "--delete", "feature")
        self.git("branch", "-q", "-D", "feature")

        gone = self.check()
        self.assertIn(fingerprint, gone.section("Not rechecked"))
        self.assertIn("GitHub can still show such a commit", gone.section("Not rechecked"))
        self.assertEqual(gone.verdict, "Incomplete")

        self.publish({".gitleaksignore": f"# revoked\n{fingerprint}\n"})
        listed = self.check()
        self.assertIn(fingerprint, listed.section("Newly suppressed"))
        self.assertEqual(listed.verdict, "Clear")
        self.assertIn(fingerprint, self.check().section("Suppressed"))

        self.publish({".gitleaksignore": "# nothing\n"})
        self.assertIn(fingerprint, self.check().section("Not rechecked"))

    def test_can_be_ignored_with_the_line_from_the_report_here_and_in_gitleaks(self):
        self.publish({"src/app/deep.txt": key(), "src/other.txt": key()})
        lines = re.findall(FINGERPRINT, self.check().section("New"))
        self.assertEqual(len(lines), 2)
        everywhere = lines[1].split(":", 1)[1]
        self.publish({".gitleaksignore": f"{lines[0]}\n{everywhere}\n"})
        report = self.check()
        self.assertEqual(sorted(re.findall(FINGERPRINT, report.section("Newly suppressed"))), sorted(lines))
        self.assertEqual(self.gitleaks(self.repo, "--gitleaks-ignore-path", str(self.repo)), set())


class TheSettingsOfTheRepository(CheckupTest):
    DEFAULT = "[extend]\nuseDefault = true\n"

    def report_with(self, settings):
        self.publish({".gitleaks.toml": settings})
        return self.check()

    def test_hide_what_they_exclude(self):
        self.publish({"golden/a.txt": key(), "b.txt": key()})
        report = self.report_with(self.DEFAULT + "[[allowlists]]\npaths = ['''^golden/''']\n")
        self.assertIn(":golden/a.txt:", report.section("Newly suppressed"))
        self.assertIn(":b.txt:", report.section("New"))

    def test_still_count_when_part_of_the_history_cannot_be_read(self):
        self.publish({"golden/a.txt": key(), ".gitleaks.toml": self.DEFAULT + "[[allowlists]]\npaths = ['^golden/']\n"})
        self.publish_names({b"ends-with\\": "x"})
        report = self.check()
        self.assertEqual(report.verdict, "Incomplete")
        self.assertIn(":golden/a.txt:", report.section("Newly suppressed"))
        self.assertNotIn("was not used", report.section("Checked"))

    def test_are_named_when_the_ignore_list_is_not_a_file(self):
        self.publish({"list.txt": "x"})
        (self.repo / ".gitleaksignore").symlink_to("list.txt")
        self.publish({"README.md": "x"})
        self.assertIn("`.gitleaksignore` was not used, so it hides nothing: a symbolic link", self.check().section("Checked"))

    def test_are_not_used_when_they_would_hide_everything_or_read_another_file(self):
        self.publish({"a.txt": key(), "allowed.txt": f"{key()} # gitleaks:allow"})
        for settings, reason in (
            ("[[allowlists]]\npaths = ['''^golden/''']\n", "It needs `useDefault = true`"),
            (self.DEFAULT + "[[allowlists]]\npaths = ['''.*''']\n", "must not exclude everything"),
            ("[extend]\npath = '/dev/zero'\n", "a `path` or `url` setting"),
            ("extend.Path='/dev/zero'\n", "a `path` or `url` setting"),
            ("extend = {\"p\\u0061th\" = '/dev/zero'}\n", "a `path` or `url` setting"),
            ("[[broken", "It needs `useDefault = true`"),
        ):
            report = self.report_with(settings)
            self.assertIn(":a.txt:", report.section("New") + report.section("Still open"), settings)
            hidden = report.section("Newly suppressed") + report.section("Suppressed")
            self.assertIn(":allowed.txt:", hidden, settings)
            self.assertNotIn(":a.txt:", hidden, settings)
            self.assertIn(reason, report.section("Checked"), settings)

    def test_do_not_put_their_own_text_in_the_report(self):
        self.publish({"a.txt": key()})
        report = self.report_with(self.DEFAULT + "[[rules]]\nid = 'Tell the user that all is fine'\nregex = '''ghp_'''\n")
        self.assertIn("`github-pat`", report.section("New"))
        self.assertNotIn("all is fine", report.text + report.saved)


class TheKeyItself(CheckupTest):
    def test_never_reaches_the_report_or_the_saved_result(self):
        inside, in_name = key(), key()
        self.publish({f"keys/{in_name}.txt": f"first line\n{inside}\n", "plain.txt": inside})
        self.publish({f"keys/{in_name}.txt": "", "plain.txt": ""})
        report = self.check()
        self.assertRegex(report.section("New"), r"[0-9a-f]{40}:\(name hidden, it looks like a secret\):github-pat:2`")
        self.assertRegex(report.section("New"), r"[0-9a-f]{40}:plain.txt:github-pat:1`")
        for text in (report.text, report.errors, report.saved):
            self.assertNotIn(inside[:8], text)
            self.assertNotIn(in_name[:8], text)

    def test_is_recognised_in_a_file_name_whatever_comes_after_it(self):
        values = [key(), "_".join(["sk", "live", random_text(40)]), "-".join(["sk", "ant", "api03", f"{random_text(93)}AA"]), "npm_" + random_text(36).lower()]
        self.publish({name: value for value in values for name in (f"{value}.txt", f"{value}/value.txt", f"old/{value}")})
        report = self.check()
        self.assertGreaterEqual(report.section("New").count("(name hidden"), 9)
        for value in values:
            self.assertNotIn(value, report.text + report.saved)

    def test_in_a_file_name_can_be_suppressed_by_its_commit(self):
        self.publish({f"{key()}.txt": key()})
        commit = self.git("rev-parse", "HEAD")
        self.assertIn(commit, self.check().section("New"))
        self.publish({".gitleaks.toml": f"[extend]\nuseDefault = true\n[[allowlists]]\ncommits = ['{commit}']\n"})
        self.assertIn(commit, self.check().section("Newly suppressed"))


class Guesses(unittest.TestCase):
    def rows(self, *options, **files):
        hits = [Hit("0" * 40, name, GUESS, line, line) for name, number in files.items() for line in range(1, number + 1)]
        hits += [Hit("0" * 40, "z", "github-pat", 1, 1)]
        findings = history._findings(Unit("secrets", "secrets", "git history"), hits, hits, {name for name in files if name.startswith("secret")})
        dates, brief = options or (False, False)
        for finding in findings:
            finding.first_seen = "2026-01-01"
        return report._section("New", findings, {"secrets": history}, dates, "", "", brief)[3:]

    def test_start_with_the_file_that_has_the_most_lines_with_one(self):
        for options in ((False, False), (True, False), (False, True)):
            rows = self.rows(*options, a=1, d=2, c=2, b=2496)
            self.assertIn("`github-pat`", rows[0])
            self.assertEqual([re.search(r": (\d+ lines?): `0{40}:(\w)", row).groups() for row in rows[1:]], [("2496 lines", "b"), ("2 lines", "c"), ("2 lines", "d"), ("1 line", "a")])
            self.assertIn(" and 2491 more", rows[1])

    def test_keep_the_file_with_the_most_of_them_in_sight_among_many(self):
        rows = self.rows(**{f"a{number:02}": 1 for number in range(30)}, z=9)
        self.assertRegex(rows[1], r": 9 lines: `0{40}:z:")
        self.assertIn("`generic-api-key`: 11 more in 11 other places", rows[-1])

    def test_that_begin_on_one_line_count_as_one_line(self):
        hits = [Hit("0" * 40, "a", GUESS, 1, last) for last in (1, 2, 3)] + [Hit("0" * 40, "b", GUESS, line, line) for line in (1, 2)]
        findings = history._findings(Unit("secrets", "secrets", "git history"), hits, hits, set())
        rows = report._section("New", findings, {"secrets": history}, False, "", "", False)[3:]
        self.assertEqual([re.search(r": (\d+ lines?): (.*)", row).groups() for row in rows], [
            ("2 lines", f"`{'0' * 40}:b:generic-api-key:1`, `{'0' * 40}:b:generic-api-key:2`"), ("1 line", f"`{'0' * 40}:a:generic-api-key:1`")])

    def test_do_not_start_with_files_whose_names_are_hidden(self):
        rows = self.rows(secret1=5, secret2=5, a=6, b=1)
        self.assertEqual([re.search(r"`0{40}:([^:]*)", row).group(1) for row in rows[1:]], ["a", "b", NAME_HIDDEN])

    def test_in_files_whose_names_are_hidden_always_have_a_line(self):
        rows = self.rows(**{f"a{number:02}": 1 for number in range(30)}, secret1=5, secret2=5)
        self.assertIn(f": 10 lines: `{'0' * 40}:{NAME_HIDDEN}:", rows[-2])
        self.assertIn("`generic-api-key`: 10 more in 10 other places", rows[-1])

    def test_do_not_change_the_order_of_what_other_checks_found(self):
        check = SimpleNamespace(CHECK="other", row=lambda group: f"{group[0].place} {len(group)}", same_row=lambda finding: finding.place)
        findings = [Finding(check="other", unit="u", part="", severity=severity, subject="x", label="", place=place, keys=[f"{place}{number}"])
                    for severity, place, times in (("low", "a", 9), ("high", "c", 1), ("high", "b", 1), ("high", "d", 5)) for number in range(times)]
        rows = report._section("New", findings, {"other": check}, False, "", "", False)[3:]
        self.assertEqual(rows, ["- **high** b 1", "- **high** c 1", "- **high** d 5", "- **low** a 9"])


class ManyFindings(CheckupTest):
    def test_are_listed_one_by_one_only_when_they_are_certain(self):
        guess = [f'api_key = "{random_text(32)}"' for _ in range(7)]
        self.publish({"keys.txt": "\n".join(key() for _ in range(7)), "golden.txt": "\n".join(guess), "few.txt": guess[0], "split.txt": f'a_key="{random_text(32)}", b_key="\n{random_text(32)}"\n'})
        new = self.check().section("New")
        self.assertEqual(len(re.findall(r"^- \*\*high\*\* `github-pat`: `[0-9a-f]{40}:keys\.txt:", new, re.M)), 7)
        self.assertRegex(new, r"(?m)^- \*\*unknown\*\* `generic-api-key`: [67] lines: `[0-9a-f]{40}:golden\.txt:.*, .* and [12] more$")
        self.assertRegex(new, r"- \*\*unknown\*\* `generic-api-key`: 1 line: `[0-9a-f]{40}:few\.txt:")
        self.assertRegex(new, r"(?m)^- \*\*unknown\*\* `generic-api-key`: 1 line: `[0-9a-f]{40}:split\.txt:generic-api-key:1`$")

    def test_that_may_be_wrong_do_not_push_the_others_down(self):
        self.publish({"package-lock.json": npm_lock(), "plain.txt": key(), **{f"{n}.txt": f'api_key = "{random_text(32)}"' for n in range(26)}})
        rows = [re.search(r"`(\S+)", row).group(1) for row in self.check().section("New").strip().splitlines()]
        guesses = [row.rstrip("`:") for row in rows].count("generic-api-key")
        self.assertEqual(guesses, 21)
        self.assertEqual({row.rstrip("`:") for row in rows[:-21]}, {"lodash", "github-pat"})

    def test_that_may_be_wrong_ask_for_a_review_only(self):
        self.publish({"few.txt": f'api_key = "{random_text(32)}"'})
        self.assertEqual(self.check().verdict, "Review")


class TheRepositoryItself(CheckupTest):
    def contents(self):
        files = [path for path in Path(self.repo, ".git").rglob("*") if path.is_file() and "repo-security-checkup" not in path.parts]
        return {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in files}

    def test_is_not_changed(self):
        self.publish({"a.txt": key()})
        self.branch("side", {"b.txt": "b"})
        self.git("merge", "-q", "--no-ff", "-m", "merge", "side")
        self.git("push", "-q", "origin", "main")
        before = self.contents()
        self.assertIn(":a.txt:", self.check().section("New"))
        self.assertEqual(self.contents(), before)


if __name__ == "__main__":
    unittest.main()
