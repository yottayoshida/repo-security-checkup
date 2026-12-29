from __future__ import annotations

import json
import re
import sys
from unittest import mock

from helpers import CHECKUP, CheckupTest

sys.path.insert(0, str(CHECKUP.parent))

from repo_checkup import contacts, tools  # noqa: E402
from repo_checkup.source import Source  # noqa: E402

EMAIL = '\ufeff"E-mail Address","headerMarker"\r\n,"a,b"\r\n"cellMarker@example.invalid","two\nlines"\r\n'
PHONE = "氏名\t携帯電話番号\ncellMarker\t+1 (202) 555-0137\n"


class ContactExports(CheckupTest):
    def test_reviews_each_file_once_and_only_on_the_fetched_default_branch(self):
        self.publish({
            "folder/pathMarker.CSV": EMAIL, "pathMarker-copy.csv": EMAIL, "pathMarker.TsV": PHONE,
            "more.csv": "メールアドレス,氏名\ncellMarker@example.invalid,cellMarker\nnext@example.invalid,test\n",
            "phone.csv": "Phone Number\n202-555-0137\n",
        })
        self.write({"folder/pathMarker.CSV": "", "unsaved.tsv": PHONE})
        report = self.check()
        self.assertEqual(report.verdict, "Review")
        self.assertIn("5 of 5", report.section("Checked"))
        self.assertEqual(report.section("New").count("possible contact export"), 5)
        saved = json.loads(report.saved)["findings"]
        self.assertEqual(len({item["unit"] for item in saved}), 5)
        blob = self.git("rev-parse", "origin/main:folder/pathMarker.CSV")
        self.assertEqual(report.section("New").count(blob), 2)
        listing = self.follow(report.section("New"), self.repo / "folder", "git ls-tree")
        self.assertEqual(listing.count(blob), 2)
        self.assertIn("git ls-tree -r --full-tree " + self.git("rev-parse", "origin/main"), report.section("New"))
        self.assert_private(report)

    def assert_private(self, report):
        for marker in ("pathMarker", "headerMarker", "cellMarker", "E-mail Address", "携帯電話番号", "555-0137"):
            self.assertNotIn(marker, report.text + report.errors + str(json.loads(report.saved)))

    def test_needs_a_plausible_value_in_the_right_column(self):
        self.publish({
            "template.csv": "Name,Email,Phone\n", "blank.csv": "Email,Phone\n,\n",
            "inventory.csv": "sku,count\n1234567890,3\n", "notes.csv": "notes\ncellMarker@example.invalid\n",
            "wrong.csv": "name,email,phone\ncellMarker@example.invalid,1234567890,not supplied\n",
            "other.txt": EMAIL, "ordinary.tsv": "email_count\tphone_model\n2\t12345678\n",
        })
        report = self.check()
        self.assertEqual(report.verdict, "Clear")
        self.assertIn("Possible contact exports: 6 of 6", report.section("Checked"))

    def test_keeps_unreadable_and_missing_files_open_until_rechecked(self):
        self.publish({"pathMarker.csv": EMAIL})
        first = self.check()
        self.assertEqual(json.loads(first.saved)["format"], 4)
        blob = self.git("rev-parse", "origin/main:pathMarker.csv")
        self.assertIn(blob, first.section("New"))
        self.publish({"pathMarker.csv": EMAIL + '"not closed\n'})
        unreadable = self.check()
        self.assertIn(blob, unreadable.section("Not rechecked"))
        self.assertIn("CSV", unreadable.section("Not checked"))
        self.assert_private(unreadable)
        self.publish(remove=["pathMarker.csv"])
        missing = self.check()
        self.assertIn(blob, missing.section("File gone"))
        self.assertEqual(json.loads(missing.saved)["format"], 4)
        self.publish({"pathMarker.csv": EMAIL})
        self.assertIn(blob, self.check().section("Still open"))
        self.publish({"pathMarker.csv": "email\n"})
        clean = self.check()
        self.assertIn(blob, clean.section("No longer found"))
        self.assertEqual(json.loads(clean.saved)["findings"], [])
        self.assertEqual(json.loads(clean.saved)["format"], 3)

    def test_uses_the_right_file_after_a_swap_and_a_move(self):
        self.publish({"a.csv": EMAIL, "b.csv": "email\n"})
        old = json.loads(self.check().saved)["findings"][0]["unit"]
        self.publish({"a.csv": "email\n", "b.csv": EMAIL})
        swapped = self.check()
        self.assertIn("possible contact export", swapped.section("New"))
        self.assertIn("possible contact export", swapped.section("No longer found"))
        self.assertNotEqual(json.loads(swapped.saved)["findings"][0]["unit"], old)
        self.publish({"c.csv": EMAIL}, remove=["b.csv"])
        self.assertIn("possible contact export", self.check().section("Still open"))

    def test_accounts_for_invalid_files_and_links_without_naming_them(self):
        (self.repo / "pathMarker-link.csv").symlink_to("pathMarker.txt")
        (self.repo / "pathMarker-bytes.tsv").write_bytes(b"headerMarker\n\xff")
        self.publish({
            "pathMarker.txt": EMAIL, "pathMarker-zero.csv": "email\n\x00", "pathMarker-cols.csv": "email\nx,y\n",
            "pathMarker-lfs.csv": "version https://git-lfs.github.com/spec/v1\noid sha256:abc\nsize 200\n",
            "pathMarker-big.csv": "x" * (1024 * 1024 + 1),
        })
        report = self.check()
        self.assertEqual(report.verdict, "Incomplete")
        self.assertIn("0 of 6", report.section("Checked"))
        for reason in ("UTF-8", "symbolic link", "Git LFS", "1 MiB"):
            self.assertIn(reason, report.section("Not checked"))
        self.assert_private(report)

    def test_accepts_only_the_named_copy_until_its_contents_change(self):
        self.publish({"pathMarker.csv": EMAIL, "z.csv": EMAIL})
        entries = re.findall(r"`(contacts:[0-9a-f]+:[0-9a-f]+)`", self.check().section("New"))
        self.assertEqual(len(set(entries)), 2)
        self.publish({".repo-security-checkup-ignore": entries[0] + " # invented example\ncontacts:bad\n"})
        accepted = self.check()
        self.assertIn(entries[0], accepted.section("Newly suppressed"))
        self.assertIn(entries[1], accepted.section("Still open"))
        self.assertIn("1 line(s)", accepted.section("Checked"))
        self.assertIn(entries[0], self.check().section("Suppressed"))
        self.publish({"pathMarker.csv": EMAIL + "x,y\n", "z.csv": EMAIL + "x,y\n"})
        changed = self.check()
        self.assertEqual(changed.section("New").count("possible contact export"), 2)
        self.assertEqual(changed.section("Suppressed"), "")
        self.assert_private(changed)

    def test_limits_the_number_and_total_size_of_files_read(self):
        self.publish({"a.csv": EMAIL, "b.tsv": PHONE, "c.csv": EMAIL})
        source = Source(self.repo, self.repo / ".git")
        with mock.patch.object(contacts, "MAX_FILES", 2), mock.patch.object(contacts, "MAX_TOTAL", len(EMAIL.encode())):
            units, found = contacts.run(source, self.box)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].unit, units[0].name)
        self.assertIn("total", units[1].reason)
        self.assertIn("first", units[2].reason)

    def test_reads_only_local_objects_and_does_no_work_without_exports(self):
        self.publish({"pathMarker.txt": EMAIL})
        source = Source(self.repo, self.repo / ".git")
        with mock.patch.object(tools, "git", side_effect=AssertionError):
            self.assertEqual(contacts.run(source, self.box), ([], []))
        self.publish({"a.csv": EMAIL, "b.tsv": PHONE})
        source = Source(self.repo, self.repo / ".git")
        with mock.patch.object(tools, "git", wraps=tools.git) as calls:
            self.assertEqual(len(contacts.run(source, self.box)[1]), 2)
        self.assertEqual(len(calls.call_args_list), 2)
        for call in calls.call_args_list:
            self.assertEqual(call.kwargs["extra_env"]["GIT_NO_LAZY_FETCH"], "1")
            self.assertEqual(call.kwargs["extra_env"]["GIT_ALLOW_PROTOCOL"], "")

    def test_rejects_mismatched_or_incomplete_git_replies(self):
        self.publish({"a.csv": EMAIL, "b.tsv": PHONE})
        source = Source(self.repo, self.repo / ".git")
        git = tools.git

        def reordered(args, **kwargs):
            if args[-1] == "--batch":
                kwargs["stdin"] = b"".join(reversed(kwargs["stdin"].splitlines(keepends=True)))
            return git(args, **kwargs)

        for failure in (reordered, lambda *a, **kw: tools.Result(1, b"", "pathMarker")):
            with mock.patch.object(tools, "git", side_effect=failure):
                units, found = contacts.run(source, self.box)
            self.assertEqual(found, [])
            self.assertEqual([u.checked for u in units], [False, False])
            self.assertNotIn("pathMarker", str(units))

        def truncated(args, **kwargs):
            reply = git(args, **kwargs)
            if args[-1] == "--batch":
                return reply._replace(stdout=reply.stdout[:-1])
            return reply

        with mock.patch.object(tools, "git", side_effect=truncated):
            units, found = contacts.run(source, self.box)
        self.assertEqual([u.checked for u in units], [True, False])
        self.assertEqual([f.unit for f in found], [units[0].name])
        self.assertEqual(len(contacts.run(source, self.box)[1]), 2)
