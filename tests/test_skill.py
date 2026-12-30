import re
import unittest
from fnmatch import fnmatchcase
from pathlib import Path

PLUGIN = Path(__file__).resolve().parent.parent
SKILL = PLUGIN / "skills" / "repo-security-checkup"
INSTALLED = "/home/a/.claude/plugins/cache/repo-security-checkup/repo-security-checkup/1.0.0"


class TheSkill(unittest.TestCase):
    def test_only_the_saved_summary_command_is_allowed_in_the_manual_shortcut(self):
        _, head, body = (PLUGIN / "skills" / "last" / "SKILL.md").read_text("utf-8").split("---\n", 2)
        command = 'python3 -I "${CLAUDE_PLUGIN_ROOT}/scripts/checkup.py" --last'
        self.assertIn("name: last", head.splitlines())
        self.assertIn("disable-model-invocation: true", head.splitlines())
        self.assertEqual(head.split("allowed-tools:\n", 1)[1].splitlines(), [f"  - Bash({command})"])
        self.assertEqual(re.findall(r"```bash\n(.*?)\n```", body, re.S), [command])
        self.assertIn(f"```bash\n{command}\n```", (SKILL / "SKILL.md").read_text("utf-8"))
        self.assertIn("/repo-security-checkup --last [folder]", body.split("```bash")[0])

    def test_only_a_full_checkup_needs_the_guide_for_skipped_checks(self):
        text = (SKILL / "SKILL.md").read_text("utf-8")
        short, full = text.split("## Read the open issues before a full checkup", 1)
        guide = "references/not-checked.md"
        self.assertNotIn(guide, short)
        rules = [line for line in full.splitlines() if f"]({guide})" in line]
        self.assertEqual(len(rules), 1)
        for status in ("Not checked", "Not rechecked", "File gone"):
            self.assertIn(status, rules[0])
        advice = "**A tool is not installed**"
        self.assertNotIn(advice, text)
        self.assertIn(advice, (SKILL / guide).read_text("utf-8"))

    def test_reads_every_guide_that_it_links_to_without_asking_the_user(self):
        _, head, text = (SKILL / "SKILL.md").read_text("utf-8").split("---\n", 2)
        allowed = [f"/{path}" for path in re.findall(r"^  - Read\(//(.+)\)$", head, re.M)]
        guides = set(re.findall(r"\]\((references/[^)#]+)", text))
        self.assertEqual(guides, {f"references/{path.name}" for path in (SKILL / "references").iterdir()})
        for guide in guides:
            place = f"{INSTALLED}/{(SKILL / guide).relative_to(PLUGIN).as_posix()}"
            self.assertTrue(any(fnmatchcase(place, pattern) for pattern in allowed), guide)


if __name__ == "__main__":
    unittest.main()
