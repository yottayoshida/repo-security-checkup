from __future__ import annotations

import re
import unittest

from helpers import RISKY_WORKFLOW, SAFE_WORKFLOW, CheckupTest

PATH = ".github/workflows/ci.yml"
RISKY_ACTION = (
    "name: x\ndescription: x\ninputs:\n  title:\n    description: x\nruns:\n  using: composite\n  steps:\n"
    "    - shell: bash\n      run: echo ${{ inputs.title }}\n"
)


class EarlierProblems(CheckupTest):
    def setUp(self):
        super().setUp()
        self.publish({PATH: RISKY_WORKFLOW})
        self.assertIn("`dangerous-triggers`", self.check().section("New"))

    def assert_kept_then_still_open(self, report, reason):
        self.assertIn("`dangerous-triggers`", report.section("Not rechecked"))
        self.assertEqual(report.section("No longer found"), "")
        self.assertIn(reason, report.section("Not checked"))
        self.publish({PATH: RISKY_WORKFLOW})
        self.assertIn("`dangerous-triggers`", self.check().section("Still open"))

    def test_stay_open_without_the_tool(self):
        self.assert_kept_then_still_open(self.check(PATH=self.toolbox("zizmor")), "not installed")

    def test_stay_open_when_the_tool_sees_nothing(self):
        self.assert_kept_then_still_open(self.check(PATH=self.toolbox(zizmor="#!/bin/sh\necho '[]'\n")), "missed the problems")

    def test_stay_open_when_the_workflow_breaks(self):
        self.publish({PATH: "on: push\njobs: [\n"})
        self.assert_kept_then_still_open(self.check(), "could not read this file")

    def test_stay_open_when_a_line_is_added_or_the_job_is_renamed(self):
        self.publish({PATH: RISKY_WORKFLOW.replace("name: risky", "name: risky\n# a note").replace("build:", "make:")})
        report = self.check()
        self.assertIn("`dangerous-triggers`", report.section("Still open"))
        self.assertEqual(report.section("New") + report.section("No longer found"), "")

    def test_are_no_longer_found_after_the_fix(self):
        self.publish({PATH: SAFE_WORKFLOW})
        report = self.check()
        self.assertIn("`dangerous-triggers`", report.section("No longer found"))
        self.assertEqual(report.verdict, "Clear")

    def test_are_suppressed_by_a_settings_file_or_a_comment(self):
        self.publish({".github/zizmor.yml": "rules:\n  dangerous-triggers:\n    disable: true\n"})
        by_file = self.check()
        self.publish({PATH: RISKY_WORKFLOW.replace("target", "target # zizmor: ignore[dangerous-triggers]")}, remove=[".github/zizmor.yml"])
        by_comment = self.check()
        self.assertIn("`dangerous-triggers`", by_file.section("Newly suppressed"))
        self.assertIn("`dangerous-triggers`", by_comment.section("Suppressed"))
        self.assertEqual(by_file.section("No longer found") + by_comment.section("No longer found"), "")


class RulesThatAskGitHub(CheckupTest):
    def test_find_known_vulnerable_actions_and_say_so_when_they_did_not_run(self):
        step = "- uses: tj-actions/changed-files@d6babd6899969df1a11d14c368283ea4436bca78"
        self.publish({PATH: SAFE_WORKFLOW.replace("- run: echo hello", step)})
        self.assertIn("`known-vulnerable-actions`", self.check().section("New"))

        signed_out = self.check(PATH=self.toolbox("gh"), GH_TOKEN="", GITHUB_TOKEN="")
        self.assertIn("`known-vulnerable-actions`", signed_out.section("Not rechecked"))
        self.assertIn("without the rules that ask GitHub", signed_out.section("Not checked"))


class WithoutAGitHubSignIn(CheckupTest):
    def test_a_fixed_problem_is_still_recognised_as_fixed(self):
        signed_out = {"PATH": self.toolbox("gh"), "GH_TOKEN": "", "GITHUB_TOKEN": ""}
        self.publish({PATH: RISKY_WORKFLOW})
        self.assertIn("`dangerous-triggers`", self.check(**signed_out).section("New"))
        self.publish({PATH: SAFE_WORKFLOW})
        report = self.check(**signed_out)
        self.assertIn("`dangerous-triggers`", report.section("No longer found"))
        self.assertEqual(report.verdict, "Incomplete")


class SeveralFiles(CheckupTest):
    def test_one_broken_workflow_does_not_hide_the_others(self):
        self.publish({PATH: RISKY_WORKFLOW, ".github/workflows/broken.yml": "on: push\njobs: [\n"})
        report = self.check()
        self.assertIn("`dangerous-triggers`", report.section("New"))
        self.assertIn("`.github/workflows/broken.yml`: zizmor could not read this file", report.section("Not checked"))
        self.assertIn("1 of 2 files", report.section("Checked"))


class AnActionThatGitHubDoesNotShow(CheckupTest):
    def test_leaves_the_rules_that_do_not_ask_github_working(self):
        hidden = RISKY_WORKFLOW.replace("- run: echo hello", "- uses: octocat/this-action-does-not-exist@v1")
        self.assertNotEqual(hidden, RISKY_WORKFLOW)
        self.publish({PATH: hidden, ".github/workflows/other.yml": SAFE_WORKFLOW})
        report = self.check()
        self.assertIn(f"`{PATH}:2`", report.section("New"))
        self.assertIn(f"`{PATH}`: checked without the rules that ask GitHub", report.section("Not checked"))
        self.assertIn("1 of 2 files fully checked: `.github/workflows/other.yml`", report.section("Checked"))


class ProblemsThatLookAlike(CheckupTest):
    ACTION = "      - uses: actions/checkout@v4\n"

    def workflow(self, steps, job="build"):
        return f"name: x\non: push\npermissions: {{}}\njobs:\n  {job}:\n    runs-on: ubuntu-latest\n    steps:\n{steps}"

    def test_keep_their_own_ratings_on_one_line(self):
        risky, harmless = "      - run: echo ${{ github.head_ref }}\n", "      - run: echo ${{ steps.x.outputs.y }}\n"
        self.publish({PATH: self.workflow(harmless + risky * 6).replace("on: push", "on: pull_request")})
        line = next(line for line in self.check().section("New").splitlines() if "`template-injection`" in line)
        self.assertTrue(line.startswith("- **high** `template-injection` in "), line)
        self.assertEqual(
            sorted(re.findall(r"`[^`]+:(\d+)` \((\w+)\)", line)), sorted([*((str(row), "high") for row in range(9, 15)), ("8", "info")]),
        )

    def test_name_a_place_once_and_say_how_many_are_there(self):
        self.publish({PATH: self.workflow("      - run: echo ${{ github.head_ref }} ${{ github.event.issue.title }}\n").replace("on: push", "on: pull_request")})
        line = next(line for line in self.check().section("New").splitlines() if "`template-injection`" in line)
        self.assertIn(f"in `{PATH}:8` (2 times): ", line)

    def test_a_new_one_is_not_mistaken_for_a_hidden_one(self):
        hidden = "      - uses: actions/setup-node@v4 # zizmor: ignore[unpinned-uses]\n"
        self.publish({PATH: self.workflow(hidden)})
        self.assertIn("`unpinned-uses`", self.check().section("Newly suppressed"))
        self.publish({PATH: self.workflow(hidden + self.ACTION)})
        report = self.check()
        self.assertIn(f"`unpinned-uses` in `{PATH}:9`", report.section("New"))
        self.assertIn(f"`unpinned-uses` in `{PATH}:8`", report.section("Suppressed"))
        self.assertEqual(report.section("Newly suppressed"), "")

    def test_one_moves_with_its_job_to_another_file_but_does_not_replace_that_of_another_job(self):
        self.publish({PATH: self.workflow(self.ACTION), ".github/workflows/old.yml": self.workflow(self.ACTION, "lint")})
        self.check()
        self.publish({
            ".github/workflows/build.yml": self.workflow(self.ACTION), ".github/workflows/other.yml": self.workflow(self.ACTION, "deploy"),
        }, remove=[PATH, ".github/workflows/old.yml"])
        report = self.check()
        self.assertIn("`unpinned-uses` in `.github/workflows/build.yml:8`", report.section("Still open"))
        self.assertIn("`unpinned-uses` in `.github/workflows/other.yml:8`", report.section("New"))
        self.assertIn("`unpinned-uses` in `.github/workflows/old.yml:8`", report.section("File gone"))


class OtherFiles(CheckupTest):
    def test_stay_open_when_their_folder_becomes_a_submodule(self):
        self.publish({"tools/setup/action.yml": RISKY_ACTION})
        self.assertIn("`tools/setup/action.yml:10`", self.check().section("New"))
        self.git("rm", "-q", "-r", "tools/setup")
        self.git("update-index", "--add", "--cacheinfo", f"160000,{self.git('rev-parse', 'HEAD')},tools/setup")
        self.publish_names({})
        report = self.check()
        self.assertIn("`tools/setup/action.yml:10`", report.section("File gone"))
        self.assertIn("`tools/setup`: a submodule", report.section("Not checked"))
        self.publish_names({b"other/action.yml": RISKY_ACTION})
        later = self.check()
        self.assertIn("`tools/setup/action.yml:10`", later.section("File gone"))
        self.assertIn("`other/action.yml:10`", later.section("New"))

    def test_composite_actions_and_dependabot_settings_are_checked(self):
        self.publish({
            "tools/setup/action.yml": RISKY_ACTION,
            ".github/dependabot.yml": "version: 2\nupdates:\n  - package-ecosystem: npm\n    directory: /\n    schedule:\n      interval: daily\n",
        })
        report = self.check()
        self.assertIn("`tools/setup/action.yml:10`", report.section("New"))
        self.assertIn("2 of 2 files", report.section("Checked"))


if __name__ == "__main__":
    unittest.main()
