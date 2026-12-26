from __future__ import annotations

import json
import shutil
import unittest

from helpers import BUN_LOCK, FIXED_CRATE, NPM_MANIFEST, PNPM_LOCK, VULNERABLE_CRATE, CheckupTest, npm_lock

OUT_OF_REACH = {"HTTPS_PROXY": "http://127.0.0.1:9", "https_proxy": "http://127.0.0.1:9"}
IGNORE_TIME = '[[PackageOverrides]]\nname = "time"\necosystem = "crates.io"\nignore = true\nreason = "x"\n'


class EarlierProblems(CheckupTest):
    def setUp(self):
        super().setUp()
        self.publish({"Cargo.lock": VULNERABLE_CRATE})
        self.assertIn("time 0.1.42", self.check().section("New"))

    def assert_kept_then_still_open(self, report):
        self.assertIn("time 0.1.42", report.section("Not rechecked"))
        self.assertRegex(report.text, r"\*\* · [1-9]\d* open \(0 new, [1-9]\d* not rechecked, 0 file gone\)")
        self.assertEqual(report.section("No longer found"), "")
        self.assertIn("`Cargo.lock`", report.section("Not checked"))
        self.assertIn("time 0.1.42", self.check().section("Still open"))

    def test_stay_open_without_the_tool(self):
        self.assert_kept_then_still_open(self.check(PATH=self.toolbox("osv-scanner")))

    def test_stay_open_when_the_vulnerability_list_cannot_be_refreshed(self):
        self.assert_kept_then_still_open(self.check(**OUT_OF_REACH))

    def test_stay_open_when_the_tool_sees_nothing(self):
        blind = '#!/bin/sh\necho \'{"results": []}\'\n'
        report = self.check(PATH=self.toolbox(osv_scanner=blind))
        self.assertIn("missed the known-vulnerable package", report.section("Not checked"))
        self.assert_kept_then_still_open(report)

    def test_stay_open_when_the_lockfile_breaks(self):
        self.publish({"Cargo.lock": "[[package\n"})
        report = self.check()
        self.assertIn("time 0.1.42", report.section("Not rechecked"))
        self.assertIn("could not read this file", report.section("Not checked"))

    def test_are_no_longer_found_after_the_update(self):
        self.publish({"Cargo.lock": FIXED_CRATE})
        report = self.check()
        self.assertIn("time 0.1.42", report.section("No longer found"))
        self.assertEqual(report.verdict, "Clear")


class HiddenProblems(CheckupTest):
    def test_are_suppressed_only_where_the_repository_hides_them(self):
        self.publish({"a/Cargo.lock": VULNERABLE_CRATE, "b/Cargo.lock": VULNERABLE_CRATE})
        self.check()
        self.publish({"a/osv-scanner.toml": IGNORE_TIME})
        report = self.check()
        self.assertIn("`a/Cargo.lock`", report.section("Newly suppressed"))
        self.assertNotIn("`b/Cargo.lock`", report.section("Newly suppressed"))
        self.assertIn("`b/Cargo.lock`", report.section("Still open"))
        self.assertEqual(report.section("No longer found"), "")

    def test_stay_open_when_the_run_with_the_repository_settings_fails(self):
        real = shutil.which("osv-scanner")
        fails = f'#!/bin/sh\ncase "$*" in *--config*|--version) exec "{real}" "$@";; esac\nexit 127\n'
        self.publish({"Cargo.lock": VULNERABLE_CRATE, "osv-scanner.toml": IGNORE_TIME})
        self.assertIn("time 0.1.42", self.check(PATH=self.toolbox(osv_scanner=fails)).section("New"))
        hidden = self.check()
        self.assertIn("time 0.1.42", hidden.section("Newly suppressed"))
        self.assertRegex(hidden.text, r"\*\*Clear\*\*.* [1-9]\d* suppressed \([1-9]\d* new\)")


class AMaliciousPackage(CheckupTest):
    def test_is_critical_when_the_lists_of_known_vulnerabilities_name_it(self):
        lock = json.loads(npm_lock())
        lock["packages"][""]["dependencies"] = {"twilio-npm": "1.0.1"}
        del lock["packages"]["node_modules/lodash"]
        lock["packages"]["node_modules/twilio-npm"] = {"version": "1.0.1"}
        self.publish({"package-lock.json": json.dumps(lock)})
        self.assertRegex(self.check().section("New"), r"\*\*critical\*\* `twilio-npm 1\.0\.1` .*: MAL-")


class MovedProblems(CheckupTest):
    def test_stay_open_after_a_change_of_package_manager_and_a_deleted_lockfile(self):
        self.publish({"app/package.json": NPM_MANIFEST, "app/package-lock.json": npm_lock()})
        self.assertIn("lodash 4.17.15", self.check().section("New"))

        self.publish({"app/pnpm-lock.yaml": PNPM_LOCK}, remove=["app/package-lock.json"])
        moved = self.check()
        self.assertIn("app/pnpm-lock.yaml", moved.section("Still open"))
        self.assertEqual(moved.section("No longer found") + moved.section("New"), "")

        self.publish(remove=["app/pnpm-lock.yaml"])
        unlocked = self.check()
        self.assertIn("lodash 4.17.15", unlocked.section("File gone"))
        self.assertIn("`app/package.json`: no lockfile", unlocked.section("Not checked"))
        self.assertEqual(unlocked.section("No longer found"), "")

    def test_stay_open_when_their_file_got_a_name_that_is_not_recognised(self):
        self.publish({"requirements.txt": "requests==2.19.0\n"})
        self.check()
        self.publish({"reqs.txt": "requests==2.19.0\n"}, remove=["requirements.txt"])
        for renamed in (self.check(), self.check()):
            self.assertIn("requests 2.19.0", renamed.section("File gone"))
            self.assertEqual(renamed.section("No longer found"), "")
            self.assertEqual(renamed.verdict, "Incomplete")
        self.publish({"requirements.txt": "requests==2.33.1\n"}, remove=["reqs.txt"])
        self.assertIn("requests 2.19.0", self.check().section("No longer found"))


class Requirements(CheckupTest):
    def test_without_exact_versions_are_not_called_checked(self):
        loose = "jinja2>=2.0\nflask\nidna @ https://example.com/idna.zip\n./vendored-1.0-py3-none-any.whl\n--pre -e git+https://example.com/x.git\n-e 'y @ git+https://example.com/y.git'\n--unknown x\n"
        self.publish({"requirements.txt": f"requests==2.19.0\n{loose}"})
        report = self.check()
        self.assertIn("requests 2.19.0", report.section("New"))
        self.assertNotIn("jinja2", report.section("New"))
        self.assertIn("`requirements.txt`: 7 line(s) do not pin", report.section("Not checked"))

        self.publish({"requirements.txt": "requests==2.33.1\njinja2>=2.0\n"})
        self.assertIn("requests 2.19.0", self.check().section("No longer found"))

    def test_that_are_pinned_are_checked_whatever_the_file_is_called(self):
        hashed = "idna==3.10 \\\n    --hash=sha256:aaaa\n# note\n-e .\ncertifi==2026.4.22 ; python_version >= '3.9'\n"
        self.publish({"requirements-dev.txt": hashed, "service.lock": "idna==3.10\n"})
        report = self.check()
        self.assertEqual(report.section("Not checked"), "")
        self.assertIn("2 of 2 files", report.section("Checked"))

    def test_are_followed_into_the_files_they_include(self):
        self.publish({"requirements.txt": "--pre -r deps/base.txt\n", "deps/base.txt": "-c ../pins/all.txt\nrequests==2.19.0\n"})
        report = self.check()
        self.assertIn("`deps/base.txt`", report.section("New"))
        self.assertIn("`deps/base.txt`: it includes a file that is not in the repository", report.section("Not checked"))
        self.assertNotIn("`requirements.txt`", report.section("Not checked"))


class FilesThatCannotBeFullyChecked(CheckupTest):
    def test_one_broken_file_does_not_hide_the_others(self):
        self.publish({"a/Cargo.lock": VULNERABLE_CRATE, "b/Cargo.lock": "[[package\n"})
        report = self.check()
        self.assertIn("`a/Cargo.lock`", report.section("New"))
        self.assertIn("`b/Cargo.lock`", report.section("Not checked"))

    def test_packages_that_do_not_come_from_a_registry_are_counted(self):
        lock = json.loads(npm_lock())
        lock["packages"]["node_modules/lp"] = {"version": "1.3.0", "resolved": "git+ssh://git@github.com/x/lp.git#abc"}
        pipfile = {"_meta": {}, "default": {"lp": {"git": "https://github.com/x/lp", "ref": "abc"}, "idna": {"version": "==3.10"}}, "develop": {}}
        composer = {"packages": [{"name": "x/lp", "version": "dev-main"}, {"name": "psr/log", "version": "3.0.2"}], "packages-dev": []}
        from_git = 'name = "lp"\nversion = "1.0.0"\nsource = "git+https://github.com/x/lp#abcdef0123456789abcdef0123456789abcdef01"\n'
        self.publish({
            "package.json": NPM_MANIFEST, "package-lock.json": json.dumps(lock),
            "Pipfile.lock": json.dumps(pipfile), "composer.lock": json.dumps(composer),
            "Cargo.lock": f"{FIXED_CRATE}\n[[package]]\n{from_git}",
        })
        report = self.check()
        self.assertIn("lodash 4.17.15", report.section("New"))
        for name in ("package-lock.json", "Pipfile.lock", "composer.lock", "Cargo.lock"):
            self.assertIn(f"`{name}`: 1 package(s) come straight from git or from a local file, or have no version", report.section("Not checked"))

    def test_packages_without_a_pinned_version_in_a_pipfile_lock_are_counted(self):
        loose = {f"loose{number}": {"version": version} for number, version in enumerate(("*", "", None, "==", ">=1.0"))}
        self.publish({"Pipfile.lock": json.dumps({"_meta": {}, "default": {**loose, "requests": {"version": "==2.19.0"}}, "develop": {}})})
        report = self.check()
        self.assertIn("requests 2.19.0", report.section("New"))
        self.assertIn("`Pipfile.lock`: 5 package(s) come straight from git or from a local file, or have no version", report.section("Not checked"))

    def test_packages_from_a_local_archive_are_not_called_checked(self):
        lock = json.loads(npm_lock())
        lock["packages"]["node_modules/lodash"]["resolved"] = "file:lodash-4.17.15.tgz"
        self.publish({"a/package.json": NPM_MANIFEST, "a/package-lock.json": npm_lock(), "b/package.json": NPM_MANIFEST, "b/pnpm-lock.yaml": PNPM_LOCK})
        self.assertIn("`lodash 4.17.15` in `a/package-lock.json`", self.check().section("New"))
        archive = "\n  'tar@file:tar-6.0.0.tgz':\n    resolution: {integrity: sha512-x, tarball: file:tar-6.0.0.tgz}\n    version: 6.0.0\n"
        self.publish({"a/package-lock.json": json.dumps(lock), "b/pnpm-lock.yaml": PNPM_LOCK.rstrip("\n") + "\n" + archive})
        report = self.check()
        self.assertIn("`a/package-lock.json`", report.section("Not rechecked"))
        for name in ("a/package-lock.json", "b/pnpm-lock.yaml"):
            self.assertIn(f"`{name}`: 1 package(s) come straight from git or from a local file", report.section("Not checked"))

    def test_the_indirect_dependencies_of_an_old_go_module_come_from_go_sum(self):
        checksum = "golang.org/x/net v0.1.0 h1:hZ/3BUoy5aId7sCpA/Tc5lt8DkFgdVS2onTpJsZ/fl0=\n"
        module = "module example.com/x\n\ngo 1.16\n\nrequire github.com/pkg/errors v0.9.1\n"
        self.publish({"go.mod": module, "go.sum": checksum})
        report = self.check()
        self.assertIn("`golang.org/x/net 0.1.0` in `go.mod`", report.section("New"))
        self.assertEqual(report.section("Not checked"), "")
        self.publish(remove=["go.sum"])
        report = self.check()
        self.assertIn("golang.org/x/net 0.1.0", report.section("Not rechecked"))
        self.assertIn("`go.mod`: there is no go.sum", report.section("Not checked"))

    def test_formats_and_places_the_plugin_cannot_read_are_listed(self):
        self.publish({"build.zig.zon": ".{}\n", "mystery.lock": "x\n", "real.lock": "x\n"})
        (self.repo / "Cargo.lock").symlink_to("real.lock")
        self.git("update-index", "--add", "--cacheinfo", f"160000,{self.git('rev-parse', 'HEAD')},vendor/thing")
        self.git("add", "Cargo.lock")
        self.git("commit", "-q", "-m", "link")
        self.git("push", "-q", "origin", "HEAD:main")
        report = self.check()
        for name in ("build.zig.zon", "mystery.lock", "Cargo.lock", "vendor/thing"):
            self.assertIn(f"`{name}`", report.section("Not checked"))
        self.assertEqual(report.verdict, "Incomplete")


class ProjectsWithoutTheirOwnLockfile(CheckupTest):
    def test_a_workspace_member_is_covered_but_a_project_named_like_a_package_is_not(self):
        crate = '[package]\nname = "{}"\nversion = "0.1.0"\npublish = false\n\n[dependencies]\nserde = "1"\n'
        project = '[project]\nname = "{}"\nclassifiers = ["Private :: Do Not Upload"]\ndependencies = ["idna"]\n'
        npm = json.loads(npm_lock())
        npm["packages"]["packages/member"] = {"name": "member", "version": "1.0.0"}
        uv = '\n[[package]]\nname = "{}"\nversion = "3.10"\nsource = {{ {} }}\n'
        self.publish({
            "npm/package-lock.json": json.dumps(npm),
            "npm/packages/member/package.json": NPM_MANIFEST, "npm/lodash/package.json": NPM_MANIFEST,
            "pnpm/pnpm-lock.yaml": PNPM_LOCK.replace("importers:\n", "importers:\n  packages/member: {}\n"),
            "pnpm/packages/member/package.json": NPM_MANIFEST, "pnpm/lodash/package.json": NPM_MANIFEST,
            "rust/Cargo.lock": FIXED_CRATE + '\n[[package]]\nname = "member"\nversion = "0.1.0"\n',
            "rust/member/Cargo.toml": crate.format("member"), "rust/time/Cargo.toml": crate.format("time"),
            "uv/uv.lock": "version = 1\n" + uv.format("member", 'editable = "packages/member"')
            + uv.format("idna", 'registry = "https://pypi.org/simple"'),
            "uv/packages/member/pyproject.toml": project.format("member"), "uv/idna/pyproject.toml": project.format("idna"),
            "yarn/yarn.lock": '# yarn lockfile v1\n\n\nlodash@4.17.15:\n  version "4.17.15"\n',
            "yarn/package.json": '{"private": true, "workspaces": ["packages/*"]}',
            "yarn/packages/member/package.json": NPM_MANIFEST, "yarn/packages/lodash/deep/package.json": NPM_MANIFEST,
            "yarn2/yarn.lock": '# yarn lockfile v1\n\n\nlodash@4.17.15:\n  version "4.17.15"\n',
            "yarn2/package.json": '{"private": true, "workspaces": ["packages/*", "!packages/left-out"]}',
            "yarn2/packages/left-out/package.json": NPM_MANIFEST,
            "bun/bun.lock": BUN_LOCK, "bun/packages/member/package.json": NPM_MANIFEST, "bun/packages/package.json": NPM_MANIFEST,
        })
        listed = self.check().section("Not checked")
        for stray in (
            "npm/lodash/package.json", "pnpm/lodash/package.json", "rust/time/Cargo.toml", "uv/idna/pyproject.toml",
            "yarn/packages/lodash/deep/package.json", "yarn2/packages/left-out/package.json", "bun/packages/package.json",
        ):
            self.assertIn(f"`{stray}`: no lockfile", listed)
        self.assertNotIn("member", listed)

    def test_a_manifest_that_is_nested_too_deeply_does_not_end_the_checkup(self):
        self.publish({
            "yarn.lock": '# yarn lockfile v1\n\n\nlodash@4.17.21:\n  version "4.17.21"\n',
            "package.json": '{"private": true, "workspaces": ' + "[" * 100_000 + "]" * 100_000 + "}",
            "packages/member/package.json": NPM_MANIFEST,
        })
        self.assertIn("`packages/member/package.json`: no lockfile", self.check().section("Not checked"))

    def test_a_requirements_file_covers_a_project_only_when_it_was_generated_from_it(self):
        project = '[project]\nname = "x"\ndependencies = ["idna"]\n'
        generated = "#\n# This file is autogenerated by pip-compile with Python 3.12\n#    pip-compile {}\n#\nidna==3.18\n"
        self.publish({
            "editable/pyproject.toml": project, "editable/requirements.txt": "-e .\n",
            "tools/pyproject.toml": project, "tools/requirements.txt": "certifi==2026.4.22\n",
            "other/pyproject.toml": project, "other/requirements.txt": generated.format("requirements.in"),
            "stranger/pyproject.toml": project, "stranger/requirements.txt": generated.format("../lib/pyproject.toml"),
            "locked/pyproject.toml": project, "locked/requirements.txt": generated.format("pyproject.toml"),
            "locked/root/pyproject.toml": project, "locked/root/requirements.txt": generated.format("locked/root/pyproject.toml"),
        })
        report = self.check()
        for folder in ("editable", "tools", "other", "stranger"):
            self.assertIn(f"`{folder}/pyproject.toml`: no lockfile", report.section("Not checked"))
        self.assertNotIn("locked/", report.section("Not checked"))

    def test_nothing_is_missing_when_no_dependencies_are_declared(self):
        self.publish({
            "package.json": '{"name": "x", "private": true}',
            "pyproject.toml": "[project]\nname = 'x'\nclassifiers = ['Private :: Do Not Upload']\ndependencies = []\n",
            "tool/package.json": '{"name": "y", "private": true}',
            "tool/package-lock.json": '{"name":"y","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"y"}}}',
            "go.mod": "module example.com/x\n\ngo 1.25.1\n",
        })
        self.assertEqual(self.check().verdict, "Clear")

    def test_dependencies_are_noticed_however_they_are_declared(self):
        declared = {
            "a/Cargo.toml": '[ dependencies ]\nserde = "1"\n', "b/Cargo.toml": 'dependencies.serde = "1"\n[package]\nname = "b"\n',
            "c/Cargo.toml": "[target.'cfg(unix)'.dependencies]\n# a note\n\nlibc = \"0.2\"\n",
            "d/pyproject.toml": "[tool.uv]\ndev-dependencies = ['idna']\n",
            "e/pyproject.toml": "[project]\ndependencies = [\n  # see [1]\n  'idna',\n]\n",
            "f/Pipfile": "[packages]\nidna = '*'\n", "g/setup.cfg": "[options]\ninstall_requires =\n  idna\n",
            "h/gems.rb": "gem 'nokogiri'\n",
        }
        self.publish({**declared, "none/Cargo.toml": '[package]\nname = "none"\ndescription = "Lists dependencies"\n\n[dependencies]\n\n[dev-dependencies]\n'})
        listed = self.check().section("Not checked")
        for name in declared:
            self.assertIn(f"`{name}`: no lockfile", listed)
        self.assertNotIn("none/", listed)

    def test_an_empty_lockfile_is_not_called_checked(self):
        empty = '{"name":"app","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"app"}}}'
        self.publish({"package.json": NPM_MANIFEST, "package-lock.json": empty})
        self.assertIn("found no packages in it", self.check().section("Not checked"))


if __name__ == "__main__":
    unittest.main()
