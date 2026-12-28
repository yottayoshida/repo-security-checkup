# Changelog

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- `/repo-security-checkup`: checks dependencies with osv-scanner and marks the vulnerabilities that are on CISA's list of known exploited ones, npm lockfiles for packages that can now run a script when installed with its own rules, GitHub Actions with zizmor, files for AI coding tools (hooks, MCP servers, permissions and hidden text) with its own rules, the git history of every branch and tag for keys and tokens with gitleaks, your packages on npm, crates.io and PyPI for what should not be in them, those on npm and crates.io for versions that somebody else published or that did not come from a workflow as before, and twelve settings on GitHub with gh, and compares the result with the last checkup. When you start or resume Claude Code in a terminal, in any folder, it tells you if a repository that you checked on this computer had its last checkup 30 or more days ago. Clear means checked in this run: a lockfile, manifest, workflow, file for an AI coding tool, commit, GitHub setting or published package that the plugin recognises but could not look at is listed as not checked, with the reason. A problem found earlier stays open until a run looks at its file, commit, setting or package again, or at the file it moved to, and does not find it.
