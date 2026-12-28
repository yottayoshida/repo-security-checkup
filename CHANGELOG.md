# Changelog

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- `unknown-version`: a new stable version of your package on npm or crates.io is a problem when the repository has no tag and no commit for it. Before, a version that somebody published with your own account looked like one of yours.

### Changed

- The saved result has a new form, and the one of 0.1.0 is still read. If you go back to 0.1.0 after a checkup, it stops with an error and changes nothing.

## [0.1.0] - 2026-12-28

The first release: one command that checks your own repository for security problems, and tells you what changed since the last checkup.

If you installed the plugin before this release, an update does not bring the new checks, because the version was 0.1.0 from the start. Run `claude plugin uninstall repo-security-checkup@repo-security-checkup`, and then `claude plugin install repo-security-checkup@repo-security-checkup`.

### Added

- `/repo-security-checkup` checks these, and compares the result with the last checkup:
  - Dependencies, with osv-scanner. Vulnerabilities that are on CISA's list of known exploited ones are marked.
  - npm lockfiles, for packages that can now run a script when installed.
  - GitHub Actions, with zizmor.
  - Files for AI coding tools: hooks, MCP servers, permissions and hidden text.
  - The git history of every branch and tag, for keys and tokens, with gitleaks.
  - Your packages on npm, crates.io and PyPI, for what should not be in them. Those on npm and crates.io also for versions that somebody else published, or that did not come from a workflow as before.
  - Twelve settings on GitHub, with gh.
- Clear means checked in this run. A lockfile, manifest, workflow, file for an AI coding tool, commit, GitHub setting or published package that the plugin recognises but could not look at is listed as not checked, with the reason.
- A problem found earlier stays open until a run looks at its file, commit, setting or package again, or at the file it moved to, and does not find it.
- A reminder: when you start or resume Claude Code in a terminal, in any folder, it tells you if a repository that you checked on this computer had its last checkup 30 or more days ago.

[Unreleased]: https://github.com/yottayoshida/repo-security-checkup/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/yottayoshida/repo-security-checkup/releases/tag/v0.1.0
