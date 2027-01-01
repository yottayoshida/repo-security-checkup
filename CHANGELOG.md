# Changelog

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- `/repo-security-checkup:last` reads the saved summary for the current clone in Claude Code without loading the instructions for a fresh checkup.

### Changed

- `/repo-security-checkup --last` shows changes by check. When a report has both **New** and **Still open** problems, the **Act now** line counts urgent problems in each group by check. New summaries also show what the checkup knew about the GitHub Actions switch and which checks reported **No longer found**.
- Both `--last` and `/repo-security-checkup:last` skip loading the checks when they read a saved summary.
- The skill loads advice on skipped checks only when a full report needs it.

## [0.3.0] - 2026-12-29

The plugin now also finds problems outside the code and the lockfiles: open issues that tell everybody about a hole, fixes that are in no release yet, old versions of Node.js and of container images, and more settings on GitHub. With `--preview` and `--last` you see the counts without saving a new result.

If you have an earlier version, run `claude plugin update repo-security-checkup@repo-security-checkup`, and start Claude Code again. The next checkup can list problems as new that were there before, because the earlier versions did not look for them.

### Added

- `/repo-security-checkup --preview` runs the usual checks and shows current counts without saving a result or resetting the reminder.
- `/repo-security-checkup --last` shows the saved summary without running another checkup or resetting the reminder.
- A check for possible contact exports in CSV and TSV files. It points to the Git object so you can find the file in private.
- `actions-disabled` tells you when the default branch has workflows and GitHub Actions is off for the repository.
- `no-review`: when two or more people can push, it is a problem that a change can get into the default branch without an approval.
- `replaceable-releases`: in a public repository with releases, it is a problem that immutable releases are off.
- `old-runtime` and `ended-runtime`: a version of Node.js in a Dockerfile, a workflow or a version file is a problem when a later security release of its series is out, or when the series gets no security updates any more.
- `frozen-packages`, `no-updates` and `trusted-certificate`: it is a problem when a Dockerfile takes Debian or Ubuntu packages as they were on a day more than 30 days ago, builds on a pinned image that nothing updates, or makes the image trust a certificate from the repository.
- `unreleased-fix`: a fix that a changelog lists under Security, but in no released version yet, is a problem.
- `unpublished-advisory`: in a public repository, a security advisory that is still a draft is a problem when the version with the fix has a tag, or when nobody changed it for 30 days.
- `unanswered-report`: in a public repository, a vulnerability that somebody reported privately is a problem until somebody accepts or closes the report.
- `public-hole`: in a public repository, an open issue is a problem when it tells everybody about a hole, and not that a release with the fix is out. Claude reads every issue that is new or changed, and the report lists those that nobody has read.

### Changed

- A public repository with open issues is `Clear` only when somebody has read them. Claude does that as a part of the checkup. If you run the plugin without Claude, answer with `scripts/issues.py`.
- If you go back to 0.2.0 after a checkup that found an `unreleased-fix`, a `public-hole`, a possible contact export or one of the problems with a version outside a lockfile, it stops with an error and changes nothing.
- Guesses of `generic-api-key` start with the file that has the most lines with one, and the report says for each file how many lines that is. Files whose names are hidden come after them.

### Fixed

- Without admin rights on the repository, `force-push` and `dependabot-alerts` were always listed as not checked, although GitHub shows both to people who can push.

## [0.2.0] - 2026-12-28

The plugin now tells you when a version of your package was published that your repository does not know, and ten problems of 0.1.0 are fixed.

If you have 0.1.0, run `claude plugin update repo-security-checkup@repo-security-checkup`, and start Claude Code again.

### Added

- `unknown-version`: a new stable version of your package on npm or crates.io is a problem when the repository has no tag and no commit for it. Before, a version that somebody published with your own account looked like one of yours.

### Changed

- The saved result has a new form, and the one of 0.1.0 is still read. If you go back to 0.1.0 after a checkup, it stops with an error and changes nothing.

### Fixed

- In a clone that follows only some branches, the command in the error and in the report now gets the missing ones. `git fetch origin` did not, so the same message came back.
- After the 20th problem of one kind, the report still gives what you can put on the ignore list, up to about 10,000 characters at once. Before, it only counted them. It also names every advisory of a package and every place in a workflow, not only the first five. Guesses of the rule `generic-api-key` are still counted.
- When problems with different ratings share a line, each one shows its own.
- When the very first result cannot be saved, the error no longer says that the next checkup compares with an older one.
- Only one checkup of a clone runs at a time, also from several worktrees. Before, one that asked your remote earlier and ended later replaced the newer result with its older one. Version 0.1.0 does not know about this and can still do it.
- In a clone that keeps its data in another folder (`git clone --separate-git-dir`), the reminder no longer stops when you delete the worktree in which you made the last checkup. It goes on with any other folder in which you made a checkup or started Claude Code, from this version on. With several worktrees, it can now name another one than the last that you checked.
- A git that answers slowly no longer stops the reminder for all repositories.
- When the list for reminders cannot be read, the reminder still comes for the repository in which you start Claude Code. Before, there was only an error.
- The documents say where the last result is in a linked worktree and other clones without a `.git` folder, and that starting over counts for every worktree. They also say what `nothing to check` leaves open.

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

[Unreleased]: https://github.com/yottayoshida/repo-security-checkup/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/yottayoshida/repo-security-checkup/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/yottayoshida/repo-security-checkup/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/yottayoshida/repo-security-checkup/releases/tag/v0.1.0
