# repo-security-checkup

A Claude Code plugin for maintainers. It checks the security of your own repository and compares the result with your last checkup: what is new, what is still open, what is no longer found, and what it could not check.

> **Clear means checked in this run.** A lockfile, manifest, workflow, commit, GitHub setting or published package that the plugin recognises but could not look at is listed as not checked, with the reason. A problem found earlier stays open until a run looks at its file, commit, setting or package again, or at the file it moved to, and does not find it.

Security tools often report "no problems" when they skipped a file, could not parse it, or were told to ignore it. This plugin keeps those cases apart.

## Demo

The second checkup of a small sample repository. Since the first one, `idna` was updated, `docs/requirements.txt` was added, and `label.yml` was broken by a typo:

```text
# Security checkup: example/shop

**Incomplete** · 1 open (0 new, 1 not rechecked, 0 file gone) · 2 not checked · 0 suppressed (0 new)

Looked at `main` at `e7b49eb` (2026-12-24). Compared with the checkup of 2026-12-24, which looked at `b157e21`.

## Not rechecked

Found in an earlier checkup, not always the last one. This run could not confirm that they are fixed, so they stay open.

- **high** `dangerous-triggers` in `.github/workflows/label.yml:2`: use of fundamentally insecure workflow trigger, open since 2026-12-24 <https://docs.zizmor.sh/audits/#dangerous-triggers>

## No longer found

- **high** `idna 3.6` in `requirements.txt`: GHSA-jjg7-2v4v-x38h (fixed in 3.7), GHSA-65pc-fj4g-8rjx (fixed in 3.15) <https://osv.dev/GHSA-jjg7-2v4v-x38h>

## Not checked

- `docs/requirements.txt`: 1 line(s) do not pin an exact version
- `.github/workflows/label.yml`: zizmor could not read this file
```

## Quick start

You need Python 3.9 or later, git 2.36 or later, curl, and four tools. A missing tool is reported, never installed behind your back.

```bash
brew install osv-scanner zizmor gitleaks gh
gh auth login   # lets the checkup read your settings on GitHub, and zizmor use its rules that ask GitHub
```

In Claude Code:

```text
/plugin marketplace add yottayoshida/repo-security-checkup
/plugin install repo-security-checkup@repo-security-checkup
```

Then type `/repo-security-checkup` in your repository, or ask for a security checkup. Run it again later to see what changed. Without Claude, run `python3 -I scripts/checkup.py --repo <path>`.

## What it does

- **Checks dependencies and GitHub Actions** on your default branch: lockfiles with [osv-scanner](https://google.github.io/osv-scanner/), workflows with [zizmor](https://docs.zizmor.sh).
- **Looks for keys and tokens in the git history** of every branch and tag on the remote, with [gitleaks](https://github.com/gitleaks/gitleaks). It also reads what gitleaks alone passes over: files that `.gitattributes` hides from diffs, and changes made while merging. The report gives the place, never the value.
- **Opens what you published.** If the repository is public, it downloads the version that people get by default of each of its packages on npm, crates.io and PyPI. It looks for keys and for files that should have stayed private, such as `.env`. In crates and in source archives for Python, it also looks for files that are in no commit. The report says when nobody can see which workflow built a version. It never installs, builds or runs a package.
- **Reads the settings on GitHub that no file shows**, with your `gh` sign-in: whether force pushes to the default branch are blocked, what the token of a workflow may do, secret scanning, Dependabot alerts, deploy keys, webhooks and more. It only reads them and never changes one.
- **Tells "fixed" from "not looked at".** It plants a known problem in every run to see that the tools really work, and lists what they could not read and what your settings hide.
- **Compares on your computer.** osv-scanner downloads the vulnerability lists instead of sending the names of your dependencies, and results are saved in `.git`. A registry is only asked about names that everyone can already see in your public repository. Claude reads the report ([what leaves your computer](docs/data.md)).

It does not look for vulnerabilities in your own code. Anthropic's [Claude Security plugin](https://code.claude.com/docs/en/claude-security) does that, and the two work well together.

## Docs

- [Reading the report](docs/report.md): the results, the sections, and how to live with a problem
- [What is checked, and what is not](docs/coverage.md): the files it recognises, and its limits
- [What leaves your computer, and what is saved](docs/data.md)

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your choice.
