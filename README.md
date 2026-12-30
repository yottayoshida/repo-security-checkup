# repo-security-checkup

A Claude Code plugin that checks your own repository for security problems, and tells you what changed since the last checkup.

A repository can become unsafe without a new commit, when someone finds a vulnerability in a package you already use. Other problems are easy to miss: a key in an old commit, a private file in a published package, or a GitHub setting that is off. One command looks for all of these, and lists what it could not check, and why. You start each checkup yourself, and after 30 days you get a reminder.

## Demo

The second checkup of a small sample repository, shortened. It found a Slack token in `notify.py`, and the vulnerable `idna` is gone:

```text
# Security checkup: example/shop

**Act now** · 2 open (1 new, 0 not rechecked, 0 file gone) · 1 not checked · 0 suppressed (0 new)

## New

- **high** `slack-bot-token`: `a610e42c4d45976c782d45b87540e454fd8111a8:notify.py:slack-bot-token:1`

## Still open

- **high** `dangerous-triggers` in `.github/workflows/label.yml:1`: use of fundamentally insecure workflow trigger, open since 2026-12-25 <https://docs.zizmor.sh/audits/#dangerous-triggers>

## No longer found

- **high** `idna 3.6` in `requirements.txt`: GHSA-jjg7-2v4v-x38h (fixed in 3.7), GHSA-65pc-fj4g-8rjx (fixed in 3.15) <https://osv.dev/GHSA-jjg7-2v4v-x38h>

## Not checked

- `docs/requirements.txt`: 1 line(s) do not pin an exact version
```

The full report also lists what was checked, and what the plugin never checks. Claude explains it in your language, starts with what to do first, and helps you fix what you pick ([what the words mean](docs/report.md)).

## Quick start

On macOS or Linux, install the tools, and sign in so it can read your GitHub settings:

```bash
brew install osv-scanner zizmor gitleaks gh
gh auth login
```

Start Claude Code 2.1.275 or later in your repository, and type these in turn:

```text
/plugin install repo-security-checkup --marketplace yottayoshida/repo-security-checkup
/repo-security-checkup
```

The first checkup downloads up to a few hundred megabytes of vulnerability lists, and can take ten minutes. You also need Python 3.9 or later, and a remote named `origin` ([full list](docs/coverage.md#what-it-needs)).

For current counts, use `/repo-security-checkup --preview`. The [preview](docs/report.md#preview-current-counts) runs the usual checks and can contact the same services. It saves no result and leaves reminders unchanged.

To see what changed at the last checkup in this clone, type `/repo-security-checkup:last`. For another clone, use `/repo-security-checkup --last <folder>`. The [saved summary](docs/report.md#read-the-last-summary) shows changes and gaps by check, what caused **Act now**, and the GitHub Actions setting at the time. Reading it runs no checks and leaves the next comparison and reminders unchanged.

## What it checks

| Place | What it looks for | Tool |
|---|---|---|
| Dependencies | Versions in your lockfiles with a known vulnerability, marked if [used in attacks](docs/coverage.md#used-in-attacks) | [osv-scanner](https://google.github.io/osv-scanner/) and CISA's list |
| Install scripts | npm packages that, going by the lockfile, can now run a script when installed and could not before | the plugin itself |
| Versions outside lockfiles | Versions of Node.js, dated Debian and Ubuntu packages and container images that are pinned and miss security updates, and certificates that an image trusts | the plugin itself and the lists of [Node.js](https://nodejs.org) |
| GitHub Actions | Mistakes in workflows that could let others run code or read your secrets | [zizmor](https://docs.zizmor.sh) |
| Files for AI coding tools | Hooks and MCP servers that run a download or an unpinned package, permission to run any command, hidden text | the plugin itself |
| Git history | Keys and tokens on every branch and tag, also those removed later | [gitleaks](https://github.com/gitleaks/gitleaks) |
| [Contact exports](docs/coverage.md#contact-exports) | CSV and TSV files with possible email addresses or phone numbers on the default branch | the plugin itself, locally |
| Published packages | Keys and private files in the latest version on npm, crates.io and PyPI, and, except on PyPI, new publishers and versions without a tag or commit, if the repository is public on GitHub | gitleaks and the plugin itself |
| Changelogs and advisories | Fixes for a vulnerability that are in no release yet, advisories that are still a draft, private reports that nobody answered | the plugin itself and gh |
| Open issues | In a public repository, text that tells everybody about a hole, and not that a release with the fix is out | Claude reads it, and the plugin keeps the list of what was read |
| GitHub settings | Protections that are off, workflows in a repository with Actions disabled, deploy keys that can write, unsafe webhooks. GitHub shows most of these only to an admin | [gh](https://cli.github.com) |

It checks what is on the remote, not unpushed changes. It changes nothing in your files or settings, never runs the code it looks at, and never shows the value of a key. A full checkup saves the result in `.git` on your computer. Claude reads the report, so its text becomes part of your conversation ([what leaves your computer](docs/data.md)).

It does not look for vulnerabilities in your own code. For that, use Anthropic's [Claude Security plugin](https://code.claude.com/docs/en/claude-security).

## What it adds to the tools you have

Keep Dependabot alerts and secret scanning on. This plugin tells you when they are off, and adds:

- **It remembers.** You get one report, compared with the last one. A problem stays open until a checkup looks at the same place again and no longer finds it. A file that was renamed or cannot be read does not count as fixed.
- **It says what was skipped.** A scanner can skip a file without an error. This plugin tests the scanners in every run with a known problem, and lists what could not be checked, with the reason.
- **It reminds you.** 30 days after the last checkup, you see a reminder when you start Claude Code in a terminal, in any folder. You can [change the number of days or switch it off](docs/report.md#reminders).

## Docs

- [Reading the report](docs/report.md): the results, the reminders, and how to live with a problem
- [What is checked, and what is not](docs/coverage.md): every kind of file, package and setting, and the limits
- [What leaves your computer, and what is saved](docs/data.md)

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
