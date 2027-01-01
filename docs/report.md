# Reading the report

## Preview current counts

Run `/repo-security-checkup --preview` in Claude Code. You can add a folder after `--preview`. From the plugin checkout, run `python3 -I scripts/checkup.py --preview --repo <path>`. You cannot combine `--preview` with `--last`.

A preview runs the usual checks once and can [contact the same services](data.md#what-leaves-your-computer). It shows the commit, result, and changes since the last saved checkup. You get counts by check, including suppressed problems and gaps. Claude does not read [open issues](coverage.md#open-issues) for a preview, so those that are new or changed count as not checked. The total can stay the same when one problem is new and another is no longer found.

When the checked branch of a GitHub repository has workflows, the preview shows whether GitHub Actions is on or off for the repository. Unknown means the check could not verify the setting.

The preview saves no result and leaves reminders unchanged. For individual findings, run `/repo-security-checkup`. It checks again against the same saved result, so the findings may change. If you have never saved a result, both runs count as a first checkup.

## Read the last summary

In Claude Code, type `/repo-security-checkup:last` to read the summary for this clone. This manual shortcut skips the instructions for a fresh checkup. If you add anything after `:last`, it shows how to use `/repo-security-checkup --last [folder]` and stops without reading a result.

`/repo-security-checkup --last` still works in this clone. For another clone, add its folder, as in `/repo-security-checkup --last ../shop`.

Both `:last` and `--last` in Claude Code read the saved result locally and send the summary to Claude. To read it without Claude, run `python3 -I scripts/checkup.py --last --repo <path>` from the plugin checkout in a terminal.

The summary gives the saved time, repository, branch, commit, and result. A **Clear** result applies only to that earlier checkup. The remote, tools, and data sources may have changed since then.

For each check, you can see how many problems were new, still open, no longer found, or suppressed. The summary also counts newly suppressed problems and earlier problems under **File gone** or **Not rechecked**.

**Not checked** counts gaps in coverage. One unreadable file can account for one gap and several earlier problems under **Not rechecked**. Keep those counts separate.

The **Act now** line counts only confirmed problems that triggered that result. If the saved checkup had both **New** and **Still open** problems, each affected check shows both counts. Otherwise, each shows a single count.

For example, `Act now: GitHub settings (0 new, 1 still open)` means one problem from the previous checkup required action at the saved checkup. **New** means the problem was absent from the previous checkup. The counts cannot tell you when an existing problem became urgent.

For a GitHub repository, the summary says whether GitHub Actions was on or off at the time. Unknown means the checkup could not verify the switch. If the checked branch had no workflow files, the summary says so. It omits the switch where it does not apply. The switch says nothing about whether jobs passed.

Older summaries still show their totals. If a save lacks the Actions setting or the counts by check for **No longer found**, `--last` cannot recover them. A gap in GitHub settings alone cannot tell you how the switch was set.

Reading the [saved result](data.md#what-is-saved) runs no checks and leaves the comparison and reminder date alone. Worktrees of one clone share the last successful save. If a checkup is still running, you see the previous save. If the clone has no summary yet, run a full checkup once. Older results still work as the basis for comparison.

Use the normal command for a fresh report with individual findings. A full checkup updates the comparison. It cannot recreate an earlier report.

## The result

| Result | Meaning |
|---|---|
| **Act now** | A problem under **New** or **Still open** is rated high or critical, or marked `used in attacks` |
| **Review** | Only other problems are under **New** or **Still open**, including those without a rating |
| **Incomplete** | Nothing is open in what was checked, but something could not be checked, or an earlier problem could not be rechecked because its file, setting or package could not be read or is gone |
| **Clear** | Everything the plugin recognises was checked, and nothing is open. Under **Checked** you see what that was, also when there were no dependency files or workflows |

The line next to the result counts what is open, what was not checked, what was suppressed and, if there is any, what is marked `used in attacks`, whatever the result is.

`used in attacks` stands after the rating of a vulnerability that is on [CISA's list of known exploited vulnerabilities](coverage.md#used-in-attacks). Start with those, and with malicious packages (`MAL-...`). `(new)` after it means that the problem did not have the mark at the last checkup. It can still be an old problem that is used in attacks only now. A problem without the mark can be used in attacks too.

## The sections

| Section | Meaning |
|---|---|
| New | Not in the last checkup |
| Still open | Also in the last checkup, including problems that moved to another file |
| Not rechecked | Found earlier, but this run could not confirm that it is fixed. It stays open. A key can also be listed here because its commit is no longer on any branch or tag, a setting because the repository no longer has it, for example since it was made private, and an open issue because its text changed and nobody has read it since |
| File gone | Found earlier in a file that is no longer among the files the plugin checks. It stays open, because the file may only have been renamed. A setting or an open issue is listed here when the remote now names another repository |
| No longer found | Found earlier; this run looked at the same file, commit, setting or package again and did not find it. For a key in the history this only means that the tools changed, because a commit never changes. For a key in a published package it means that the registry no longer has that version. For an open issue it can also mean that somebody closed it, which does not fix anything |
| Newly suppressed | Hidden by your own settings, lists or comments for osv-scanner, zizmor, gitleaks or this plugin, and not listed as suppressed before |
| Suppressed | Hidden the same way, and already listed as suppressed in the last checkup |
| Not checked | Files that could not be checked, or only in part, with the reason. Also the git history, when not all of it could be read, the settings that GitHub did not show, the packages that could not be opened or asked about, the open issues that nobody has read, and CISA's list when it could not be used |
| Checked | The files that were fully checked, the number of commits that were read, the settings that were read, those that this repository does not have, the packages that were opened, those that were left out and why, the packages that could already run an install script at the first checkup, everyone who had published your packages at the first checkup that could read it, the date of CISA's list and how many problems are on it, the open issues in which no hole was seen, and the version of the tool behind each check. `nothing to check` means that there was nothing for that check to look at: no such file or package, for **Used in attacks** no known problem in a dependency, and for **GitHub settings** and **Open issues** no remote on GitHub. It does not say whether the tool is installed |
| Never checked by this plugin | What no checkup looks at, whatever the repository holds. **Clear** says nothing about these |

One line can hold several problems of the same package or workflow. It starts with the worst rating, and when the ratings differ, each problem has its own. Some kinds of problems can come in large numbers, such as `removed-version` and `stray-file`. The first ones have a line each, and the rest share one. That line gives what you would put on the ignore list, up to about 10,000 characters, and counts what is left. Once these are on the list, the next report gives more. The rest is only counted in **No longer found** and **Suppressed**, and everywhere for guesses of [`generic-api-key`](#when-a-key-was-found).

## Reminders

When the last saved checkup is 30 or more days old, you see this when you start or resume a session, in any folder.

```text
Security checkup due: ~/work/shop (last one 45 days ago), ~/work/site (last one 33 days ago).
Run /repo-security-checkup <folder>.
```

The five oldest are named and the rest are counted. A `?` in a name stands for a character that cannot be shown safely. A repository is no longer mentioned after its next successful save, whatever the result of that checkup is. Two clones of the same repository count separately, because each has its own last result.

- **Another number of days, or no reminders at all:** change `Days until a reminder` of this plugin in `/config`. `0` switches the reminder off.
- **No reminders for one repository:** move [the folder with its last result](data.md#what-is-saved) away. The next checkup there is then a first one, also in its other worktrees, so read the next section before you do it.
- **`its last result cannot be read`:** run the checkup there. It says what to do.
- **`could not be put on the list for reminders`:** the reminder comes only when you start Claude Code in that repository, until the script can write to `~/.local/state/repo-security-checkup/`.
- **`The list for reminders could not be read`:** until the script can read that folder, the reminder comes only when you start Claude Code in a repository that you checked, and only for that one.
- **Several worktrees:** the reminder names one of the folders in which you checked the repository. When you delete it, the reminder goes on with another one, and then with the main folder. In a clone that keeps its data in another folder (`git clone --separate-git-dir`), it can only go on with a folder in which you made a checkup, or started Claude Code after one.
- **Not mentioned:** a repository that was never checked, and one whose folder you moved or deleted. When you start Claude Code in its new folder, or in another worktree of it, it is found again.
- **A network drive that does not answer:** when a repository on the list is on it, the script is stopped after 10 seconds, and no reminder comes for any repository.
- **git does not answer within 3 seconds:** the folder in which you start Claude Code is not put on the list this time. If its repository is not on the list yet, no reminder comes for it.
- **Claude does not see the reminder.** Name the folder when you ask for the checkup.

The reminder is shown in the terminal. Other apps may not show it.

## When you removed a file on purpose

The plugin cannot tell a removed file from one that was renamed to something it does not recognise, so the problems of both stay under **File gone**. To close them, start over: move [the folder with the last result](data.md#what-is-saved) away. The next checkup is then a first one, in every worktree of the clone. It forgets the earlier dates and everything that was not rechecked, so look at **Not rechecked** before you do it. It also takes every package that can run an [install script](coverage.md#install-scripts) by then as already there, everyone who has published one of [your packages](coverage.md#published-packages) by then as known, and every version of them as it is by then. All of these include open problems.

## When a table may hold contact data

Each `contacts:` entry has a path hash and a Git object ID, separated by a colon. Use the last part to find the file.

1. In a separate terminal, run the `git ls-tree -r --full-tree` command from the finding anywhere in your clone. The output includes file names. Keep it out of the conversation.
2. Look for the object ID after the last colon. Identical copies share an ID. Review each copy privately.
3. If the file holds real personal data that should stay private, limit access and follow your team's process. Removing a file leaves earlier commits intact.

For a table that belongs in the repository, copy its full `contacts:` entry to [the ignore list](#living-with-a-problem). Use a reason that reveals no personal data. The entry applies only to that path and content. A change to either requires another review.

An unchanged file that moves can stay open. A new version with contact data gets a new finding. **No longer found** for the old version describes only the checked snapshot.

If an older version of the plugin cannot read a result with a contact export, use the newer plugin again. Keep the saved result in place so the next checkup can compare it.

## When a key was found

A key in the history cannot be fixed by deleting it: everyone who has the history has the key. GitHub can also show a commit after its branch is gone.

1. **Revoke it** where it was issued, and make a new one. Check there whether someone used it.
2. **Then put its line on the ignore list.** The report gives each key as `commit:file:rule:line`. Copy that line into `.gitleaksignore` on your default branch. The key moves to **Newly suppressed**. This also works when the commit is no longer on any branch.

Do not do it in the other order: in a public repository, that list shows where the keys are.

The rule `generic-api-key` only guesses, so it can find thousands of places. Guesses of `generic-api-key` start with the file that has the most lines with one, and the report says for each file how many lines that is. It names up to five of them, and those after the first 20 files are only counted. The same line in two commits counts twice. Files whose names are hidden are listed together after the first 20 files, however many lines they have, and files are listed as one when their names differ only after the first 159 characters, or only in characters that the report shows as `?`. Look at the places first. When they are not keys, exclude the folder instead, as described below.

If the report hides the file name because it looks like a key itself, or shows `?` or `…` for a part of it, the line does not work. Then exclude the commit in `.gitleaks.toml` instead, with `commits` under `[[allowlists]]`.

When gitleaks is wrong about many places, such as test data, exclude the folder in `.gitleaks.toml`. Such lines survive a rebase, which changes every commit id:

```toml
[extend]
useDefault = true

[[allowlists]]
paths = ['''^tests/golden/''']
```

Without `useDefault = true` the file is not used, because it would switch off all the usual rules. It is not used either when it sets `path` or `url`, or when it hides every GitHub token, because the plugin plants one to see that gitleaks works. The report says so.

## When something was published by mistake

Everyone can have a copy of what was published, also after you remove it.

1. **A key:** revoke it where it was issued, and make a new one. Do this first, and check there whether someone used it.
2. **Publish a new version** without the file. Say in the manifest what belongs in the package: `files` in `package.json`, `include` in `Cargo.toml`. A stray file is then **No longer found**.
3. **The old version** keeps its key or private file, so that problem stays open, also when newer versions are clean. It is **No longer found** only when the registry does not have the version any more. On PyPI you can delete a release. npm lets you unpublish a version only under certain conditions. crates.io lets you delete only a whole crate, under certain conditions, and `cargo yank` leaves the file where it is. So after revoking the key, put the line from the report on the ignore list.

Do not put the line there first: in a public repository, that list shows where the key is.

A version is not opened again to see whether a problem in it is still there, because its content cannot change. If gitleaks was wrong about it, the problem does not go away by itself when gitleaks gets better. Put its line on the ignore list.

`provenance` goes away when a workflow publishes the package with [trusted publishing](https://docs.npmjs.com/trusted-publishers) ([crates.io](https://crates.io/docs/trusted-publishing), [PyPI](https://docs.pypi.org/trusted-publishers/)) instead of a token on your computer. On PyPI every file also needs an [attestation](https://docs.pypi.org/attestations/).

## When a version came about in another way

`new-publisher`, `workflow-skipped` and `removed-version` mean that a version on npm or crates.io did not come from where the versions before it came from. `unknown-version` means that the repository has no tag and no commit for it ([the rules](coverage.md#published-packages)). Often there is a good reason: someone joined the project, you published by hand once, you changed the service that publishes, or you forgot to push. If nobody in the project can say what it was, treat it as a break-in:

1. **Do not install that version**, and do not open it on your computer.
2. **Shut the way in.** Revoke every token of the accounts that can publish the package, change their passwords, and look whether their mail address and two-factor sign-in are still their own. In the settings of the package, remove the owners and the trusted publishers that do not belong there: a trusted publisher needs no token, so it still works after all of them are revoked. If your own workflow published the version, look at what changed in it.
3. **Report the version** to the registry, and tell the people who use the package which one it is.
4. **Publish a clean version** when the way in is shut.

If there was a good reason, put the line from the report on the ignore list. A line with `new-publisher` counts for everything that this account or repository publishes, also later. One with `?@` and a version, and the other three, count for that version only. On crates.io, an account that gets another name comes up again, and the old line also counts for somebody who takes the old name later. After a version without a workflow that you accepted, the next one without is not a problem, until a workflow publishes again. While an older one is still open, it is.

**If you forgot to push** what you published, push it. An `unknown-version` is **No longer found** when the repository has the commit, or a tag on it, and the commit dates from no later than three days after the version was published. Use the commit that you know you published from. Do not take it from what the registry or the package says, because whoever published the version wrote that. If you do not know the commit, or it is newer than that, use the ignore list.

A version that you removed from npm yourself is reported too, unless the plugin had found a key or a private file in it and it was not an open `unknown-version`. A package that you gave to someone else is still looked at: accept the new owner with one line.

When `new-publisher` is **No longer found**, the registry has no version by that account any more. It can still be an owner of the package.

## When an open issue tells about a hole

A `public-hole` is an issue from which everybody can learn that a protection of your project does not work in some case ([how it is found](coverage.md#open-issues)).

1. **Fix it and release the version** before other work. Until then your users cannot do anything, and attackers can.
2. **Closing, editing or deleting the issue does not take it back.** People may have got it by mail or copied it. Closing it only takes it out of this report.
3. **Then say in the issue which version has the fix.** With a [security advisory](https://docs.github.com/en/code-security/security-advisories/working-with-repository-security-advisories/about-repository-security-advisories), the tools of your users find out too.
4. **For the next one**, use a draft of an advisory instead of an issue, and switch on private vulnerability reporting, so that others can do the same.

## Living with a problem

For a dependency or a workflow, use the settings of the tool that found it, with a written reason: `osv-scanner.toml` beside the lockfile ([format](https://google.github.io/osv-scanner/configuration/)), or `zizmor.yml` or a `# zizmor: ignore[rule]` comment ([format](https://docs.zizmor.sh/usage/#ignoring-results)). The problem then moves to **Newly suppressed**, and from the next checkup on to **Suppressed**. It is still counted, and it no longer affects the result.

For a setting on GitHub, write its name from the report into a file `.repo-security-checkup-ignore` at the top of your default branch, with the reason after a space and a `#`:

```text
dependabot-alerts   # Renovate does this here
deploy-keys:123456  # the robot that publishes the website
```

Deploy keys, webhooks and self-hosted runners need their number, so that one that is added later is not hidden with them. The number hides that key, webhook or runner whatever becomes of it, so look at it again when you change it. `force-push:bypass` accepts only that you can skip the rule yourself: if the rule itself disappears, that is a new problem. Under **Checked** you see how many lines were not used, and which ones hide nothing any more. The list hides problems only: a setting that could not be read is still listed as not checked. In a public repository everyone can read this file, and so which settings are off. For that reason `unpublished-advisory` and `unanswered-report` cannot be put there.

For an open issue, copy its line, such as `public-hole:12:1a2b3c`, into the same file. When the text of the issue changes, so do the last six characters, and it comes up again. They can also differ between two people, when GitHub does not show both of them [the same maintainers](coverage.md#open-issues).

For a published package, copy the line from the report into the same file:

```text
crates.io:mylib:stray-file:src/generated/        # written by build.rs before each release
npm:mytool:provenance                            # published by hand on purpose
npm:mytool@1.2.3:github-pat:dist/example.js:12   # revoked on 2026-12-01
npm:mytool:new-publisher:alice                   # joined the project in May
npm:mytool@1.3.0:workflow-skipped                # published by hand, the runner was down
npm:mytool@1.2.9:removed-version                 # we removed it, the build was broken
npm:mytool@1.4.1:unknown-version                 # I built it on my laptop and never committed the number
```

A line for a stray file can end with a folder and a `/`. It then hides everything in that folder. When files are added there, the report lists them under **Newly suppressed**. A key or a private file needs its full line, with the version, so that the same mistake in the next version is a new problem. If the report hides the file name because it looks like a key itself, the line needs the real name in its place. Write it only after that key is revoked too.

For a package that can run a script when it is installed, copy the line from the report, once you know what the script is for:

```text
install-script:sharp                     # fetches the image library it needs
not-an-archive:mytool:9f86d081884c7d65   # our own fork on GitHub
```

It counts for every npm lockfile in the repository, and for later versions of the package. It also hides the problem of a lockfile that you removed. `script-in-lockfile` ends with 16 characters that stand for the command, so another command is a new problem.

For a file for AI coding tools, copy the line from the report too:

```text
ai:.mcp.json:unpinned-package:1f3a5c7e9b0d2468   # we want the newest version here
```

The last part stands for what was found: the command with its arguments, the permission, the address, or the lines with hidden text. When that changes, the line no longer hides it, and you get a new problem to look at. The variables that a server gets in `env` are not part of it.

For a [version outside a lockfile](coverage.md#versions-outside-lockfiles), copy the line from the report as well:

```text
old-runtime:24.2.0                          # only for tests, never on a server
frozen-packages:20260101                    # this image has to stay the same for a year
trusted-certificate:docker/company-ca.crt   # the proxy of our office
no-updates                                  # a script of ours raises them every Monday
```

A line for Node.js ends with the security release that is missing, or with the series that has ended, so it does not hide the next one. A line counts for every file with that problem.

For a fix that is in no release yet, copy the line from the report, when there is a reason to wait:

```text
unreleased-fix:4c2d9a7b1e5f8036   # goes out with 2.0 next week
```

The last part stands for the name of the changelog and the words of the entry, so another fix is a new problem, and so is the same one when you change its words. Remove the line after the release: it would also hide a later entry with the same words.

## Limits of the comparison

- A problem in a file for AI coding tools is recognised by its rule and by exactly what was found. When you change such a command but not the problem in it, the old one is **No longer found** and the new one is **New**.
- A package that can run an install script is recognised by its rule and name, not by its version. When a package that npm already marked gets another script, nothing is reported.
- A workflow problem is recognised by its rule, its job and its order in the job, because line numbers change. When you fix or hide one problem and add another one that breaks the same rule in the same file, the report can take the new one for the old one: it then shows the older date, or lists a newly hidden problem under **Suppressed**. The number of open problems is right.
- A problem in a published package belongs to the name of the package, so it stays open when its manifest moves or disappears. When you rename the package, the registry is still asked about the old name as long as a problem under it is open. npm and crates.io are asked also after that, to see who publishes it.
- When a file disappears and the same problem turns up in another file in the same checkup, it counts as moved and stays open there. For a package the same advisory has to turn up, for a workflow the same rule in a job of the same name, for an `action.yml` the same rule.
- A setting on GitHub is followed when you rename the repository and change the address of the remote. If you also switch the setting on before the next checkup that can read it, the problem under the old name stays under **File gone**. When you delete the repository and make a new one at the same address, its settings are compared with those of the old one.
