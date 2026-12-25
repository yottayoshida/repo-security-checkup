# Reading the report

## The result

| Result | Meaning |
|---|---|
| **Act now** | A problem rated high or critical is open |
| **Review** | Other problems are open, including those without a rating |
| **Incomplete** | Nothing is open in what was checked, but something could not be checked, or an earlier problem could not be rechecked because its file or setting could not be read or is gone |
| **Clear** | Everything the plugin recognises was checked, and nothing is open. Under **Checked** you see what that was, also when there were no dependency files or workflows |

The line next to the result counts what is open, what was not checked and what was suppressed, whatever the result is.

## The sections

| Section | Meaning |
|---|---|
| New | Not in the last checkup |
| Still open | Also in the last checkup, including problems that moved to another file |
| Not rechecked | Found earlier, but this run could not confirm that it is fixed. It stays open. A key can also be listed here because its commit is no longer on any branch or tag, and a setting because the repository no longer has it, for example since it was made private |
| File gone | Found earlier in a file that is no longer among the files the plugin checks. It stays open, because the file may only have been renamed. A setting is listed here when the remote now names another repository |
| No longer found | Found earlier; this run looked at the same file, commit or setting again and did not find it. For a key this only means that the tools changed, because a commit never changes |
| Newly suppressed | Hidden by your own settings, lists or comments for osv-scanner, zizmor, gitleaks or this plugin, and not listed as suppressed before |
| Suppressed | Hidden the same way, and already listed as suppressed in the last checkup |
| Not checked | Files that could not be checked, or only in part, with the reason. Also the git history, when not all of it could be read, and the settings that GitHub did not show |
| Checked | The files that were fully checked, the number of commits that were read, the settings that were read, those that this repository does not have, and the version of each tool |

## When you removed a file on purpose

The plugin cannot tell a removed file from one that was renamed to something it does not recognise, so the problems of both stay under **File gone**. To close them, start over: move the folder `.git/repo-security-checkup/` away. The next checkup is then a first one. It forgets the earlier dates and everything that was not rechecked, so look at **Not rechecked** before you do it.

## When a key was found

A key in the history cannot be fixed by deleting it: everyone who has the history has the key. GitHub can also show a commit after its branch is gone.

1. **Revoke it** where it was issued, and make a new one. Check there whether someone used it.
2. **Then put its line on the ignore list.** The report gives each key as `commit:file:rule:line`. Copy that line into `.gitleaksignore` on your default branch. The key moves to **Newly suppressed**. This also works when the commit is no longer on any branch.

Do not do it in the other order: in a public repository, that list shows where the keys are.

If the report hides the file name because it looks like a key itself, or shows `?` or `…` for a part of it, the line does not work. Then exclude the commit in `.gitleaks.toml` instead, with `commits` under `[[allowlists]]`.

When gitleaks is wrong about many places, such as test data, exclude the folder in `.gitleaks.toml`. Such lines survive a rebase, which changes every commit id:

```toml
[extend]
useDefault = true

[[allowlists]]
paths = ['''^tests/golden/''']
```

Without `useDefault = true` the file is not used, because it would switch off all the usual rules. It is not used either when it sets `path` or `url`, or when it hides every GitHub token, because the plugin plants one to see that gitleaks works. The report says so.

## Living with a problem

For a dependency or a workflow, use the settings of the tool that found it, with a written reason: `osv-scanner.toml` beside the lockfile ([format](https://google.github.io/osv-scanner/configuration/)), or `zizmor.yml` or a `# zizmor: ignore[rule]` comment ([format](https://docs.zizmor.sh/usage/#ignoring-results)). The problem then moves to **Newly suppressed**, and from the next checkup on to **Suppressed**. It is still counted, and it no longer affects the result.

For a setting on GitHub, write its name from the report into a file `.repo-security-checkup-ignore` at the top of your default branch, with the reason after a `#`:

```text
dependabot-alerts   # Renovate does this here
deploy-keys:123456  # the robot that publishes the website
```

Deploy keys, webhooks and self-hosted runners need their number, so that one that is added later is not hidden with them. The number hides that key, webhook or runner whatever becomes of it, so look at it again when you change it. `force-push:bypass` accepts only that you can skip the rule yourself: if the rule itself disappears, that is a new problem. Under **Checked** you see how many lines were not used, and which ones hide nothing any more. The list hides problems only: a setting that could not be read is still listed as not checked. In a public repository everyone can read this file, and so which settings are off.

## Limits of the comparison

- A workflow problem is recognised by its rule, its job and its order in the job, because line numbers change. When you fix or hide one problem and add another one that breaks the same rule in the same file, the report can take the new one for the old one: it then shows the older date, or lists a newly hidden problem under **Suppressed**. The number of open problems is right.
- When a file disappears and the same problem turns up in another file in the same checkup, it counts as moved and stays open there. For a package the same advisory has to turn up, for a workflow the same rule in a job of the same name, for an `action.yml` the same rule.
- A setting on GitHub is followed when you rename the repository and change the address of the remote. If you also switch the setting on before the next checkup that can read it, the problem under the old name stays under **File gone**. When you delete the repository and make a new one at the same address, its settings are compared with those of the old one.
