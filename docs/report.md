# Reading the report

## The result

| Result | Meaning |
|---|---|
| **Act now** | A problem rated high or critical is open |
| **Review** | Other problems are open, including those without a rating |
| **Incomplete** | Nothing is open in what was checked, but something could not be checked, or an earlier problem could not be rechecked because its file could not be read or is gone |
| **Clear** | Everything the plugin recognises was checked, and nothing is open |
| **Nothing to check** | The default branch holds no dependency file or workflow that the plugin recognises, or only project files that declare no dependencies |

The line next to the result counts what is open, what was not checked and what was suppressed, whatever the result is.

## The sections

| Section | Meaning |
|---|---|
| New | Not in the last checkup |
| Still open | Also in the last checkup, including problems that moved to another file |
| Not rechecked | Found earlier, but this run could not confirm that it is fixed. It stays open |
| File gone | Found earlier in a file that is no longer among the files the plugin checks. It stays open, because the file may only have been renamed |
| No longer found | Found earlier; this run looked at the same file again and did not find it |
| Newly suppressed | Hidden by your own `osv-scanner.toml`, `zizmor.yml` or ignore comments, and not listed as suppressed before |
| Suppressed | Hidden the same way, and already listed as suppressed in the last checkup |
| Not checked | Files that could not be checked, or only in part, with the reason |
| Checked | The files that were fully checked, and with which version of each tool |

## When you removed a file on purpose

The plugin cannot tell a removed file from one that was renamed to something it does not recognise, so the problems of both stay under **File gone**. To close them, start over: move the folder `.git/repo-security-checkup/` away. The next checkup is then a first one. It forgets the earlier dates and everything that was not rechecked, so look at **Not rechecked** before you do it.

## Living with a problem

Use the settings of the tool that found it, with a written reason: `osv-scanner.toml` beside the lockfile ([format](https://google.github.io/osv-scanner/configuration/)), or `zizmor.yml` or a `# zizmor: ignore[rule]` comment ([format](https://docs.zizmor.sh/usage/#ignoring-results)). The problem then moves to **Newly suppressed**, and from the next checkup on to **Suppressed**. It is still counted, and it no longer affects the result.

## Limits of the comparison

- A workflow problem is recognised by its rule, its job and its order in the job, because line numbers change. When you fix or hide one problem and add another one that breaks the same rule in the same file, the report can take the new one for the old one: it then shows the older date, or lists a newly hidden problem under **Suppressed**. The number of open problems is right.
- When a file disappears and the same problem turns up in another file in the same checkup, it counts as moved and stays open there. For a package the same advisory has to turn up, for a workflow the same rule in a job of the same name, for an `action.yml` the same rule.
