# What leaves your computer, and what is saved

## What leaves your computer

A [preview](report.md#preview-current-counts) can contact the same services as a full checkup. The preview becomes part of your conversation with Claude. It omits individual findings, file names, contact fields, and raw API replies.

- osv-scanner downloads whole vulnerability lists from Google's OSV storage and compares them locally. The names of the packages you depend on are not sent.
- When there is a problem in a dependency, also one that is suppressed, was not rechecked or whose file is gone, curl downloads the whole list of known exploited vulnerabilities of CISA from `raw.githubusercontent.com`, and the plugin compares it on your computer. The request is the same for every repository. It names no package, no vulnerability and no repository, and holds no sign-in, token or cookie. Because it is only made when there is such a problem, GitHub can tell that there is at least one, and by the address and the time it could connect that with the other requests of the checkup, which name your repository.
- curl asks github.com, without a sign-in, whether everyone can see the repository that the remote `origin` names. This happens only when a manifest names a package that could be published, when a problem in a published package is still open, or when an earlier checkup noted who published a package. For a private repository nothing more is asked, so only GitHub gets its name, and it knows that name already.
- If everyone can see it, curl asks npm, crates.io and PyPI about the packages that its manifests name, and downloads the version that people get by default. On npm it also asks for the list of all versions. Once a checkup has noted who published a package on npm or crates.io, curl asks about that package also when no manifest names it any more. As long as a problem in a published package is open, curl also asks about that package when no manifest names it any more, and whether the version with the problem is still there. When a registry gives another address on GitHub as the source, also of an older version, curl asks GitHub whether that repository was renamed. No sign-in, token or cookie is sent.
- For everything that curl does here, your `.curlrc` is not read, and redirects are not followed. Proxy settings from the environment are used.
- zizmor asks GitHub about the actions your workflows use, with your GitHub sign-in (`GH_TOKEN`, `GITHUB_TOKEN`, or `gh auth token`). The token is given to zizmor and gh only.
- gh asks GitHub for the settings of the repository that the remote `origin` names, with the same sign-in. It only sends read requests, and they hold nothing but the name of the repository, its default branch and the numbers of its rulesets. Of the people who can push, of the Dependabot alerts and of the releases, gh passes on only how many there are, so no name and no alert gets into the plugin. Of the security advisories of a public repository that are not public yet, it passes on only the number, the time of the last change, and the names of the packages with the versions that have the fix, never the title or the text. The usage data that gh sends by default is switched off for these calls.
- git asks your remote for its branches and tags. The versions of your published packages are compared with them, and with the commits in your clone, on your computer.
- The contact export check reads Git objects locally. It never sends rows to a service. Its report and saved findings use a hash of the path and the Git object ID. These let someone with a copy or a guess recognize a path or file. The check omits the original path, column names, and cell values. Other checks can still name the same file.
- To find install scripts, the plugin only reads your npm lockfiles. It asks no registry.
- gitleaks works on your computer only. It is told to leave out the value of every key it finds, and nobody tests whether a key still works.
- Claude reads the report, so its text becomes part of your conversation. Of an advisory or a report that is not public yet, that is the number, the link and the tag of the version with the fix. Of a fix in a changelog, it is the line number. The report holds file names, package names, job names, commits and line numbers, not the contents of your files. The names of files in your published packages are among them, and the names of the accounts and repositories that published them on npm and crates.io, as everyone can see them there. The answers of these registries also hold mail addresses and real names; those are never shown or saved. For a key, that means the place and the kind, never the value. If the file that holds it has a name that looks like a key itself, the name is left out. For a package that can run an install script, it holds the name and the version, but never the address it comes from or the command. For the settings on GitHub, it holds which ones are off, the numbers of webhooks and runners, and the numbers and titles of deploy keys that can write. GitHub's answers also hold the addresses of webhooks and the names of runners; those are never shown or saved, because an address can hold a secret. For a file for AI coding tools, it holds the kind of problem and the name of the server or hook, but never the command, the address or the text that was found. The name is left out if it looks like a key, or if gitleaks is not there to tell. Other names are shown as they are. When Claude then opens files of the repository to explain or fix a problem, their contents become part of the conversation too.

## What is saved

`--preview` takes the same lock as a full checkup and reads the last saved result if one exists. It saves no result and leaves the reminder list and dates unchanged. The tools can still update their own caches.

Each successful save includes the totals for each kind of change and the number of gaps per check for [the last summary](report.md#read-the-last-summary). The summary adds no file contents or file names. Reading it uses only local Git metadata and the saved result. If you ask Claude to read it, the summary enters your conversation.

The last result is saved in the folder `repo-security-checkup`, inside the one where git keeps the data of the clone, and only you can read it. Mostly that is `.git/repo-security-checkup/`. In a linked worktree, a submodule or a clone that keeps its data in another folder, `.git` is a file. There, this command prints the folder to look in:

`git rev-parse --path-format=absolute --git-common-dir`

The result holds what the report holds, the names of all npm packages that could already run a script at the first checkup, and, for each of your packages on npm and crates.io, one hash for every account, other repository and removed version that does not count as a problem, the time of the last compared version that is not an open problem, whether a workflow published that one, with or without proof, and the time of the last version that was compared with the tags and commits of the repository. The hashes keep the file short. They do not hide a name from someone who can guess it. It is never committed or pushed, it is shared by all worktrees of the clone, and it disappears when you delete the folder where git keeps the data.

Only one checkup of a clone runs at a time, also when they start in different worktrees, so an older result never replaces a newer one. The second one stops and says why. Clones that are apart do not wait for each other. This works with a lock on the folder with the git data. Where that folder cannot be locked, such as on some network drives, both run, and each says that this can happen. Nothing says so when the lock does not reach the other checkup. That can happen when it runs on another computer or in a container, and it always does with version 0.1.0, which does not look for the lock.

Every folder in which you ran a full checkup is listed in `~/.local/state/repo-security-checkup/`, so that the [reminder](report.md#reminders) can find it. The list holds nothing but those folders and, where the reminder needs them, others of the same clone in which you started Claude Code. It stays when you delete a clone or a worktree, or remove the plugin. You can delete it at any time. A repository is listed again after its next full checkup, or when you start Claude Code in it.

Two of the tools also keep files of their own outside the repository: osv-scanner its vulnerability lists, zizmor its answers from GitHub.

While the checkup runs, the tools work in a temporary folder that only you can read. If you kill it, that folder can stay behind.

If you build container images with `COPY . .`, keep `.git` in `.dockerignore`.

To start over, move [the folder with the last result](#what-is-saved) away. This starts over for every worktree of the clone. The next checkup then takes [some open problems](report.md#when-you-removed-a-file-on-purpose) as already known.

## What runs on its own

When you start or resume a session, one script of this plugin runs. It reads the list of folders, the `.git` file in each of them, and the date of each last result, and asks git which repository the current folder belongs to. If that repository has a last result but is not on the list, the script adds the folder. It also does so when the repository is on the list only with other folders and keeps its data outside of them. It asks nothing on the network. The reminder is shown to you and is not sent to Claude.

A checkup never starts on its own.
