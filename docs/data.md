# What leaves your computer, and what is saved

## What leaves your computer

- osv-scanner downloads whole vulnerability lists from Google's OSV storage and compares them locally. The names of your packages are not sent.
- zizmor asks GitHub about the actions your workflows use, with your GitHub sign-in (`GH_TOKEN`, `GITHUB_TOKEN`, or `gh auth token`). The token is given to zizmor and gh only.
- gh asks GitHub for the settings of the repository that the remote `origin` names, with the same sign-in. It only sends read requests, and they hold nothing but the name of the repository, its default branch and the numbers of its rulesets. The usage data that gh sends by default is switched off for these calls.
- git asks your remote for its branches and tags.
- gitleaks works on your computer only. It is told to leave out the value of every key it finds, and nobody tests whether a key still works.
- Claude reads the report, so its text becomes part of your conversation. The report holds file names, package names, job names, commits and line numbers, not the contents of your files. For a key, that means the place and the kind, never the value. If the file that holds it has a name that looks like a key itself, the name is left out. For the settings on GitHub, it holds which ones are off, the numbers of webhooks and runners, and the numbers and titles of deploy keys that can write. GitHub's answers also hold the addresses of webhooks and the names of runners; those are never shown or saved, because an address can hold a secret. Other names are shown as they are. When Claude then opens files of the repository to explain or fix a problem, their contents become part of the conversation too.

## What is saved

The last result is saved in `.git/repo-security-checkup/`, readable only by you. It holds what the report holds. It is never committed or pushed, it is shared by all worktrees of the clone, and it disappears with the clone.

Two of the tools also keep files of their own outside the repository: osv-scanner its vulnerability lists, zizmor its answers from GitHub.

While the checkup runs, the tools work in a temporary folder that only you can read. If you kill it, that folder can stay behind.

If you build container images with `COPY . .`, keep `.git` in `.dockerignore`.

To start over, move that folder away.
