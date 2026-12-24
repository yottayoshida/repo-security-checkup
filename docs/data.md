# What leaves your computer, and what is saved

## What leaves your computer

- osv-scanner downloads whole vulnerability lists from Google's OSV storage and compares them locally. The names of your packages are not sent.
- zizmor asks GitHub about the actions your workflows use, with your GitHub sign-in (`GH_TOKEN`, `GITHUB_TOKEN`, or `gh auth token`). The token is given to zizmor only.
- git asks your remote which commit is the latest.
- Claude reads the report, so its text becomes part of your conversation. The report holds file names, package names, job names and line numbers, not the contents of your files. When Claude then opens files of the repository to explain or fix a problem, their contents become part of the conversation too.

## What is saved

The last result is saved in `.git/repo-security-checkup/`, readable only by you. It holds what the report holds. It is never committed or pushed, it is shared by all worktrees of the clone, and it disappears with the clone.

The two tools also keep files of their own outside the repository: osv-scanner its vulnerability lists, zizmor its answers from GitHub.

If you build container images with `COPY . .`, keep `.git` in `.dockerignore`.

To start over, move that folder away.
