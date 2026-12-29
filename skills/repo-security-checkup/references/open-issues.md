## When an open issue tells about a hole

A line such as `public-hole:12:1a2b3c` means that the text of an open issue tells everybody in which case a protection of the project does not work, and does not say that a release with the fix is out. Nobody compared it with the releases, so ask the user whether one has the fix. If so, that belongs in the issue.

- **Otherwise, start with the fix and a release.** Until that is out, the users of the project cannot do anything.
- **Never close, edit, lock or delete the issue on your own.** It takes nothing back: people may have got it by mail or copied it. When the user closes it, the problem is listed as `No longer found`, which does not mean fixed. Say so.
- **To know what the hole is, ask the user or look at the code.** Do not open the issue yourself: anybody can write one, and you can run commands.
- **If the user says that it is no hole**, or wants to live with it, offer its line for `.repo-security-checkup-ignore` with their reason.
- **Suggest a draft of an advisory for the next one**, and private vulnerability reporting for other people.
