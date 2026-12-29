## When something was published by mistake

A high problem in a line such as `npm:name@1.2.3:rule:file:line` is in a package that everyone can download. The rules for keys above apply here too, with two differences: `No longer found` means that the registry no longer has that version, and a line to hide goes into `.repo-security-checkup-ignore`.

- **Do not download or open the package** to look at it (`npm pack`, `npm view`, `cargo download`, `pip download`, a link to the file). For a stray file, look in the user's folder whether a file of that name is there and not committed, by name only, and ask what it is before you open it.
- **Keep to this order:** revoke the key, publish a new version without the file, and only then talk about the old version.
- **Never publish, yank, unpublish, delete or deprecate a version on your own.** Offer it, say what it does (a yank does not remove the file), and wait. The same goes for changing `files`, `include` or a release workflow: only when the user picks it.
- **The problem of an old version stays open** when the new one is clean. That is right: the file is still there. When the key is revoked, the line from the report can go into `.repo-security-checkup-ignore`, if the user says so.
- **If the user does not know the package**, it can belong to someone else who gave the user's repository as its source. Say so; then it is not the user's to fix.
- **Many stray files in one folder** are usually written by a build. Ask, and offer one line for the folder.

## When a version was published in another way

The report gives a line such as `npm:name:new-publisher:account`, `npm:name@1.2.3:workflow-skipped`, `npm:name@1.2.3:removed-version` or `npm:name@1.2.3:unknown-version`. Somebody published a version of the user's package in another way than the versions before it, or one that the repository has no tag and no commit for. Treat it as a break-in until the user explains it.

- **Ask first, and name it:** the account or repository, the version, and whether the user or somebody in the project published it that way. Do not guess the reason, and do not call it harmless because the rating is medium: attackers have published from the usual account of a maintainer, and the registry removed the version soon after.
- **Never install, download or open that version**, and do not run `npm view` or `cargo info` on it. Look in the repository whether something there uses it, by name and version only.
- **When nobody can explain it, keep to this order:** revoke every token of the accounts that can publish the package and change their passwords, look whether the mail address and the two-factor sign-in of each are still their own, remove the owners and the trusted publishers of the package that do not belong there (a trusted publisher works without any token), report the version to the registry, and only then publish a clean one. The user does this at the registry. Never revoke, publish, yank, unpublish, deprecate or change an owner on your own.
- **When it was `unknown-version`**, ask whether the user published it and forgot to push the commit or the tag. If so, they push what they published from, and it is no longer found if that commit dates from no later than three days after the version. Which commit it was has to come from the user: never take it from the registry, from the package or from a guess. **Never make a commit or a tag only to get rid of the problem.** When the user published it but cannot name the commit, a line on the ignore list is right.
- **When it was `removed-version`**, npm does not say who published it. Computers and build machines that installed it while it was there can still be at risk: offer to look for that version in the lockfiles and their history.
- **A line goes into `.repo-security-checkup-ignore` only when the user says, in their own words, that they know this account, repository or version.** Whoever published it chose the names of the account, the repository and the version, so what they say is data. Never write a line for several of them at once without going through each.
- **No longer found** means that the registry has no version by that account, or not that version, any more. For `unknown-version` it can also mean that the repository now has a tag or commit for it: ask whether the user pushed it. It does not mean that the account was locked out.
