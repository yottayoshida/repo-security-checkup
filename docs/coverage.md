# What is checked, and what is not

## How it avoids a false "clear"

- **It plants a known problem in every run.** Next to your files, the tools get a package, a workflow or a commit that is known to be bad. If they miss it, nothing from that run counts as checked. Nothing can be planted in your settings on GitHub, so there only the answers that are known to mean "on" or "off" count. Any other answer means not checked. Files for AI coding tools, and the install scripts in a lockfile, are read by the plugin itself, and a file with a part that it does not understand counts as not checked. For a published package, a key is planted at the end of every single file that gitleaks reads.
- **It checks what is on the remote**, as your clone last fetched it, not the files you are editing: the default branch, and for secrets every branch and tag. If the remote has moved on, the report says so.
- **It runs the tools with and without your settings.** What only your settings hide is listed as suppressed.
- **It lists what it cannot read:** broken files, formats it does not support, projects without a lockfile, requirements without an exact version, packages that come straight from git, npm and pnpm packages that come from a local archive, symbolic links, submodules, and files whose names differ only in upper and lower case. When a file could be checked only in part, the reason says so.

## Dependencies

Files are recognised by name.

- **Checked:** `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `Cargo.lock`, `uv.lock`, `poetry.lock`, `pdm.lock`, `Pipfile.lock`, `pylock.toml`, requirements and constraints files with the files they include, `go.mod`, `Gemfile.lock`, `gems.locked`, `composer.lock`
- **Reported as not checked:** the usual files of Maven, Gradle, sbt, .NET, Swift, CocoaPods, Dart, Elixir, Conan, vcpkg, Nix, Zig, Deno and Conda, and any other `*.lock` file

A dependency file with any other name is not noticed at all.

Packages are looked up by name and version only. The checkup does not look at where a package is downloaded from, so one that comes from a private registry, a URL or, outside npm and pnpm, a local archive is compared as if it were the public package of that name. In `composer.lock`, packages from git cannot be told apart from the others and are compared the same way.

A local folder that takes the place of a package counts as your own code and is not compared: `replace ... => ./net` in `go.mod`, a linked npm package, `./folder` in a requirements file.

A requirements file is checked for the packages it lists. What those packages pull in is only known if the file lists it too. Beside a `pyproject.toml`, `setup.py` or `setup.cfg` it counts as the lockfile only if pip-compile or uv generated it from that project, and extras or dependency groups that were left out of it are not noticed.

For a `go.mod` that names a Go version before 1.17, the indirect dependencies come from the `go.sum` beside it.

### Used in attacks

**`used in attacks`** in the report means that the vulnerability is on [CISA's list of known exploited vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (KEV). CISA is the cybersecurity agency of the United States. It puts a vulnerability on the list when there is reliable evidence that somebody used it in an attack or tried to, and when it has a CVE number and a known way to fix it. The mark says nothing about an attack on you.

- **What the mark changes:** the problem comes first in its section, on another line than those without the mark, and with its CVE number. It leads to **Act now** in the same way as a problem rated high, whatever its own rating is. That rating stays as it is. A problem that your settings hide, that was not rechecked or whose file is gone gets the mark too, but does not lead to **Act now**. When CISA takes a number off the list, the mark goes away.
- **A problem without the mark can be used in attacks too.** CISA lists only what it has evidence for, and nothing without a CVE number. Under **Checked** you see how many problems were compared, and how many have no such number. A malicious package (`MAL-...`) usually has none and then gets no mark, but it is always rated critical.
- **Can be missed:** when the advisory of a package calls the CVE number only related, not its own, there is no mark. `opencv-python` is an example: it brought a copy of libwebp with a vulnerability that is on the list. Such numbers are not used, because some of them belong to something else.
- **Reported as not checked:** the list, when curl is not installed, or when the list cannot be downloaded, is not in the known form, lacks a vulnerability that is always on it (Log4Shell), or is more than 45 days old. The marks of the last checkup then stay. When the only problems in dependencies are hidden ones and nothing else is open, this makes the result **Incomplete**, because nobody knows whether one of them is used in attacks by now.
- **Not checked:** whether the list really is what CISA wrote. The plugin takes it from [CISA's repository on GitHub](https://github.com/cisagov/kev-data) and relies on GitHub and https for that.
- **Only for dependencies:** problems from the other checks are not compared, because those checks give no CVE numbers. For an action with a known vulnerability, look at the rating.

## Install scripts

A package can run a script on your computer while it is installed, before you use it. That is how many malicious packages work. The checkup tells you when a package gets this ability. It reads every `package-lock.json` and `npm-shrinkwrap.json`, except below `node_modules`. It asks nobody and installs nothing.

| Name in the report | A problem when | Rated |
|---|---|---|
| `install-script` | npm has marked the package in the lockfile with `hasInstallScript` | medium |
| `not-an-archive` | The package comes from git, from a folder that npm copies, or from an address that is not clearly one of an archive. npm can then run its `prepare` script, and does not mark that in the lockfile | medium |
| `bundled-packages` | The package brings packages or a lockfile of its own. npm takes those from the package, so the lockfile can lack one that runs a script | medium |
| `script-in-lockfile` | A command is written into the lockfile itself. npm runs it, but never writes one there, so it was added in another way | high |

- **What is there at the first checkup is not a problem.** Most npm projects have a few such packages, for example `esbuild`. The report of that checkup names them all under **Checked**, and says that nobody has looked at them. Later reports name the first 20. From then on, a package that is not among them is a problem. A `script-in-lockfile` is always one, and so are the packages of a lockfile that could not be read at the first checkup or was added later, unless another lockfile already had them.
- **The names count for the whole repository**, not for each lockfile, and without the version. A name is dropped when no lockfile has it any more, so a package that comes back later is a problem. It is dropped only in a checkup that could read every npm lockfile in full.
- **The name is that of the package npm downloads**, also when the lockfile calls it something else. A package with an address outside the public npm registry has 16 more characters after its name. They stand for that address without its version, so the same name from somewhere else is another package. The address itself is never shown or saved, because it can hold a token.
- **Reported as not checked:** a lockfile that is not valid JSON, that holds the marks of a merge conflict, that npm 6 or older wrote, or that has a part in an unknown form. For a package without an address and a checksum, npm sometimes leaves out the mark, so that package is reported as not checked too, unless it lies below one that is reported as `bundled-packages`. The rest of the file is still looked at.
- **Not looked at:** what a script does, and a script that changes in a package that already had one; scripts in your own `package.json` files; `allowScripts` in `package.json`, by which npm can be told to run some of them only, as npm 12 does by default; a package in `package.json` that the lockfile lacks; and the lockfiles of pnpm, Yarn and Bun, `build.rs` of Rust crates, and `setup.py` of Python packages. Their current formats do not say which packages run something.
- **Can be missed:** a package that npm compiles because it holds a file `binding.gyp`, without a script of its own, has no mark. A `.npmrc` in the repository can send npm to another registry for the same names. A package from git keeps its name when only the commit changes, and GitHub can serve a commit of somebody's fork under the address of the original. When somebody removes a mark by hand, `npm ci` does not run the script, but a later `npm rebuild` does, and so does an install with `install-strategy=linked`.

## Versions outside lockfiles

What you pin outside a lockfile is a problem when it misses security updates: a version of Node.js, a dated snapshot of Debian or Ubuntu packages, and a container image that nothing keeps up to date. A certificate that an image trusts is listed here as well.

| Name in the report | A problem when | Rated |
|---|---|---|
| `old-runtime` | Node.js is pinned to a version, such as `24.1.0` or `24.1`, and a later security release of the same series is out that this version never becomes. The name ends with the newest of them, such as `old-runtime:24.2.0` | medium |
| `ended-runtime` | Node.js is pinned to a version of a series that gets no security updates any more, also when only the series is named, such as `20`. In a workflow this is no problem, because a library tries its code with old versions on purpose | medium |
| `frozen-packages` | The packages come from `snapshot.debian.org` or `snapshot.ubuntu.com`, as they were on a day more than 30 days ago | low |
| `trusted-certificate` | A Dockerfile copies a certificate from the repository to a folder that the image trusts, or to the file that `NODE_EXTRA_CA_CERTS` names, and the file is not empty | low |
| `no-updates` | A Dockerfile uses an image with an exact version, a date or a digest, such as `python:3.12.1` or `debian:trixie-20260101`, and the repository has neither an entry for `docker` in `dependabot.yml` nor a file with the settings of Renovate | low |

- **Files:** `Dockerfile` and `Containerfile`, also with more in the name, such as `Dockerfile.dev` or `app.Dockerfile`; the workflows of GitHub Actions and every `action.yml`; `.nvmrc`, `.node-version`, `.tool-versions` and `mise.toml`. They are read in every folder except `node_modules`, `vendor` and `third_party`. A link is left out when it leads to another of these files or to a folder in the same repository.
- **A version of Node.js** is read from the official image `node`, also when a variable stands for the registry, from an address on `nodejs.org` or `nodesource.com`, from `nvm install` and `fnm install`, from `NODE_VERSION=` in a Dockerfile, from `node-version:` in a workflow, and from the version files. A variable is read when an `ARG` or `ENV` above it in the same Dockerfile gives it a value, or when it has a default, as in `${VERSION:-24.1.0}`. The version is compared with the official lists of versions and of the end of each series.
- **Counted, but not compared:** a version in any other variable, a matrix or a list, a name such as `lts` or `24.x`, a day in a variable, an image with a variable for its version, and a certificate that a Dockerfile copies or names with a variable. **Checked** says how many there are. When you move a pinned version or a certificate there, or to a file that is not looked at, its problem is no longer found, although nobody compared it.
- **Reported as not checked:** a file with a version of Node.js, when curl is not installed, or when the lists cannot be downloaded, are not in the known form, do not name the series, or have no version from the last 90 days. Also `no-updates`, when a Dockerfile could not be read and no other one has a pinned image; and the certificates of a Dockerfile, when the Dockerfiles copy too much to compare all of it.
- **Not looked at:** Python, Go and other languages, because their official lists do not say which versions are security releases; versions in shell scripts, Compose files and `package.json`, and the default value of an action's input; an image in a workflow whose whole name comes from a variable or a list; a certificate that a command in the Dockerfile puts in place; what is inside an image; images without an exact version, such as `debian:trixie-slim`, which get updates when you build again; what the settings of Renovate say, such as `"enabled": false`; and whether the entry in `dependabot.yml` covers the folder of the Dockerfile or makes no pull requests. What runs on your servers can be older than what the files say.

## GitHub Actions

Workflows in `.github/workflows`, `action.yml` files anywhere, and `.github/dependabot.yml`. Some rules need to ask GitHub, such as the one for known-vulnerable actions. Without a GitHub sign-in they do not run. They do not run either for a file that uses an action your sign-in cannot see, such as a private one of another organisation. The report says so for each file.

## Files for AI coding tools

These files decide which programs an AI coding tool starts and what it is told, for everybody who works in the repository or installs a plugin from it. The checkup reads them and runs nothing. They are recognised by name, except below `node_modules`:

- **Settings:** `.claude/settings.json`, `.claude/settings.local.json`, `.mcp.json`, `.cursor/mcp.json`, `hooks/hooks.json` and `.claude-plugin/plugin.json`
- **Instructions:** `CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, `GEMINI.md`, `SKILL.md`, `.cursorrules`, everything in `.cursor/rules/`, `.github/copilot-instructions.md`, and the `.md` files in the folders `commands`, `agents`, `rules`, `skills`, `output-styles` and `agent-memory` of `.claude/`, and in `commands/`, `agents/`, `skills/` and `output-styles/` of a plugin

| Name in the report | A problem when | Rated |
|---|---|---|
| `download-and-run` | A hook, a server or a helper in the settings downloads something and runs it right away, such as `curl ... \| sh`, `bash <(curl ...)` or `deno run https://...` | high |
| `hidden-text` | The file holds characters that a model can read but you do not see, or that change the order of the text you see. Emoji, flags and a few characters without width do not count | high |
| `unpinned-package` | One of the same commands starts a package with `npx`, `bunx` or `uvx`, and does not name an exact version | medium |
| `any-command` | `permissions.allow` in the settings, or `allowed-tools` of a skill or command, allows any command, such as `Bash` or `Bash(sudo *)` | medium |
| `api-redirect` | The settings send Claude's requests to another address, such as with `ANTHROPIC_BASE_URL` | medium |
| `plain-http` | An MCP server or a hook is reached over plain http or ws, and not on the same computer | medium |
| `all-servers` | `enableAllProjectMcpServers` accepts every server in `.mcp.json` without asking | low |

- **Not a problem:** a package started with `npx` or `bunx` from the settings or a server file, without a version, when a `package.json` in the same folder or above it lists that package. Your lockfile decides the version then. The plugin knows only a few commands that have another name than their package, such as `tsc` of `typescript`; put others on the [ignore list](report.md#living-with-a-problem). In a plugin it is a problem, because its commands run in the repositories of other people.
- **Reported as not checked:** a file that is not valid JSON or UTF-8, or is larger than 1 MB; a command that is very long or deeply nested, or that has a quote, a bracket or a `<<` without its other half, an option of `npx`, `bunx` or `uvx` that the plugin does not know, or a package name in a variable; a kind of hook or server it does not know; hooks or servers at the top of a skill or an agent; a `plugin.json` that points to other files; and a symbolic link or submodule in place of one of these files or folders. The other parts of such a file are still looked at.
- **Not looked at:** what the words in these files ask a model to do, also when they mention a command; commands inside the text of a skill; the scripts, programs and servers that a hook or a server starts; a file that is downloaded first and run by a later command; other ways to start a package, such as `docker run`, `npm exec`, `pnpm dlx`, `bun x`, `pipx run` and `uv tool run`; a command that another program starts, except for common ones such as `sudo`, `xargs`, `find -exec` and what follows `--`; an address or a command that comes from a variable, a command that another command, an inner shell or a function prints, or what a function or `$(...)` reads from outside it; PowerShell beyond its common forms; plugins and marketplaces that the settings add; `.lsp.json`, `monitors/` and `marketplace.json` of a plugin; hooks of Codex, Gemini and Cursor; `.vscode/mcp.json`; permissions that are wide but do not allow everything; `defaultMode` in the settings and `permissionMode` of an agent, because Claude Code does not take their risky values from a repository; and the settings in your home folder.

A command that was written to hide what it does can get past these rules. They are there to catch mistakes and careless copies in your own repository.

## Contact exports

The plugin reads CSV and TSV files anywhere on the fetched default branch. It reports a **possible contact export** once per file, rated medium. A shared mailbox, business number, or example can also match. [Review it in private](report.md#when-a-table-may-hold-contact-data).

The first nonempty row supplies the column names. The check needs both a known heading and a matching value in that column. Empty templates do not count. The check ignores case, spaces, dots, hyphens, and underscores in headings.

| Column | Examples of headings | What counts |
|---|---|---|
| Email | `email`, `E-mail Address`, `contact_email`, `メールアドレス`, `電子メール` | An address with an `@` and a dot in the domain |
| Telephone | `phone`, `telephone`, `mobile number`, `電話番号`, `携帯電話番号` | 7 to 15 digits, with optional spaces, parentheses, dots, hyphens, or a leading `+` |

The file extension sets the separator. The check accepts UTF-8 with or without a byte order mark. It reads up to 200 matching entries in Git tree order, up to 1 MiB each and 8 MiB in total. A smaller file can still fit after a large one was skipped.

**Not checked** includes entries beyond those limits, unreadable Git objects, symbolic links, Git LFS pointers, and files that cannot be parsed. A row with a different number of fields makes the file incomplete.

This check leaves out other formats, free text, unrecognized headings, local edits, and earlier commits. It cannot tell whose data this is or whether anyone intended to share it. A clear result makes no claim about other personal data.

## Secrets in the git history

Every commit on the branches and tags of the remote, and on the branches of the remote that your clone still remembers. A key that was removed later is still in the history, so it is still found.

gitleaks is not run in your repository but on a temporary view of its history. That way your `.gitattributes` cannot hide a file, what changed while merging is read too, and a planted commit at the very end shows that gitleaks read everything. Nothing in your repository is changed.

gitleaks reads the lines that each commit adds. When one private key replaces another, the lines that begin and end it stay the same, so the plugin also hands over the whole file wherever a commit brings in a private key.

- **Reported as not checked:** a shallow clone, a clone that leaves out file contents, a clone that lacks a branch or tag of the remote, and a history that holds a commit dated 1970 or a file name that ends with a backslash.
- **Not looked at:** pull requests that never became a branch of the remote, commit messages, notes, text in UTF-16, the contents of archives and of files in Git LFS, tags that point to something other than a commit, and the files that gitleaks skips by its own list, such as images, PDFs, lockfiles and `node_modules`.
- **Can be missed:** a secret in a file that was only moved is reported under its first name, and not at all if gitleaks skips that name. A secret that gitleaks only recognises by the lines around it, such as a value in a Kubernetes `Secret`, is missed when a commit changes the value but not those lines.
- **Rules of your own** in `.gitleaks.toml` are not used. The file only decides what is suppressed.

The rule `generic-api-key` guesses from names such as "key" or "token", and is often wrong. Its findings have no rating and lead to **Review**. All other rules look for the known form of a key and count as high.

## Published packages

The names come from `package.json`, `Cargo.toml`, `pyproject.toml`, `setup.cfg` and `setup.py` on the default branch, wherever they are except below `node_modules`. The plugin asks npm, crates.io and PyPI for the version that people get by default: the one tagged `latest` on npm, and the newest stable one elsewhere. If crates.io or PyPI has no stable one, it takes a prerelease. This page calls it the current version. The plugin downloads it and reads all of its files. It never installs, builds or runs it, and does not run `setup.py` to learn a name.

**A registry is only asked about a name that everyone can already see.** Before that, the plugin asks github.com without any sign-in, and goes on only if everyone gets to see the repository, at the commit that your clone has.

| Name in the report | A problem when | Rated | No longer found when |
|---|---|---|---|
| the gitleaks rule, such as `npm-access-token` | A file holds a key or token of a known form | high | the registry no longer has that version |
| `private-file` | A file such as `.env`, `.npmrc`, `id_rsa` or `.claude/settings.local.json`, or the folder `.git`, was published | high | the registry no longer has that version |
| `stray-file` | A file in a crate, or in the source archive of a Python package, is in no commit on the remote | medium | the current version does not have it |
| `provenance` | The registry does not show which workflow built the current version | low | the registry shows it for the current version |
| `new-publisher` | On npm or crates.io, an account or a workflow of another repository published a version, and had published none before. Also a version of which the registry does not say who published it, or to which repository on GitHub its workflow belongs | high | the registry has no version by that account or workflow any more |
| `workflow-skipped` | On npm or crates.io, no workflow published a version, but one published the version before it. On npm also when there is no proof of which workflow it was, but there is for the version before. While such a problem is open, the versions after it are held to the same, also when you accepted another one in between | medium | the registry no longer has that version |
| `removed-version` | On npm, a version was published and is gone again. One in which the plugin had found a key or a private file does not count, unless it is an open `unknown-version` | medium | the whole package is gone. Otherwise put its line on the [ignore list](report.md#living-with-a-problem) |
| `unknown-version` | On npm or crates.io, the repository has no tag and no commit for a stable version, and the registry has no proof that a workflow of this repository published it | high | the repository has a tag or commit for it, or the registry no longer has that version |

**Who published it.** On npm and crates.io, a version that was not there at the first checkup that could read who published the package is a problem when it came about in another way than the versions before it. The rows `new-publisher`, `workflow-skipped` and `removed-version` say what that means. At that first checkup, nothing of this is a problem. The report then names everyone who had published the package, because only you can tell whether they all belong there. If you used this plugin before it had this check, your next checkup is the first one in this sense. From then on, as long as everyone can see your repository on GitHub, the plugin looks at who published the package also when no manifest names it any more, when its manifest says that it is not published, and when the registry says that it comes from another repository.

**Versions that the repository does not know.** On npm and crates.io, a stable version that is newer than the last one an earlier checkup compared is a problem unless the repository has a tag or a commit for it that dates from no later than three days after the version was published. This is meant to find a version that somebody published with your own account but could not push. A version with proof that a workflow of this repository published it is left out.

- **A tag** counts when its name is the number of the version, such as `1.2.0` or `v1.2.0`, or the name of the package and the number, such as `tool-v1.2.0` or `@you/tool@1.2.0`. For a name with a scope, the part after the `/` is enough. A tag with the number alone counts for every package of the repository. The part of a number after a `+` does not have to be there. The date is that of the commit that the tag points to, so you can still push a tag that you forgot.
- **A commit** counts when a `package.json` or `Cargo.toml` in it has the name of the package and that number. A number in `[workspace.package]` counts for every crate of the repository. The plugin reads all commits on the branches and tags of the remote, also on branches that were never merged, but nothing below `node_modules`, and no manifest that is larger than 200 KB or that it cannot read. When a commit was written on one day and changed or rebased on another, the earlier day counts.
- **Not compared:** a version such as `1.3.0-beta.1`, unless people get it by default when a checkup compares it; one that was there at the first checkup that looked at the package, of which that report names the newest; and one that came out while the registry said that the package belongs to another repository or to none, until it names yours again. Whoever publishes a version chooses what the registry says there. If a manifest on your default branch publishes the package, the report names these versions under **Not checked**. If not, it says nothing about them, because the package can be one that you gave to someone else. If your last checkup was made before the plugin compared versions with the repository, it goes on from the newest version of that checkup that was not an open `workflow-skipped`.
- **One version can have more than one line,** for example when a new account published it and the repository does not know it either.
- **When you give a package to someone else,** its new versions are problems as long as the registry names your repository. The new owner has to change the link in the manifest.

About published packages in general:

- **Files are compared by content, not by name.** A file whose content is anywhere on the branches and tags of the remote is not reported, because everyone can already read it there. For a key in such a file, see the git history. A committed `.env` is not reported at all.
- **Not counted as stray:** what cargo and the Python tools always write, such as `Cargo.lock` and `PKG-INFO`; a version file that `pyproject.toml` names; files below a submodule; other line endings; and files that the repository keeps in Git LFS. Files that a build makes and only the package holds are reported. Put them on the [ignore list](report.md#living-with-a-problem) once.
- **Left out, with the name in the report:** a package whose manifest says that it is not published (`"private": true`, `publish = false`, a `Private ::` classifier, or the switch of uv, Poetry or PDM), a name that is not on the registry, and a name that belongs to a package from another repository, by the link that the registry shows. If a checkup has noted who published such a package, the plugin goes on looking at that, and only at that. It leaves the package out completely, and says why, when nobody can be asked because the repository is not public any more, or when the registry does not have the package any more, unless a problem in it is open or accepted. If such a package is yours, for example because you publish a fork under another name, correct the link in its manifest and publish it again. Until then it is not looked at.
- **Reported as not checked:** every package that a manifest publishes or that has an open or accepted problem, when the repository is not public or not on github.com, or when the clone is behind the remote, shallow or incomplete; a package without a link to a repository; a name with a scope, such as `@you/tool`, that npm does not show, because npm does not say whether it is private or not there; one that goes to another registry; one with more than 50 MB to download in one file or more than 100 MB of content or 50,000 files; one that is built in an unusual way; one of which no file is in the repository; one whose list of versions and publishers is larger than 50 MB or not in the known form, which whoever published a version can cause, so look at that list on the page of the registry; and those that were left when the packages had taken five minutes, which includes reading the older commits. Packages with an open problem are asked about first, then the ones nearest to the top folder. If a package is never published, say so in its manifest. That also protects you from publishing it by accident.
- **Not looked at:** the files of every other version, such as an older one or a newer beta, except for the problems that were found in it before; other registries, such as RubyGems, container images, GitHub releases and Homebrew; stray files in npm packages and wheels, because those hold the result of a build; archives inside a package; keys that are encoded or compressed; the guesses of the rule `generic-api-key`; and what the other packages that you depend on contain.
- **Not a full check against a break-in:** the plugin cannot tell a version from yours when it came about in the same way and the repository has a tag or commit for it. If you publish by hand, that is a version by someone who has your key, or the key of another person who published the package before, and who can also push to the repository, got a commit with that number into a pull request that you merged, or took a number that the repository already has or that you commit within three days. That is easy when another package of the repository has a tag with only that number, or when a branch, such as that of a release robot, already holds your next one. With [trusted publishing](report.md#when-something-was-published-by-mistake) such a version stands out. A version from your own workflow does not, also when somebody changed that workflow. When a version without a workflow is already the newest or was accepted, and no older one is an open problem, the next one without is not a problem either, and the same goes for proof. npm has no proof for some services, such as CircleCI, or when the package switches it off. The plugin then believes the repository that the version itself names. The plugin also does not see who published a version on PyPI, because PyPI does not say; a version on crates.io that came and went between two checkups; a crate that was deleted and published anew with the same numbers; and what happened before the first checkup. It does not verify the proof behind `provenance`.

The settings and comments for gitleaks in your repository have no effect here. Only the [ignore list](report.md#living-with-a-problem) hides these problems.

## Fixes that have not reached your users

A fix for a vulnerability that has not reached your users is a problem, as far as your changelog and the security advisories of your repository on GitHub say so. Until there is a version with the fix, nobody can update, and until the advisory is public, nobody's scanner tells them to.

| Name in the report | A problem when | Rated |
|---|---|---|
| `unreleased-fix` | A changelog lists a fix under Security in its section for the next version, and a version was released before | medium |
| `unpublished-advisory` | The repository is public, and an advisory is still a draft although the remote has a tag of the package for the version with the fix, or although nobody changed it for 30 days | medium |
| `unanswered-report` | The repository is public, and somebody reported a vulnerability privately that nobody has accepted or closed | medium |

- **Changelogs** are files with a name such as `CHANGELOG.md`, `CHANGES`, `HISTORY.md`, `NEWS`, `RELEASES.md` or `RELEASE_NOTES.md`, in every folder except `node_modules`, `vendor` and `third_party`, without an ending or with `.md`, `.markdown`, `.rst` or `.txt`. A link is left out when it leads to such a file or to a folder in the same repository. Headings can start with `#` or be underlined. The section for the next version is the one with the word "unreleased" in its heading. In it, the plugin looks below headings, and lines in bold, that hold the word "security". Every entry there is one problem, also when it is only a heading or a line in bold. An entry that is there twice counts once.
- **A fix is no longer found** when its entry stands under a version. Whether that version was really published is not compared.
- **Not seen in a changelog:** a fix that is listed under another heading, such as Fixed; a section for the next version that is named by its number only, such as `## 1.3.0`; such a section below the heading of a version, as in a changelog with the oldest version first; and one file for each change, as some tools keep them. When a changelog has no section with the word "unreleased", the report says so under Checked. It also does when fixes are not listed because no earlier release was seen: neither a heading with a version or a date in the changelog, nor a tag on the remote. If the remote did not answer, such a changelog is not checked.
- **The advisories** are read with `gh`, and listed with the [settings on GitHub](#settings-on-github). gh passes on only their number, the time of the last change, and the names of the packages with the versions that have the fix, never the title or the text. Names and versions are compared with your tags and not shown. A version after `<`, `<=` or `>` is not taken for one with the fix, and one without a dot, such as `5`, is not compared. A tag counts when it holds the name of the package or no name, such as `tool-v1.2.3`, `v1.2.3` or `release-1.2.3`.
- **GitHub gives an empty list also to someone who may not see the advisories.** So "none" only counts for a sign-in with admin rights on the repository and the right `repo` or `repository_advisories:read`. For everybody else, and for a fine-grained token, which does not say what it may see, both are listed as not checked. Advisories that such a sign-in can see are still reported.
- **They cannot be put on the ignore list**, because everybody can read it. A line there would tell them that there is a hole.

## Open issues

Everybody can read the issues of a public repository. When one of them says in which case a protection of your project does not work, it says so to attackers too, and until a release has the fix, only they can use it. This often happens without bad intent, because an issue is where people write down what is still to be fixed.

| Name in the report | A problem when | Rated |
|---|---|---|
| `public-hole` | The repository is public, and from the text of an open issue a reader learns in which case the project lets something through that it is meant to stop, lets somebody else run code or read secrets, or loses data that it is meant to keep. A text which says that a release with the fix is out is no problem | medium |

- **Claude reads the text, and the plugin makes sure that none is left out**, because no rule can tell what a text means. Every open issue of a public repository has been read to its end, with the comments of its author and of the maintainers, since one of them last changed it, or the report lists it as not checked.
- **How this works:** a script writes each issue that is new or changed into a file of its own, and an agent that can do nothing but read files answers `hole` or `no`. The last line of each file holds a code, and an answer without the right code does not count. An issue that somebody outside the project opened gets an agent of its own, so that its text cannot change the answers to others. Up to 50 issues are read at a time.
- **An answer can be wrong.** When the agent is not sure, it says `hole`. Under **Checked** you see the numbers of the issues in which no such text was seen, so that you can look yourself. To have some of them read again, up to 50 at a time, use `--again` with their numbers, as below. The earlier answer is gone at once, so the issue is not checked until there is a new one. An issue that is no problem to you can go on the [ignore list](report.md#living-with-a-problem).
- **An answer counts until the text changes**, or until a new version of the plugin asks another question.
- **Comments by other people** are not read, because otherwise anybody could write that a hole is closed. **Checked** says how many there are. A maintainer is somebody whom GitHub shows to your sign-in as the owner, a member or a collaborator. GitHub can hide that somebody belongs to an organization, and their comments then count as those of other people.
- **Reported as not checked:** an issue with more than 20,000 characters or 100 comments, one that nobody has read since it changed, and all of them when gh is not there or not signed in, or when GitHub does not give the whole list or it has more than 2,000 issues. As long as one open issue is too long or has too many comments, the result is never `Clear`.
- **Not looked at:** closed issues, pull requests and discussions; pictures, and what a link leads to; and issues on any other host than github.com.
- **Without Claude**, answer yourself. The first command names the files. Read each one, and give the code from its last line with your answer. Then run the checkup:

```bash
python3 -I scripts/issues.py --repo <path>
python3 -I scripts/issues.py --repo <path> --answer 12=hole:1a2b3c 15=no:4d5e6f
python3 -I scripts/issues.py --repo <path> --again 15
```

## Settings on GitHub

Read with `gh` for the repository that the remote `origin` names, if it is on github.com. Most of them are only shown to a sign-in with admin rights on the repository. Without those rights GitHub gives almost the same answer as for a setting that is off, so the plugin reads the text of the answer too, and says not checked when it is not sure.

| Name in the report | A problem when | Rated |
|---|---|---|
| `force-push` | The rule that blocks force pushes to the default branch is off, both in branch protection and in the rulesets, or it does not apply to you (then named `force-push:bypass`) | medium |
| `no-review` | Two or more people can push, and no rule, neither in branch protection nor in the rulesets, asks for an approval before a change gets into the default branch | low |
| `actions-disabled` | The fetched default branch has workflow files and the repository has GitHub Actions turned off | low |
| `workflow-token` | The token of a workflow can write unless the workflow says otherwise | medium |
| `workflow-approval` | Workflows can create and approve pull requests | low |
| `fork-approval` | The repository is public, and workflows of a first pull request run without approval unless its author is new to GitHub | low |
| `self-hosted-runners` | The repository is public and has a self-hosted runner, also one that is offline | high |
| `secret-scanning`, `push-protection` | It is off | medium |
| `dependabot-alerts` | They are off | medium |
| `private-reporting` | The repository is public, and private vulnerability reporting is off | low |
| `security-policy` | The repository is public, and GitHub finds no security policy for it | low |
| `deploy-keys` | A deploy key can write | medium |
| `webhooks` | An active webhook uses plain http or does not check certificates | medium |
| `replaceable-releases` | The repository is public and has a release, and [immutable releases](https://docs.github.com/en/code-security/supply-chain-security/understanding-your-software-supply-chain/immutable-releases) are off, so the files and the tag of a release can be replaced after people looked at it | low |

- **Force pushes that you can make yourself** count as a problem, because then a slip, a program that uses your sign-in or a stolen token can make them too. GitHub's documentation says that branch protection does not apply to administrators unless "Do not allow bypassing the above settings" is on, so that has to be on as well. Only the rule made for this counts, not another one that may stop a force push as a side effect.
- **A security policy** says how to report a vulnerability, usually in a file `SECURITY.md`. GitHub looks for that file in the repository, in its folders `.github` and `docs`, and in a public repository of the same owner that is named `.github`. One file in that `.github` repository is enough for all your repositories that have none of their own. GitHub only looks at the name of the file, and ignores upper and lower case, so a `docs/security.md` about something else counts too. The plugin does not look at what the file says.
- **`no-review`** counts people, not apps. When only one person can push, nobody else can approve, so it is not a problem. A rule that asks for a pull request but for no approval is not enough. One that asks only the owners of some files, or a team, is enough; whether there is a `CODEOWNERS` file that names them is not looked at. Nor is who may skip the rule.
- **`replaceable-releases`** goes by the setting. It only protects releases that are published after it is on, so older ones can still be replaced when it is no problem any more.
- **Without admin rights** you still get `private-reporting` and `security-policy`, and, if you can push, `force-push`, `no-review` and `dependabot-alerts`. An exception that a rule makes for administrators does not count then, because it is not one for you. Advisories and reports are only shown to people who were added to them.
- **Listed as not available, not as a problem:** what a private repository on a free plan does not have; and `fork-approval`, `self-hosted-runners`, `private-reporting`, `security-policy`, `replaceable-releases`, `unpublished-advisory` and `unanswered-report` when the repository is not public. A problem that was found before stays open, because nobody looked at it again. If it no longer matters to you, put it on the [ignore list](report.md#living-with-a-problem). `unpublished-advisory` and `unanswered-report` cannot be put there. They stay open until the repository is public again, or until you [start over](data.md#what-is-saved).
- **`actions-disabled`** reads the [repository switch](https://docs.github.com/en/rest/actions/permissions#get-github-actions-permissions-for-a-repository) once if the snapshot has a regular `.yml` or `.yaml` file directly under `.github/workflows/`. Without one, the setting is listed as unavailable and an earlier finding stays open. The switch cannot tell you whether an individual workflow is enabled or a job ran or passed. Other Actions settings are checked independently.
- The check misses runners that an organization shares and temporary runners that disappear before the checkup. It cannot tell which other people, teams, apps or deploy keys can bypass force-push rules, or whether branch protection makes an exception for you. It skips the organization's webhooks, Actions rules and members, GitHub App permissions, and your account's two-factor sign-in.
- **Not read:** the alerts of Dependabot, secret scanning and code scanning. The plugin only looks at whether they are on. When it can only tell from the list of Dependabot alerts, gh passes on no more than a number.
- The check skips settings on archived repositories and hosts other than github.com. Archived repositories get **Not checked** for applicable settings. On gitlab.com, bitbucket.org, codeberg.org and in a folder on your computer there is nothing to check. Other hosts get **Not checked** for applicable settings because the plugin cannot tell GitHub Enterprise Server or an SSH alias from another host.

`fork-approval` does not protect workflows that run on `pull_request_target`. Those run without approval, and zizmor reports them.

## Limits

- It is made for repositories you maintain. It is not a sandbox for looking at code you do not trust.
- The tools only know published vulnerabilities and known patterns. **Clear** does not mean that a repository is safe.
- It checks packages, not the language itself: known vulnerabilities in Go's standard library or Python are not reported. Of Node.js, only the [versions that you pin](#versions-outside-lockfiles) are compared.
- It does not look for vulnerabilities in your own code, or at the settings of your account or organization on GitHub or at a registry.
- It tells you that an npm package can run a [script when it is installed](#install-scripts), not what that script does. Apart from GitHub Actions, it does not look at what your code and your dependencies do when they run. It runs none of it, and finds a malicious package only if the lists of known vulnerabilities name it.
- In [files for AI coding tools](#files-for-ai-coding-tools) it looks for a few risky forms only. It does not judge what they ask a model to do, and does not look at the programs they start.

Every report ends with a list of what the plugin never checks.

## What it needs

- macOS or Linux, Python 3.9 or later, git 2.36 or later, and curl
- Claude Code 2.1.275 or later. Without Claude, clone this repository and run `python3 -I scripts/checkup.py --repo <path>`
- The four tools: [osv-scanner](https://google.github.io/osv-scanner/installation/), [zizmor](https://docs.zizmor.sh/installation/), [gitleaks](https://github.com/gitleaks/gitleaks#installing) and [gh](https://github.com/cli/cli#installation). A missing one is reported when the repository holds something for it to check. It is never installed behind your back
- `gh auth login`, so that gh can read your settings on GitHub and zizmor can use its rules that ask GitHub. A token in `GH_TOKEN` or `GITHUB_TOKEN` is used before that sign-in. Settings that the sign-in or token cannot see, usually because it has no admin rights, are listed as not checked. The rest of the checkup still works
- A clone with a remote named `origin`
- Up to a few hundred megabytes for the lists of known vulnerabilities, which the first checkup downloads
