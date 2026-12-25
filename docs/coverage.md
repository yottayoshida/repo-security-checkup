# What is checked, and what is not

## How it avoids a false "clear"

- **It plants a known problem in every run.** Next to your files, the tools get a package, a workflow or a commit that is known to be bad. If they miss it, nothing from that run counts as checked.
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

## GitHub Actions

Workflows in `.github/workflows`, `action.yml` files anywhere, and `.github/dependabot.yml`. Some rules need to ask GitHub, such as the one for known-vulnerable actions. Without a GitHub sign-in they do not run. They do not run either for a file that uses an action your sign-in cannot see, such as a private one of another organisation. The report says so for each file.

## Secrets in the git history

Every commit on the branches and tags of the remote, and on the branches of the remote that your clone still remembers. A key that was removed later is still in the history, so it is still found.

gitleaks is not run in your repository but on a temporary view of its history. That way your `.gitattributes` cannot hide a file, what changed while merging is read too, and a planted commit at the very end shows that gitleaks read everything. Nothing in your repository is changed.

gitleaks reads the lines that each commit adds. When one private key replaces another, the lines that begin and end it stay the same, so the plugin also hands over the whole file wherever a commit brings in a private key.

- **Reported as not checked:** a shallow clone, a clone that leaves out file contents, a clone that lacks a branch or tag of the remote, and a history that holds a commit dated 1970 or a file name that ends with a backslash.
- **Not looked at:** pull requests that never became a branch of the remote, commit messages, notes, text in UTF-16, the contents of archives and of files in Git LFS, tags that point to something other than a commit, and the files that gitleaks skips by its own list, such as images, PDFs, lockfiles and `node_modules`.
- **Can be missed:** a secret in a file that was only moved is reported under its first name, and not at all if gitleaks skips that name. A secret that gitleaks only recognises by the lines around it, such as a value in a Kubernetes `Secret`, is missed when a commit changes the value but not those lines.
- **Rules of your own** in `.gitleaks.toml` are not used. The file only decides what is suppressed.

The rule `generic-api-key` guesses from names such as "key" or "token", and is often wrong. Its findings have no rating and lead to **Review**. All other rules look for the known form of a key and count as high.

## Limits

- It is made for repositories you maintain. It is not a sandbox for looking at code you do not trust.
- The tools only know published vulnerabilities and known patterns. **Clear** does not mean that a repository is safe.
- It checks packages, not the language itself: known vulnerabilities in Go's standard library, Python or Node.js are not reported.
- It does not look for vulnerabilities in your own code, at your settings on GitHub, or at the files you publish. Every report ends with this list.
