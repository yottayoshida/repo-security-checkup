# What is checked, and what is not

## How it avoids a false "clear"

- **It plants a known problem in every run.** Next to your files, the tools get a package or workflow that is known to be bad. If they miss it, nothing from that run counts as checked.
- **It checks what is on your default branch**, as your clone last fetched it, not the files you are editing. If the remote has moved on, the report says so.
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

## Limits

- It is made for repositories you maintain. It is not a sandbox for looking at code you do not trust.
- The tools only know published vulnerabilities and known patterns. **Clear** does not mean that a repository is safe.
- It checks packages, not the language itself: known vulnerabilities in Go's standard library, Python or Node.js are not reported.
- It does not look for vulnerabilities in your own code, for secrets in the git history, at your settings on GitHub, or at the files you publish. Every report ends with this list.
