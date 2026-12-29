## When a package can run an install script

The report gives a line such as `install-script:sharp`, with the lockfile and the version. It means that npm can now run a command of that package when somebody installs the project, and could not at an earlier checkup. Many good packages do this, to fetch or build a program they need.

- **Never install, rebuild or run anything to find out** (`npm install`, `npm ci`, `npm rebuild`, `npx`), and do not open `node_modules` to run a file from it. That would start the very script. `npm view <name>@<version> scripts` only reads the registry, but it sends the name there, so ask first.
- **Find out how it came in:** `git log --format='%h %an %ad' -- '<lockfile>'`, and which direct dependency needs it. Say whether the user added it, or an update of another package did.
- **`install-script`**: say what the script is for, if you know the package, as your own reading. If the name is new to the user or close to that of a well-known package, say so. `npm ci --ignore-scripts` keeps such scripts from running, but some packages then do not work.
- **`not-an-archive`**: ask whether the user wants this package from git or a folder. A fixed version from the registry is better, if there is one.
- **`bundled-packages`**: the package brings others that the lockfile may not list. That is common and usually harmless; look at whether the user knows the package.
- **`script-in-lockfile`**: npm never writes this. Treat it as a break-in until the user explains it: nobody should install the project until it is gone. Do not run the command. Show the user the commit that brought it in, and look at what else that commit changed. Removing `scripts` from that entry of the lockfile stops it; do that only when the user picks it.
- When the user accepts a package, its line from the report goes into `.repo-security-checkup-ignore`, with the reason.
