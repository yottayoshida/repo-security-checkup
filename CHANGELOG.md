# Changelog

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- `/repo-security-checkup`: checks dependencies with osv-scanner, GitHub Actions with zizmor, the git history of every branch and tag for keys and tokens with gitleaks, and eleven settings on GitHub with gh, and compares the result with the last checkup. Clear means checked in this run: a lockfile, manifest, workflow, commit or GitHub setting that the plugin recognises but could not look at is listed as not checked, with the reason. A problem found earlier stays open until a run looks at its file, commit or setting again, or at the file it moved to, and does not find it.
