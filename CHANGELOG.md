# Changelog

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- `/repo-security-checkup`: checks dependencies with osv-scanner and GitHub Actions with zizmor, and compares the result with the last checkup. Clear means checked in this run: a lockfile, manifest or workflow that the plugin recognises but could not look at is listed as not checked, with the reason. A problem found earlier stays open until a run looks at its file again, or at the file it moved to, and does not find it.
