from __future__ import annotations

import json
import posixpath
import re
from collections import namedtuple
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath

from . import tools
from .batch import ask_together
from .model import SEVERITIES, UNNAMED, Finding, Unit, own_rating, plain, python_name, read_json

CHECK = "dependencies"
TITLE = "Dependencies"
TOOL = "osv-scanner"

LOCKFILES = {
    "package-lock.json": "npm", "npm-shrinkwrap.json": "npm", "pnpm-lock.yaml": "npm", "yarn.lock": "npm", "bun.lock": "npm",
    "Cargo.lock": "rust",
    "uv.lock": "python", "poetry.lock": "python", "pdm.lock": "python", "Pipfile.lock": "python", "pylock.toml": "python",
    "go.mod": "go",
    "Gemfile.lock": "ruby", "gems.locked": "ruby",
    "composer.lock": "php",
}
MANIFESTS = {
    "package.json": "npm",
    "Cargo.toml": "rust",
    "pyproject.toml": "python", "Pipfile": "python", "setup.py": "python", "setup.cfg": "python",
    "Gemfile": "ruby", "gems.rb": "ruby",
    "composer.json": "php",
}
UNREADABLE = {
    "bun.lockb": "npm", "deno.json": "npm", "deno.jsonc": "npm", "deno.lock": "npm",
    "environment.yml": "python", "environment.yaml": "python",
    "pom.xml": "jvm", "build.gradle": "jvm", "build.gradle.kts": "jvm", "gradle.lockfile": "jvm", "build.sbt": "jvm",
    "build.zig.zon": "zig",
    "Package.swift": "swift", "Package.resolved": "swift", "Podfile": "swift", "Podfile.lock": "swift",
    "pubspec.yaml": "dart", "pubspec.lock": "dart",
    "mix.exs": "elixir", "mix.lock": "elixir",
    "packages.lock.json": "dotnet", "packages.config": "dotnet", "Directory.Packages.props": "dotnet",
    "conanfile.txt": "cpp", "conanfile.py": "cpp", "vcpkg.json": "cpp",
    "flake.nix": "nix", "flake.lock": "nix",
}
UNREADABLE_SUFFIXES = {".csproj": "dotnet", ".fsproj": "dotnet"}
REQUIREMENTS = re.compile(r"(^|/)(([^/]*[-_.])?(requirements|constraints)([-_.][^/]*)?\.(txt|lock)|requirements/[^/]+\.(txt|lock))$")
IGNORE_FILE = "osv-scanner.toml"

PLANTED = {
    "npm": ("package-lock.json", "lodash", json.dumps({
        "name": "planted", "version": "1.0.0", "lockfileVersion": 3,
        "packages": {"": {"name": "planted", "version": "1.0.0"}, "node_modules/lodash": {"version": "4.17.15"}},
    })),
    "python": ("requirements.txt", "requests", "requests==2.19.0\n"),
    "rust": ("Cargo.lock", "time", (
        'version = 3\n\n[[package]]\nname = "time"\nversion = "0.1.42"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
    )),
    "go": ("go.mod", "golang.org/x/net", "module example.com/planted\n\ngo 1.22\n\nrequire golang.org/x/net v0.1.0\n"),
    "ruby": ("Gemfile.lock", "nokogiri", (
        "GEM\n  remote: https://rubygems.org/\n  specs:\n    nokogiri (1.10.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  nokogiri\n"
    )),
    "php": ("composer.lock", "guzzlehttp/guzzle", json.dumps({
        "packages": [{"name": "guzzlehttp/guzzle", "version": "6.0.0"}], "packages-dev": [],
    })),
}

MISSING_TOOL = "osv-scanner is not installed"
TOOL_FAILED = "osv-scanner could not run, did not finish in time, or could not download its list of known vulnerabilities"
MISSED_PLANTED = "osv-scanner missed the known-vulnerable package that this checkup planted, so its answer cannot be trusted"
REFUSED = "osv-scanner could not read this file"
EMPTY = "osv-scanner found no packages in it, although the project declares some"
NO_LOCKFILE = "no lockfile, so the versions in use are unknown"
NOT_SUPPORTED = "this plugin cannot check this format yet"
UNKNOWN_PART = "a part of it is not in a form that this plugin knows"

INCLUDE = re.compile(r"(?:^| )(?:-r|--requirement|-c|--constraint)[ =]*(\S+)")
EDITABLE = re.compile(r"(?:^| )(?:-e|--editable)[ =]*(.+)")
HARMLESS_OPTION = re.compile(
    r"-[if]|--(index-url|extra-index-url|no-index|find-links|no-binary|only-binary|prefer-binary|require-hashes|pre|trusted-host|use-feature)\b"
)
REQUIREMENT = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*([@<>=!~;,]|$)")
PIN = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]*) ?(?:\[[^\]]*\])? ?={2,3} ?([A-Za-z0-9][^\s;,*]*) ?(?:;.*)?$")
LOCAL_FOLDER = re.compile(r"\.(?!.*\.(whl|zip|tgz|tar\.\w+)\b)")
VALID_ID = re.compile(r"[A-Za-z]+-[A-Za-z0-9._:-]+$")

Inventory = namedtuple("Inventory", "units locks texts declared")
Requirements = namedtuple("Requirements", "pinned loose includes")


def run(source, folder, earlier=()):
    inventory = _inventory(source)
    findings = []
    tree = Path(folder, "tree")
    source.export([p for p in source.files() if PurePosixPath(p).name in (IGNORE_FILE, "go.sum")] + list(inventory.locks), tree)
    for group in sorted({unit.group for unit in inventory.locks.values()}):
        findings += _check_group(group, inventory, tree, Path(folder, "planted", group))
    return inventory.units + list(inventory.locks.values()), findings


def row(group):
    # Never leave one out: nothing else in the report gives its number, and without that nobody can look it up or hide it.
    return f"`{group[0].subject}` in `{group[0].place}`: {', '.join(_label(finding, group) for finding in group)}"


def _label(finding, group):
    numbers = [number for number in finding.exploited if number != finding.label]
    return f"{finding.label} ({', '.join(filter(None, [*numbers, own_rating(finding, group), finding.detail]))})"


def _inventory(source):
    units, locks, manifests, others = [], {}, [], []
    for path in sorted(source.entries):
        name, obstacle = PurePosixPath(path).name, source.obstacle(path)
        if source.is_submodule(path):
            units.append(Unit(CHECK, "", path).not_checked(obstacle))
            continue
        group = LOCKFILES.get(name) or ("python" if REQUIREMENTS.search(path) else None)
        unreadable = UNREADABLE.get(name) or UNREADABLE_SUFFIXES.get(PurePosixPath(path).suffix)
        if group or unreadable or name in MANIFESTS or name.endswith(".lock"):
            unit = Unit(CHECK, group or unreadable or MANIFESTS.get(name) or "", path)
            if obstacle:
                units.append(unit.not_checked(obstacle))
            elif group:
                locks[path] = unit
            elif unreadable:
                units.append(unit.not_checked(NOT_SUPPORTED))
            elif name in MANIFESTS:
                manifests.append(unit)
            else:
                others.append(unit)

    texts = {path: _text(data) for path, data in source.read([*locks, *(u.name for u in manifests + others)]).items()}
    for unit in others:
        if any(PIN.match(line) for line in _requirement_lines(texts[unit.name])):
            locks[unit.name] = Unit(CHECK, "python", unit.name)
    _follow_includes(source, locks, texts)
    units += [unit.not_checked(NOT_SUPPORTED) for unit in others if unit.name not in locks]

    declaring = [unit for unit in manifests if _declares_dependencies(unit.name, texts[unit.name])]
    units += [unit.not_checked(NO_LOCKFILE) for unit in declaring if not _covered(unit, locks, texts)]
    declaring += [unit for path, unit in locks.items() if PurePosixPath(path).name == "go.mod" and _declares_dependencies(path, texts[path])]
    return Inventory(units, locks, texts, {(PurePosixPath(unit.name).parent, unit.group) for unit in declaring})


def _follow_includes(source, locks, texts):
    files = set(source.files())
    waiting = [path for path in locks if PurePosixPath(path).name not in LOCKFILES]
    while waiting:
        path = waiting.pop()
        for target in _requirements(path, texts[path]).includes:
            if target in files and target not in locks:
                locks[target] = Unit(CHECK, "python", target)
                texts[target] = source.text(target)
                waiting.append(target)


def _text(data):
    return data.decode("utf-8", "replace")


def _declares_dependencies(path, text):
    name = PurePosixPath(path).name
    if name in ("package.json", "composer.json"):
        try:
            data = read_json(text)
            sections = ("dependencies", "devDependencies", "optionalDependencies", "require", "require-dev")
            named = [key for section in sections for key in (data.get(section) or {})]
        except (ValueError, AttributeError, TypeError):
            return True
        return any(key != "php" and not key.startswith("ext-") for key in named)
    if name in ("Cargo.toml", "pyproject.toml", "Pipfile"):
        return _toml_declares_dependencies(text)
    patterns = {
        "Gemfile": r"(?m)^[ \t]*(gem|gemspec)\b",
        "gems.rb": r"(?m)^[ \t]*(gem|gemspec)\b",
        "go.mod": r"(?m)^[ \t]*require\b",
        "setup.py": r"(install|setup|extras|tests)_requires?\b",
        "setup.cfg": r"(?m)^[ \t]*(install_requires|setup_requires|tests_require)\b|options\.extras_require",
    }
    return re.search(patterns[name], text) is not None


def _toml_declares_dependencies(text):
    lines = [line.strip() for line in text.splitlines()]
    lines = [line for line in lines if line and not line.startswith("#")]
    for line, following in zip(lines, [*lines[1:], "["]):
        if line.startswith("["):
            if re.match(r"\[ *(dev-)?packages *\]|\[.*dependenc", line) and not following.startswith("["):
                return True
        elif "dependencies" in line and not re.match(r"(description|keywords)\b", line) and not re.search(r"= *(\[ *\]|\{ *\}) *(#.*)?$", line):
            return True
    return False


def _covered(manifest, locks, texts):
    home = PurePosixPath(manifest.name).parent
    for path, unit in locks.items():
        lock = PurePosixPath(path)
        if unit.group != manifest.group:
            continue
        if lock.parent == home and (lock.name in LOCKFILES or _generated_from_project(texts[path], lock.parent)):
            return True
        if lock.parent in home.parents:
            member = home.relative_to(lock.parent).as_posix()
            if lock.name == "Cargo.lock":
                named = re.search(r'(?m)^[ \t]*name[ \t]*=[ \t]*"([^"\n]+)"', texts[manifest.name])
                member = named.group(1) if named else None
            if member in _workspace_members(lock.name, texts[path]):
                return True
            if lock.name == "yarn.lock" and _is_yarn_workspace(member, texts.get(str(lock.with_name("package.json")), "{}")):
                return True
    return False


def _generated_from_project(text, home):
    # Never accept just any requirements file beside a project: `-e .` or a few pinned tools say nothing about its dependencies.
    names = ("pyproject.toml", "setup.py", "setup.cfg")
    named = {posixpath.normpath(name) for name in re.findall(r"[\w./-]{0,200}(?:pyproject\.toml|setup\.py|setup\.cfg)\b", text)}
    return "autogenerated by" in text and any(name in named or str(home / name) in named for name in names)


def _is_yarn_workspace(member, root_manifest):
    # The first version of the yarn.lock format does not name the workspaces.
    try:
        declared = read_json(root_manifest).get("workspaces") or []
        patterns = declared.get("packages") or [] if isinstance(declared, dict) else declared
        patterns = [posixpath.normpath(pattern).split("/") for pattern in patterns]
    except (ValueError, AttributeError, TypeError):
        return False
    parts = member.split("/")
    if any(pattern[0].startswith("!") for pattern in patterns):
        return False
    return any(len(pattern) == len(parts) and all(map(fnmatchcase, parts, pattern)) for pattern in patterns)


def _workspace_members(lock_name, text):
    if lock_name in ("package-lock.json", "npm-shrinkwrap.json"):
        try:
            return set(read_json(text)["packages"])
        except (ValueError, KeyError, TypeError):
            return set()
    if lock_name == "pnpm-lock.yaml":
        text = re.split(r"\n(?=\S)", text.partition("\nimporters:")[2])[0]
    patterns = {
        "pnpm-lock.yaml": r"(?m)^  '?([^\s':]+)'?:",
        "yarn.lock": r"@workspace:([^\s\",]+)",
        "bun.lock": r'(?m)^    "([^"\n]+)": \{',
        "uv.lock": r'\b(?:editable|virtual) = "([^"\n]+)"',
        "Cargo.lock": r'\[\[package\]\]\nname = "([^"\n]+)"\nversion = "[^"\n]+"\n(?!source)',
    }
    return set(re.findall(patterns[lock_name], text)) if lock_name in patterns else set()


def _check_group(group, inventory, tree, planted_folder):
    locks = {path: unit for path, unit in inventory.locks.items() if unit.group == group}
    if not tools.find(TOOL):
        for unit in locks.values():
            unit.not_checked(MISSING_TOOL)
        return []
    file_name, planted_name, body = PLANTED[group]
    planted_folder.mkdir(parents=True)
    planted = planted_folder / file_name
    planted.write_text(body, "utf-8")
    no_settings = planted_folder / "no-settings.toml"
    no_settings.write_text("", "utf-8")

    def ask(paths):
        code, found = _scan([planted, *(tree / path for path in paths)], ["--config", str(no_settings)])
        if code not in (0, 1):
            return TOOL_FAILED, {}
        if not any(p["name"] == planted_name and p["groups"] for p in found.get(planted, [])):
            return MISSED_PLANTED, {}
        return None, {path: found.get(tree / path, []) for path in paths}

    answers, problems = ask_together(locks, ask, REFUSED)
    findings = []
    for path, unit in locks.items():
        lock = PurePosixPath(path)
        if path in problems:
            unit.not_checked(problems[path])
        elif not answers[path] and lock.name in LOCKFILES and (lock.parent, group) in inventory.declared:
            unit.not_checked(EMPTY)
        elif lock.name in LOCKFILES:
            has_go_sum = (tree / path).with_name("go.sum").exists()
            findings += _findings(unit, _usable_from_lockfile(unit, answers[path], inventory.texts[path], has_go_sum))
        else:
            findings += _findings(unit, _usable_from_requirements(unit, answers[path], inventory))
    _mark_suppressed(findings, tree)
    return findings


def _scan(paths, options):
    args = [
        "scan", "source", "--format", "json", "--all-packages", "--all-vulns",
        "--offline-vulnerabilities", "--download-offline-databases", "--no-resolve", "--no-call-analysis=all", *options,
    ]
    for path in paths:
        args += ["-L", str(path) if path.name in LOCKFILES else f"requirements.txt:{path}"]
    done = tools.run(TOOL, args, timeout=600)
    found = {}
    try:
        for result in json.loads(done.stdout).get("results") or []:
            path = Path(result["source"]["path"]).resolve()
            path = path.with_name("go.mod") if path.name == "go.sum" else path
            found.setdefault(path, []).extend(_package(item) for item in result["packages"])
    except (ValueError, KeyError, TypeError, AttributeError):
        return (done.code if done.code not in (0, 1) else -1), {}
    return done.code, found


def _package(item):
    package = item["package"]
    advisories = {v["id"]: v for v in item.get("vulnerabilities") or []}
    groups = []
    for group in item.get("groups") or []:
        ids = {i for i in [*group["ids"], *(group.get("aliases") or [])] if VALID_ID.match(i)}
        known = [advisories[i] for i in group["ids"] if i in advisories]
        groups.append({"ids": ids, "severity": _severity(ids, group.get("max_severity"), known), "fixed": _fixed(package["name"], known)})
    version, ecosystem = package.get("version") or "", package.get("ecosystem") or ""
    return {
        "name": package["name"], "version": version, "ecosystem": ecosystem, "groups": groups,
        "comparable": ecosystem not in ("", "GIT") and re.match(r"v?\d", version) is not None,
        "from_git": ecosystem == "GIT" or bool(package.get("commit")),
    }


def _severity(ids, score, advisories):
    if any(i.startswith("MAL-") for i in ids):
        return "critical"
    try:
        number = float(score)
    except (TypeError, ValueError):
        notices = [(a.get("database_specific") or {}).get("informational") for v in advisories for a in v.get("affected") or []]
        return "low" if notices and all(notices) else "unknown"
    return "critical" if number >= 9 else "high" if number >= 7 else "medium" if number >= 4 else "low"


def _fixed(name, advisories):
    versions = {
        event["fixed"]
        for advisory in advisories
        for affected in advisory.get("affected") or []
        if (affected.get("package") or {}).get("name") == name
        for span in affected.get("ranges") or []
        if span.get("type") != "GIT"
        for event in span.get("events") or []
        if "fixed" in event
    }
    return sorted(versions)


def _usable_from_lockfile(unit, packages, text, has_go_sum):
    lock_name = PurePosixPath(unit.name).name
    usable = [p for p in packages if p["comparable"]]
    missed = [
        UNNAMED if p["ecosystem"] == "GIT" else _part(unit, p["name"])
        for p in packages if p["from_git"] or not p["comparable"]
    ]
    try:
        missed += [_part(unit, name) for name in _left_out(lock_name, text)]
        unknown = False
    except (ValueError, AttributeError, TypeError):
        unknown = True
    reasons = [f"{len(missed)} package(s) come straight from git or from a local file, or have no version to compare"] if missed else []
    if unknown:
        missed.append(UNNAMED)
        reasons.append(UNKNOWN_PART)
    if lock_name == "go.mod" and not has_go_sum and _go_mod_leaves_out_indirect(text):
        missed.append(UNNAMED)
        reasons.append("there is no go.sum to read, so the indirect dependencies are unknown")
    if missed:
        _partly_checked(unit, reasons, missed, {_part(unit, p["name"]) for p in usable})
    return usable


def _left_out(lock_name, text):
    # Never rely on osv-scanner to mention these: it drops them, or lists them without comparing them.
    if lock_name == "Pipfile.lock":
        return [name for name, item in _entries(text, "default", "develop") if not re.match("==.", str(item.get("version")))]
    if lock_name in ("package-lock.json", "npm-shrinkwrap.json"):
        return [
            item.get("name") or key.rpartition("node_modules/")[2]
            for key, item in _entries(text, "packages") if str(item.get("resolved")).startswith("file:")
        ]
    if lock_name == "pnpm-lock.yaml":
        archives = r"(?m)^  '?(?:(@?[^@\s':]+)@)?file:[^\n]+\n +resolution: \{[^\n]*tarball:"
        return [name or UNNAMED for name in re.findall(archives, text)]
    return []


def _entries(text, *sections):
    data = read_json(text)
    # Never take every entry for an object: osv-scanner accepts a null too, and leaves it out without a word in a Pipfile.lock.
    return [(name, item or {}) for section in sections for name, item in (data.get(section) or {}).items()]


def _go_mod_leaves_out_indirect(text):
    version = re.search(r"(?m)^go[ \t]+1\.(\d+)", text)
    return _declares_dependencies("go.mod", text) and (version is None or int(version.group(1)) < 17)


def _partly_checked(unit, reasons, missed, seen):
    if seen:
        reasons = [*reasons, "the rest was checked"]
    unit.not_checked("; ".join(reasons), missed, seen)


def _usable_from_requirements(unit, packages, inventory):
    wanted = _requirements(unit.name, inventory.texts[unit.name])
    missed, reasons = list(wanted.loose), []
    if missed:
        reasons.append(f"{len(missed)} line(s) do not pin an exact version")
    if any(path not in inventory.locks for path in wanted.includes):
        missed.append(UNNAMED)
        reasons.append("it includes a file that is not in the repository or cannot be read")
    answered = {(python_name(p["name"]), p["version"]) for p in packages}
    # pip and osv-scanner can read the same line differently, and a line that only pip sees would look clean.
    unanswered = {name for name, version in wanted.pinned if (name, version) not in answered}
    if unanswered:
        missed += unanswered
        reasons.append(f"osv-scanner did not see {len(unanswered)} pinned package(s)")
    names = {name for name, _ in wanted.pinned}
    if reasons:
        _partly_checked(unit, reasons, missed, names - unanswered)
    return [p for p in packages if python_name(p["name"]) in names]


def _requirements(path, text):
    pinned, loose, includes = [], [], []
    for line in _requirement_lines(text):
        if line.startswith("-"):
            targets, editable = INCLUDE.findall(line), EDITABLE.findall(line)
            includes += [posixpath.normpath(posixpath.join(posixpath.dirname(path), target)) for target in targets]
            if any("://" in target for target in editable) or not (targets or editable or HARMLESS_OPTION.match(line)):
                loose.append(UNNAMED)
            continue
        line = line.split(" --")[0]
        if not line or LOCAL_FOLDER.match(line):
            continue
        pin, named = PIN.match(line), REQUIREMENT.match(line)
        if pin:
            pinned.append((python_name(pin.group(1)), pin.group(2)))
        else:
            loose.append(python_name(named.group(1)) if named else UNNAMED)
    return Requirements(pinned, loose, includes)


def _requirement_lines(text):
    # A comment that ends in a backslash does not continue: pip reads the next line as a requirement.
    text = re.sub(r"(?m)^(?![ \t]*#)(.*)\\\r?\n", r"\1 ", text)
    return [" ".join(re.sub(r"(^|\s)#.*$", "", line).split()) for line in text.splitlines()]


def _part(unit, name):
    return python_name(name) if unit.group == "python" else name


def _findings(unit, packages):
    merged = []
    for package in packages:
        for group in package["groups"]:
            same = next((m for m in merged if m["name"] == package["name"] and m["ids"] & group["ids"]), None)
            if same is None:
                same = {"name": package["name"], "ecosystem": package["ecosystem"], "versions": [], "ids": set(), "severity": "info", "fixed": set()}
                merged.append(same)
            same["versions"].append(package["version"])
            same["ids"] |= group["ids"]
            same["fixed"] |= set(group["fixed"])
            same["severity"] = min(same["severity"], group["severity"], key=SEVERITIES.index)
    return [_finding(unit, item) for item in merged]


def _finding(unit, item):
    ids = sorted(item["ids"], key=lambda i: (not i.startswith("MAL-"), not i.startswith("GHSA-"), not i.startswith("CVE-"), i))
    fixed = ", ".join(sorted(item["fixed"])[:3])
    return Finding(
        check=CHECK, unit=unit.name, part=_part(unit, item["name"]), severity=item["severity"],
        subject=plain(f"{item['name']} {', '.join(sorted(set(item['versions'])))}"),
        label=plain(ids[0]) if ids else "unnamed advisory", place=plain(unit.name),
        keys=[_key(item, i) for i in ids],
        detail=plain(f"fixed in {fixed}" if fixed else "no fixed version is listed"),
        link=f"https://osv.dev/{ids[0]}" if ids else "",
    )


def _key(package, advisory):
    return f"{package['ecosystem']}|{package['name']}|{advisory}"


def advisories(finding):
    return {key.rpartition("|")[2] for key in finding.keys}


def _mark_suppressed(findings, tree):
    if not findings or not any(tree.rglob(IGNORE_FILE)):
        return
    code, found = _scan([tree / path for path in sorted({f.unit for f in findings})], [])
    if code not in (0, 1, 128):
        return
    visible = {
        (path, _key(package, advisory))
        for path, packages in found.items() for package in packages for group in package["groups"] for advisory in group["ids"]
    }
    for finding in findings:
        finding.suppressed = not any((tree / finding.unit, key) in visible for key in finding.keys)
