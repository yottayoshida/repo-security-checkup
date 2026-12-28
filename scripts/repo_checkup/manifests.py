from __future__ import annotations

import ast
import configparser
import json
import re
import warnings
from collections import defaultdict, namedtuple
from pathlib import PurePosixPath

from .model import python_name

PRIVATE = "Private ::"
LARGEST_SETUP_PY = 200_000
MOST_PARTS = 20
NPM_ADDRESSES = re.compile(r"https://registry\.(npmjs\.org|yarnpkg\.com)/?")

KEPT_BACK = "the manifest says that it is not published"
NOT_A_NAME = "no registry takes such a name"
ELSEWHERE = "the manifest sends it to another registry, and only npm, crates.io and PyPI are asked"
UNREADABLE = "the name of its package could not be read"

NAMES = {
    "npm": re.compile(r"(@[A-Za-z0-9~-][A-Za-z0-9._~-]*/)?[A-Za-z0-9~-][A-Za-z0-9._~-]*"),
    "crates.io": re.compile(r"[A-Za-z][A-Za-z0-9_-]*"),
    "pypi": re.compile(r"[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?"),
}

LONGEST_NAME = 214
REGISTRY = "|".join(map(re.escape, NAMES))

Manifest = namedtuple("Manifest", "registry path name text left_out unread", defaults=("", "", "", ""))
Said = namedtuple("Said", "name kept_back elsewhere", defaults=(False,))

TOML = re.compile(
    r'"""(?:\\.|[^\\])*?(?:"{3,5}|\Z)|' r"'''.*?(?:'{3,5}|\Z)|" r'"(?:\\.|[^"\\\n])*"|' r"'[^'\n]*'|" r"""#[^\n]*|[\[\]{}\n]|[^\[\]{}"'#\n]+|.""", re.S
)


def declared(source):
    folders = defaultdict(dict)
    for path in sorted(source.entries):
        parts = PurePosixPath(path)
        if parts.name in READERS and "node_modules" not in parts.parts and not source.is_submodule(path):
            folders[parts.parent][parts.name] = path
    texts = source.read(path for files in folders.values() for path in files.values() if not source.obstacle(path))
    for files in folders.values():
        for registry, names in FAMILIES.items():
            for name in (name for name in names if name in files):
                manifest = _read(source, registry, files[name], texts)
                if manifest:
                    yield manifest
                    if not manifest.unread or manifest.name:
                        break


def _read(source, registry, path, texts):
    if path not in texts:
        return Manifest(registry, path, unread=source.obstacle(path))
    text = _text(texts[path])
    try:
        said = READERS[PurePosixPath(path).name](text)
    except Exception:
        # Never name the errors here: the parsers have many, and one that is left out would end the whole checkup.
        return Manifest(registry, path, unread=UNREADABLE)
    if said is None:
        return None
    if not NAMES[registry].fullmatch(said.name) or len(said.name) > LONGEST_NAME:
        return Manifest(registry, path, left_out=NOT_A_NAME)
    return Manifest(
        registry, path, python_name(said.name) if registry == "pypi" else said.name, text,
        KEPT_BACK if said.kept_back else "", ELSEWHERE if said.elsewhere and not said.kept_back else "",
    )


def _package_json(text):
    data = json.loads(text)
    if "name" not in data:
        return None
    if not isinstance(data["name"], str):
        raise ValueError
    registry = (data.get("publishConfig") or {}).get("registry")
    return Said(data["name"], bool(data.get("private")), registry is not None and not NPM_ADDRESSES.fullmatch(registry))


def _cargo_toml(text):
    values, tables = toml(text)
    if ("package",) not in tables:
        return None
    publish = values.get(("package", "publish"), "true")
    allowed = re.findall(r"""["']([^"']*)["']""", publish)
    return Said(
        _string(values, "package", "name"), publish == "false" or publish.startswith("[") and not allowed,
        publish.startswith("[") and "crates-io" not in allowed,
    )


def _pyproject_toml(text):
    values, tables = toml(text)
    projects = [table for table in (("project",), ("tool", "poetry"), ("tool", "flit", "metadata")) if table in tables]
    never = [("tool", "poetry", "package-mode"), ("tool", "uv", "package"), ("tool", "pdm", "distribution")]
    kept_back = any(values.get(key) == "false" for key in never)
    named = [table for table in projects if (*table, "name") in values]
    if not named:
        if projects and not kept_back:
            raise ValueError
        return None
    return Said(_string(values, *named[0], "name"), kept_back or any(PRIVATE in values.get((*table, "classifiers"), "") for table in projects))


def _setup_cfg(text):
    settings = configparser.RawConfigParser(strict=False)
    settings.read_string(text)
    if not settings.has_option("metadata", "name"):
        return None
    classifiers = settings.get("metadata", "classifiers", fallback="") + settings.get("metadata", "classifier", fallback="")
    return Said(settings.get("metadata", "name"), PRIVATE in classifiers)


def _setup_py(text):
    # Never read a longer one: Python 3.9 crashes when the code in it is nested deeply enough, and nothing can catch that.
    if len(text) > LARGEST_SETUP_PY:
        raise ValueError
    # Never run this file to learn the name: it is code of the repository.
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        tree = ast.parse(text)
    calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call) and "setup" in (getattr(node.func, "id", ""), getattr(node.func, "attr", ""))]
    if not calls:
        return None
    named = {word.value.value for call in calls for word in call.keywords if word.arg == "name" and isinstance(word.value, ast.Constant)}
    (name,) = named
    texts = [node.value for call in calls for node in ast.walk(call) if isinstance(node, ast.Constant)]
    return Said(name, any(str(text).startswith(PRIVATE) for text in texts))


def _text(body):
    return body.decode("utf-8", "replace").lstrip("\ufeff")


def versions(registry, body):
    if registry == "npm":
        # Never make a number of the digits: with a hundred thousand of them, some versions of Python take seconds.
        data = json.loads(_text(body), parse_int=str)
        # Never pass on a name that is none: it would stand for every package here, as the number of a workspace does.
        return [(data["name"], data["version"])] if isinstance(data["name"], str) else []
    (values, _), said = toml(_text(body)), []
    # Never leave out the workspace: its number is that of every package that does not have its own.
    for table in (("package",), ("workspace", "package")):
        if values.get((*table, "version"), "{")[0] != "{":
            said.append((_string(values, "package", "name") if table == ("package",) else None, _string(values, *table, "version")))
    return said


READERS = {
    "package.json": _package_json, "Cargo.toml": _cargo_toml,
    "pyproject.toml": _pyproject_toml, "setup.cfg": _setup_cfg, "setup.py": _setup_py,
}
FAMILIES = {"npm": ("package.json",), "crates.io": ("Cargo.toml",), "pypi": ("pyproject.toml", "setup.cfg", "setup.py")}


def toml(text):
    # ponytail: only plain keys and tables, because Python 3.9 has no TOML reader. Anything else has to raise, never to be skipped.
    lines, line, depth = [], "", 0
    for found in TOML.finditer(text):
        token = found.group()
        # Never go on after a quote that nothing ends: each of the quotes after it would be looked at up to the end of the file.
        if token in ("'", '"') or token[:3] in ('"""', "'''") and token[3:][-3:] != token[:3]:
            raise ValueError
        depth += (token in ("[", "{")) - (token in ("]", "}"))
        if token == "\n" and not depth:
            lines.append(line.strip())
            line = ""
        elif token[0] != "#":
            line += " " if token == "\n" else token
    if depth:
        raise ValueError
    values, tables, table = {}, set(), ()
    for line in filter(None, [*lines, line.strip()]):
        header = re.fullmatch(r"\[([^\[\]]+)\]", line)
        if header:
            table = _path(header.group(1))
            tables.update(table[:length] for length in range(1, len(table) + 1))
        elif re.fullmatch(r"\[ *\[.+\] *\]", line):
            table = ("[]",)
        else:
            key, equals, value = line.partition("=")
            if not equals:
                raise ValueError
            path = table + _path(key)
            values[path] = value.strip()
            tables.update(path[:length] for length in range(1, len(path)))
    if any(values.get(path, "").startswith("{") for path in (("package",), ("project",), ("tool",), ("tool", "poetry"), ("tool", "flit"))):
        raise ValueError
    return values, tables


def _path(key):
    parts = tuple(part.strip().strip("\"'") for part in re.findall(r"""(?:"[^"]*"|'[^']*'|[^."'])+""", key))
    # Never take a key with thousands of parts: every beginning of it is kept, which fills the memory.
    if "\\" in key or len(parts) > MOST_PARTS:
        raise ValueError
    return parts


def _string(values, *path):
    return re.fullmatch(r"""(["'])([^"'\\]*)\1""", values.get(path, "")).group(2)
