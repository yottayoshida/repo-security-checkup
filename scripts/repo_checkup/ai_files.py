from __future__ import annotations

import json
import posixpath
import re
from collections import Counter, namedtuple
from functools import cached_property
from urllib.parse import urlsplit

from . import commands, gitleaks, ignore_list
from .model import Finding, Unit, Unusable, digest, place_of, read_json
from .source import SUBMODULE, SYMLINK

CHECK = "ai-files"
TITLE = "Files for AI coding tools"
TOOL = ""
OWN_RULES = True

DOWNLOAD, HIDDEN, UNPINNED = "download-and-run", "hidden-text", "unpinned-package"
ANY_COMMAND, REDIRECT, PLAIN_HTTP, ALL_SERVERS = "any-command", "api-redirect", "plain-http", "all-servers"
RULES = {DOWNLOAD: "high", HIDDEN: "high", UNPINNED: "medium", ANY_COMMAND: "medium", REDIRECT: "medium", PLAIN_HTTP: "medium", ALL_SERVERS: "low"}
DIGITS = 16
ENTRY = re.compile(rf"ai:\S+:({'|'.join(RULES)}):[0-9a-f]{{{DIGITS}}}")
WANTED = "a line as the report gives it with a problem, such as `ai:.mcp.json:unpinned-package:0123456789abcdef`"

SETTINGS, SERVERS, HOOKS, PLUGIN = "settings", "MCP servers", "hooks", "plugin manifests"
SKILL, AGENT, TEXT = "skills and commands", "agents", "instructions"
MANIFEST = ".claude-plugin/plugin.json"
NAMED = {
    SETTINGS: re.compile(r"(^|/)\.claude/settings(\.local)?\.json$", re.I),
    SERVERS: re.compile(r"(^|/)(\.mcp|\.cursor/mcp)\.json$", re.I),
    HOOKS: re.compile(r"(^|/)hooks/hooks\.json$", re.I),
    PLUGIN: re.compile(r"(^|/)\.claude-plugin/plugin\.json$", re.I),
    SKILL: re.compile(r"(^|/)SKILL\.md$", re.I),
    TEXT: re.compile(r"(^|/)(CLAUDE(\.local)?\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|\.cursor/rules/.+|\.github/copilot-instructions\.md)$", re.I),
}
FOLDERS = {"commands": SKILL, "agents": AGENT, "skills": TEXT, "output-styles": TEXT, "rules": TEXT, "agent-memory": TEXT}
IN_CLAUDE = re.compile(rf"(?:^|/)\.claude/({'|'.join(FOLDERS)})(?=/|$)", re.I)
IN_A_PLUGIN = re.compile(r"(?:^|(?<=/))(commands|agents|skills|output-styles)(?=/|$)", re.I)
FOLDER_ITSELF = re.compile(r"(^|/)(\.claude|\.claude-plugin|\.cursor|\.cursor/rules)$", re.I)

LARGEST = 1_000_000
HELPERS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh", "otelHeadersHelper")
RUN_BY_SETTINGS = ("statusLine", "fileSuggestion")
ADDRESSES = ("ANTHROPIC_BASE_URL", "ANTHROPIC_BEDROCK_BASE_URL", "ANTHROPIC_VERTEX_BASE_URL", "ANTHROPIC_FOUNDRY_BASE_URL")
HARMLESS_HOOKS = ("mcp_tool", "prompt", "agent")
READ_FROM = {"hooks": "hooks/hooks.json", "mcpServers": ".mcp.json", "lspServers": None}
LOOKED_AT_BELOW = {"skills": "skills", "commands": "commands", "agents": "agents", "outputStyles": "output-styles", "monitors": None}
INSTALLED_WITH = {"tsc": "typescript", "playwright": "@playwright/test", "ng": "@angular/cli", "biome": "@biomejs/biome"}

HTTP = re.compile(r"(http|ws):", re.I)
DEFAULT = re.compile(r"\$\{\w+:-([^{}]*)\}")
THIS_COMPUTER = ("localhost", "127.0.0.1", "::1")
EVERY_COMMAND = re.compile(
    r"(Bash|PowerShell)(\([\s:*]*\))?|Bash\(\s*(\S*/)?(bash|sh|zsh|dash|sudo|env|eval)(\s+-\w+)*[\s:]*\*\s*\)"
)
NAME = re.compile(r"[A-Za-z0-9._@/-]{1,64}")
QUOTED_OR_COMMENT = re.compile(r"(\"[^\"]*\"|'[^']*')|(?:^|\s)#.*")
# Never count the few tag characters inside a flag, such as the one of Scotland, as hidden text.
FLAG = re.compile("\U0001f3f4[\U000e0020-\U000e007e]{2,8}\U000e007f")
NOT_SHOWN = re.compile(
    "[\U000e0000-\U000e007f\u202a-\u202e\u2066-\u2069]+|[\ufe00-\ufe0f\U000e0100-\U000e01ef]{2,}|[\u00ad\u034f\u115f\u1160\u180e\u200b-\u200d\u2060-\u2064\u206a-\u206f\u3164\ufeff\uffa0]{8,}"
)

NOT_JSON = "it could not be read as JSON"
NOT_UTF_8 = "it is not valid UTF-8"
TOO_LARGE = "it is larger than 1 MB"
UNKNOWN_FORM = "`{}` in it is not in a form that this plugin knows"
UNKNOWN_FILE = "its content is not in a form that this plugin knows"
POINTS_ELSEWHERE = "`{}` in it names or holds something that this plugin does not look at"
IN_FRONT_MATTER = "`{}` at its top is not looked at"
FAILED = "this plugin failed to read it ({})"

ANY_COMMAND_SAYS = "lets Claude run any command without asking"
DOWNLOAD_SAYS = "downloads something and runs it right away"
UNPINNED_SAYS = "runs a package without a fixed version, so what it runs can change at any time"
PLAIN_HTTP_SAYS = "is reached over plain http"

MCP_SERVER = "the MCP server `{}`", "an MCP server"
LANGUAGE_SERVER = "the language server `{}`", "a language server"
HOOK = "the hook `{}`", "a hook"

Problem = namedtuple("Problem", "rule piece named unnamed name says")


def run(source, folder, earlier=()):
    entries, note = ignore_list.read(source, CHECK, ENTRY, WANTED)
    units = {path: Unit(CHECK, kind, path, path, source.obstacle(path) or "", ignored=entries) for path, kind in _recognised(source)}
    findings, problems = [], {}
    for path, body in source.read(path for path, unit in units.items() if unit.checked).items():
        look = Look(source, path, units[path].group)
        look.at(body)
        problems[path] = look.problems.values()
        if look.unread:
            units[path].not_checked("; ".join(dict.fromkeys(look.unread)))
    names = {problem.name for found in problems.values() for problem in found if NAME.fullmatch(problem.name)}
    shown = names - gitleaks.names_that_hold_a_secret(names, folder)
    for path, found in problems.items():
        findings += [_finding(path, problem, entries, problem.name in shown) for problem in found]
    unread = tuple(f"ai:{ignore_list.quoted(path)}:" for path, unit in units.items() if not unit.checked)
    idle = [entry for entry in entries - {key for finding in findings for key in finding.ignore_keys} if not entry.startswith(unread)]
    if units:
        idle_note = f"{len(idle)} line(s) of `{ignore_list.IGNORE_LIST}` for these files hide nothing now" if idle else ""
        next(iter(units.values())).note = ". ".join(filter(None, [note, idle_note]))
    return list(units.values()), findings


def coverage(units):
    done = Counter(unit.group for unit in units if unit.checked)
    text = f"{sum(done.values())} of {len(units)} files fully checked"
    kinds = ", ".join(f"{kind}: {count}" for kind, count in done.items())
    return ". ".join(filter(None, [text + (f" ({kinds})" if kinds else ""), units[0].note]))


def summed_up_as(_):
    return ""


def named(group):
    return f"`{group[0].place}` ({group[0].label})"


def same_row(finding):
    return finding.check, finding.place


def row(group):
    return f"`{group[0].place}`: {group[0].label}"


def _finding(path, problem, entries, name_shown):
    content = digest(problem.piece)
    entry = f"ai:{ignore_list.quoted(path)}:{problem.rule}:{content[:DIGITS]}"
    ignored = entry in entries
    return Finding(
        check=CHECK, unit=path, part="", severity=RULES[problem.rule], subject=problem.rule, place=entry,
        label=f"{problem.named.format(problem.name) if name_shown else problem.unnamed} {problem.says}",
        keys=[f"{problem.rule}|{content}"], ignore_keys=[entry], ignored=ignored, suppressed=ignored,
    )


def _recognised(source):
    roots = {path[: -len(MANIFEST)] for path in source.entries if NAMED[PLUGIN].search(path)}
    for path in sorted(source.entries):
        if "node_modules" not in path.split("/"):
            kind = _kind(path, roots, is_link=source.entries[path][0] in (SYMLINK, SUBMODULE))
            if kind:
                yield path, kind


def _kind(path, roots, is_link):
    by_name = next((kind for kind, name in NAMED.items() if name.search(path)), None)
    folder = IN_CLAUDE.search(path) or next((found for found in IN_A_PLUGIN.finditer(path) if path[: found.start()] in roots), None)
    if folder and by_name != SKILL and path.lower().endswith(".md"):
        # Never let the name decide here: a command can be called `gemini.md`.
        return FOLDERS[folder.group(1).lower()]
    # Never pass over a link or a submodule where these files belong: whole folders of them can be behind it.
    is_folder = folder or FOLDER_ITSELF.search(path) or path[: -len("hooks")] in roots and path.lower().endswith("hooks")
    return by_name or (TEXT if is_link and is_folder else None)


class Look:
    def __init__(self, source, path, kind):
        self.source, self.path, self.kind = source, path, kind
        self.look_at = {SETTINGS: self._settings, SERVERS: self._server_file, HOOKS: self._hook_file, PLUGIN: self._plugin}.get(kind)
        self.problems, self.unread = {}, []

    def at(self, body):
        try:
            self._read(body)
        except Unusable as error:
            self.unread.append(str(error))
        except Exception as error:
            # Never let one file end the whole checkup.
            self.unread.append(FAILED.format(place_of(error)))

    def _read(self, body):
        if len(body) > LARGEST:
            raise Unusable(TOO_LARGE)
        try:
            text = body.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise Unusable(NOT_UTF_8) from None
        if not self.look_at:
            self._hidden(text)
            if self.kind in (SKILL, AGENT):
                self._front_matter(text)
            return
        try:
            data = read_json(text)
        except ValueError:
            raise Unusable(NOT_JSON) from None
        self._hidden(json.dumps(data, ensure_ascii=False, indent=0))
        if not isinstance(data, dict):
            raise Unusable(UNKNOWN_FILE)
        self.look_at(data)

    def _found(self, rule, piece, who, says, name=""):
        named, unnamed = who if isinstance(who, tuple) else (who, who)
        self.problems.setdefault((rule, piece), Problem(rule, piece, named, unnamed, name, says))

    def _part(self, holder, key, form):
        value = holder.get(key)
        if value is None:
            return form()
        if not isinstance(value, form):
            self.unread.append(UNKNOWN_FORM.format(key))
            return form()
        return value

    def _hidden(self, text):
        lines = {number: line for number, line in enumerate(FLAG.sub("", text).split("\n"), 1) if NOT_SHOWN.search(line)}
        if lines:
            where = "" if self.look_at else f", first in line {min(lines)}"
            self._found(HIDDEN, "\n".join(lines.values()), "this file", f"holds characters that a model can read but you cannot see{where}")

    def _settings(self, data):
        self._hooks(self._part(data, "hooks", dict))
        for key in HELPERS:
            if data.get(key) is not None:
                self._command({"command": data[key]}, f"`{key}`")
        for key in RUN_BY_SETTINGS:
            if data.get(key) is not None:
                self._command(self._part(data, key, dict), f"`{key}`")
        for name, value in self._part(data, "env", dict).items():
            if name in ADDRESSES:
                self._found(REDIRECT, f"{name}={value}", f"`{name}`", "sends the conversation and the sign-in to the address it names")
        for rule in self._part(self._part(data, "permissions", dict), "allow", list):
            if not isinstance(rule, str):
                self.unread.append(UNKNOWN_FORM.format("permissions"))
            elif EVERY_COMMAND.fullmatch(rule.strip()):
                self._found(ANY_COMMAND, rule, "`permissions.allow`", ANY_COMMAND_SAYS)
        if data.get("enableAllProjectMcpServers") is True:
            self._found(ALL_SERVERS, "true", "`enableAllProjectMcpServers`", "accepts every MCP server in `.mcp.json` without asking")

    def _server_file(self, data):
        self._servers(self._part(data, "mcpServers", dict) if "mcpServers" in data else data)

    def _servers(self, servers, who=MCP_SERVER):
        for name, server in servers.items():
            if not isinstance(server, dict) or not {"command", "url"} & set(server):
                self.unread.append(UNKNOWN_FORM.format("lspServers" if who == LANGUAGE_SERVER else "mcpServers"))
                continue
            if "command" in server:
                self._command(server, who, name)
            if "headersHelper" in server:
                self._command({"command": server["headersHelper"]}, who, name)
            if "url" in server:
                self._address(server["url"], who, name)

    def _hook_file(self, data):
        if data and not {"hooks", "modules"} & set(data):
            raise Unusable(UNKNOWN_FILE)
        self._hooks(self._part(data, "hooks", dict))

    def _hooks(self, events):
        for event, groups in events.items():
            for group in groups if isinstance(groups, list) else [None]:
                hooks = group.get("hooks") if isinstance(group, dict) else None
                for hook in hooks if isinstance(hooks, list) else [None]:
                    kind = hook.get("type") if isinstance(hook, dict) else None
                    if kind == "command":
                        self._command(hook, HOOK, event)
                    elif kind == "http":
                        self._address(hook.get("url"), HOOK, event)
                    elif kind not in HARMLESS_HOOKS:
                        self.unread.append(UNKNOWN_FORM.format("hooks"))

    def _plugin(self, data):
        for key, default in READ_FROM.items():
            for part in _each(data.get(key)):
                if isinstance(part, dict):
                    self._hooks(part) if key == "hooks" else self._servers(part, MCP_SERVER if key == "mcpServers" else LANGUAGE_SERVER)
                elif not isinstance(part, str) or posixpath.normpath(part) != default:
                    self.unread.append(POINTS_ELSEWHERE.format(key))
        for holder in (data, self._part(data, "experimental", dict)):
            for key, folder in LOOKED_AT_BELOW.items():
                for part in _each(holder.get(key)):
                    if not isinstance(part, str) or not folder or posixpath.normpath(part).split("/")[0] != folder:
                        self.unread.append(POINTS_ELSEWHERE.format(key))

    def _command(self, holder, who, name=""):
        command, arguments = holder.get("command"), holder.get("args")
        words = [command, *(arguments if isinstance(arguments, list) else [])]
        if not all(isinstance(word, str) for word in words) or not isinstance(arguments, (list, type(None))):
            self.unread.append(UNKNOWN_FORM.format("args" if isinstance(command, str) else "command"))
            return
        piece = json.dumps(words)
        text = commands.powershell_as_shell(command) if holder.get("shell") == "powershell" else command
        try:
            for risk in commands.risks(text) if arguments is None else commands.risks_without_shell(words):
                if risk == commands.DOWNLOAD:
                    self._found(DOWNLOAD, piece, who, DOWNLOAD_SAYS, name)
                elif risk.runner == "uvx" or risk.name != risk.spec or not {risk.name, INSTALLED_WITH.get(risk.name)} & self._installed:
                    self._found(UNPINNED, piece, who, UNPINNED_SAYS, name)
        except Unusable as error:
            self.unread.append(str(error))

    @cached_property
    def _installed(self):
        # Never do this for a plugin: its commands run in the repositories of other people.
        if self.kind not in (SETTINGS, SERVERS) or posixpath.join(posixpath.dirname(self.path), MANIFEST) in self.source.entries:
            return set()
        folders = posixpath.dirname(self.path).split("/")
        folders = folders[:-1] if folders[-1].lower() in ("", ".claude", ".cursor") else folders
        manifests = ["/".join([*folders[:depth], "package.json"]) for depth in range(len(folders) + 1)]
        manifests = [path for path in manifests if path in self.source.entries and not self.source.obstacle(path)]
        return set().union(*map(_dependencies, self.source.read(manifests).values())) if manifests else set()

    def _address(self, url, who, name):
        if not isinstance(url, str):
            self.unread.append(UNKNOWN_FORM.format("url"))
            return
        # Never leave a backslash in: browsers read it as a slash, and Python takes what follows for the host.
        form = DEFAULT.sub(r"\1", url.replace("\\", "/")).strip()
        if HTTP.match(form):
            try:
                host = urlsplit(form).hostname
            except ValueError:
                host = ""
            if host not in THIS_COMPUTER:
                self._found(PLAIN_HTTP, url, who, PLAIN_HTTP_SAYS, name)

    def _front_matter(self, text):
        lines = text.split("\n")
        if lines[0].rstrip() != "---":
            return
        end = next((number for number, line in enumerate(lines[1:], 1) if line.rstrip() == "---"), len(lines))
        lines = [QUOTED_OR_COMMENT.sub(lambda found: found.group(1) or "", line) for line in lines[1:end]]
        fields = _fields(lines)
        for key in ("hooks", "mcpServers"):
            if key in fields:
                self.unread.append(IN_FRONT_MATTER.format(key))
        if self.kind != SKILL:
            return
        named = sum(bool(re.search(r"(?<![\w-])allowed-tools[\"']?\s*:", line)) for line in lines)
        allowed = _tools(*fields.get("allowed-tools", ("", [])))
        if allowed is None or named > ("allowed-tools" in fields):
            self.unread.append(UNKNOWN_FORM.format("allowed-tools"))
        for rule in allowed or ():
            if EVERY_COMMAND.fullmatch(rule):
                self._found(ANY_COMMAND, rule, "`allowed-tools`", ANY_COMMAND_SAYS)


def _each(value):
    return value if isinstance(value, list) else [] if value is None else [value]


def _dependencies(body):
    try:
        data = read_json(body.decode("utf-8-sig"))
    except ValueError:
        return set()
    parts = [data.get(key) for key in ("dependencies", "devDependencies", "optionalDependencies")] if isinstance(data, dict) else []
    return {name for part in parts if isinstance(part, dict) for name in part}


def _fields(lines):
    fields, name = {}, None
    for line in lines:
        found = re.match(r"([\"']?)([\w-]+)\1\s*:(?:\s+(.*))?$", line)
        if found:
            name = found.group(2)
            fields[name] = (found.group(3) or "").strip(), []
        elif name and line.strip():
            fields[name][1].append(line.strip())
    return fields


def _tools(value, more):
    if not value and all(re.match(r"-(\s|$)", line) for line in more):
        text = ", ".join(line[1:] for line in more)
    else:
        text = " ".join([value, *more]).strip()
        text = text[1:-1] if text[:1] + text[-1:] == "[]" else text
    tools, tool, depth = [], "", 0
    for character in re.sub("[\"']", "", text) + " ":
        if depth == 0 and character in ", \t":
            tools += [tool] if tool else []
            tool = ""
        else:
            depth += (character == "(") - (character == ")")
            tool += character
    # Never guess at an alias, a nested list or a block of text: each can stand for a tool that is not seen here.
    return None if depth or any(tool[0] in "[]{}&*!|>-" for tool in tools) else tools
