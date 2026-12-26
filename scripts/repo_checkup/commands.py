from __future__ import annotations

import posixpath
import re
from collections import deque, namedtuple
from itertools import takewhile

from .model import Unusable

LONGEST = 64_000
DEEPEST = 20
DOWNLOAD = "download"
# Never use a word that a command can hold: it would then count as something that was downloaded.
FETCHED = "\0"
# Never take the dollar sign out: it says that a name with this in it is not known.
UNKNOWN = "$_"
FETCHING_METHOD = ".downloadstring"
WORD, OPERATOR, END = "word", "sign", "end"

NOT_CLOSED = "a command in it has a quote, a bracket or a `<<` without its other half"
TOO_LONG = "a command in it is too long"
TOO_DEEP = "a command in it holds too many commands inside each other"
UNKNOWN_OPTION = "a command in it starts a package with an option that this plugin does not know"
NAME_IN_VARIABLE = "a command in it takes the name of a package from a variable"

FETCHERS = {"curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod"}
POWERSHELLS = {"pwsh", "powershell"}
EVALUATE = {"eval", "iex", "invoke-expression", "trap", "[scriptblock]::create"}
BLOCKS = {"{": "}", "if": "fi", "case": "esac", "for": "done", "while": "done", "until": "done"}
KEYWORDS = {"then", "else", "elif", "do", "!", "time"}
OPTIONS_WITH_VALUE_OF_WRAPPERS = {
    "sudo": "CDghpRrTtUu", "doas": "Cu", "env": "Cu", "nice": "n", "timeout": "ks", "time": "fo", "xargs": "adEILnPRSs", "stdbuf": "ioe", "wsl": "du",
    "exec": "a", "command": "", "nohup": "", "setsid": "", "function": "",
}
LONG_OPTIONS_WITH_VALUE = {
    "--user", "--group", "--chdir", "--unset", "--signal", "--kill-after", "--adjustment", "--distribution", "--max-args", "--max-procs",
    "--rcfile", "--init-file", "--require", "--import", "--loader", "--preload", "--import-map", "--config", "--cwd",
}
WITH_ONE_MORE_WORD = {"timeout", "function"}
STARTED_BY_FIND = {"-exec", "-execdir", "-ok", "-okdir"}
Interpreter = namedtuple("Interpreter", "options_with_code options_with_value")
SHELLS = dict.fromkeys(("sh", "bash", "zsh", "dash", "ksh", "ash", "fish"), Interpreter("c", "oO"))
LANGUAGES = {
    "python": Interpreter("cm", "WX"), "node": Interpreter("ep", "rC"), "deno": Interpreter("", ""), "bun": Interpreter("ep", "r"),
    "ruby": Interpreter("e", "rIC"), "perl": Interpreter("eE", "I"), "php": Interpreter("rBRE", "cd"),
}
INPUT = ("-", "/dev/stdin", "/dev/fd/0")
RUN_ADDRESSES = {"deno", "bun"}
WEB = re.compile("https?://", re.I)

SIGN = re.compile(r"<<<|<<-?|[<>]\(|&>>|[<>]&|&>|>>|>\||\|\||&&|\|&|;;&|;;|;&|[();<>|&\n]")
REDIRECTS = {"<", "<<", "<<-", "<<<", ">", ">>", ">&", "<&", "&>", "&>>", ">|"}
PLAIN = re.compile(r"[^\\'\"`$ \t\r\n();<>|&]+")
PLAIN_IN_QUOTES = re.compile(r"[^\\\"`$]+")
PLAIN_IN_HERE_DOCUMENT = re.compile(r"[^\\`$]+")
TO_QUOTE = re.compile(r"'((?:[^'\\]|\\.)*)'", re.S)
TO_BACKTICK = re.compile(r"((?:[^`\\]|\\.)*)`", re.S)
CODE_FOLLOWS = re.compile(r"//?[ck]|-c(o(m(m(a(n(d)?)?)?)?)?)?", re.I)
FILE_FOLLOWS = re.compile(r"-f(i(l(e)?)?)?", re.I)
POWERSHELL_FLAG = re.compile(r"-(no\w+|sta|mta|l(ogin)?|i(nteractive)?)", re.I)
ASSIGNMENT = re.compile(r"[A-Za-z_]\w*\+?=")
PARENTHESIS = re.compile(r"[()]")

Package = namedtuple("Package", "runner name spec")
Options = namedtuple("Options", "alone valued names adds code", defaults=(frozenset(),) * 3)

NPX = Options(
    set("-y --yes -q --quiet -s --silent -d --verbose --prefer-offline --prefer-online --offline --ignore-scripts --ignore-existing -v --version -h --help".split()),
    set("-p --package -c --call -w --workspace --registry --cache --userconfig --prefix --loglevel".split()),
    names={"-p", "--package"}, code={"-c", "--call"},
)
RUNNERS = {
    "npx": NPX,
    "bunx": Options({"--bun", "-b", "--silent", "--verbose", "-v", "--version", "--help"}, {"-p", "--package"}, names={"-p", "--package"}),
    "uvx": Options(
        set(
            "-q --quiet -v --verbose --isolated --refresh -n --no-cache --offline --no-config --managed-python --no-managed-python --system-certs --native-tls"
            " --no-progress --no-index -U --upgrade --reinstall --no-build --no-sources --no-env-file --no-python-downloads -V --version -h --help".split()
        ),
        set(
            "--from --with -w --with-editable --with-requirements --python -p --index --default-index -i --index-url --extra-index-url -f --find-links"
            " --index-strategy --keyring-provider --cache-dir --directory --project --config-file --env-file --exclude-newer --prerelease --resolution"
            " -P --upgrade-package --refresh-package --color --link-mode -c --constraints --overrides --python-platform --allow-insecure-host".split()
        ),
        names={"--from"}, adds={"--with", "-w"},
    ),
}
ONLY_INSTALLED = {"--no-install", "--no"}
LOCAL = re.compile(r"[./~]|file:|\$\{?\w+\}?/")
AT_A_COMMIT = re.compile(r"[@#][0-9a-f]{40}\b")
FIXED = {
    "npm": re.compile(r".+@\d+\.\d+\.\d+([-+][\w.+-]+)?"),
    "python": re.compile(r"[^=@]+(===?|@)\d[\w.!+-]*"),
}


def risks(text, reading=None, stdin=""):
    if len(text) > LONGEST:
        raise Unusable(TOO_LONG)
    reading, steps = reading or Reading(len(text)), []
    reading.spend(len(text))
    Reader(text, steps, reading).collect_until(None, lambda: stdin)
    reading.depth += 1
    for step in steps:
        yield from _judge(step.words, step.input(), reading)
    reading.depth -= 1


def risks_without_shell(words):
    length = sum(map(len, words))
    if length > LONGEST:
        raise Unusable(TOO_LONG)
    return _judge(words, "", Reading(length))


def powershell_as_shell(text):
    # Never let this run over a second `<#`: many of them without an end would take minutes.
    text = re.sub(r"<#(?:(?!<#).)*?#>", " ", text, flags=re.S)
    text = re.sub(r"`(\r?\n|.)", lambda found: found.group(1).strip("\r\n"), text)
    text = re.sub(r"\$[\w:]+\s*\+?=(?!=)", " ", text.replace("\\", "/").replace("@(", " ("))
    return re.sub(r"[{}]", lambda found: f" ; {found.group()} ", text)


class Reading:
    # Never limit only the depth: a text that each level reads twice takes twice as long with every level.
    def __init__(self, length):
        self.depth, self.left = 0, DEEPEST * length

    def spend(self, length):
        self.left -= length
        if self.left < 0:
            raise Unusable(TOO_DEEP)


class Step:
    # Never ask for the input or the output while its line is still read: a `<<` gets its text only at the end of the line.
    def __init__(self, reads, reading):
        self.reads, self.reading = reads, reading
        self.words, self.given, self.inside, self.written = [], [], [], None

    def input(self):
        return self.given[-1] if self.given else self.reads()

    def output(self):
        if self.written is None:
            texts = [step.output() for step in self.inside]
            if self.words:
                texts.append(self._output_of_words())
            if len(texts) > 1:
                self.reading.spend(sum(map(len, texts)))
            self.written = "\n".join(texts)
        return self.written

    def _output_of_words(self):
        program, arguments = _program(self.words)
        if any(FETCHED in word for word in self.words) or program in FETCHERS or program.endswith(FETCHING_METHOD):
            return FETCHED
        if program == "tee" or program == "cat" and all(argument.startswith("-") for argument in arguments):
            return self.input()
        return FETCHED if FETCHED in self.input() else ""


class Reader:
    # Never use `shlex` for this: it does not know `$(...)` inside quotes, nor `case`, and loses what comes after them.
    def __init__(self, text, steps, reading):
        self.text, self.steps, self.reading, self.at = text, steps, reading, 0
        self.here_documents = []

    def collect_until(self, closing, reads=str):
        self.reading.depth += 1
        if self.reading.depth > DEEPEST:
            raise Unusable(TOO_DEEP)
        step, starts, redirect, after_pipe, at_pattern = Step(reads, self.reading), True, "", False, closing == "esac"
        last_steps = [step]
        while True:
            if at_pattern and self._skip_pattern() == closing:
                break
            at_pattern, start = False, self.at
            kind, piece = self._next()
            if kind is WORD and piece == closing and not step.words and not redirect:
                break
            if starts and not redirect and piece == "[[":
                self._skip_to("]]")
                after_pipe = False
                continue
            if starts and kind is OPERATOR and piece == "(" and self._skip_calculation():
                after_pipe = False
                continue
            if starts and not redirect and (kind is WORD and piece in BLOCKS or kind is OPERATOR and piece == "("):
                if piece == "case":
                    self._skip_to("in")
                step.inside += self.collect_until(")" if piece == "(" else BLOCKS[piece], step.input)
                step.words = []
                continue
            if kind is OPERATOR and piece.endswith("("):
                opened, written = self.at, UNKNOWN
                if piece == "(" and self.text[opened - 2] in "?*+@!":
                    self._skip_pattern()
                elif piece == ">(":
                    self.collect_until(")", step.output)
                else:
                    written = self._output_until(")")
                    # Never take the text here: `<(...)` gives the name of a file, and only a download matters in it.
                    written = FETCHED if FETCHED in written else UNKNOWN
                if piece == "(" and self.text[opened : self.at].strip() == ")":
                    starts = True
                    continue
                kind, piece = WORD, written
            if kind is WORD:
                if redirect in ("<<", "<<-"):
                    is_quoted = re.search(r"[\\'\"]", self.text[start : self.at])
                    self.here_documents.append((piece, redirect == "<<-", is_quoted, step.given))
                elif redirect == "<<<" or redirect == "<" and FETCHED in piece:
                    step.given.append(piece)
                elif not redirect:
                    step.words.append(piece)
                    starts = starts and piece in KEYWORDS or step.words[0] == "function"
                redirect = ""
                continue
            if piece in REDIRECTS:
                redirect = piece
                if step.words and re.fullmatch(r"\d", step.words[-1]):
                    step.words.pop()
                continue
            if piece == "\n" and after_pipe and not step.words and not step.inside:
                continue
            if kind is END and closing == ")" or piece == ")" and closing != ")":
                # Never go on after this: what comes next would be read in the wrong way and look harmless.
                raise Unusable(NOT_CLOSED)
            if step.words:
                self.steps.append(step)
            if kind is END or piece == ")":
                break
            after_pipe, at_pattern = piece in ("|", "|&"), closing == "esac" and piece in (";;", ";&", ";;&")
            step, starts, redirect = Step(step.output if after_pipe else reads, self.reading), True, ""
            if after_pipe:
                last_steps.pop()
            last_steps.append(step)
        self.reading.depth -= 1
        return last_steps

    def _output_until(self, closing):
        first = len(self.steps)
        last_steps = self.collect_until(closing)
        # Never ask only the last ones: each asks the one before it, and a long pipe would exceed the stack of Python.
        for step in self.steps[first:]:
            step.output()
        return "\n".join(step.output() for step in last_steps).strip("\n") or UNKNOWN

    def _skip_calculation(self):
        opened, end = 2, None
        for found in PARENTHESIS.finditer(self.text, self.at + 1) if self.text.startswith("(", self.at) else ():
            opened += 1 if found.group() == "(" else -1
            if opened == 1:
                end = found.start()
                break
        inside = self.text[self.at + 1 : end] if opened != 2 else ""
        self.reading.spend(len(inside))
        # Never take every `((` for a calculation: PowerShell writes `((New-Object Net.WebClient).DownloadString(...))`.
        if end is None or "<<" not in inside or not self.text.startswith(")", end + 1):
            return False
        self._expand(inside)
        self.at = end + 2
        return True

    def _expand(self, text):
        inner, pieces = Reader(text, self.steps, self.reading), []
        while inner.at < len(text):
            pieces.append(inner._part(PLAIN_IN_HERE_DOCUMENT))
        return "".join(pieces)

    def _skip_to(self, word):
        kind = piece = None
        while kind is not WORD or piece != word:
            kind, piece = self._next()
            if kind is END:
                raise Unusable(NOT_CLOSED)

    def _skip_pattern(self):
        opened, first = 0, True
        while True:
            kind, piece = self._next()
            if kind is END:
                raise Unusable(NOT_CLOSED)
            if first and piece == "esac" or kind is OPERATOR and piece == ")" and not opened:
                return piece
            if kind is OPERATOR and not first:
                opened += piece.endswith("(") - (piece == ")")
            first = first and piece == "\n"

    def _read_here_documents(self):
        for word, is_indented, is_quoted, given in self.here_documents:
            end = re.compile(("^\t*" if is_indented else "^") + re.escape(word) + "\r?$", re.M).search(self.text, self.at)
            if not end:
                raise Unusable(NOT_CLOSED)
            text = self.text[self.at : end.start()]
            if is_indented:
                text = re.sub(r"^\t+", "", text, flags=re.M)
            given.append(text if is_quoted else self._expand(text))
            self.at = end.end() + 1
        self.here_documents = []

    def _next(self):
        word = None
        while self.at < len(self.text):
            character = self.text[self.at]
            sign = SIGN.match(self.text, self.at)
            if sign or character in " \t\r":
                if word is not None:
                    return WORD, word
                self.at = sign.end() if sign else self.at + 1
                if character == "\n" and self.here_documents:
                    self._read_here_documents()
                if sign:
                    return OPERATOR, sign.group()
            elif character == "#" and word is None:
                end = self.text.find("\n", self.at)
                self.at = len(self.text) if end < 0 else end
            else:
                word = (word or "") + self._part(PLAIN)
        return (END, "") if word is None else (WORD, word)

    def _part(self, plain):
        text, start = self.text, self.at
        found = plain.match(text, start)
        if found:
            self.at = found.end()
            return found.group()
        character, following = text[start], text[start + 1 : start + 2]
        self.at += 1
        if character == "\\":
            self.at += 1
            if following == "\n":
                return ""
            return following if plain is PLAIN or following in tuple("$`\"\\") else character + following
        if character == "'":
            end = text.find("'", self.at)
            if end < 0:
                raise Unusable(NOT_CLOSED)
            self.at = end + 1
            return text[start + 1 : end]
        if character == '"':
            word = ""
            while text[self.at : self.at + 1] != '"':
                if self.at >= len(text):
                    raise Unusable(NOT_CLOSED)
                word += self._part(PLAIN_IN_QUOTES)
            self.at += 1
            return word
        if character == "`":
            inside = TO_BACKTICK.match(text, self.at)
            if not inside:
                raise Unusable(NOT_CLOSED)
            self.at = inside.end()
            return Reader(re.sub(r"\\([\\`$])", r"\1", inside.group(1)), self.steps, self.reading)._output_until(None)
        if character == "$" and following == "'" and plain is PLAIN:
            inside = TO_QUOTE.match(text, self.at)
            if not inside:
                raise Unusable(NOT_CLOSED)
            self.at = inside.end()
            return re.sub(r"\\(.)", r"\1", inside.group(1), flags=re.S)
        if character == "$" and following == "(":
            self.at += 1
            return UNKNOWN if self._skip_calculation() else self._output_until(")")
        return character


def _name(word):
    return re.sub(r"\.(exe|cmd|bat|ps1)$", "", posixpath.basename(word.replace("\\", "/")).lower())


def _program(words):
    rest = deque(words)
    while rest:
        word = rest.popleft()
        name = _name(word)
        if name in OPTIONS_WITH_VALUE_OF_WRAPPERS:
            _skip_options(rest, OPTIONS_WITH_VALUE_OF_WRAPPERS[name])
            if name in WITH_ONE_MORE_WORD and rest:
                rest.popleft()
        elif word in KEYWORDS or ASSIGNMENT.match(word):
            continue
        elif "--" in rest and not _is_known(name):
            while rest.popleft() != "--":
                pass
        else:
            return name, list(rest)
    return "", []


def _is_known(name):
    base = name.rstrip("0123456789.")
    return base in SHELLS or base in LANGUAGES or name in FETCHERS | POWERSHELLS | EVALUATE or name in RUNNERS


def _skip_options(rest, valued):
    while rest and rest[0].startswith("-"):
        option = rest.popleft()
        if option == "--":
            return
        if (option in LONG_OPTIONS_WITH_VALUE or not option.startswith("--") and option[-1] in valued) and rest:
            rest.popleft()
        elif option in ("-S", "--split-string") and rest:
            rest.extendleft(reversed(rest.popleft().split()))


def _judge(words, stdin, reading):
    started = [number for number, word in enumerate(words) if word in STARTED_BY_FIND]
    if started and "find" in map(_name, words[: started[0]]):
        for begin in started:
            yield from _judge(list(takewhile(lambda word: word != ";" and word not in STARTED_BY_FIND, words[begin + 1 :])), stdin, reading)
        return
    program, arguments = _program(words)
    base = program.rstrip("0123456789.")
    if FETCHED in program:
        yield DOWNLOAD
    elif program in (".", "source"):
        if arguments[:1] == [FETCHED]:
            yield DOWNLOAD
        elif arguments and arguments[0] in INPUT:
            yield from risks(stdin, reading)
    elif program in EVALUATE and any(argument.lower().endswith(FETCHING_METHOD) for argument in arguments):
        yield DOWNLOAD
    elif program in EVALUATE:
        yield from risks(" ".join(arguments), reading, stdin) if arguments else risks(stdin, reading)
    elif program == "cmd":
        code = next((number for number, argument in enumerate(arguments, 1) if CODE_FOLLOWS.fullmatch(argument)), len(arguments))
        yield from risks(" ".join(arguments[code:]), reading)
    elif program in POWERSHELLS:
        yield from risks(powershell_as_shell(_code_for_powershell(arguments, stdin)), reading)
    elif base in SHELLS or base in LANGUAGES:
        code, file = _what_it_runs(base, arguments)
        if file is not None:
            if file == FETCHED or base in RUN_ADDRESSES and WEB.match(file):
                yield DOWNLOAD
        elif base in SHELLS:
            yield from risks(stdin, reading) if code is None else risks(code, reading, stdin)
        elif FETCHED in (stdin if code is None else code):
            yield DOWNLOAD
    elif program in RUNNERS:
        yield from _packages(program, arguments, stdin, reading)


def _code_for_powershell(arguments, stdin):
    rest = deque(arguments)
    while rest:
        option = rest[0]
        if option.startswith("-") or CODE_FOLLOWS.fullmatch(option):
            rest.popleft()
        if CODE_FOLLOWS.fullmatch(option) or not option.startswith("-"):
            return stdin if list(rest) == ["-"] else " ".join(rest)
        if FILE_FOLLOWS.fullmatch(option):
            return stdin if rest and rest[0] == "-" else ""
        if not POWERSHELL_FLAG.fullmatch(option) and rest:
            rest.popleft()
    return stdin


def _what_it_runs(base, arguments):
    interpreter, rest = SHELLS.get(base) or LANGUAGES[base], deque(arguments)
    has_code = reads = False
    if base in RUN_ADDRESSES and rest and rest[0] == "run":
        rest.popleft()
    while rest and rest[0] not in INPUT and rest[0].startswith(("-", "+")):
        option, equals, value = rest.popleft().partition("=")
        if option == "--":
            if base == "php":
                return None, None
            break
        if option in ("--eval", "--print"):
            if equals:
                return value, None
            has_code = True
        elif option in LONG_OPTIONS_WITH_VALUE and not equals and rest:
            rest.popleft()
        elif not option.startswith("--"):
            has_code = has_code or any(letter in option for letter in interpreter.options_with_code)
            reads = reads or base in SHELLS and "s" in option
            if option[-1] in interpreter.options_with_value and rest:
                rest.popleft()
    operand = rest[0] if rest else None
    if has_code:
        return operand or "", None
    return None, None if reads or operand in INPUT else operand


def _packages(runner, arguments, stdin, reading):
    options, rest = RUNNERS[runner], deque(arguments)
    named, added = [], []
    while rest and rest[0].startswith("-"):
        option, equals, value = rest.popleft().partition("=")
        if option == "--":
            break
        if option in ONLY_INSTALLED:
            return
        if option in options.alone:
            continue
        if option not in options.valued and not equals:
            raise Unusable(UNKNOWN_OPTION)
        if not equals:
            value = rest.popleft() if rest else ""
        if option in options.names:
            named.append(value)
        if option in options.adds:
            added += value.split(",")
        if option in options.code:
            yield from risks(value, reading, stdin)
    for spec in (named or list(rest)[:1]) + added:
        if LOCAL.match(spec) or AT_A_COMMIT.search(spec):
            continue
        if "$" in spec or FETCHED in spec:
            raise Unusable(NAME_IN_VARIABLE)
        address = ":" in spec
        if spec and (address or not FIXED["python" if runner == "uvx" else "npm"].fullmatch(spec)):
            yield Package(runner, spec[:1] + spec[1:].partition("@")[0], spec)
