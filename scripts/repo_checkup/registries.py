from __future__ import annotations

import math
import re
import threading
import time
from collections import namedtuple
from operator import attrgetter
from urllib.parse import quote

from . import tools
from .model import Unusable, plain, python_name, read_json
from .source import OUT_OF_DATE

LARGEST_ANSWER = 50_000_000
LARGEST_DOWNLOAD = 50_000_000
SECONDS_BETWEEN_CRATES = 1
SECONDS_IN_ALL = 300
# Never send a sign-in to any of these, and never let an answer name another host.
ADDRESS = re.compile(r"https://(?:github\.com|registry\.npmjs\.org|crates\.io|static\.crates\.io|pypi\.org|files\.pythonhosted\.org)/[!-~]+")
# Never make this shorter than the 256 characters that npm allows: whoever publishes could then keep a package from being looked at.
VERSION = re.compile(r"[0-9][0-9A-Za-z.+_!-]{0,255}")

NOT_GITHUB = (
    "a registry is only asked about a name that everyone can already see in a public repository on github.com,"
    " and the remote does not name one; if it is never published, say so in its manifest"
)
NOT_PUBLIC = (
    "a registry is only asked about a name that everyone can already see on GitHub, and GitHub does not show this"
    " repository to everyone; if it is never published, say so in its manifest"
)
GITHUB_SILENT = "GitHub did not say whether this repository is public, so no registry was asked"
NO_ANSWER = "the registry did not answer, or asked to try again later"
NOT_SHOWN = (
    "npm does not show it, and does not say whether it is private or not there; if it is never published, say so in its manifest"
)
NO_TIME = "there was no time left for it, because looking at the other packages took too long"
NOBODY_IS_TOLD = {NOT_GITHUB, NOT_PUBLIC, NOT_SHOWN}
NO_NAME = "GitHub did not say whether a repository that the registry names is this one under an older name"
NOT_UNDERSTOOD = "the registry gave an answer that this plugin does not know"
TOO_LARGE = "a file of it, or the list of its versions, is larger than this check downloads"
NOT_ALL = "the registry did not list all of its versions"

GITHUB_LINK = re.compile(
    r"(?ai)(?:(?:git\+)?(?:https?|ssh|git)://(?:[^/@\s]*@)?(?:www\.|ssh\.)?github\.com/|git@github\.com:|github:)"
    r"([\w-]{1,39}/[\w.-]{1,100}?)(?:\.git)?(?:[/?#]\S*)?"
)
GITHUB_NAME = re.compile(r"[\w-]{1,39}/[\w.-]{1,100}", re.A)
UPWARDS = re.compile(r"(?i)(?:\.|%2e){2}")
NOT_AN_OWNER = ("sponsors", "orgs", "apps", "topics", "marketplace")
HERE, ANOTHER, UNKNOWN = "here", "another", "unknown"

Release = namedtuple("Release", "version links source archives proven history")
Publication = namedtuple("Publication", "at version account workflow proven gone")
Account = namedtuple("Account", "key name")
Archive = namedtuple("Archive", "address kind comparable")
Registry = namedtuple("Registry", "newest one_version page")

_crates_turn = threading.Lock()
_crates_last = [0.0]
_give_up_at = [math.inf]


def fetch(address, *more, accept="application/json", limit=LARGEST_ANSWER):
    if not ADDRESS.fullmatch(address):
        raise Unusable(NOT_UNDERSTOOD)
    if time.monotonic() > _give_up_at[0]:
        raise Unusable(NO_TIME)
    if address.startswith("https://crates.io/"):
        # Never ask it faster: crates.io allows one request a second, and shuts out who does not keep to it.
        with _crates_turn:
            time.sleep(max(0, _crates_last[0] + SECONDS_BETWEEN_CRATES - time.monotonic()))
            _crates_last[0] = time.monotonic()
    answer = tools.curl(address, *more, accept=accept, limit=limit)
    if answer.status == tools.TOO_LARGE:
        raise Unusable(TOO_LARGE)
    return answer


def download(archive):
    answer = fetch(archive.address, accept="*/*", limit=LARGEST_DOWNLOAD)
    if answer.status != 200:
        raise Unusable(NO_ANSWER)
    return answer.body


def _ask(address, accept="application/json"):
    answer = fetch(address, accept=accept)
    if answer.status not in (200, 404):
        raise Unusable(NO_ANSWER)
    try:
        body = read_json(answer.body)
    except ValueError:
        # Never take a 404 alone for "not there": a proxy or a page that is down gives one too.
        raise Unusable(NOT_UNDERSTOOD) from None
    return body if answer.status == 200 else None


class Home:
    def __init__(self, source):
        self.name = source.github.lower()
        self._names_now = {}
        _give_up_at[0] = math.inf
        try:
            self.problem = self._problem(source)
        except Unusable:
            self.problem = GITHUB_SILENT
        _give_up_at[0] = time.monotonic() + SECONDS_IN_ALL

    def _problem(self, source):
        if not source.github:
            return NOT_GITHUB
        # Never ask with git or gh: they sign in, or follow the user's settings, and a private repository would look public.
        answer = fetch(f"https://github.com/{source.github}.git/info/refs?service=git-upload-pack", accept="*/*")
        if answer.status in (401, 404):
            return NOT_PUBLIC
        head = re.match(rb"001e# service=git-upload-pack\n0000[0-9a-f]{4}([0-9a-f]{40,64}) HEAD\0", answer.body)
        if answer.status != 200 or not head:
            return GITHUB_SILENT
        return "" if head.group(1).decode() == source.commit else OUT_OF_DATE

    def owns(self, release):
        named = {name for name in map(_github_name, release.links) if name}
        if self.name in named or any(map(self.is_here, sorted(named))):
            return HERE
        return ANOTHER if named or release.source else UNKNOWN

    def is_here(self, name):
        return name == self.name or self._name_now(name) == self._name_now(self.name)

    def _name_now(self, name):
        if name not in self._names_now:
            answer = fetch(f"https://github.com/{name}", "--head", accept="*/*")
            if not 200 <= answer.status < 500 or answer.status == 429:
                raise Unusable(NO_NAME)
            self._names_now[name] = _github_name(answer.redirect) or name
        return self._names_now[name]

    def is_named_in(self, manifest):
        address = rf"github(?:\.com)?[/:]{re.escape(self.name)}(?:\.git)?(?![\w.-])"
        inherited = r"^[ \t]*repository\s*(?:\.\s*workspace\b|=\s*\{\s*workspace\b)"
        return re.search(f"(?im){address}|\"{re.escape(self.name)}\"|{inherited}", manifest) is not None


def _github_name(link):
    found = GITHUB_LINK.fullmatch(link.strip())
    name = found.group(1).lower() if found else ""
    # Never read a link with `..`: it leads to another repository than the one it seems to name.
    return "" if name.split("/")[0] in NOT_AN_OWNER or UPWARDS.search(link) else name


def _release(name, answered_name, version, links, source, archives, proven, history=None):
    links = [link for link in links if isinstance(link, str)]
    if name != answered_name or not VERSION.fullmatch(version) or not archives:
        raise Unusable(NOT_UNDERSTOOD)
    return Release(version, links, bool(source), archives, proven, history)


def _npm(name):
    address = f"https://registry.npmjs.org/{quote(name, safe='@')}"
    body = _ask(f"{address}/latest")
    if body is None:
        everything = _ask(address)
        # Never take this for "not there" when the name has a scope: npm says the same about a package that only some people may see.
        if everything is None and name.startswith("@"):
            raise Unusable(NOT_SHOWN)
        if everything is not None and "unpublished" not in everything["time"]:
            raise Unusable(NOT_UNDERSTOOD)
        return None
    source, proven = _npm_source(body), _npm_proof(body)
    archives = [Archive(body["dist"]["tarball"], "tar", False)]
    return _release(name, body["name"], body["version"], [source, body.get("homepage")], source, archives, lambda: proven, lambda: _npm_history(address))


def _npm_source(about):
    source = about.get("repository")
    source = source.get("url") if isinstance(source, dict) else source
    # Never trust the form of this one: npm keeps what the author wrote.
    if not isinstance(source, str):
        return None
    return f"github:{source}" if GITHUB_NAME.fullmatch(source) else source


def _npm_proof(about):
    return bool((about["dist"].get("attestations") or {}).get("provenance"))


def _npm_history(address):
    body = _ask(address)
    versions, times = body["versions"], {version: at for version, at in body["time"].items() if version not in ("created", "modified", "unpublished")}
    if not versions.keys() <= times.keys():
        raise Unusable(NOT_UNDERSTOOD)
    return sorted((_npm_publication(at, version, versions.get(version)) for version, at in times.items()), key=attrgetter("at"))


def _npm_publication(at, version, about):
    if about is None:
        return Publication(at, version, None, None, False, True)
    user = about.get("_npmUser") or {}
    # Never take the name in this case: npm gives all workflows of all packages the same one.
    account = None if user.get("trustedPublisher") else user.get("name")
    proven = _npm_proof(about)
    workflow = _github_name(_npm_source(about) or "") if user.get("trustedPublisher") or proven else None
    return Publication(at, version, Account(account, account) if account else None, workflow, proven, False)


def _crates(name):
    body = _ask(f"https://crates.io/api/v1/crates/{name}")
    if body is None:
        return None
    crate, versions = body["crate"], body["versions"]
    wanted = crate["max_stable_version"] or crate["max_version"]
    newest = next((row for row in versions if row["num"] == wanted), versions[0])
    version = newest["num"]
    archives = [Archive(f"https://static.crates.io/crates/{crate['name']}/{crate['name']}-{version}.crate", "tar", True)]
    links, proven = [crate["repository"], crate["homepage"]], bool(newest["trustpub_data"])
    return _release(
        name.replace("_", "-"), crate["name"].replace("_", "-"), version, links, crate["repository"], archives, lambda: proven, lambda: _crates_history(crate, versions),
    )


def _crates_history(crate, versions):
    if len(versions) != crate["num_versions"]:
        raise Unusable(NOT_ALL)
    return sorted(map(_crates_publication, versions), key=attrgetter("at"))


def _crates_publication(row):
    by, proof = row["published_by"], row["trustpub_data"]
    # Never go by the login: it can be changed, and every version would then have a new publisher.
    account = Account(f"#{by['id']}", by["login"]) if by else None
    named = proof and proof.get("provider") == "github" and GITHUB_NAME.fullmatch(proof.get("repository") or "")
    return Publication(row["created_at"], row["num"], account, (named.group().lower() if named else "") if proof else None, bool(proof), False)


def _pypi(name):
    body = _ask(f"https://pypi.org/pypi/{name}/json")
    if body is None:
        return None
    about = body["info"]
    links = [about["home_page"], *(about["project_urls"] or {}).values()]
    archives = []
    for file in body["urls"]:
        kind = re.search(r"\.(tar\.gz|tgz|zip|whl|egg)$", file["filename"])
        if not kind:
            raise Unusable(f"this plugin cannot open `{plain(file['filename'].rpartition('.')[2], 10)}` files")
        archives.append(Archive(file["url"], "zip" if kind.group(1) in ("zip", "whl", "egg") else "tar", file["packagetype"] == "sdist"))
    names = {file["filename"] for file in body["urls"]}
    return _release(name, python_name(about["name"]), about["version"], links, None, archives, lambda: _proven_on_pypi(name, names))


def _proven_on_pypi(name, files):
    body = _ask(f"https://pypi.org/simple/{name}/", accept="application/vnd.pypi.simple.v1+json")
    listed = {file["filename"]: file.get("provenance") for file in (body or {}).get("files", [])}
    if not files <= set(listed):
        raise Unusable(NOT_UNDERSTOOD)
    return all(listed[file] for file in files)


REGISTRIES = {
    "npm": Registry(_npm, "https://registry.npmjs.org/{}/{}", "https://www.npmjs.com/package/{}"),
    "crates.io": Registry(_crates, "https://crates.io/api/v1/crates/{}/{}", "https://crates.io/crates/{}"),
    "pypi": Registry(_pypi, "https://pypi.org/pypi/{}/{}/json", "https://pypi.org/project/{}/"),
}


def has(registry, name, version):
    return _ask(REGISTRIES[registry].one_version.format(quote(name, safe="@"), quote(version, safe="+!"))) is not None
