"""Read certificates, keys, TLS and SSH settings, and dependency manifests.

This module decides what a file is. The four crypto_settings_ modules read it.
"""

import re
from dataclasses import dataclass, field

from . import crypto_settings_keys as key_files
from . import crypto_settings_manifests as manifests
from . import crypto_settings_servers as servers
from .crypto_analysis import COMPLEX, UNSUPPORTED, Analysis
from .crypto_catalog import EXCHANGE, POST_QUANTUM, VULNERABLE

LANGUAGE = "certificate"
# A file with more directives is read alone. Real settings files have far fewer.
MAX_KEPT = 20_000
MAX_WORK = 300_000
MAX_USES = 20_000


@dataclass(slots=True)
class Settings(Analysis):
    """An analysis that keeps the directives, for files that include each other."""

    # None if there are too many of them to keep.
    nodes: list | None = field(default_factory=list)


# A template keeps the name of the file it makes.
TEMPLATE = re.compile(
    r"\.(?:j2|jinja2?|tmpl|tpl|template|erb|in|dist|example|sample|default)\Z"
)
NAMES = {
    "nginx.conf": "nginx",
    "httpd.conf": "apache",
    "apache2.conf": "apache",
    ".htaccess": "apache",
    "openssl.cnf": "openssl",
    "openssl.conf": "openssl",
    "sshd_config": "openssh",
    "ssh_config": "openssh",
}
SSH_PART = re.compile(r"(?:.*/)?(?:sshd?_config\.d/[^/]+\.conf|\.ssh/config)\Z")
UNNAMED = (".conf", ".cnf")
OTHERS = (".inc", ".cfg", ".config", ".include", ".vhost", ".nginx", ".params")
SIGNS = (
    (
        "nginx",
        re.compile(
            r"^[ \t]*+(?:(?:(?:proxy|grpc|uwsgi)_)?ssl_[a-z_]++[ \t]++[^\n=]*;|"
            r"(?:http|server|stream|events|location[^\n{]*+)[ \t]*+\{)",
            re.MULTILINE,
        ),
    ),
    (
        "apache",
        re.compile(
            r"^[ \t]*+(?:<(?:VirtualHost|IfModule|IfDefine|Directory|Location)\b|"
            r"SSL[A-Za-z]++[ \t]++\S)",
            re.MULTILINE | re.IGNORECASE,
        ),
    ),
    (
        "openssl",
        re.compile(
            r"^[ \t]*+(?:default_md|default_bits|distinguished_name|openssl_conf|"
            r"ssl_conf|default_ca|MinProtocol|CipherString|signer_digest)[ \t]*+=",
            re.MULTILINE,
        ),
    ),
    (
        "openssh",
        re.compile(
            r"^[ \t]*+(?:KexAlgorithms|HostKeyAlgorithms|PubkeyAccepted\w++|"
            r"PermitRootLogin|IdentityFile|HostKey)[ \t=]",
            re.MULTILINE | re.IGNORECASE,
        ),
    ),
)


# They say what the names in imports stand for. weakness_names reads them.
PATHS = re.compile(r"(?:.*/)?[jt]sconfig(?:\.[\w.-]+)?\.json")


def _base(path):
    path = path.lower()
    while match := TEMPLATE.search(path):
        path = path[: match.start()]
    return path


def _by_name(path):
    name = path.rpartition("/")[2]
    if SSH_PART.match(path):
        return "openssh"
    return NAMES.get(name)


def _by_content(text):
    return next((kind for kind, sign in SIGNS if sign.search(text)), None)


def _decoded(content):
    if content.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = content.decode("utf-16", "replace")
    else:
        text = content.removeprefix(b"\xef\xbb\xbf").decode("utf-8", "replace")
    return text.replace("\r\n", "\n").replace("\r", "\n")


def wants(path, head):
    if manifests.reader(path) or key_files.wants(path, head) or PATHS.fullmatch(path):
        return True
    base = _base(path)
    if _by_name(base) or base.endswith(UNNAMED):
        return True
    if base.endswith(OTHERS) or "." not in base.rpartition("/")[2]:
        return b"\0" not in head and _by_content(_decoded(head)) is not None
    return False


def analyze(path, content):
    if PATHS.fullmatch(path):
        return Analysis(LANGUAGE)
    if manifests.reader(path):
        return manifests.analyze(path, _decoded(content))
    if key_files.wants(path, content[:4096]):
        return key_files.analyze(path, content)
    text = _decoded(content)
    kind = _by_name(_base(path)) or _by_content(text)
    if kind is None:
        return Analysis(LANGUAGE, problem=UNSUPPORTED)
    parse, evaluate = servers.KINDS[kind]
    nodes, problem = parse(servers.Text(path, text))
    result = evaluate(nodes)
    uses, hints = _noted(_of(path, result.uses)), _of(path, result.hints)
    if kind == "openssh" and _main(path):
        hints += _exchange_default(nodes)
    kept = nodes if result.count < MAX_KEPT else None
    unread = kept is None and servers.includes(nodes)
    if unread or not result.complete or len(uses) > MAX_USES:
        problem = problem or COMPLEX
    return Settings(
        kind,
        uses[:MAX_USES],
        hints[:MAX_USES],
        problem,
        nodes=kept,
    )


def _main(path):
    return _base(path).endswith(("sshd_config", "ssh_config"))


def _exchange_default(nodes):
    """OpenSSH chooses the key exchange if no file that can be seen does."""
    if any(node.name == "kexalgorithms" for node in nodes):
        return []
    return [servers.default_hint("OpenSSH default KexAlgorithms", 1)]


def _of(path, found):
    return [part for place, part in found if place == path]


def _noted(uses):
    """Say so where a file has a hybrid in one setting and a classical one in another."""
    hybrid = any(
        POST_QUANTUM in use.classes() and use.settled() == EXCHANGE for use in uses
    )
    for use in uses if hybrid else ():
        if VULNERABLE in use.classes() and use.settled() == EXCHANGE:
            use.note = use.note or servers.BESIDE
    return uses


def connect(analyses):
    """Read files that include each other as one, after each was read alone."""
    groups = {}
    for path, analysis in analyses.items():
        if isinstance(analysis, Settings):
            groups.setdefault(analysis.language, {})[path] = analysis
    for kind, group in groups.items():
        _connect(servers.KINDS[kind][1], group)


def _connect(evaluate, group):
    files = servers.Files({path: analysis.nodes for path, analysis in group.items()})
    joined = _join(evaluate, group, files)
    for path, analysis in group.items():
        follows = path not in joined and servers.includes(analysis.nodes or [])
        if path in files.cut or follows and any(map(files.paths, follows)):
            # It was read alone, so what it includes is missing from the result.
            analysis.problem = analysis.problem or COMPLEX


def _join(evaluate, group, files):
    """Replace the results of files that include each other. Return their paths."""
    included, work = {}, 0
    for path, analysis in group.items():
        inside = set()
        for node in servers.includes(analysis.nodes or []):
            found = files.paths(node)
            work += len(found) + 1
            if work > MAX_WORK:
                # Too much to join. What each file shows on its own stays.
                return set()
            inside.update(found)
        if inside:
            included[path] = inside
    parts = {path for inside in included.values() for path in inside}
    uses, hints, joined, work = {}, {}, set(), 0
    for root in sorted(included.keys() - parts):
        if work > MAX_WORK:
            break
        result = evaluate(group[root].nodes, files.resolve)
        work += result.count
        if not result.complete:
            # What each file shows on its own is more than a part of all of them.
            continue
        joined |= result.reached
        if result.cut:
            files.cut.add(root)
        if group[root].language == "openssh" and _main(root):
            nodes = [n for p in result.reached | {root} for n in group[p].nodes]
            result.hints += [(root, hint) for hint in _exchange_default(nodes)]
        for path in result.reached:
            uses.setdefault(path, {})
            hints.setdefault(path, {})
        for path, use in result.uses:
            uses[path][use.line, use.column, use.api, use.algorithm] = use
        for path, hint in result.hints:
            hints[path][hint.line, hint.name] = hint
    for path, found in uses.items():
        group[path].uses = _noted(list(found.values()))
        group[path].hints = list(hints[path].values())
    return joined
