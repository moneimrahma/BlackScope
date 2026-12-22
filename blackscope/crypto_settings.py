"""Read certificates, keys, TLS and SSH settings, and dependency manifests.

This module decides what a file is. The four crypto_settings_ modules read it.
"""

import re
from dataclasses import dataclass, field

from . import crypto_settings_keys as key_files
from . import crypto_settings_manifests as manifests
from . import crypto_settings_servers as servers
from .crypto_analysis import UNSUPPORTED, Analysis

LANGUAGE = "certificate"


@dataclass(slots=True)
class Settings(Analysis):
    """An analysis that keeps the directives, for files that include each other."""

    nodes: list = field(default_factory=list)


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
    if manifests.reader(path) or key_files.wants(path, head):
        return True
    base = _base(path)
    if _by_name(base) or base.endswith(UNNAMED):
        return True
    if base.endswith(OTHERS) or "." not in base.rpartition("/")[2]:
        return b"\0" not in head and _by_content(_decoded(head)) is not None
    return False


def analyze(path, content):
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
    uses, hints = _of(path, result.uses), _of(path, result.hints)
    if kind == "openssh" and _main(path) and not _sets_exchange(nodes):
        hints.append(servers.default_hint("OpenSSH default KexAlgorithms", 1))
    return Settings(kind, uses, hints, problem, nodes)


def _main(path):
    return _base(path).endswith(("sshd_config", "ssh_config"))


def _sets_exchange(nodes):
    return any(node.name in ("kexalgorithms", "include") for node in nodes)


def _of(path, found):
    return [part for place, part in found if place == path]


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
    included = {}
    for path, analysis in group.items():
        inside = [p for n in servers.includes(analysis.nodes) for p in files.paths(n)]
        if inside:
            included[path] = inside
    parts = {path for inside in included.values() for path in inside}
    uses, hints = {}, {}
    for root in included.keys() - parts:
        result = evaluate(group[root].nodes, files.resolve)
        for path in result.reached | {root}:
            uses.setdefault(path, {})
            hints.setdefault(path, {})
        for path, use in result.uses:
            uses[path][use.line, use.column, use.api, use.algorithm] = use
        for path, hint in result.hints:
            hints[path][hint.line, hint.name] = hint
    for path, found in uses.items():
        group[path].uses = list(found.values())
        group[path].hints = list(hints[path].values())
