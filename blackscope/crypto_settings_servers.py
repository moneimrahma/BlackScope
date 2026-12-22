"""Read TLS and SSH settings of nginx, Apache, OpenSSL and OpenSSH.

A setting counts only where it takes effect: comments, repeated lines that lose and
values that every server overrides are left out. Files are read as text. Nothing in
them is run, and a path in an include is only compared with files of the same scan.
"""

import re
from bisect import bisect_right
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from functools import partial
from itertools import chain

from . import crypto_catalog as catalog
from . import crypto_settings_lists as lists
from .crypto_analysis import BROKEN, DEFAULT, LOADED_KEY, NESTED, Hint, Use
from .crypto_catalog import CERTIFICATE, EXCHANGE, SIGNATURE, Named
from .crypto_settings_lists import OUTSIDE, VARIABLE, Listed, unknown

MAX_EVENTS = 200_000
MAX_INCLUDES = 16
MAX_COMPARED = 1_000_000
# This many characters of a value count like one directive.
WEIGHT = 16
MAX_NESTING = 100
MAX_VALUE = 4096
MAX_LINE = 65536
MAX_GROWN = 1024 * 1024
# Stands for a value that is too long to follow, and is reported as unknown.
TOO_LONG = "$"
OPEN, CLOSE, SET, GAP, ENTER = "open", "close", "set", "gap", "enter"
ALL_WORD = "The word all includes this version unless OpenSSL was built without it."
DATAGRAM = "DTLS 1.0 is based on TLS 1.1."
NO_PARAMETERS = "nginx uses DHE ciphers only with ssl_dhparam, which is not set here."
GROUPS, CIPHERS = "OpenSSL default groups", "OpenSSL default cipher list"
VERSIONS = "OpenSSL default protocol versions"
INSTALLED = "The result depends on the installed version."
KEY_FILE = "The algorithm is in the file that this setting names."
BESIDE = "Another setting in this file has a post-quantum hybrid. Check whether it covers this one."


@dataclass(slots=True)
class Node:
    """One directive. name is in lower case, body is set for a block."""

    name: str
    args: list
    path: str
    line: int
    column: int
    body: list | None = None
    # The last value of this directive that was worked out, and its result.
    known: tuple | None = None

    def listed(self, read, text):
        """Work out a list once, also if many files include this directive."""
        if self.known is None or self.known[:2] != (read, text):
            self.known = read, text, read(text)
        return self.known[2]


class Text:
    """A decoded file that knows the line and column of a position."""

    def __init__(self, path, text):
        self.path, self.text = path, text
        self.starts = [0, *(match.end() for match in re.finditer("\n", text))]

    def node(self, name, args, position, body=None):
        line = bisect_right(self.starts, position)
        column = position - self.starts[line - 1] + 1
        return Node(name, args, self.path, line, column, body)


@dataclass(slots=True)
class Result:
    """What one run over the settings found, with the file of each part."""

    uses: list = field(default_factory=list)
    hints: list = field(default_factory=list)
    reached: set = field(default_factory=set)
    complete: bool = True
    # Whether a file that is part of the same scan was left out.
    cut: bool = False
    # How much was read, and how much text variables have added.
    count: int = 0
    grown: int = 0

    def add(self, node, api, listed, hint=None):
        self.complete &= listed.complete
        for named in listed.found:
            self.uses.append((node.path, _use(node, api, named)))
        if listed.default and hint:
            self.hint(node, hint)

    def grow(self, value):
        """A value with variables put in. All of them together have a limit."""
        self.grown += len(value)
        self.count += len(value) // WEIGHT
        if self.grown > MAX_GROWN:
            self.complete = False
            return TOO_LONG
        return value if len(value) <= MAX_VALUE else TOO_LONG

    def hint(self, node, name):
        self.hints.append((node.path, default_hint(name, node.line)))

    def key_file(self, node, name):
        self.hints.append((node.path, Hint(name, LOADED_KEY, node.line, KEY_FILE)))


def default_hint(name, line):
    return Hint(name, DEFAULT, line, INSTALLED)


def _use(node, api, named):
    return Use(
        api,
        named.algorithm,
        named.purpose,
        dict(named.parameters),
        named.note,
        node.line,
        node.column,
    )


def events(nodes, resolve, result):
    """Walk the directives in order, with included files in their place."""
    entry = Node(ENTER, [], "", 0, 0)
    stack, depth = [(iter(nodes), None)], 0
    while stack:
        node = next(stack[-1][0], None)
        if node is None:
            closed = stack.pop()[1]
            if closed is not None:
                depth -= closed.body is None
                yield CLOSE, closed
            continue
        if node is entry:
            yield ENTER, stack[-1][1]
            continue
        result.count += 1 + sum(map(len, node.args)) // WEIGHT
        result.reached.add(node.path)
        if result.count > MAX_EVENTS:
            result.complete = False
            yield GAP, node
            return
        if node.name in ("include", "includeoptional", ".include"):
            files = resolve(node) if resolve else None
            if files and depth >= MAX_INCLUDES:
                result.cut, files = True, None
            if not files:
                yield GAP, node
            result.count += len(files or ())
            for included in reversed(files or ()):
                depth += 1
                stack.append((chain((entry,), included), node))
        elif node.body is not None:
            yield OPEN, node
            stack.append((iter(node.body), node))
        else:
            yield SET, node


# --- Protocol versions and the commands of SSL_CONF_cmd(3) ---------------------------

OLD = ("SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1")
CURRENT = ("TLS 1.2", "TLS 1.3")
WEAKEST = "TLS 1.3"


def _all_versions():
    old = {n: Named(n, None, {}, ALL_WORD) for n in catalog.ORDER[1:4]}
    return old | {n: Named(n) for n in CURRENT}


def versions(words):
    """A plain list of versions, as nginx has it."""
    if any(OUTSIDE.search(word) for word in words):
        return unknown(EXCHANGE, VARIABLE)
    names = [catalog.version(word) for word in words]
    return Listed([Named(name) for name in dict.fromkeys(names) if name])


def _bound(value):
    """A version, and whether it is one of DTLS."""
    text = value.strip().casefold()
    datagram = text.startswith("dtls")
    if datagram:
        text = {"dtlsv1": "tlsv1.1", "dtlsv1.2": "tlsv1.2"}.get(text, "")
    return catalog.version(text), datagram


def _kind(name, value):
    """Commands with the same kind replace each other."""
    kind = "groups" if name in ("curves", "groups", "ecdhparameters") else name
    if kind in ("minprotocol", "maxprotocol") and _bound(value)[1]:
        kind += "-dtls"
    return kind


def commands(result, pairs, prefix=""):
    """Evaluate commands in order. The last one of a kind wins."""
    last = {}
    for name, value, node in pairs:
        last[_kind(name, value)] = [(value, node, prefix + SPELLED.get(name, name))]
    _effective(result, last)


def _effective(result, chosen):
    """Report commands by kind. A condition can leave more than one of a kind."""
    for kind, found in chosen.items():
        for value, node, api in found:
            if kind.startswith("minprotocol"):
                tops = chosen.get(kind.replace("min", "max"), [("",)])
                result.add(node, api, _lowest(value, tops[-1][0]), VERSIONS)
            elif kind.startswith("maxprotocol"):
                name, datagram = _bound(value)
                if name in OLD and kind.replace("max", "min") not in chosen:
                    note = DATAGRAM if datagram else None
                    result.add(node, api, Listed([Named(name, EXCHANGE, {}, note)]))
            elif kind in COMMANDS:
                read, hint = COMMANDS[kind]
                result.add(node, api, node.listed(read, value), hint)


def _lowest(value, top):
    if OUTSIDE.search(value):
        return unknown(EXCHANGE, VARIABLE)
    low, datagram = _bound(value)
    if low is None:
        return Listed([], value.strip().casefold() == "none")
    if low in CURRENT:
        return Listed([Named(low)])
    if datagram:
        return Listed([Named(low, EXCHANGE, {}, DATAGRAM)])
    following = catalog.ORDER[catalog.ORDER.index(low) + 1]
    more = following in OLD and _bound(top)[0] != low
    return Listed([Named(low, EXCHANGE, {}, catalog.NEWER_TOO if more else None)])


def _enabled(value):
    """The deprecated Protocol command. It changes the default, unless ALL is named."""
    if OUTSIDE.search(value):
        return unknown(EXCHANGE, VARIABLE)
    chosen, default = {}, True
    for word in value.split(","):
        word = word.strip()
        name, datagram = _bound(word.lstrip("+-"))
        if word.lstrip("+-").casefold() == "all":
            default = False
            chosen = {} if word[0] == "-" else _all_versions()
        elif datagram:
            # DTLS has versions of its own, so TLS stays as it is.
            continue
        elif name and word[0] == "-":
            chosen.pop(name, None)
        elif name:
            chosen[name] = Named(name)
    return Listed(list(chosen.values()), default)


def _parameters(value):
    return Listed([Named("DH", EXCHANGE)])


# command in lower case: (how to read the value, the name of a default)
COMMANDS = {
    "cipherstring": (lists.ciphers, CIPHERS),
    "ciphersuites": (lists.modern_ciphers, None),
    "groups": (lists.groups, GROUPS),
    "signaturealgorithms": (lists.signatures, None),
    "clientsignaturealgorithms": (lists.signatures, None),
    "protocol": (_enabled, VERSIONS),
    "dhparameters": (_parameters, None),
}
SPELLED = {
    name.casefold(): name
    for name in (
        *("CipherString", "Ciphersuites", "Groups", "Curves", "ECDHParameters"),
        *("SignatureAlgorithms", "ClientSignatureAlgorithms", "DHParameters"),
        *("Protocol", "MinProtocol", "MaxProtocol"),
    )
}


# --- nginx --------------------------------------------------------------------------

NGINX = re.compile(
    r"(?P<skip>\s++|\#[^\n]*+|\{%[^\n%]{0,200}%\})|"
    r"(?P<mark>[;}]|\{(?!\{))|"
    r"(?P<double>\"(?:[^\"\\]|\\.)*+)|(?P<single>'(?:[^'\\]|\\.)*+)|"
    r"(?P<word>(?:\\.|\$\{[^\s{}]{0,100}\}|\{\{[^\n{}]{0,200}\}\}|[^\s;{}\\\"'])"
    r"(?:\\.|\$\{[^\s{}]{0,100}\}|\{\{[^\n{}]{0,200}\}\}|[^\s;{}\\])*+)|(?P<odd>.)",
    re.DOTALL,
)
ONE_LINE = re.compile(r"[\"'][^\n;]*+")
LUA = re.compile(
    r"--[^\n]*+|\"(?:[^\"\\\n]|\\.)*+\"?|'(?:[^'\\\n]|\\.)*+'?|[{}]", re.DOTALL
)
NGINX_NAME = re.compile(r"(?:(?:proxy|grpc|uwsgi)_)?ssl(?:_[a-z_]+)?|listen|include")
CONTEXTS = ("http", "stream", "mail")


def parse_nginx(source):
    """The directives, and the problem if the file could not be read in full."""
    text, words, start = source.text, [], 0
    body, stack, position, whole = [], [], 0, True
    while position < len(text):
        match = NGINX.match(text, position)
        kind, value = match.lastgroup, match[0]
        position = match.end()
        if kind in ("double", "single"):
            if position == len(text):
                # The quote never ends. Read the rest without this line.
                whole = False
                position = ONE_LINE.match(text, match.start()).end()
                words.append("")
                continue
            position += 1
            value, kind = value[1:], "word"
        if kind == "word":
            if not words:
                start = match.start()
            words.append(value)
        elif value == ";" and kind == "mark":
            if words and NGINX_NAME.fullmatch(words[0]):
                body.append(source.node(words[0], words[1:], start))
            words = []
        elif value == "{":
            name = words[0] if words else ""
            if name.endswith("_by_lua_block"):
                position = _after_lua(text, position)
            else:
                stack.append((body, source.node(name, [], start)))
                body = []
            words = []
            if len(stack) > MAX_NESTING:
                return _closed(body, stack), NESTED
        elif value == "}" and kind == "mark":
            whole &= bool(stack) and not words
            words = []
            if stack:
                inner, (body, node) = body, stack.pop()
                if inner:
                    node.body = inner
                    body.append(node)
        elif kind == "odd":
            whole = False
    whole &= not stack and not words
    return _closed(body, stack), None if whole else BROKEN


def _closed(body, stack):
    """The directives of a file that ends inside of blocks."""
    while stack:
        inner, (body, node) = body, stack.pop()
        node.body = inner
        body.append(node)
    return body


def _after_lua(text, position):
    depth = 1
    for match in LUA.finditer(text, position):
        depth += {"{": 1, "}": -1}.get(match[0], 0)
        if not depth:
            return match.end()
    return len(text)


class Scope:
    """A level at which nginx or Apache settings can be set."""

    def __init__(self, parent=None, kind=""):
        self.parent, self.kind = parent, kind
        self.own, self.starts, self.gap = {}, None, False
        self.refuses, self.modern = False, None

    def nearest(self, key):
        scope = self
        while scope is not None:
            if key in scope.own:
                return scope
            scope = scope.parent
        return None

    def above(self):
        scope = self.parent
        while scope is not None:
            yield scope
            scope = scope.parent


class Servers:
    """The servers that offer TLS, and which level each of their settings is from."""

    def __init__(self, servers):
        self.all, self.above, self.users = servers, set(), {}
        for server in servers:
            keys = {}
            for scope in (server, *server.above()):
                if scope is not server:
                    self.above.add(scope)
                for key in scope.own:
                    keys.setdefault(key, scope)
            for key, scope in keys.items():
                self.users.setdefault((scope, key), []).append(server)

    def live(self, scope, key):
        """Whether any server still uses a setting. Without servers, all count."""
        if scope.kind not in ("", "context") or scope.gap or scope not in self.above:
            return True
        return (scope, key) in self.users

    def using(self, scope, key):
        return self.users.get((scope, key)) or [scope]


def nginx(nodes, resolve=None):
    result, root = Result(), Scope()
    stack, scopes, others = [root], [root], []
    for event, node in events(nodes, resolve, result):
        scope = stack[-1]
        if event == OPEN:
            inner = scope
            if node.name in CONTEXTS and scope is root:
                inner = Scope(root, "context")
            elif node.name == "server" and scope.kind != "server":
                inner = Scope(scope, "server")
            if inner is not scope:
                scopes.append(inner)
            stack.append(inner)
        elif event == CLOSE and node.body is not None:
            stack.pop()
        elif event == GAP:
            for outer in (scope, *scope.above()):
                outer.gap = True
        elif event == SET:
            _nginx_set(scope, node, others)
    servers = Servers(
        [s for s in scopes if s.kind == "server" and s.starts and not s.refuses]
    )
    for scope in scopes:
        for key, found in scope.own.items():
            if servers.live(scope, key):
                _nginx_report(result, scope, key, found, servers)
    for name, node in others:
        _nginx_other(result, name, node)
    chosen = {
        scope
        for scope in scopes
        for node in scope.own.get("ssl_conf_command", ())
        if node.args[0].casefold() in ("groups", "curves")
    }
    for server in servers.all:
        if (
            server.nearest("ssl_ecdh_curve") is None
            and server.nearest("ssl_conf_command") not in chosen
        ):
            result.hint(server.starts, GROUPS)
    return result


def _nginx_set(scope, node, others):
    if node.name == "listen":
        if {"ssl", "quic"} & set(node.args) and scope.starts is None:
            scope.starts = node
    elif node.name == "ssl":
        scope.starts = node if node.args == ["on"] else scope.starts
    elif node.name == "ssl_reject_handshake":
        scope.refuses = node.args == ["on"]
    elif not node.args:
        return
    elif node.name == "ssl_conf_command" and len(node.args) < 2:
        return
    elif node.name in NGINX_SETTINGS:
        scope.own.setdefault(node.name, []).append(node)
    elif node.name == "ssl_certificate":
        others.append((node.name, node))
    elif node.name.startswith(("proxy_", "grpc_", "uwsgi_")):
        others.append((node.name.partition("_")[2], node))


NGINX_SETTINGS = {
    "ssl_protocols": None,
    "ssl_ciphers": (lists.ciphers, CIPHERS),
    "ssl_ecdh_curve": (lists.groups, GROUPS),
    "ssl_dhparam": (_parameters, None),
    "ssl_conf_command": None,
}


def _only_modern(scope):
    """Whether TLS 1.3 is the only version, so that cipher lists have no effect."""
    level = scope.nearest("ssl_protocols")
    if level is None:
        return False
    if level.modern is None:
        words = [word for node in level.own["ssl_protocols"] for word in node.args]
        level.modern = all(catalog.version(word) == WEAKEST for word in words)
    return level.modern


def _nginx_report(result, scope, key, found, servers):
    if key == "ssl_conf_command":
        pairs = [(n.args[0].casefold(), n.args[1], n) for n in found]
        commands(result, pairs, "ssl_conf_command ")
        return
    users = servers.using(scope, key)
    if key in ("ssl_ciphers", "ssl_dhparam") and all(map(_only_modern, users)):
        return
    unused = key == "ssl_ciphers" and not any(u.nearest("ssl_dhparam") for u in users)
    for node in found:
        if key == "ssl_protocols":
            result.add(node, key, versions(node.args))
            continue
        read, hint = NGINX_SETTINGS[key]
        listed = node.listed(read, node.args[0])
        if unused:
            listed = _without_parameters(listed)
        result.add(node, key, listed, hint)


def _without_parameters(listed):
    found = [
        n._replace(note=NO_PARAMETERS) if n.algorithm == "DH" else n
        for n in listed.found
    ]
    return listed._replace(found=found)


def _nginx_other(result, name, node):
    if name == "ssl_certificate":
        result.key_file(node, node.name)
    elif name == "ssl_protocols":
        result.add(node, node.name, versions(node.args))
    elif name == "ssl_ciphers":
        listed = node.listed(lists.ciphers, node.args[0])
        result.add(node, node.name, listed, CIPHERS)
    elif name == "ssl_conf_command" and len(node.args) > 1:
        pair = node.args[0].casefold(), node.args[1], node
        commands(result, [pair], node.name + " ")


# --- Apache -------------------------------------------------------------------------

APACHE_LINE = re.compile(r"(?:[^\\\n]|\\(?!\n)|\\\n)*+")
APACHE_WORD = re.compile(r"\"((?:[^\"\\]|\\.)*+)\"?|'((?:[^'\\]|\\.)*+)'?|([^\s>]\S*+)")
APACHE_SECTION = re.compile(r"<(/?)([A-Za-z]++)")
CONDITIONS = ("if", "else", "elseif", "ifmodule", "ifdefine", "ifversion", "iffile")
CONDITIONS += ("ifdirective", "ifsection")
APACHE_NAMES = {
    "sslprotocol": "SSLProtocol",
    "sslproxyprotocol": "SSLProxyProtocol",
    "sslciphersuite": "SSLCipherSuite",
    "sslproxyciphersuite": "SSLProxyCipherSuite",
    "sslopensslconfcmd": "SSLOpenSSLConfCmd",
}
APACHE_FILES = {
    "sslcertificatefile": "SSLCertificateFile",
    "sslproxymachinecertificatefile": "SSLProxyMachineCertificateFile",
}
APACHE_OTHER = ("sslengine", "sslpolicy", "define", "include", "includeoptional")


def _words(text):
    found = APACHE_WORD.findall(text)
    return [re.sub(r"\\(.)", r"\1", "".join(groups)) for groups in found]


def parse_apache(source):
    text, position, whole = source.text, 0, True
    body, stack = [], []
    while position < len(text):
        match = APACHE_LINE.match(text, position)
        start, position = position, match.end() + 1
        line = match[0].replace("\\\n", "")
        plain = line.lstrip()
        start += len(line) - len(plain)
        if not plain or plain[0] == "#":
            continue
        if plain[0] == "<":
            section = APACHE_SECTION.match(plain)
            if section is None:
                whole = False
            elif not section[1]:
                node = source.node(section[2].lower(), [], start)
                stack.append((body, node))
                body = []
                if len(stack) > MAX_NESTING:
                    return _closed(body, stack), NESTED
            elif stack and stack[-1][1].name == section[2].lower():
                inner, (body, node) = body, stack.pop()
                node.body = inner
                body.append(node)
            else:
                whole = False
            continue
        name = re.match(r"\S+", plain)[0]
        if name.lower() in (*APACHE_NAMES, *APACHE_OTHER, *APACHE_FILES):
            args = _words(plain[len(name) :])
            body.append(source.node(name.lower(), args, start))
    whole &= not stack
    return _closed(body, stack), None if whole else BROKEN


def _filled(value, known, result):
    """Put in values that Define sets in the same settings."""
    if "${" not in value:
        return value
    if len(value) > MAX_VALUE:
        return TOO_LONG
    value = re.sub(r"\$\{([^{}\s]{1,100})\}", lambda m: known.get(m[1], m[0]), value)
    return result.grow(value)


def apache_versions(words):
    """SSLProtocol: a name without a sign replaces what stands before it."""
    chosen = {}
    for word in " ".join(words).split():
        if OUTSIDE.search(word):
            return unknown(EXCHANGE, VARIABLE)
        sign = word[0] if word[0] in "+-" else ""
        name = word[len(sign) :]
        if name.casefold() == "all":
            given = _all_versions()
        elif known := catalog.version(name):
            given = {known: Named(known)}
        else:
            continue
        if sign == "-":
            chosen = {n: named for n, named in chosen.items() if n not in given}
        else:
            chosen = (chosen if sign else {}) | given
    return Listed(list(chosen.values()))


def apache(nodes, resolve=None):
    result, root = Result(), Scope()
    stack, scopes, defined = [(root, False)], [root], {}
    for event, node in events(nodes, resolve, result):
        scope, conditional = stack[-1]
        if event == OPEN:
            if node.name in CONDITIONS:
                stack.append((scope, True))
                continue
            kind = "server" if node.name == "virtualhost" else "place"
            inner = Scope(root if kind == "server" else scope, kind)
            if kind == "place" and scope.kind == "place":
                inner.parent = scope.parent
            scopes.append(inner)
            stack.append((inner, False))
        elif event == CLOSE and node.body is not None:
            stack.pop()
        elif event == GAP:
            scope.gap = root.gap = True
        elif event == SET:
            _apache_set(scope, conditional, node, defined, result)
    servers = [s for s in scopes if s.kind == "server" and s.starts]
    servers = Servers(servers + [root] * (root.starts is not None))
    for scope in scopes:
        _apache_report(result, scope, servers)
    for server in servers.all:
        if server.nearest("command groups") is None:
            result.hint(server.starts, GROUPS)
    return result


def _apache_set(scope, conditional, node, defined, result):
    args = [_filled(arg, defined, result) for arg in node.args]
    if node.name == "define":
        if len(args) == 2 and len(defined) < lists.MAX_WORDS:
            defined[args[0]] = args[1]
        return
    if node.name == "sslengine":
        if args and args[0].casefold() in ("on", "optional"):
            scope.starts = scope.starts or node
        return
    if node.name in APACHE_FILES:
        result.key_file(node, APACHE_FILES[node.name])
        return
    if node.name == "sslpolicy":
        result.hint(node, "Apache SSLPolicy")
        return
    key = node.name
    if key == "sslopensslconfcmd":
        if len(args) < 2 or args[0].casefold() not in SPELLED:
            return
        key = f"command {_kind(args[0].casefold(), args[1])}"
    elif key.endswith("ciphersuite") and len(args) > 1:
        key += " " + ("modern" if args[0].casefold() == "tlsv1.3" else "")
        key, args = key.strip(), args[1:]
    if not args:
        return
    # The last line wins, unless it is under a condition that may be false.
    if not conditional:
        scope.own[key] = []
    scope.own.setdefault(key, []).append((node, args))


def _apache_modern(scope):
    level = scope.nearest("sslprotocol")
    if level is None:
        return False
    if level.modern is None:
        found = [apache_versions(args).found for _, args in level.own["sslprotocol"]]
        level.modern = all([n.algorithm for n in f] == [WEAKEST] for f in found)
    return level.modern


def _apache_report(result, scope, servers):
    asked = {}
    for key, found in scope.own.items():
        proxy = key.startswith("sslproxy")
        if not proxy and not servers.live(scope, key):
            continue
        unused = not proxy and all(map(_apache_modern, servers.using(scope, key)))
        for node, args in found:
            if key.startswith("command "):
                api = "SSLOpenSSLConfCmd " + SPELLED[args[0].casefold()]
                asked.setdefault(key[8:], []).append((args[1], node, api))
            elif key.endswith("protocol"):
                result.add(node, APACHE_NAMES[key], apache_versions(args))
            elif key.endswith(" modern"):
                listed = node.listed(lists.modern_ciphers, args[0])
                result.add(node, APACHE_NAMES[node.name], listed)
            elif not unused:
                listed = node.listed(lists.ciphers, args[0])
                result.add(node, APACHE_NAMES[key], listed, CIPHERS)
    _effective(result, asked)


# --- OpenSSL configuration files ------------------------------------------------------

OPENSSL_COMMENT = re.compile(r"[ \t\r\f\v]*+[#;][^\n]*+")
OPENSSL_LINE = re.compile(r"(?:[^\\\n]|\\.)*+", re.DOTALL)
OPENSSL_PART = re.compile(
    r"\\(?s:.)|\"((?:[^\"\\\n]|\\.)*+)\"?|'((?:[^'\\\n]|\\.)*+)'?|(\#)|([^\\\"'\#]++)"
)
SECTION = re.compile(r"\s*+\[\s*+([^\]\n]{1,200}?)\s*\]")
SETTING = re.compile(r"\s*+([^\s=\[#][^=\n]{0,200}?)\s*=")
PRAGMA = re.compile(r"\s*+\.(include|pragma)\b\s*+=?")
REFERENCE = re.compile(
    r"\$(?:\{([\w.;]+(?:::[\w.;]+)?)\}|\(([\w.;]+(?:::[\w.;]+)?)\)|(\w+(?:::\w+)?))"
)


def _value(text):
    """Take off quotes, escapes and a comment."""
    parts = []
    for match in OPENSSL_PART.finditer(text):
        if match[3]:
            break
        if match[4] is not None:
            parts.append(match[4])
        elif match[0][0] == "\\":
            parts.append(match[0][1:].strip("\n"))
        else:
            parts.append(match[1] or match[2] or "")
    return "".join(parts).strip()


def parse_openssl(source):
    text, position, whole, body = source.text, 0, True, []
    while position < len(text):
        # A backslash does not continue a comment.
        if match := OPENSSL_COMMENT.match(text, position):
            position = match.end() + 1
            continue
        match = OPENSSL_LINE.match(text, position)
        start, position = position, max(match.end() + 1, position + 1)
        line = match[0]
        plain = line.lstrip()
        if not plain:
            continue
        start += len(line) - len(plain)
        if plain[0] == "[":
            section = SECTION.match(plain)
            whole &= section is not None
            body.append(source.node("[", [section[1] if section else ""], start))
        elif pragma := PRAGMA.match(plain):
            if pragma[1] == "include":
                path = _value(plain[pragma.end() :])
                body.append(source.node(".include", [path], start))
        elif setting := SETTING.match(plain):
            whole &= len(plain) - setting.end() <= MAX_LINE
            value = _value(plain[setting.end() : setting.end() + MAX_LINE])
            body.append(source.node(setting[1], [value], start))
        else:
            whole = False
    return body, None if whole else BROKEN


def openssl(nodes, resolve=None):
    result, sections, current, gap = Result(), {"default": {}}, "default", False
    for event, node in events(nodes, resolve, result):
        if event == GAP:
            gap = True
        elif event == SET and node.name == "[":
            current = node.args[0]
            sections.setdefault(current, {})
        elif event == SET:
            value = _expanded(node.args[0], sections, current, result)
            sections[current].pop(node.name, None)
            sections[current][node.name] = value, node
    active = _active(sections)
    for name, settings in sections.items():
        for key, (value, node) in settings.items():
            _signing(result, key.lower(), value, node)
        if active is None or gap or name in active:
            pairs = [
                (key.rpartition(".")[2].casefold(), value, node)
                for key, (value, node) in settings.items()
            ]
            commands(result, [pair for pair in pairs if pair[0] in SPELLED])
    return result


def _expanded(value, sections, current, result):
    if "$" not in value:
        return value
    if len(value) > MAX_VALUE:
        return TOO_LONG

    def one(match):
        section, _, name = (match[1] or match[2] or match[3]).rpartition("::")
        for place in (section or current, "default"):
            if name in sections.get(place, {}):
                return sections[place][name][0]
        return match[0]

    return result.grow(REFERENCE.sub(one, value))


def _active(sections):
    """The TLS sections that the library loads, or None if the file names none."""
    found, chained = set(), False
    for value, _ in sections["default"].values():
        listed = sections.get(value, {}).get("ssl_conf")
        if listed is not None:
            chained = True
            found |= {value for value, _ in sections.get(listed[0], {}).values()}
    return found if chained else None


def _signing(result, key, value, node):
    """Settings of the req, ca and ts commands."""
    if key == "default_bits" and value.isascii() and value.isdigit():
        size = int(value[:6])
        if size:
            listed = Listed([Named("RSA", CERTIFICATE, {"key_bits": size})])
            result.add(node, "default_bits", listed)
    elif key in ("default_md", "signer_digest", "digests"):
        purpose = CERTIFICATE if key == "default_md" else SIGNATURE
        if OUTSIDE.search(value):
            result.add(node, key, unknown(purpose, VARIABLE))
            return
        names = dict.fromkeys(map(catalog.digest, value.split(",")))
        result.add(node, key, Listed([Named(n, purpose) for n in names if n]))


# --- OpenSSH ------------------------------------------------------------------------

SSH_LINE = re.compile(r"[ \t]*+([A-Za-z][A-Za-z0-9]*+)[ \t]*+=?[ \t]*+([^\n]*+)")
SSH_WORD = re.compile(r"\"([^\"\n]*+)(\"?)|([^\s\"#][^\s\"]*+)|(\#)")
# keyword: (its usual spelling, kind of list, name of the setting it stands for)
SSH_NAMES = {
    "kexalgorithms": ("KexAlgorithms", "exchange"),
    "gssapikexalgorithms": ("GSSAPIKexAlgorithms", "exchange"),
    "ciphers": ("Ciphers", "cipher"),
    "macs": ("MACs", "mac"),
    "hostkeyalgorithms": ("HostKeyAlgorithms", "key"),
    "pubkeyacceptedalgorithms": ("PubkeyAcceptedAlgorithms", "key"),
    "pubkeyacceptedkeytypes": ("PubkeyAcceptedAlgorithms", "key"),
    "hostbasedacceptedalgorithms": ("HostbasedAcceptedAlgorithms", "key"),
    "hostbasedacceptedkeytypes": ("HostbasedAcceptedAlgorithms", "key"),
    "casignaturealgorithms": ("CASignatureAlgorithms", "key"),
    "requiredrsasize": ("RequiredRSASize", "size"),
    "fingerprinthash": ("FingerprintHash", "hash"),
}
SSH_FILES = {
    "hostkey": "HostKey",
    "hostcertificate": "HostCertificate",
    "identityfile": "IdentityFile",
    "certificatefile": "CertificateFile",
}


def parse_ssh(source):
    body, whole = [], True
    for start, end in zip(source.starts, [*source.starts[1:], None], strict=True):
        match = SSH_LINE.match(source.text, start, end or len(source.text))
        if match is None or match[1].lower() not in (
            *SSH_NAMES,
            *SSH_FILES,
            *("host", "match", "include"),
        ):
            continue
        words = []
        for word in SSH_WORD.finditer(match[2]):
            if word[4]:
                break
            whole &= word[1] is None or bool(word[2])
            words.append(word[1] if word[1] is not None else word[3])
        if words:
            name = match[1].lower()
            if name == "include":
                body += [source.node(name, [word], match.start(1)) for word in words]
            else:
                body.append(source.node(name, words, match.start(1)))
    return body, None if whole else BROKEN


def openssh(nodes, resolve=None):
    """The first value wins. In sshd, a Match block comes before the global part."""
    server = any("sshd" in node.path.rpartition("/")[2] for node in nodes[:1])
    server = server or "sshd_config.d/" in (nodes[0].path if nodes else "")
    result, always, block, stack = Result(), set(), None, []
    for event, node in events(nodes, resolve, result):
        if event == ENTER:
            stack.append(block)
        elif event == CLOSE:
            block = stack.pop()
        if event != SET:
            continue
        if node.name in ("host", "match"):
            every = node.args == ["*"] or [a.lower() for a in node.args] == ["all"]
            block = None if every and not server else set()
            continue
        if node.name in SSH_FILES:
            result.key_file(node, SSH_FILES[node.name])
            continue
        api, kind = SSH_NAMES[node.name]
        seen = always if block is None else block
        if api in seen or block is not None and not server and api in always:
            continue
        seen.add(api)
        listed = node.listed(SSH_READERS[kind], node.args[0])
        result.add(node, api, listed, f"OpenSSH default {api}")
    return result


def _ssh_value(kind, text):
    if kind == "hash":
        name = catalog.digest(text)
        return Listed([Named(name)] if name else [])
    if kind != "size":
        return lists.ssh_list(kind, text)
    if text.isascii() and text.isdigit() and 0 < int(text[:6]) < 2048:
        return Listed([Named("RSA", SIGNATURE, {"key_bits": int(text[:6])})])
    return Listed([])


SSH_READERS = {kind: partial(_ssh_value, kind) for _, kind in SSH_NAMES.values()}


# --- Files that include each other ----------------------------------------------------

KINDS = {
    "nginx": (parse_nginx, nginx),
    "apache": (parse_apache, apache),
    "openssl": (parse_openssl, openssl),
    "openssh": (parse_ssh, openssh),
}


def includes(nodes):
    """All include directives, at any depth."""
    found, stack = [], [nodes]
    while stack:
        for node in stack.pop():
            if node.body is not None:
                stack.append(node.body)
            elif node.name in ("include", "includeoptional", ".include"):
                found.append(node)
    return found


class Files:
    """Find the files of the same scan that an include can mean."""

    def __init__(self, files):
        self.files = files
        self.names = {}
        for path in sorted(files):
            self.names.setdefault(path.rpartition("/")[2], []).append(path)
        self.known, self.compared = {}, 0
        # Files with an include that was not followed because of a limit.
        self.cut = set()

    def paths(self, node):
        key = node.args[0] if node.args else "", node.path.rpartition("/")[0]
        if key not in self.known and len(self.known) >= lists.MAX_WORDS:
            self.cut.add(node.path)
            return []
        if key not in self.known:
            found = self._find(*key)
            # A file whose directives were not kept cannot be read in its place.
            if found and any(self.files[path] is None for path in found):
                found = None
            self.known[key] = found
        found = self.known[key]
        if found is None:
            self.cut.add(node.path)
            return []
        return [path for path in found if path != node.path]

    def _find(self, pattern, folder):
        """The paths that fit, or None if there are too many to compare."""
        if not pattern or len(pattern) > 500 or OUTSIDE.search(pattern):
            return []
        parts = [part for part in pattern.split("/") if part not in ("", ".", "..")]
        if not parts:
            return []
        plain = not re.search(r"[*?\[]", parts[-1])
        names = [parts[-1]] if plain else self.names
        self.compared += len(names)
        if self.compared > MAX_COMPARED:
            return None
        paths = [
            path
            for name in names
            if fnmatchcase(name, parts[-1])
            for path in self.names.get(name, ())
        ]
        self.compared += len(paths) * len(parts)
        if self.compared > MAX_COMPARED:
            return None
        scored = {}
        for path in paths:
            score = _shared(path.split("/"), parts)
            near = path.rpartition("/")[0] == "/".join(
                [*filter(None, folder.split("/")), *parts[:-1]]
            )
            # The folder in the include has to be the folder of the file as well.
            if near or score >= min(2, len(parts)):
                scored.setdefault((near, score), []).append(path)
        if not scored:
            return []
        best = scored[max(scored)]
        # With the same name in several folders, nothing says which one is meant.
        return best if len({p.rpartition("/")[0] for p in best}) == 1 else []

    def resolve(self, node):
        return [self.files[path] for path in self.paths(node)]


def _shared(path, pattern):
    count = 0
    for name, wanted in zip(reversed(path), reversed(pattern), strict=False):
        if not fnmatchcase(name, wanted):
            break
        count += 1
    return count
