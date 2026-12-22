"""Rules for headers and start commands in the settings of web frameworks and hosts."""

import re
from dataclasses import dataclass

from .crypto_javascript_tokens import KINDS, TEXT, Tokens
from .weakness_spots import (
    CHECK,
    FOUND,
    Spot,
    development_server,
    secret_name,
)
from .weakness_yaml import Map, Scalar, items, pairs, read_json, text

STRING = KINDS[TEXT]
NEXT = re.compile(r"(?:.*/)?next\.config\.(?:[cm]?js|[cm]?ts)")
HOSTS = (
    "vercel.json",
    "netlify.toml",
    "_headers",
    "staticwebapp.config.json",
    "firebase.json",
)
# Packages that make pages for a browser, not only an API.
PAGES = (
    "next", "nuxt", "@remix-run/react", "@react-router/dev", "react-router-dom", "astro",
    "@sveltejs/kit", "gatsby", "@angular/core", "vite", "react-scripts", "@tanstack/react-start",
    "@builder.io/qwik-city", "@solidjs/start",
)  # fmt: skip
# These also build libraries and tools. An app of theirs has a page to start from.
NEED_PAGE = ("vite", "react-router-dom", "@angular/core")
MANIFESTS = (
    "package.json",
    "requirements.txt",
    "pyproject.toml",
    "Pipfile",
    "setup.py",
)
PAGE_FOLDERS = ("", "src/", "public/", "app/", "client/")
# A library with pages is not an app of its own.
LIBRARY = ("peerDependencies",)
FRAME = re.compile(
    rb"(?i)x-frame-options|frame-ancestors|\bsecurity[-_]headers\b|xframeoptionsmiddleware|\bframeoptions\b|\bframeguard\b|"
    rb"[\"'](?:helmet|@fastify/helmet|koa-helmet|nuxt-security|@nosecone/[\w-]+|nosecone|next-safe|"
    rb"next-secure-headers|@next-safe/middleware|hono/secure-headers|flask-talisman|flask-security-headers)[\"']|"
    rb"\bflask_talisman\b|\bsecure_headers?\b|\bsecureHeaders\b"
)
# Without a sign-in, a click that another site steals does nothing.
ACCOUNTS = re.compile(
    rb"\b(?:getServerSession|useSession|onAuthStateChanged?|signInWith\w+|signOut)\s*\(|"
    rb"[\"'](?:next-auth|better-auth|lucia|passport|iron-session|express-session|cookie-session|"
    rb"@auth/[\w-]+|@clerk/[\w-]+|@auth0/[\w-]+|@supabase/(?:ssr|auth-[\w-]+)|"
    rb"firebase/auth|@workos-inc/[\w-]+|@kinde-oss/[\w-]+)[\"']",
    re.I,
)
# Names that can belong to a sign-in.
SIGN_IN = re.compile(
    rb"\b(?:sign_?in\w*|log_?in|log_?out|use_?auth|authenticate)\s*\(", re.I
)
COMMENTED = re.compile(rb"\s*(?://|#|\*|/\*|<!--|--)")
REMOVED = re.compile(
    rb"(?i)remove_?header|hide_header|hidePoweredBy|proxy_hide|unset|delete\b"
)
SANDBOX = re.compile(
    rb"[\"'`](?:--no-sandbox|--disable-setuid-sandbox)[\"'`]|"
    rb"\bchromiumSandbox[\"']?\s*:\s*false\b|\bchromium_sandbox\s*=\s*False\b"
)
# These start a browser for tests only.
BROWSER_TESTS = re.compile(
    r"(?i)(?:.*/)?(?:playwright|karma|cypress|jest|vitest|wdio|nightwatch|protractor)"
    r"[\w.-]*\.[cm]?[jt]s"
)
NO_APP = re.compile(
    r"(?i)(?:^|/)(?:examples?|samples?|demos?|templates?|fixtures?|docs?|[^/]*extension|"
    r"[^/]*\.lock|storybook|playground|scaffolds?|skeletons?|"
    r"(?:[^/]*[-_])?(?:starters?|templates?|boilerplates?)(?:[-_][^/]*)?)/"
)
SETTINGS = (
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".mts",
    ".cts",
    ".tsx",
    ".jsx",
    ".py",
    ".go",
    ".java",
    ".kt",
)
OTHERS = (
    ".json",
    ".toml",
    ".yml",
    ".yaml",
    ".conf",
    ".tf",
    ".htaccess",
    "_headers",
    "caddyfile",
    ".template",
)
ORIGIN, WITH = "access-control-allow-origin", "access-control-allow-credentials"


@dataclass(slots=True)
class Headers:
    """What one file says about frames. app: the place of the framework, if it is one."""

    frame: bool = False
    app: tuple | None = None
    top: bool = False  # the package.json of a workspace, not of an app
    framework: str | None = None
    signs_in: str | None = None  # "sure" or "maybe"
    desktop: bool = False  # settings of a program with a window of its own
    page: bool = False  # an index.html
    server: tuple | None = None  # line, column and name of a server that is made here
    sends: bool = False  # pages of its own
    keeps: bool = False  # a sign-in in a cookie


def wants_sign(path):
    name = path.rpartition("/")[2].lower()
    return name.endswith(SETTINGS + OTHERS) or name in (
        "gemfile",
        "pipfile",
        "index.html",
    )


# Code that is sent to the browser. It cannot set a header.
SENT = re.compile(r"(?i)(?:^|/)(?:static|assets|vendor)/.*\.[cm]?js\Z")
# Servers that set no rule for frames by themselves. Django and Rails do.
SERVER = {
    "python": re.compile(
        rb"(?m)^[ \t]*(?:[\w.]+(?:[ \t]*:[ \t]*[\w.]+)?[ \t]*=|return)[ \t]*"
        rb"(?:flask\.|fastapi\.)?(?P<name>\w{0,40}Flask|FastAPI|Starlette)\("
    ),
    "javascript": re.compile(
        rb"(?m)^[ \t]*(?:export[ \t]+)?(?:(?:const|let|var)[ \t]+)?[\w.]+"
        rb"(?:[ \t]*:[ \t]*[\w.]+)?[ \t]*=[ \t]*(?P<name>express|[Ff]astify)\("
    ),
}
SENDS = {
    "python": re.compile(
        rb"\brender_template(?:_string)?\s*\(|\bTemplateResponse\s*\(|\bHTMLResponse\b|"
        rb"\breturn\s+f?[\"']{1,3}\s*<"
    ),
    "javascript": re.compile(
        rb"\bres\.render\s*\(|\breply\.view\s*\(|\.sendFile\s*\(|"
        rb"\bres\.(?:send|end|write)\s*\(\s*[\"'`]\s*<"
    ),
}
KEEPS = {
    "python": re.compile(
        rb"\bflask_login\b|\.set_cookie\s*\(|\bSessionMiddleware\b|\bflask\.session\b|"
        rb"\bfrom[ \t]+flask[ \t]+import[ \t]+(?:\([^)]{0,500}?|[^\n(]{0,300}?)\bsession\b"
    ),
    "javascript": re.compile(
        rb"[\"'](?:express-session|cookie-session|passport|@fastify/session|"
        rb"@fastify/secure-session)[\"']|\bres\.cookie\s*\("
    ),
}


def signs(content):
    """How sure it is that this file belongs to an app with accounts."""
    if ACCOUNTS.search(content):
        return "sure"
    return "maybe" if SIGN_IN.search(content) else None


def server(found, content, language):
    """Note a server that a code file makes, its pages and its cookies."""
    language = "python" if language == "python" else "javascript"
    match = SERVER[language].search(content)
    if match:
        start = content.rfind(b"\n", 0, match.start("name")) + 1
        place = content.count(b"\n", 0, start) + 1, match.start("name") - start + 1
        name = match["name"].decode().lower()
        found.server = *place, "flask" if name.endswith("flask") else name
    found.sends = bool(SENDS[language].search(content))
    found.keeps = bool(KEEPS[language].search(content))


RAILS = re.compile(rb"(?m)^[ \t]*gem[ \t(]+[\"']rails[\"']")


def frame_sign(content):
    """Whether a line that is no comment sets a rule for frames."""
    if RAILS.search(content):
        return True  # Rails sends X-Frame-Options unless it is told not to.
    for match in FRAME.finditer(content):
        start = content.rfind(b"\n", 0, match.start()) + 1
        if match.start() - start > 2000:
            return True
        line = content[start : match.start()]
        if not COMMENTED.match(line) and not REMOVED.search(line):
            return True
    return False


def sandbox_off(path, content):
    """Where code starts a browser without its sandbox, or None."""
    if BROWSER_TESTS.fullmatch(path):
        return None
    for match in SANDBOX.finditer(content):
        start = content.rfind(b"\n", 0, match.start()) + 1
        if not COMMENTED.match(content[start : min(match.start(), start + 200)]):
            place = len(content[start : match.start()].decode("utf-8", "replace"))
            return content.count(b"\n", 0, start) + 1, place + 1
    return None


def package(source):
    """(place of a package that makes pages, whether this is a workspace, its name)."""
    node, _ = read_json(source)
    if not isinstance(node, Map):
        return None, False, None
    for group in ("dependencies", "devDependencies"):
        if node.get(group, "electron") is not None:
            return None, node.get("workspaces") is not None, None
    for name in PAGES:
        for group in ("dependencies", "devDependencies"):
            found = node.get(group)
            key = found.key(name) if isinstance(found, Map) else None
            if key and (
                group == "dependencies"
                or name in ("vite", "astro", "@sveltejs/kit", "nuxt")
            ):
                if node.get(*LIBRARY) is None and node.get("exports") is None:
                    return (
                        (key.line, key.column),
                        node.get("workspaces") is not None,
                        name,
                    )
    return None, node.get("workspaces") is not None, None


def _both(names):
    """The place of an open origin, if credentials are allowed beside it."""
    origin, given = names.get(ORIGIN), names.get(WITH)
    if (
        origin
        and given
        and origin[0].strip() == "*"
        and given[0].strip().lower() == "true"
    ):
        return Spot("any-origin-with-cookies", *origin[1], FOUND, "browsers-refuse")
    return None


def next_config(source, typed):
    """Headers and variables of a next.config file, wherever they stand in it."""
    tokens = Tokens(source, typed=typed)
    what, values, spots = tokens.what, tokens.values, []
    groups, lists, read = {}, _lists(tokens), 0
    for index, word in enumerate(what):
        if word == STRING and str(values[index]).lower() in (ORIGIN, WITH):
            for near in range(index + 1, min(index + 6, len(what))):
                if what[near] == STRING and values[near] != "value":
                    # The list of headers that this pair stands in.
                    outer = lists[index]
                    groups.setdefault(outer, {})[str(values[index]).lower()] = (
                        str(values[near]),
                        tokens.place(index),
                    )
                    break
        elif (
            word == "env"
            and index >= read
            and what[index + 1 : index + 3] == [":", "{"]
            and what[index - 1] in ("{", ",")
        ):
            end = read = tokens.match.get(index + 2, index + 2)
            for near in range(index + 3, end):
                name = what[near] if what[near] != STRING else str(values[near])
                if what[near + 1 : near + 2] in ([":"], [","], ["}"]) and what[
                    near - 1
                ] in ("{", ","):
                    if secret_name(name):
                        spots.append(
                            Spot(
                                "secret-for-the-browser",
                                *tokens.place(near),
                                CHECK,
                                "page-readers",
                            )
                        )
    spots += filter(None, map(_both, groups.values()))
    return spots, not tokens.broken


def _lists(tokens):
    """For each token the square bracket that it stands in, or -1."""
    found, opened = [], [(len(tokens.what), -1)]
    for index, word in enumerate(tokens.what):
        while len(opened) > 1 and index > opened[-1][0]:
            opened.pop()
        found.append(opened[-1][1])
        if word == "[":
            opened.append((tokens.match.get(index, index), index))
    return found


def host_json(source):
    """Headers in vercel.json, firebase.json and similar files."""
    node, whole = read_json(source)
    spots = []
    lists = (
        [node.get("headers"), node.get("hosting", "headers")]
        if isinstance(node, Map)
        else []
    )
    for entry in (entry for found in lists for entry in items(found)):
        names = {}
        for pair in items(entry.get("headers") if isinstance(entry, Map) else None):
            key = pair.get("key") if isinstance(pair, Map) else None
            if isinstance(key, Scalar):
                names[key.text.lower()] = (
                    text(pair.get("value")),
                    (key.line, key.column),
                )
        spots.append(_both(names))
    if isinstance(node, Map):
        names = {
            key.text.lower(): (text(value), (key.line, key.column))
            for key, value in pairs(node.get("globalHeaders"))
        }
        spots.append(_both(names))
    return [spot for spot in spots if spot], whole


LINE = re.compile(
    r"\s*[\"']?(Access-Control-Allow-(?:Origin|Credentials))[\"']?\s*[:=]\s*[\"']?([^\"'#]*)",
    re.I,
)


def host_lines(source):
    """Headers in netlify.toml and _headers. A new block begins at a line without one."""
    names, spots = {}, []
    for row, line in enumerate([*source.split("\n"), "["], 1):
        if match := LINE.match(line):
            column = len(line) - len(line.lstrip()) + 1
            names[match[1].lower()] = match[2], (row, column)
        elif line.startswith(("[", "/")):
            spots.append(_both(names))
            names = {}
    return [spot for spot in spots if spot], True


def procfile(source):
    spots = []
    for row, line in enumerate(source.split("\n"), 1):
        name, _, command = line.partition(":")
        kind = development_server(command) if name.strip() == "web" else None
        if kind:
            spots.append(Spot(kind, row, 1, CHECK, "shows-internals"))
    return spots, True


def _marked(files, folders, name):
    """The app folders whose files have this mark, or None if a shared file has it."""
    marked = set()
    for path, found in files.items():
        if not getattr(found, name):
            continue
        folder = path.rpartition("/")[0]
        while folder and folder not in folders:
            folder = folder.rpartition("/")[0]
        if folder not in folders:
            return None
        marked.add(folder)
    return marked


def servers(files, paths):
    """The first place of each server that sends pages and keeps people signed in."""
    roots = {p.rpartition("/")[0] for p in paths if p.endswith(MANIFESTS)} | {""}
    groups = {}
    for path, found in sorted(files.items()):
        if found.server or found.sends or found.keeps:
            root = path.rpartition("/")[0]
            while root not in roots:
                root = root.rpartition("/")[0]
            groups.setdefault(root, []).append((path, found))
    for group in groups.values():
        made = [(path, found) for path, found in group if found.server]
        if made and any(f.sends for _, f in group) and any(f.keeps for _, f in group):
            path, found = made[0]
            yield path, Spot("no-frame-rule", *found.server[:2], CHECK, "hardening")


def _accounts(files, folders):
    """{app folder: "sure" or "maybe"} by what the app's own files say."""
    seen = {}
    for path, found in files.items():
        if not found.signs_in:
            continue
        folder = path.rpartition("/")[0]
        while folder and folder not in folders:
            folder = folder.rpartition("/")[0]
        if seen.get(folder) != "sure":
            seen[folder] = found.signs_in
    return seen


def missing(files, paths=()):
    """The place of each web app without a rule for frames: files is {path: Headers}."""
    # Neither an example nor a browser extension is an app that visitors open.
    files = {p: f for p, f in files.items() if f.frame or not NO_APP.search(p)}
    pages = {path for path, found in files.items() if found.page}
    # A header in a tool's own folder says nothing about the apps beside it.
    owners = {p.rpartition("/")[0] for p, found in files.items() if found.app} - {""}
    files = {
        path: found
        for path, found in files.items()
        if not found.app
        or found.framework not in NEED_PAGE
        or any(
            f"{path.removesuffix('package.json')}{folder}index.html" in pages
            for folder in PAGE_FOLDERS
        )
    }
    folders = {
        path.rpartition("/")[0]: path
        for path, found in files.items()
        if found.app and not found.top
    }
    if not folders:
        folders = {
            path.rpartition("/")[0]: path for path, found in files.items() if found.app
        }
    ruled = _marked(files, owners | set(folders), "frame")
    if ruled is None:
        return  # A shared file or a server in front sets it for all.
    if not folders:
        yield from servers(files, paths)
    accounts = _accounts(files, owners | set(folders))
    windows = [p.rpartition("/")[0] for p, f in files.items() if f.desktop]
    windows = {w.removesuffix("src-tauri").rstrip("/") for w in windows}
    for folder, path in sorted(folders.items()):
        start = f"{folder}/" if folder else ""
        if any(other != folder and other.startswith(start) for other in folders):
            continue  # Tools of a project whose apps lie in the folders below.
        if any(not w or f"{folder}/".startswith(f"{w}/") for w in windows):
            continue
        if folder not in ruled and folder in accounts:
            sure = accounts[folder] == "sure"
            reason = "hardening" if sure else "sign-in-maybe"
            yield path, Spot("no-frame-rule", *files[path].app, CHECK, reason)
