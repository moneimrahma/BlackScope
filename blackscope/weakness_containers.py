"""Rules for Dockerfiles, Compose files and Kubernetes objects."""

import posixpath
import re
from dataclasses import dataclass, field

from .weakness_spots import (
    CHECK,
    FOUND,
    LIVE_PART,
    WEAK,
    Spot,
    development_server,
    for_development,
    mark_of,
    real_value,
    secret_name,
    shell,
    switched,
)
from .weakness_yaml import Map, Scalar, items, listed, pairs, text

HEREDOC = re.compile(r"<<-?\s*([\"']?)([A-Za-z_][A-Za-z0-9_]*)\1")
ESCAPE = re.compile(r"(?i)\s*#\s*escape\s*=\s*(\S)")
WORD = re.compile(r"(?:\"(?:[^\"\\]|\\.)*+\"|'[^']*+'|\\.|[^\s\"'\\]|[\"'\\])++")
STAGE = re.compile(r"(?i)\s*(?:--\S+\s+)*(\S+)(?:\s+as\s+(\S+))?")
USED = re.compile(r"\\?\$\{?([A-Za-z_][A-Za-z0-9_]*)(?::?[-+]([^}]*)\})?")
SANDBOX = re.compile(r"(?<![\w-])--(?:no-sandbox|disable-setuid-sandbox)(?![\w-])")
DROPS = re.compile(
    r"(?<![\w-])(?:gosu|su-exec|setpriv|s6-setuidgid|runuser|chpst|fixuid)(?![\w])"
)
# Images that run as root unless USER is set. Each was read in its own Dockerfile or
# documentation. An image that is not listed is not known, and nothing is said.
ROOT_IMAGES = frozenset(
    "alpine amazoncorretto amazonlinux buildpack-deps busybox debian denoland/deno "
    "eclipse-temurin elixir erlang gcc ghcr.io/astral-sh/uv golang gradle maven node "
    "oven/bun perl php python ruby rust scratch swift ubuntu "
    "mcr.microsoft.com/dotnet/aspnet mcr.microsoft.com/dotnet/runtime "
    "mcr.microsoft.com/dotnet/runtime-deps mcr.microsoft.com/dotnet/sdk "
    "mcr.microsoft.com/playwright mcr.microsoft.com/playwright/dotnet "
    "mcr.microsoft.com/playwright/java mcr.microsoft.com/playwright/python".split()
)
HUB = re.compile(
    r"(?:(?:index\.)?docker\.io/|public\.ecr\.aws/docker/|mirror\.gcr\.io/)?(?:library/)?"
)
# Variants with a user of their own, and web servers whose workers have one.
OTHER_USER = re.compile(
    r"nonroot|rootless|unprivileged|distroless|chiseled|nanoserver|windowsservercore|"
    r"apache|fpm|ubi|azurelinux|mariner|ibm|graal|oracle|sapmachine"
)
# Servers that hand the work to another user, and start programs that can do so.
STEPS_DOWN = re.compile(
    r"(?:^|[\s/])(?:nginx|httpd|apache2|apache2ctl|apachectl|apache2-foreground|"
    r"httpd-foreground|php-fpm[\d.]*|supervisord|uwsgi|sshd|postgres|mysqld|mariadbd)(?=\s|$)|"
    r"\s--(?:user|uid|setuid)(?=[\s=]|$)|(?:^|\s)(?:su|sudo)\s"
)
# Tools that let an image run on AWS Lambda, which gives it a user with few rights.
LAMBDA = re.compile(r"awslambdaric|aws-lambda-(?:ric|rie|adapter)")
# A container that only sets who owns some files has to be root, and then it ends.
OWNERSHIP = frozenset("chown chgrp chmod setfacl".split())
SETUP = OWNERSHIP | frozenset("mkdir touch echo set cd ls true exit".split())
SHELL = re.compile(r"\A\s*(?:/\S*/)?(?:ba|da|a)?sh\s+(?:-\w+\s+)+")
# Images that end at once. Projects use them to switch a service off.
IDLE = ("tianon/true", "hello-world")
DATABASE_IMAGES = {
    "postgres": 5432, "postgis": 5432, "pgvector": 5432, "timescaledb": 5432,
    "mysql": 3306, "mariadb": 3306, "percona": 3306, "mongo": 27017, "mongodb": 27017,
    "redis": 6379, "redis-stack": 6379, "redis-stack-server": 6379, "valkey": 6379,
    "keydb": 6379, "memcached": 11211, "elasticsearch": 9200, "opensearch": 9200,
    "clickhouse-server": 8123, "clickhouse": 8123, "cassandra": 9042, "couchdb": 5984,
    "neo4j": 7687, "mssql": 1433, "server": 1433, "influxdb": 8086, "qdrant": 6333,
    "weaviate": 8080, "cockroach": 26257, "etcd": 2379,
}  # fmt: skip
DATABASE_PORTS = frozenset(
    (5432, 3306, 27017, 6379, 11211, 9200, 9300, 8123, 9000, 9042, 5984, 7687, 7474)
    + (1433, 8086, 6333, 26257, 2379, 1521)
)
NO_PASSWORD = {
    "POSTGRES_HOST_AUTH_METHOD": ("trust",),
    "MYSQL_ALLOW_EMPTY_PASSWORD": ("1", "yes", "true"),
    "MARIADB_ALLOW_EMPTY_ROOT_PASSWORD": ("1", "yes", "true"),
    "ALLOW_EMPTY_PASSWORD": ("yes", "true", "1"),
    "NEO4J_AUTH": ("none",),
    "XPACK.SECURITY.ENABLED": ("false",),
}
DATABASE_PASSWORD = re.compile(
    r"(?i)(?:postgres|mysql(?:_root)?|mariadb(?:_root)?|redis|mongo_initdb_root|"
    r"postgresql|mongodb_root|mssql_sa|sa|clickhouse|elastic)_password"
)
POWERFUL = frozenset(
    "ALL SYS_ADMIN SYS_MODULE SYS_PTRACE SYS_RAWIO DAC_READ_SEARCH BPF".split()
)
HOST_ALWAYS = re.compile(
    r"(?:/run|/var/run)/(?:docker|containerd/containerd|crio/crio|podman/podman)\.sock/?"
)
HOST_WHOLE = re.compile(
    r"/|/(?:etc|root|boot|dev|sys|proc|usr|bin|sbin|lib|var|var/run|run|home|var/lib|var/lib/docker|var/lib/kubelet)/?"
)
# Tools that watch the host on purpose. A person still has to know that they can.
WATCHERS = frozenset(
    "node-exporter cadvisor traefik portainer portainer-ce portainer-agent agent watchtower "
    "promtail alloy datadog-agent dozzle autoheal nginx-proxy docker-gen vector fluent-bit "
    "fluentd filebeat metricbeat telegraf netdata glances docker-socket-proxy ofelia diun "
    "wud".split()
)


@dataclass(slots=True)
class Step:
    """One instruction of a Dockerfile. at maps an offset of the text to its place."""

    name: str
    text: str
    line: int
    column: int
    rows: list = field(default_factory=list)

    def at(self, offset):
        row = 0
        for start, line, column in self.rows:
            if start > offset:
                break
            row = line, column + offset - start
        return row or (self.line, self.column)


def instructions(source):
    """Split a Dockerfile. Return (steps, whether all of it was understood)."""
    lines, steps, clean = source.split("\n"), [], True
    match = ESCAPE.match(lines[0]) if lines else None
    escape, row = match[1] if match else "\\", 0
    while row < len(lines):
        line = lines[row]
        if not line.strip() or line.lstrip().startswith("#"):
            row += 1
            continue
        start = len(line) - len(line.lstrip())
        name = re.match(r"[A-Za-z]+", line[start:])
        if not name:
            clean = False
            row += 1
            continue
        first, parts, rows, size = row, [], [], 0
        column = start + name.end()
        while True:
            body = line[column:].rstrip()
            more = body.endswith(escape)
            body = body[:-1] if more else body
            rows.append((size, row + 1, column + 1))
            parts.append(body)
            size += len(body) + 1
            row += 1
            while more and row < len(lines):
                if lines[row].strip() and not lines[row].lstrip().startswith("#"):
                    break
                row += 1
            if not more or row >= len(lines):
                break
            line, column = lines[row], 0
        ends = []
        if name[0].upper() in ("RUN", "COPY", "ADD"):
            ends = [found[2] for part in parts for found in HEREDOC.finditer(part)]
        for end in ends:
            while row < len(lines) and lines[row].strip() != end:
                rows.append((size, row + 1, 1))
                parts.append(lines[row])
                size += len(lines[row]) + 1
                row += 1
            clean = clean and row < len(lines)
            row += 1
        steps.append(
            Step(name[0].upper(), "\n".join(parts), first + 1, start + 1, rows)
        )
    return steps, clean


def base_name(image):
    """(last part of the name, tag) of an image."""
    name = image.partition("@")[0]
    short = name.rpartition("/")[2]
    short, _, tag = short.partition(":")
    return short.lower(), tag.lower()


@dataclass(slots=True)
class Stage:
    image: str
    name: str
    step: Step
    steps: list = field(default_factory=list)


def _stages(steps):
    stages, defaults = [], {}
    for step in steps:
        if step.name == "FROM":
            match = STAGE.match(step.text)
            image = match[1] if match else ""
            image = USED.sub(lambda m: m[2] or defaults.get(m[1], m[0]), image)
            stages.append(Stage(image, (match and match[2] or "").lower(), step))
        elif stages:
            stages[-1].steps.append(step)
        elif step.name == "ARG":
            name, _, value = step.text.strip().partition("=")
            defaults[name] = value.strip("\"'")
    return stages


def _last(stages):
    """The stages that the image is made of, the first one first."""
    # A stage for development at the end is not what goes live.
    while len(stages) > 1 and for_development(stages[-1].name):
        stages = stages[:-1]
    latest, before = {}, {}
    for index, stage in enumerate(stages):
        before[index] = latest.get(stage.image.lower())
        if stage.name:
            latest[stage.name] = index
    chain, index = [], len(stages) - 1
    while index is not None:
        chain.append(stages[index])
        index = before[index]
    return chain[::-1]


def _settings(step):
    """Yield (name, value, offset) of ENV and ARG, in both of their forms."""
    words = list(WORD.finditer(step.text))
    if step.name == "ENV" and words and "=" not in words[0][0]:
        value = step.text[words[0].end() :].strip()
        yield words[0][0], value.strip("\"'"), words[0].start()
        return
    for word in words:
        name, _, value = word[0].partition("=")
        yield name, value.strip("\"'"), word.start()


def _command(step):
    """The words of CMD or ENTRYPOINT as one text, whichever form they have."""
    body = step.text.strip()
    if body.startswith("["):
        return " ".join(re.findall(r"\"((?:[^\"\\]|\\.)*+)\"", body))
    return body


def dockerfile(path, source):
    steps, clean = instructions(source)
    stages = _stages(steps)
    if not stages:
        return [], False
    spots, chain = [], _last(stages)
    final = [step for stage in chain for step in stage.steps]
    inside = {id(step) for step in final}
    for step in steps:
        if step.name == "RUN":
            for offset, kind, certainty in shell(step.text):
                spots.append(Spot(kind, *step.at(offset), certainty, "wrong-answer"))
        if id(step) in inside:
            if step.name == "ENV":
                spots += _variables(path, step)
            elif step.name in ("CMD", "ENTRYPOINT"):
                spots += _sandbox(step.text, step.at)
    spots += _arguments(final)
    spots += _user(path, chain, final)
    start = next((s for s in reversed(final) if s.name in ("CMD", "ENTRYPOINT")), None)
    if start and not for_development(path):
        kind = development_server(_command(start))
        if kind:
            place = start.line, start.column
            spots.append(Spot(kind, *place, CHECK, "shows-internals"))
    return spots, clean


def _sandbox(source, at):
    match = SANDBOX.search(source)
    if match:
        yield Spot("browser-sandbox-off", *at(match.start()), FOUND, "second-mistake")


def _variables(path, step):
    for name, value, offset in _settings(step):
        kind = switched(name, value)
        if kind and not (kind == "debug-variable" and for_development(path)):
            yield Spot(
                kind,
                *step.at(offset),
                FOUND,
                "shows-internals" if kind == "debug-variable" else "wrong-answer",
            )
        elif secret_name(name) and real_value(value):
            yield Spot("secret-in-image", *step.at(offset), FOUND, "image-readers")


def _arguments(final):
    """Secrets given to the build, which stay readable in the image's history."""
    given = {}
    for step in final:
        if step.name == "ARG":
            for name, value, offset in _settings(step):
                if not secret_name(name):
                    continue
                if real_value(value):
                    yield Spot(
                        "secret-in-image",
                        *step.at(offset),
                        FOUND,
                        "image-readers",
                    )
                else:
                    given[name] = step.at(offset)
        elif step.name in ("RUN", "ENV") and given:
            for match in USED.finditer(step.text):
                if match[1] in given and match[0][0] != "\\":
                    place = given.pop(match[1])
                    spot = Spot("build-argument-secret", *place, CHECK, "image-readers")
                    spot.steps.append(("", *step.at(match.start()), "used-here"))
                    yield spot


def full_name(image):
    """(name with its registry unless that is Docker Hub, tag) of an image."""
    name = HUB.sub("", image.partition("@")[0].lower(), count=1)
    folder, slash, last = name.rpartition("/")
    last, _, tag = last.partition(":")
    return folder + slash + last, tag


def _user(path, chain, final):
    """Whether the program of the image runs as root."""
    if re.search(r"(?i)(?:^|/)\.devcontainer/", path) or for_development(path):
        return
    starts = [_command(s) for s in final if s.name in ("CMD", "ENTRYPOINT")]
    command = " ".join(dict.fromkeys(starts[:1] + starts[-1:]))
    words = re.split(r"[^\w.-]+", command)
    scripts = [
        w for w in words if w.endswith(".sh") or "entrypoint" in w or w == "init"
    ]
    # A script can use the tool that an earlier step installs.
    if any(DROPS.search(s.text) for s in final if scripts) or DROPS.search(command):
        return
    if STEPS_DOWN.search(command) or any(LAMBDA.search(s.text) for s in final):
        return
    place = next((s for s in reversed(final) if s.name == "USER"), None)
    if place:
        who = place.text.strip().strip("\"'").partition(":")[0].lower()
        if who not in ("root", "0"):
            return
    else:
        name, tag = full_name(chain[0].image)
        if name not in ROOT_IMAGES or "$" in tag or OTHER_USER.search(tag):
            return
        if not starts:
            return  # A set of tools, not a program that keeps running.
        place = chain[-1].step
    spot = Spot("runs-as-root", place.line, place.column, FOUND, "hardening")
    spot.scripts = tuple(scripts)
    yield spot


def script(source):
    """Whether a start script changes the user: "yes", "no" or "maybe"."""
    source = re.sub(r"(?m)^[ \t]*#.*", "", source)
    if DROPS.search(source) or re.search(r"(?<![\w-])(?:su|sudo)\s", source):
        return "yes"
    if re.search(r"\.sh\b|entrypoint", source) or STEPS_DOWN.search(source):
        return "maybe"
    return "no"


# Compose


def _filled(value):
    """A value with the defaults of its variables. What stays unknown keeps its $."""
    return USED.sub(lambda m: m[2] if m[2] else m[0], value)


def _environment(node):
    if isinstance(node, Map):
        for key, value in node.items:
            yield key.text, text(value), key
    for entry in items(node):
        name, _, value = text(entry).partition("=")
        yield name, value, entry


def compose_file(document):
    services = document.get("services") if isinstance(document, Map) else None
    return isinstance(services, Map) and any(
        isinstance(service, Map)
        and (service.get("image") or service.get("build") or service.get("extends"))
        for _, service in services.items
    )


def users(path, document):
    """The Dockerfiles whose app a compose file only starts as another user than root.
    An empty name stands for an image that is not known to come from a Dockerfile."""
    named, root = set(), set()
    for _, service in pairs(document.get("services")):
        if (
            not isinstance(service, Map)
            or base_name(text(service.get("image")))[0] in DATABASE_IMAGES
        ):
            continue
        build = service.get("build")
        inner = build if isinstance(build, Map) else None
        context = text(inner.get("context") if inner else build)
        name = text(inner.get("dockerfile")) if inner else ""
        folder = path.rpartition("/")[0]
        made = posixpath.normpath(f"./{folder}/{context}/{name or 'Dockerfile'}")
        if build is None or "$" in context or ":" in context:
            made = ""
        user = text(service.get("user")).partition(":")[0]
        (root if user in ("", "root", "0") else named).add(made)
    return named - (root - {""})


def pod_user(documents):
    """Whether a security context in these documents names a user that is not root."""
    waiting, count = list(documents), 0
    while waiting and count < 200_000:
        node = waiting.pop()
        count += 1
        if isinstance(node, Map):
            if (
                text(node.get("runAsUser")) not in ("", "0")
                or text(node.get("runAsNonRoot")).lower() == "true"
            ):
                return True
            waiting += [value for _, value in node.items]
        else:
            waiting += items(node)
    return False


def compose(path, document):
    spots = []
    for _, service in pairs(document.get("services")):
        if not isinstance(service, Map):
            continue
        found = _service(path, service)
        if full_name(text(service.get("image")))[0] in IDLE:
            found = [spot for spot in found if spot.kind == "secret-in-settings"]
        spots += found
    return spots


def _place(node):
    return node.line, node.column


def _sets_owner(command):
    """Whether a command only says who owns some files, and starts nothing else."""
    command = SHELL.sub("", command, count=1).strip().strip("'\"")
    parts = [part.split() for part in re.split(r"[;&|\n]+", command)]
    names = {part[0].rpartition("/")[2] for part in parts if part}
    return (
        bool(names & OWNERSHIP) and names <= SETUP and not re.search(r"\$\(|`", command)
    )


def _service(path, service):
    image = base_name(_filled(text(service.get("image"))))[0]
    dev = for_development(path)
    variables = list(_environment(service.get("environment")))
    # Traefik that looks for containers needs the socket. A question changes nothing.
    finds = image == "traefik" and any(
        text(entry).startswith("--providers.docker")
        for entry in listed(service.get("command"))
    )
    if text(service.get("privileged")).lower() == "true":
        yield _power("privileged-container", service.key("privileged"), dev)
    for entry in listed(service.get("cap_add")):
        if text(entry).upper().removeprefix("CAP_") in POWERFUL:
            yield _power("powerful-capability", entry, dev)
    for entry in listed(service.get("security_opt")):
        if re.fullmatch(r"(?:seccomp|apparmor)[:=]\s*unconfined", text(entry)):
            certainty = CHECK if dev else FOUND
            reason = "development-file" if dev else "hardening"
            yield Spot("container-guard-off", *_place(entry), certainty, reason)
    for name in ("network_mode", "pid", "ipc"):
        if text(service.get(name)) == "host" and not dev:
            yield Spot("host-namespace", *_place(service.key(name)), CHECK, "hardening")
    for entry in items(service.get("volumes")):
        if isinstance(entry, Map):
            source, place = text(entry.get("source")), entry.get("source")
            closed = text(entry.get("read_only")).lower() == "true"
        else:
            parts = _filled(text(entry)).split(":")
            source, place = parts[0], entry
            closed = len(parts) > 2 and "ro" in parts[2].split(",")
        if place is not None and not (finds and HOST_ALWAYS.fullmatch(_filled(source))):
            yield from _mount(_filled(source), place, closed, image, dev)
    yield from _ports(path, service, image, variables, dev)
    for name, value, place in variables:
        kind = switched(name, _filled(value))
        if kind == "certificate-check-off":
            yield Spot(kind, *_place(place), FOUND, "wrong-answer")
        elif kind and not dev:
            yield Spot(kind, *_place(place), CHECK, "shows-internals")
        elif secret_name(name) and real_value(value):
            # Tests often start the app with a made-up key.
            certainty = CHECK if dev else FOUND
            reason = "development-file" if dev else "code-readers"
            spot = Spot("secret-in-settings", *_place(place), certainty, reason)
            spot.mark = mark_of(value)
            yield spot
    for name in ("command", "entrypoint"):
        for entry in listed(service.get(name)):
            yield from _sandbox(
                entry.text if isinstance(entry, Scalar) else "",
                entry.at if isinstance(entry, Scalar) else None,
            )
    command = " ".join(
        text(entry)
        for name in ("entrypoint", "command")
        for entry in listed(service.get(name))
    )
    root = text(service.get("user")).partition(":")[0] in ("root", "0")
    if root and not dev and not _sets_owner(command):
        # The start script of someone else's image can still change the user.
        certainty = FOUND if service.get("build") else CHECK
        yield Spot("runs-as-root", *_place(service.key("user")), certainty, "hardening")


def _power(kind, node, dev):
    if dev:
        return Spot(kind, *_place(node), CHECK, "development-file")
    return Spot(kind, *_place(node), FOUND, "second-mistake")


def _mount(source, place, closed, image, dev):
    if HOST_ALWAYS.fullmatch(source):
        # Read-only does not help: the socket still takes every command.
        kind = "container-control-socket"
    elif HOST_WHOLE.fullmatch(source):
        kind = "host-folder-mounted"
        if closed and image in WATCHERS:
            return
    else:
        return
    spot = _power(kind, place, dev)
    if image in WATCHERS or closed and kind == "host-folder-mounted":
        spot.certainty = CHECK
    yield spot


LOCAL = re.compile(r"127\.\d+\.\d+\.\d+|localhost|\[?::1\]?")
PORT = re.compile(
    r"(?:(?P<host>\[[^\]]*\]|[^:\[\]]+):)??(?:(?P<outside>[^:]*):)?(?P<inside>\d+)"
    r"(?:-\d+)?(?:/(?P<kind>tcp|udp))?"
)


def _ports(path, service, image, variables, dev):
    for entry in items(service.get("ports")):
        if isinstance(entry, Map):
            host, inside = text(entry.get("host_ip")), text(entry.get("target"))
            if not text(entry.get("published")):
                continue
        else:
            match = PORT.fullmatch(_filled(text(entry)).strip())
            if not match:
                continue
            host, inside = match["host"] or "", match["inside"]
            if match["outside"] is None:
                continue  # a random port of the host
        port = int(inside) if inside.isdigit() and len(inside) < 6 else 0
        known = DATABASE_IMAGES.get(image)
        if (
            LOCAL.fullmatch(_filled(host))
            or not known
            and port not in DATABASE_PORTS - {9000}
        ):
            continue
        if known and port != known and port not in DATABASE_PORTS:
            continue
        if (
            not known
            and image
            and not re.search(r"sql|db|mongo|redis|elastic|cache", image)
        ):
            continue
        open_to_all = _without_password(image, service, variables)
        if dev:
            yield Spot("database-port-open", *_place(entry), CHECK, "development-file")
        elif open_to_all and LIVE_PART.search(path):
            yield Spot(
                "open-database-without-password",
                *_place(entry),
                FOUND,
                "opens-to-anyone",
            )
        else:
            reason = "opens-to-anyone" if open_to_all else "one-lock"
            yield Spot("database-port-open", *_place(entry), FOUND, reason)


def _without_password(image, service, variables):
    """Whether the database takes anyone, or a password that is tried first."""
    for name, value, _ in variables:
        value = _filled(value).strip("\"'").lower()
        if value in NO_PASSWORD.get(name.upper(), ()):
            return True
        if DATABASE_PASSWORD.fullmatch(name) and value in WEAK:
            return True
    if image in ("redis", "valkey", "keydb", "redis-stack", "redis-stack-server"):
        command = " ".join(text(entry) for entry in listed(service.get("command")))
        return (
            "requirepass" not in command
            and ".conf" not in command
            and not any(
                "PASSWORD" in name.upper() or name.upper() == "REDIS_ARGS"
                for name, _, _ in variables
            )
        )
    if image == "mongo":
        return not any(
            name.startswith("MONGO_INITDB_ROOT") for name, _, _ in variables
        ) and (
            not service.get("env_file") and "--auth" not in text(service.get("command"))
        )
    return image == "memcached"


# Kubernetes

TEMPLATES = {
    "Pod": (),
    **dict.fromkeys(
        ("Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job"),
        ("spec", "template"),
    ),
    "CronJob": ("spec", "jobTemplate", "spec", "template"),
}


def kubernetes_file(document):
    return isinstance(document, Map) and all(
        text(document.get(name)) for name in ("apiVersion", "kind")
    )


def _objects(document):
    """The object itself, or the objects of a list."""
    if text(document.get("kind")) == "List":
        return [
            entry for entry in items(document.get("items")) if isinstance(entry, Map)
        ]
    return [document]


def kubernetes(path, document):
    spots, dev = [], for_development(path)
    for found in _objects(document):
        kind = text(found.get("kind"))
        if kind == "Service":
            spots += _exposed(found, dev)
        elif kind in TEMPLATES:
            spec = found.get(*TEMPLATES[kind], "spec")
            if isinstance(spec, Map):
                spots += _pod(spec, dev)
    return spots


def _exposed(service, dev):
    if text(service.get("spec", "type")) not in ("LoadBalancer", "NodePort"):
        return
    notes = pairs(service.get("metadata", "annotations"))
    if any(
        "internal" in key.text.lower() or text(v).lower() == "internal"
        for key, v in notes
    ):
        return
    for entry in items(service.get("spec", "ports")):
        if isinstance(entry, Map):
            port = text(entry.get("targetPort")) or text(entry.get("port"))
            port = port if port.isdigit() else text(entry.get("port"))
            if (
                port.isdigit()
                and len(port) < 6
                and int(port) in DATABASE_PORTS - {9000}
            ):
                yield (
                    Spot(
                        "database-port-open",
                        *_place(entry),
                        CHECK,
                        "development-file",
                    )
                    if dev
                    else Spot(
                        "database-port-open",
                        *_place(entry),
                        FOUND,
                        "one-lock",
                    )
                )


def _pod(spec, dev):
    for name in ("hostNetwork", "hostPID", "hostIPC"):
        if text(spec.get(name)) == "true":
            yield Spot("host-namespace", *_place(spec.key(name)), CHECK, "hardening")
    outer = spec.get("securityContext")
    images = set()
    for group in ("initContainers", "containers"):
        for container in items(spec.get(group)):
            if not isinstance(container, Map):
                continue
            images.add(base_name(text(container.get("image")))[0])
            context = container.get("securityContext")
            if (
                text(context.get("privileged") if isinstance(context, Map) else None)
                == "true"
            ):
                yield _power("privileged-container", context.key("privileged"), dev)
            if isinstance(context, Map):
                for entry in listed(context.get("capabilities", "add")):
                    if text(entry).upper().removeprefix("CAP_") in POWERFUL:
                        yield _power("powerful-capability", entry, dev)
            for holder in (context, outer):
                if isinstance(holder, Map) and holder.get("runAsUser"):
                    if text(holder.get("runAsUser")) == "0" and group == "containers":
                        yield Spot(
                            "runs-as-root",
                            *_place(holder.key("runAsUser")),
                            FOUND,
                            "hardening",
                        )
                    break
            for entry in items(container.get("env")):
                if not isinstance(entry, Map) or not isinstance(
                    entry.get("value"), Scalar
                ):
                    continue
                name, value = text(entry.get("name")), text(entry.get("value"))
                kind = switched(name, value)
                if kind == "certificate-check-off":
                    yield Spot(kind, *_place(entry), FOUND, "wrong-answer")
                elif kind and not dev:
                    yield Spot(kind, *_place(entry), CHECK, "shows-internals")
                elif secret_name(name) and real_value(value):
                    yield Spot(
                        "secret-in-settings",
                        *_place(entry),
                        FOUND,
                        "code-readers",
                    )
            for name in ("command", "args"):
                for entry in listed(container.get(name)):
                    if isinstance(entry, Scalar):
                        yield from _sandbox(entry.text, entry.at)
    image = next(iter(images & WATCHERS), "")
    for volume in items(spec.get("volumes")):
        host = volume.get("hostPath", "path") if isinstance(volume, Map) else None
        if isinstance(host, Scalar):
            yield from _mount(host.text, host, False, image, dev)
