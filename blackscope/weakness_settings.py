"""The detector for containers, workflows, database rules and framework settings.

This module decides what a file is and says what each kind of result means. The rules
stand in the modules named after what they read.
"""

import posixpath
import re
from dataclasses import dataclass, field, replace
from datetime import date

from . import weakness_containers as containers
from . import weakness_database as database
from . import weakness_firebase as firebase
from . import weakness_headers as headers
from . import weakness_platforms as platforms
from . import weakness_workflows as workflows
from .weakness import CHECK, FOUND, MAX_STEPS, Step, Weakness
from .weakness_settings_words import FACTS, KINDS, PLACES, REASONS
from .weakness_spots import BROKEN, COMPLEX, LIVE_PART, Spot, for_development
from .weakness_yaml import read as read_yaml

NAME = "settings"
DOCKERFILE = re.compile(
    r"(?i)(?:.*/)?(?:(?:docker|container)file(?:[._-][^/]*)?|[^/]*\.(?:docker|container)file)"
)
NOT_DOCKERFILE = re.compile(
    r"(?i).*\.(?:md|txt|sh|py|js|ts|json|ya?ml|go|rb|html|dockerignore|tpl|j2|erb)"
)
YAML = (".yml", ".yaml")
CHART = re.compile(r"(?m)^[ \t]*\{\{|:[ \t]*\{\{")
KEYS = re.compile(rb"(?m)^[\"']?(?:services|apiVersion)[\"']?[ \t]*:")
# A user that Kubernetes, Helm or Amazon ECS gives to a container.
DEPLOYED = re.compile(r"\"rules\"\s*:\s*\"([^\"\n]{1,300})\"")
SECURES = re.compile(
    rb"(?i)\b(?:enable|force)\s+row\s+level\s+security\b|\benableRLS\b"
)
POD_USER = re.compile(
    rb"(?m)^[ \t]*(?:-[ \t]+)?(?:runAsUser:[ \t]*[\"']?[1-9]|runAsNonRoot:[ \t]*[\"']?true)"
)
TASK = re.compile(r".*task[-_.]?def.*\.json")
TASK_USER = re.compile(rb"\"user\"\s*:\s*\"(?!(?:root|0)[\":])[^\"]")
RULES = re.compile(r"\bservice\s+(?:cloud\.firestore|firebase\.storage)\b")


@dataclass(slots=True)
class Facts:
    """What one file showed. pickle can copy it, and it holds no text of the file
    except the statements that a database file consists of."""

    spots: list = field(default_factory=list)
    problem: str | None = None
    workflow: object = None
    frame: object = None
    script: object = None  # the words of an SQL file
    supabase: bool = False
    schemas: list | None = None
    sandbox: tuple | None = None  # where code starts a browser without it
    image: bool = False  # a Dockerfile
    user: bool = False  # a host that starts no container as root
    pods: bool = False  # starts some container as a user that is not root
    users: set = field(default_factory=set)  # the same for the images of Dockerfiles
    rules: set = field(default_factory=set)  # the rules that firebase.json deploys
    secures: bool = False  # code that switches row level security on
    drops: str | None = None  # whether a start script changes the user
    library: str | None = None  # if the file decides it and not the kind

    @property
    def facts(self):
        return self.workflow


def _name(path):
    return path.rpartition("/")[2].lower()


def _dockerfile(path):
    return bool(DOCKERFILE.fullmatch(path)) and not NOT_DOCKERFILE.fullmatch(
        _name(path)
    )


def _script(name):
    return name.endswith(".sh") or "entrypoint" in name and "." not in name


def wants(path, head):
    name = _name(path)
    if _dockerfile(path) or headers.wants_sign(path) or name in headers.HOSTS:
        return True
    if name.endswith(YAML) or _script(name) or TASK.fullmatch(name):
        return True
    return name.endswith((".rules", ".sql")) or name == "procfile"


def read(file):
    path, name = file.path, _name(file.path)
    facts = Facts()
    if headers.wants_sign(path) and name != "package.json":
        facts.frame = headers.Headers(
            not headers.SENT.search(path) and headers.frame_sign(file.content),
            signs_in=headers.signs(file.content),
        )
        facts.frame.desktop = name in ("wails.json", "tauri.conf.json")
        if name == "index.html":
            facts.frame = headers.Headers(page=True)
        if file.language in ("python", "javascript", "typescript"):
            headers.server(facts.frame, file.content, file.language)
        if file.language:
            facts.sandbox = headers.sandbox_off(path, file.content)
            facts.secures = not file.test and bool(SECURES.search(file.content))
    whole = _read(facts, file, path, name)
    if not whole:
        facts.problem = BROKEN
    empty = not (
        facts.sandbox
        or facts.image
        or facts.user
        or facts.pods
        or facts.users
        or facts.drops
        or facts.rules
        or facts.secures
        or facts.spots
        or facts.problem
        or facts.workflow
        or facts.script
    )
    if (
        empty
        and facts.schemas is None
        and not (
            facts.frame
            and (
                facts.frame.frame
                or facts.frame.app
                or facts.frame.signs_in
                or facts.frame.page
                or facts.frame.desktop
                or facts.frame.server
                or facts.frame.sends
                or facts.frame.keeps
            )
        )
    ):
        return None
    return facts


def _text(file):
    return file.text().replace("\r\n", "\n").replace("\r", "\n")


def _read(facts, file, path, name):
    """Fill the facts. Return whether all of the file was understood."""
    if _dockerfile(path):
        facts.image = True
        facts.spots, whole = containers.dockerfile(path, _text(file))
        return whole
    if _script(name):
        facts.drops = containers.script(_text(file))
        return True
    if TASK.fullmatch(name):
        facts.pods = bool(TASK_USER.search(file.content))
        return True
    if name.endswith(YAML):
        return _yaml(facts, file, path)
    if name.endswith(".rules"):
        source = _text(file)
        if RULES.search(source):
            storage = "firebase.storage" in source
            facts.library = "firebase-storage" if storage else "firestore"
            facts.spots, whole = firebase.rules(source, date.today())
            return whole
    elif name.endswith(".rules.json") or name == "bolt.json":
        source = _text(file)
        if '"rules"' in source:
            facts.library = "firebase-database"
            facts.spots, whole = firebase.realtime(source, date.today())
            return whole
    elif name.endswith(".sql"):
        return _sql(facts, file, path)
    elif name == "config.toml" and database.group(path):
        lines, facts.schemas = database.config(_text(file))
        facts.spots = [
            Spot("function-without-sign-in", line, 1, CHECK, "no-account")
            for line in lines
        ]
    elif headers.NEXT.fullmatch(path):
        facts.spots, _ = headers.next_config(_text(file), name.endswith("ts"))
    elif name == "package.json":
        app, top, framework = headers.package(_text(file))
        facts.frame = headers.Headers(
            headers.frame_sign(file.content),
            app,
            top,
            framework,
            headers.signs(file.content),
        )
    elif name in headers.HOSTS:
        reader = headers.host_json if name.endswith(".json") else headers.host_lines
        facts.spots, whole = reader(_text(file))
        if name == "firebase.json":
            folder = path.rpartition("/")[0]
            facts.rules = {
                posixpath.normpath(f"./{folder}/{found}")
                for found in DEPLOYED.findall(_text(file))
            }
        return whole
    elif name == "fly.toml" or name.startswith("fly.") and name.endswith(".toml"):
        facts.spots, _ = platforms.fly(_text(file))
    elif (
        name.endswith((".conf", ".template", ".nginx"))
        and b"add_header" in file.content
    ):
        facts.library = "nginx"
        facts.spots = platforms.nginx(_text(file))
    elif name == "procfile":
        facts.spots, _ = headers.procfile(_text(file))
    return True


def _yaml(facts, file, path):
    # Heroku never runs a container as root.
    named = _name(path) in ("heroku.yml", "heroku.yaml")
    maybe = bool(POD_USER.search(file.content))
    facts.user = named
    flow = workflows.WORKFLOW.fullmatch(path)
    action = not flow and workflows.ACTION.fullmatch(path)
    host = _name(path) in platforms.HOSTED
    if not (flow or action or host or maybe or KEYS.search(file.content)):
        return True
    source = _text(file)
    documents, whole = read_yaml(source)
    if maybe and not flow:
        facts.pods = containers.pod_user(documents)
        if not whole and not facts.pods:
            facts.users.add("")  # Whom the line is for is not known.
    if not whole and CHART.search(source) and not flow:
        return False
    if flow or action:
        judge = workflows.workflow if flow else workflows.action
        if not documents or not isinstance(documents[0], workflows.Map):
            return whole
        facts.spots, facts.workflow, followed = judge(path, documents[0])
        if not followed:
            facts.problem = COMPLEX
        return whole
    for document in documents:
        if containers.kubernetes_file(document):
            facts.spots += containers.kubernetes(path, document)
        elif containers.compose_file(document):
            facts.spots += containers.compose(path, document)
            facts.users |= containers.users(path, document)
        elif host:
            facts.spots += platforms.hosted(document)
    return whole


def _sql(facts, file, path):
    if not database.wanted(path):
        return True
    source = _text(file)
    facts.supabase = bool(database.group(path)) or database.signs(source)
    if not facts.supabase and not re.search(
        r"(?i)\bcreate\s+(?:unlogged\s+)?table\b|row\s+level\s+security", source
    ):
        return True
    parts, whole = database.tokens(source)
    starts = [0, *(m.end() for m in re.finditer("\n", source))]
    for part in parts:
        if part.kind == "body" and "row level security" not in part.value.lower():
            part.value = ""
    facts.script = database.Script(_useful(parts), starts)
    if any(
        part.kind == "body"
        and "execute" in part.value.lower()
        and database.DISABLES.search(part.value)
        for part in parts
    ):
        facts.problem = COMPLEX  # Which tables it opens is only known when it runs.
    return whole


FIRST = frozenset("create alter drop revoke grant set do insert".split())


def _useful(parts):
    """The statements that can matter. Rows of data and other code are left out."""
    kept = []
    for statement in database.statements(parts):
        if statement[0] not in FIRST:
            continue
        if statement[0] == "insert" and "buckets" not in statement[1:6]:
            continue
        kept += statement
        kept.append(database.Token(";", "mark", statement[-1].start))
    return kept


def _database(facts, project):
    """Judge the SQL files of each Supabase project together."""
    groups, schemas = {}, {}
    for path, found in facts.items():
        folder = database.group(path)
        if found.schemas is not None:
            schemas[folder] = found.schemas
        if found.script is None:
            continue
        # Files beside each other belong together if one of them knows Supabase.
        groups.setdefault(database.home(path), {})[path] = found
    unread = any(map(database.wanted, project.unread))
    secured = any(found.secures for found in facts.values())
    known = {path: found.script for path, found in facts.items() if found.script}
    changes = {}
    told, tables, budget = set(), [], database.Budget()
    # The Supabase folders come first. A copy of their statements elsewhere adds nothing.
    for folder in sorted(groups, key=lambda name: (name.startswith("beside "), name)):
        files = groups[folder]
        if not any(found.supabase for found in files.values()):
            continue
        scripts = {path: found.script for path, found in files.items()}
        try:
            judged = [*database.run(scripts, schemas.get(folder), budget)]
        except database.TooMuch:
            for path in files:
                project.partial(path, COMPLEX)
            continue
        beside = folder.startswith("beside ")
        # Outside a Supabase folder it is not known which database the files are for.
        whole = not (beside or unread or secured)
        whole = whole and not any(found.problem for found in files.values())
        whole = whole and any(spot.certainty == FOUND for _, spot, _ in judged)
        # Another file, such as a script that is run by hand, can change a table.
        others = known.keys() - database.ordered(scripts) if whole else ()
        elsewhere = set()
        try:
            for path in others:
                if path not in changes:
                    budget.spend(words=len(known[path].kinds))
                    changes[path] = database.touched(known[path])
                budget.spend(visits=1 + len(changes[path]))
                elsewhere |= changes[path]
        except database.TooMuch:
            whole = False
        for path, spot, subject in judged:
            names = {database.ANY, (subject or "").rpartition(".")[2].lower()}
            if not whole or names & elsewhere:
                spot.certainty = CHECK
            if folder.startswith("beside ") and (spot.kind, subject) in told:
                continue
            told.add((spot.kind, subject))
            if beside and spot.kind == "table-without-rules":
                tables.append((path, spot, subject))
            else:
                yield path, spot, subject
    if tables:
        # One answer holds for all tables of a database.
        (path, spot, subject), *others = tables
        spot.steps = [(p, s.line, s.column, "also-here") for p, s, _ in others]
        yield path, spot, subject


# Weak results that projects often repeat in many files. They are told once.
ROOT = "runs-as-root"
ONCE = ("container-guard-off", ROOT)
ASKED_ONCE = (
    "container-control-socket",
    "host-folder-mounted",
    "host-namespace",
    "database-port-open",
    "action-from-a-branch",
    "action-from-a-branch-with-secrets",
)
# Another file decides: the app reads the variable, or sends visitors to https itself.
ELSEWHERE = ("debug-variable", "https-not-forced")
FIREBASE = ("firestore", "firebase-storage", "firebase-database")
# Questions with this reason are rarely worth asking.
QUIET = ("development-file",)


def _root(facts):
    """Compare images that run as root with what other files say about the user."""
    images = {path: found for path, found in facts.items() if found.image}
    # What tests and the own machine use does not protect the app that goes live.
    live = [found for path, found in facts.items() if not for_development(path)]
    everywhere = any(found.user for found in live)
    named = set().union(*(found.users for found in live))
    if any(found.pods for found in live):
        # Only with a single image it is clear whose user that is.
        single = [path for path in images if not for_development(path)]
        named |= set(single) if len(single) == 1 else {""}
    for path, found in images.items():
        if everywhere or path in named:
            found.spots = [spot for spot in found.spots if spot.kind != ROOT]
        for spot in found.spots:
            if spot.kind == ROOT and named - images.keys():
                spot.certainty = CHECK
    said = {}
    for path, found in facts.items():
        if found.drops:
            said.setdefault(_name(path), set()).add(found.drops)
    for found in images.values():
        for spot in [spot for spot in found.spots if spot.scripts]:
            answers = set()
            for name in spot.scripts:
                answers |= said.get(name.lower(), {"maybe"})
            if answers == {"yes"}:
                found.spots.remove(spot)
            elif answers != {"no"}:
                spot.certainty = CHECK


def connect(project):
    facts = project.facts(NAME)
    flows = {path: found for path, found in facts.items() if found.workflow}
    workflows.connect(flows)
    _root(facts)
    told = _same_secrets(facts)
    deployed = set().union(*(found.rules for found in facts.values()))
    first = {}
    for path, found in facts.items():
        for spot in found.spots:
            if found.problem or spot.kind in ELSEWHERE:
                spot.certainty = CHECK
            if found.library in FIREBASE and path not in deployed:
                spot.certainty = CHECK
            if spot.reason in QUIET or id(spot) in told:
                continue
            if spot.kind in ONCE or spot.certainty == CHECK and spot.kind in ASKED_ONCE:
                first.setdefault((spot.kind, spot.certainty), []).append((path, spot))
            else:
                yield _weakness(path, spot, library=found.library)
    if (ROOT, FOUND) in first:
        first.pop((ROOT, CHECK), None)
    for (path, spot), *others in first.values():
        spot.steps = [(p, s.line, s.column, "also-here") for p, s in others]
        yield _weakness(path, spot)
    for path, spot, subject in _database(facts, project):
        library = "supabase.storage" if subject == "storage.objects" else None
        yield _weakness(path, spot, subject, library)
    yield from _browsers(project, facts)
    signs = {path: found.frame for path, found in facts.items() if found.frame}
    signs = {path: sign for path, sign in signs.items() if not project.is_test(path)}
    for path, spot in headers.missing(signs, project.paths):
        sign = signs[path]
        name = sign.framework or sign.server and sign.server[2]
        yield _weakness(path, spot, framework=name)


def _same_secrets(facts):
    """Tell a secret that stands in several places of Compose files once.

    Return the ids of the spots that the one result covers.
    """
    places, told = {}, set()
    for path, found in facts.items():
        for spot in found.spots:
            if spot.mark:
                places.setdefault(spot.mark, []).append((path, spot))
    for same in places.values():
        live = [place for place in same if LIVE_PART.search(place[0])]
        named = [place for place in same if not for_development(place[0])]
        if len(same) < 2 or not named:
            continue
        path, first = (live or named)[0]
        if len(named) < len(same) and not live:
            first.certainty, first.reason = CHECK, "also-in-development"
        others = [(p, spot) for p, spot in same if spot is not first]
        first.steps = [(p, s.line, s.column, "also-here") for p, s in others]
        told |= {id(spot) for _, spot in others}
    return told


def _browsers(project, facts):
    """Browsers that code starts without a sandbox, and whether they run as root."""
    images = [found for path, found in facts.items() if found.image]
    roots = [s for found in images for s in found.spots if s.kind == ROOT]
    sure = any(spot.certainty == FOUND for spot in roots)
    for path, found in facts.items():
        if found.sandbox and not project.is_test(path) and (roots or not images):
            certainty = FOUND if sure else CHECK
            spot = Spot(
                "browser-sandbox-off", *found.sandbox, certainty, "page-breaks-out"
            )
            yield _weakness(path, spot)


def _weakness(path, spot, subject=None, library=None, framework=None):
    kind = KINDS[spot.kind]
    steps = [
        Step(place or path, line, PLACES[what])
        for place, line, _, what in spot.steps[:MAX_STEPS]
    ]
    if left := len(spot.steps) - len(steps):
        more = f"{steps[-1].what} It is also in {left} more places."
        steps[-1] = replace(steps[-1], what=more)
    return Weakness(
        rule=kind.rule,
        path=path,
        line=spot.line,
        column=spot.column,
        certainty=spot.certainty,
        what=kind.what,
        note=REASONS[spot.reason],
        facts=FACTS.get(spot.reason, ()),
        steps=tuple(steps),
        question=kind.question if spot.certainty == CHECK else None,
        api=f"{library or kind.library}.{spot.kind}",
        framework=framework,
        subject=subject[:120] if subject else None,
        cwe=kind.cwe,
        key=spot.kind,
    )
