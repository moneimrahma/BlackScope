"""Rules for GitHub workflows and actions: who can start them, and what they then run."""

import re
from dataclasses import dataclass, field

from .weakness_logic import Condition
from .weakness_spots import (
    CHECK,
    FOUND,
    HIGH,
    LOW,
    MEDIUM,
    Spot,
    real_value,
    secret_name,
    shell,
    switched,
)
from .weakness_yaml import Map, Scalar, Seq, items, listed, pairs, text

MAX_VISITS = 200_000
MAX_CALLS = 5_000
WORKFLOW = re.compile(r"(?:.*/)?\.github/workflows/[^/]+\.ya?ml")
ACTION = re.compile(r"(?:.*/)?action\.ya?ml")

# Anyone with an account can cause these, and they run with the rights of the project.
STRONG = frozenset(
    "issues issue_comment discussion discussion_comment pull_request_target workflow_run "
    "fork watch gollum".split()
)
# Anyone can cause these too, but from a copy of the project without its secrets.
WEAK_EVENTS = frozenset(
    ("pull_request", "pull_request_review", "pull_request_review_comment")
)
PULLS = WEAK_EVENTS | {"pull_request_target"}
COMMENTS = frozenset(
    ("issue_comment", "pull_request_review_comment", "discussion_comment")
)

EXPRESSION = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
TOKEN = re.compile(
    r"\s*(?:(?P<text>'(?:[^']|'')*+')|(?P<name>[A-Za-z_][\w-]*)|(?P<number>[-+]?\.?\d[\w.]*)"
    r"|(?P<mark>&&|\|\||[=!<>]=|[()\[\],.*!<>]))"
)
SAFE_CALLS = frozenset(
    "contains startswith endswith hashfiles success failure always cancelled".split()
)


def tokens(expression):
    """The tokens of an expression, or None if it is not one."""
    found, position = [], 0
    expression = expression.rstrip()
    while position < len(expression):
        match = TOKEN.match(expression, position)
        if not match:
            return None
        found.append(match[match.lastgroup])
        position = match.end()
    return found


def dotted(parts):
    """Join github [ 'event' ] . x into github.event.x, and leave the rest."""
    result, index = [], 0
    while index < len(parts):
        word = parts[index]
        index += 1
        if re.match(r"[A-Za-z_]", word):
            while index < len(parts):
                if parts[index] == "." and index + 1 < len(parts):
                    word += "." + parts[index + 1]
                    index += 2
                elif (
                    parts[index] == "["
                    and index + 2 < len(parts)
                    and parts[index + 2] == "]"
                ):
                    inside = parts[index + 1]
                    plain = inside[0] == "'"
                    word += "." + (inside[1:-1] if plain else "*")
                    index += 3
                else:
                    break
            word = word.lower() if not word.startswith("'") else word
        result.append(word)
    return result


class _Value:
    """Which names can end up in the text of an expression."""

    def __init__(self, parts):
        self.parts, self.index = parts, 0

    def peek(self):
        return self.parts[self.index] if self.index < len(self.parts) else None

    def either(self, depth=0):
        found = self.also(depth)
        while self.peek() == "||":
            self.index += 1
            found = found | self.also(depth)
        return found

    def also(self, depth):
        found = self.compared(depth)
        while self.peek() == "&&":
            self.index += 1
            # The left side only comes out if it is empty or false.
            found = self.compared(depth)
        return found

    def compared(self, depth):
        found = self.one(depth)
        while self.peek() in ("==", "!=", "<", ">", "<=", ">="):
            self.index += 1
            self.one(depth)
            found = frozenset()
        return found

    def one(self, depth):
        word = self.peek()
        self.index += 1
        if word is None or depth > 30:
            self.index = len(self.parts)
            return frozenset()
        if word == "!":
            self.one(depth + 1)
            return frozenset()
        if word == "(":
            found = self.either(depth + 1)
            self.index += self.peek() == ")"
            return found
        if self.peek() == "(" and re.match(r"[a-z_]", word):
            self.index += 1
            found = frozenset()
            while self.peek() not in (")", None):
                found |= self.either(depth + 1)
                if self.peek() == ",":
                    self.index += 1
                elif self.peek() != ")":
                    self.index = len(self.parts)
            self.index += 1
            return frozenset() if word in SAFE_CALLS else found
        if re.match(r"[a-z_]", word):
            return frozenset((word,))
        return frozenset()


def names(expression):
    parts = tokens(expression)
    return _Value(dotted(parts)).either() if parts else frozenset()


# Text that a stranger can choose, and the events that carry it.
PULL = r"github\.event\.pull_request\.(?:title|body|head\.(?:ref|label|repo\.(?:default_branch|description|homepage)))"
SOURCES = (
    (re.compile(r"github\.event\.issue\.(?:title|body)"), {"issues", "issue_comment"}),
    (re.compile(r"github\.event\.comment\.body"), COMMENTS | {"commit_comment"}),
    (re.compile(PULL), PULLS),
    (re.compile(r"github\.head_ref"), PULLS),
    (re.compile(r"github\.event\.review\.body"), {"pull_request_review"}),
    (
        re.compile(r"github\.event\.discussion\.(?:title|body)"),
        {"discussion", "discussion_comment"},
    ),
    (re.compile(r"github\.event\.pages\.\*?\.?\w*\.?page_name"), {"gollum"}),
    (
        re.compile(
            r"github\.event\.workflow_run\.(?:head_branch|display_title|head_commit\."
            r"(?:message|author\.(?:name|email))|head_repository\.description|"
            r"pull_requests\.(?:\*|\d+)\.head\.ref)"
        ),
        {"workflow_run"},
    ),
    (
        re.compile(
            r"github\.event\.(?:commits\.(?:\*|\d+)|head_commit)\."
            r"(?:message|(?:author|committer)\.(?:name|email))"
        ),
        {"push"},
    ),
    (re.compile(r"github|github\.event"), STRONG | PULLS),
    (re.compile(r"github\.event\.(?:issue)"), {"issues", "issue_comment"}),
    (re.compile(r"github\.event\.comment"), COMMENTS),
    (re.compile(r"github\.event\.pull_request(?:\.head)?"), PULLS),
)
# Outputs of common actions that hold text of a pull request.
OUTPUTS = {
    "tj-actions/changed-files": re.compile(r"(?:all_|any_|other_)?.*files|.*_names"),
    "jitterbit/get-changed-files": re.compile(r".*"),
    "xt0rted/pull-request-comment-branch": re.compile(r"head_ref|ref"),
    "eficode/resolve-pr-refs": re.compile(r"head_ref"),
}
REVISIONS = {
    "xt0rted/pull-request-comment-branch": re.compile(r"head_(?:ref|sha)|ref|sha"),
    "eficode/resolve-pr-refs": re.compile(r"head_(?:ref|sha)"),
}
HEAD = re.compile(
    r"github\.head_ref|github\.event\.pull_request\.(?:head\.(?:sha|ref|label)|merge_commit_sha)|"
    r"github\.event\.workflow_run\.(?:head_sha|head_branch|head_commit\.id|pull_requests\.(?:\*|\d+)\.head\.(?:sha|ref))"
)
OTHER_COPY = re.compile(
    r"github\.event\.(?:pull_request\.head\.repo|workflow_run\.head_repository)\.full_name"
)
NUMBER = re.compile(
    r"github\.event\.(?:number|pull_request\.number|issue\.number|workflow_run\.pull_requests\.(?:\*|\d+)\.number)"
)
FETCHED = re.compile(
    r"(?m)\bgh\s+pr\s+checkout\b|\bgit\s+(?:-\S+\s+\S+\s+)?(?:fetch|pull)\b[^\n]*(?:\bpull/|refs/pull/)|"
    r"\bhub\s+checkout\b"
)
SCRIPTS = {
    "actions/github-script": ("script",),
    "appleboy/ssh-action": ("script",),
    "azure/powershell": ("inlinescript",),
    "azure/cli": ("inlinescript",),
    "cloudflare/wrangler-action": ("command", "precommands", "postcommands"),
    "nick-fields/retry": ("command",),
    "nick-invision/retry": ("command",),
    "addnab/docker-run-action": ("run",),
}
# Commands that run what the project's own files say.
RUNS = re.compile(
    r"(?m)(?<![\w./-])(?:"
    r"(?:npm|pnpm|yarn|bun)(?:\s+(?!--version|-v\b|cache\b|config\b|view\b|audit\b|whoami\b)\S|\s*$)|npx\s|bunx\s|"
    r"(?:node|bun|deno|python3?|ruby|perl|php|bash|sh|zsh|pwsh|tsx|ts-node)\s+(?:-[a-zA-Z]\s+)?[\w./-]*\w\.\w+|"
    r"python3?\s+-m\s+(?!json|venv|pip\s+install\s+(?!-[re]|\.)|http)\w|"
    r"pip3?\s+install\s+(?:\S+\s+)*?(?:-[re]\b|\.(?:\s|\[|/|$))|"
    r"(?:pytest|tox|nox|poetry|pipenv|uv|make|cmake|ninja|cargo|mvn|gradle|bundle|rake|composer|mix|dotnet|sbt|bazel|just|task|terraform|tofu|ansible-playbook|pre-commit|eslint|jest|vitest|nx|turbo|lerna|hatch|pdm)(?=\s|$)|"
    r"go\s+(?:test|run|generate|build|vet)\b|"
    r"docker\s+(?:compose\b|build(?:x)?\b)|docker-compose\b|"
    r"source\s|\.\s+\./)|"
    r"(?:^|[\s;&|(])\.{1,2}/[\w./-]+"
)
RUNNING_ACTIONS = frozenset(
    "docker/build-push-action docker/bake-action pre-commit/action gradle/gradle-build-action "
    "cypress-io/github-action goreleaser/goreleaser-action bahmutov/npm-install "
    "borales/actions-yarn pypa/cibuildwheel".split()
)
ASKED_FIRST = re.compile(
    r"(?i)collaborators/|getcollaboratorpermission|check-user-permission|user-permission|"
    r"require-permission|has-permission|repository-permission|check-actor|actor-permission|"
    r"is-?organization-?member|/memberships?/|checkmembership"
)
LABEL = re.compile(r"(?i)labels?\b")
MEMBERS = {"owner", "member", "collaborator"}
OURS = re.compile(
    r"github\.event\.(?:pull_request\.head\.repo|workflow_run\.head_repository)\."
    r"(?:full_name|owner\.login|owner\.id|id)|github\.event\.pull_request\.head\.user\.login"
)
PROJECT = re.compile(
    r"github\.(?:repository(?:_owner)?(?:_id)?|event\.(?:repository|pull_request\.base\.repo)\.(?:full_name|id|owner\.login))|'.*"
)
PERSON = re.compile(
    r"github\.(?:actor|triggering_actor|event\.(?:sender|comment\.user|issue\.user|"
    r"pull_request\.user|workflow_run\.actor|review\.user)\.login)"
)


class Guards:
    """Which events still let a stranger in, after the conditions of a job or step."""

    def __init__(self, events):
        self.events = frozenset(events)
        self.asked = False  # a label or a named account, which a person has to judge

    def left(self, node, events):
        if not isinstance(node, Scalar) or not node.text.strip():
            return events
        source = node.text.strip()
        if source.startswith("${{") and source.endswith("}}"):
            source = source[3:-2]
        parts = tokens(source)
        if not parts:
            return events
        condition = Condition(
            dotted(parts),
            self._judge,
            frozenset.union,
            frozenset.intersection,
            self.events,
        )
        return events & condition.answer()

    def _judge(self, parts, negated):
        every, line = self.events, " ".join(parts)
        if LABEL.search(line) or "'labeled'" in parts:
            self.asked = True
            return every
        if len(parts) == 1:
            if parts[0].endswith(".head.repo.fork") and negated:
                return frozenset()
            return frozenset() if parts[0] == "false" and not negated else every
        if "author_association" in line and not negated:
            named = {
                word.lower()
                for part in parts
                if part[0] == "'"
                for word in re.findall(r"[A-Za-z_]+", part)
            }
            if named and named <= MEMBERS and "!=" not in parts:
                return frozenset()
            return every
        if len(parts) != 3 or parts[1] not in ("==", "!=") or negated:
            return every
        first, sign, second = parts
        if first[0] == "'" or first in ("true", "false"):
            first, second = second, first
        value = second.strip("'")
        if first == "github.event_name":
            return every & {value} if sign == "==" else every - {value}
        if first == "github.event.workflow_run.event":
            outside = value in PULLS or value in STRONG
            return every if outside or sign == "!=" else every - {"workflow_run"}
        if first.endswith(".head.repo.fork"):
            same = (value == "false") == (sign == "==")
            return every - PULLS if same else every
        if sign == "==" and OURS.fullmatch(first) and PROJECT.fullmatch(second):
            return every - PULLS - {"workflow_run"}
        if sign == "==" and OURS.fullmatch(second) and PROJECT.fullmatch(first):
            return every - PULLS - {"workflow_run"}
        if sign == "==" and PERSON.fullmatch(first) and second[0] == "'":
            return frozenset()
        if (
            sign == "=="
            and PERSON.fullmatch(first)
            and second == "github.repository_owner"
        ):
            return frozenset()
        return every


@dataclass(slots=True)
class Call:
    """A local workflow or action gets this text from outside."""

    target: str
    name: str
    line: int
    column: int
    certainty: str
    severity: str
    reason: str
    sources: frozenset = frozenset()  # own inputs that are passed on


@dataclass(slots=True)
class Facts:
    calls: list = field(default_factory=list)
    # Input name to (kind, line, column) where it is run.
    inputs: dict = field(default_factory=dict)


@dataclass(slots=True)
class Risk:
    certainty: str
    severity: str
    reason: str


def _events(node):
    """The events that start a workflow, each with its settings."""
    if isinstance(node, Map):
        return {key.text: value for key, value in node.items}
    return {text(entry): None for entry in listed(node)}


class Workflow:
    def __init__(self, path, document):
        self.path, self.root = path, document
        self.events = _events(document.get("on"))
        self.spots, self.facts = {}, Facts()
        self.visits = 0
        self.whole = True

    def add(self, kind, node, risk, offset=0, steps=()):
        place = (
            node.at(offset) if isinstance(node, Scalar) else (node.line, node.column)
        )
        key = kind, *place
        if key not in self.spots:
            self.spots[key] = Spot(
                kind, *place, risk.certainty, risk.severity, risk.reason, list(steps)
            )

    def scalars(self, node):
        """Every text below a node, once for each way that leads to it."""
        waiting = [node]
        while waiting:
            node = waiting.pop()
            self.visits += 1
            if self.visits > MAX_VISITS:
                self.whole = False
                return
            if isinstance(node, Scalar):
                yield node
            elif isinstance(node, Map):
                waiting += (value for _, value in node.items)
            elif isinstance(node, Seq):
                waiting += node.items

    # Rights

    def rights(self, job):
        """What a stranger's command could use in this job, as a reason."""
        allowed = job.get("permissions") or self.root.get("permissions")
        if text(allowed) == "write-all" or any(
            text(value) == "write" for _, value in pairs(allowed)
        ):
            return "write-rights"
        for holder in (job, self.root.get("env")):
            for scalar in self.scalars(holder):
                if re.search(
                    r"(?i)\bsecrets\s*(?:\.\s*(?!github_token\b)|\[|\))", scalar.text
                ):
                    return "secrets"
        if text(job.get("secrets")) == "inherit":
            return "secrets"
        return "default-rights" if allowed is None else "no-rights"

    def risk(self, sources, job, guards, events, rights):
        """How bad it is that text or code with these events runs here, or None."""
        reached = events & sources
        own = bool(self.job_on_own_machine(job))
        if reached & STRONG:
            severity = LOW if rights == "no-rights" else HIGH
            reason = "read-only" if rights == "no-rights" else rights
            certainty = FOUND
            if job.get("environment"):
                severity, certainty, reason = (
                    min(severity, MEDIUM, key="low medium high".split().index),
                    CHECK,
                    "approval",
                )
            elif guards.asked:
                certainty, reason = CHECK, "asked-first"
            return Risk(certainty, severity, reason)
        if reached & WEAK_EVENTS:
            if own:
                return Risk(FOUND, MEDIUM, "own-machine")
            return Risk(FOUND, LOW, "copy-only")
        if "push" in reached:
            return Risk(CHECK, LOW if rights == "no-rights" else MEDIUM, "after-merge")
        return None

    @staticmethod
    def job_on_own_machine(job):
        runs = job.get("runs-on")
        entries = listed(runs) or listed(
            runs.get("labels") if isinstance(runs, Map) else None
        )
        return next((e for e in entries if text(e).lower() == "self-hosted"), None)

    # Jobs

    def read(self):
        for key, value in pairs(self.root.get("env")):
            self.variable(key, value)
        allowed = self.root.get("permissions")
        if text(allowed) == "write-all":
            self.add(
                "all-write-rights",
                self.root.key("permissions"),
                Risk(FOUND, LOW, "hardening"),
            )
        guards, memo = {}, {}
        jobs = {
            key.text: job
            for key, job in pairs(self.root.get("jobs"))
            if isinstance(job, Map)
        }

        def left(name, active):
            """Events that reach this job. A job that waits is skipped with the other."""
            if name in memo:
                return memo[name]
            job, found = jobs[name], frozenset(self.events)
            guards[name] = Guards(self.events)
            own = job.get("if")
            if not re.search(r"\b(?:always|failure|cancelled)\s*\(", text(own)):
                for needed in listed(job.get("needs")):
                    other = text(needed)
                    if other in jobs and other not in active and len(active) < 50:
                        found &= left(other, active | {name})
                        guards[name].asked |= guards[other].asked
            if any(ASKED_FIRST.search(s.text) for s in self.scalars(job.get("steps"))):
                guards[name].asked = True
            memo[name] = guards[name].left(own, found)
            return memo[name]

        for name, job in jobs.items():
            self.job(
                job,
                guards[name] if name in memo else None,
                left(name, frozenset((name,))),
                guards,
                name,
            )

    def job(self, job, _, events, guards, name):
        guard, rights = guards[name], self.rights(job)
        env = self.merged({}, self.root.get("env"))
        env = self.merged(env, job.get("env"))
        for key, value in pairs(job.get("env")):
            self.variable(key, value)
        if text(job.get("permissions")) == "write-all":
            self.add(
                "all-write-rights",
                job.key("permissions"),
                Risk(FOUND, LOW, "hardening"),
            )
        own = self.job_on_own_machine(job)
        if own is not None and events & WEAK_EVENTS:
            self.add(
                "own-machine-for-strangers", own, Risk(CHECK, MEDIUM, "own-machine")
            )
        uses = job.get("uses")
        if isinstance(uses, Scalar):
            self.called(uses.text, job.get("with"), job, guard, events, rights, env, {})
            self.pinned(uses, job)
        self.steps(job.get("steps"), job, guard, events, rights, env)

    def merged(self, env, node):
        return env | {key.text.lower(): value for key, value in pairs(node)}

    def variable(self, key, value):
        """One variable: a switched-off check, or a secret that stands in the file."""
        kind = switched(key.text, text(value))
        if kind == "certificate-check-off":
            self.add(kind, key, Risk(FOUND, MEDIUM, "wrong-answer"))
        elif secret_name(key.text) and real_value(text(value)):
            self.add("secret-in-settings", key, Risk(FOUND, MEDIUM, "code-readers"))

    def steps(self, steps, job, guard, events, rights, env):
        outputs, fetched = {}, None
        for step in items(steps):
            if not isinstance(step, Map):
                continue
            here = guard.left(step.get("if"), events)
            for key, value in pairs(step.get("env")):
                self.variable(key, value)
            inside = self.merged(env, step.get("env"))
            uses, run = step.get("uses"), step.get("run")
            action = text(uses).partition("@")[0].lower()
            for scalar in self.commands(step, action):
                self.injected(scalar, job, guard, here, rights, inside, outputs)
            if isinstance(run, Scalar):
                for offset, kind in shell(run.text):
                    self.add(kind, run, Risk(FOUND, MEDIUM, "wrong-answer"), offset)
            if action.startswith("./"):
                self.called(
                    text(uses),
                    step.get("with"),
                    job,
                    guard,
                    here,
                    rights,
                    inside,
                    outputs,
                )
            elif isinstance(uses, Scalar):
                self.pinned(uses, step)
            fetched = self.code(
                step, action, job, guard, here, rights, inside, outputs, fetched
            )
            if action in OUTPUTS and text(step.get("id")):
                outputs[text(step.get("id")).lower()] = action
        if fetched:
            node, risk, _, offset = fetched
            if risk.severity != LOW:
                self.add(
                    "stranger-code-fetched",
                    node,
                    Risk(CHECK, MEDIUM, risk.reason),
                    offset,
                )

    @staticmethod
    def commands(step, action):
        run = step.get("run")
        if isinstance(run, Scalar):
            yield run
        wanted = SCRIPTS.get(action)
        if wanted:
            for key, value in pairs(step.get("with")):
                if key.text.lower() in wanted and isinstance(value, Scalar):
                    yield value

    def pinned(self, uses, step):
        """An action from someone else at a branch, which its owner can change."""
        name, _, version = uses.text.partition("@")
        if name.startswith(("./", "docker://", "actions/", "github/")) or not version:
            return
        if version in ("main", "master", "develop", "dev", "HEAD", "latest"):
            secret = any("secrets." in s.text for s in self.scalars(step))
            risk = (
                Risk(FOUND, MEDIUM, "secrets")
                if secret
                else Risk(FOUND, LOW, "hardening")
            )
            self.add("action-from-a-branch", uses, risk)

    # Text

    def sources(self, expression, env, outputs, depth=0):
        """(events that let a stranger choose the text, own inputs in it)."""
        events, inputs = set(), set()
        for name in names(expression):
            self.visits += 1
            if self.visits > MAX_VISITS:
                self.whole = False
                break
            if name.startswith("inputs."):
                inputs.add(name[7:])
            elif name.startswith("github.event.inputs."):
                continue
            elif name.startswith("env.") and depth < 4:
                for match in EXPRESSION.finditer(text(env.get(name[4:]))):
                    found = self.sources(match[1], env, outputs, depth + 1)
                    events |= found[0]
                    inputs |= found[1]
            elif name.startswith("steps.") and ".outputs." in name:
                step, _, output = name[6:].partition(".outputs.")
                if step in outputs and OUTPUTS[outputs[step]].fullmatch(output):
                    events |= PULLS | {"issue_comment"}
            else:
                for pattern, found in SOURCES:
                    if pattern.fullmatch(name):
                        events |= found
        return frozenset(events), frozenset(inputs)

    def injected(self, scalar, job, guard, events, rights, env, outputs):
        for match in EXPRESSION.finditer(scalar.text):
            sources, inputs = self.sources(match[1], env, outputs)
            risk = self.risk(sources, job, guard, events, rights)
            if risk:
                self.add("workflow-injection", scalar, risk, match.start())
            for name in inputs:
                self.facts.inputs.setdefault(name, []).append(
                    ("workflow-injection", *scalar.at(match.start()))
                )

    def called(self, target, given, job, guard, events, rights, env, outputs):
        """Text that goes to a workflow or action of this project."""
        if not target.startswith("./"):
            return
        for key, value in pairs(given):
            for match in EXPRESSION.finditer(text(value)):
                sources, inputs = self.sources(match[1], env, outputs)
                risk = self.risk(sources, job, guard, events, rights)
                if len(self.facts.calls) >= MAX_CALLS:
                    self.whole = False
                elif risk or inputs:
                    risk = risk or Risk("", "", "")
                    self.facts.calls.append(
                        Call(
                            target,
                            key.text.lower(),
                            key.line,
                            key.column,
                            risk.certainty,
                            risk.severity,
                            risk.reason,
                            inputs,
                        )
                    )

    # Code

    def code(self, step, action, job, guard, events, rights, env, outputs, fetched):
        """Follow a stranger's code from where it is fetched to where it is run."""
        run, given = step.get("run"), step.get("with")
        if fetched:
            node, risk, folder, offset = fetched
            ran = self.running(step, action, folder)
            if ran and events:
                self.add(
                    "stranger-code-run",
                    ran[0],
                    risk,
                    ran[1],
                    [("", *node.at(offset), "fetched-here")],
                )
                return None
        if action == "actions/checkout":
            where = given.get("ref") if isinstance(given, Map) else None
            other = given.get("repository") if isinstance(given, Map) else None
            if (
                self.head(where, env, outputs)
                or isinstance(other, Scalar)
                and any(
                    OTHER_COPY.fullmatch(name)
                    for match in EXPRESSION.finditer(other.text)
                    for name in names(match[1])
                )
            ):
                risk = self.risk(
                    PULLS | {"workflow_run", "issue_comment"},
                    job,
                    guard,
                    events,
                    rights,
                )
                if risk and events & STRONG:
                    node = where if isinstance(where, Scalar) else other
                    return node, risk, text(given.get("path")).strip("./"), 0
            elif (
                where is None
                and other is None
                and not text(given.get("path") if isinstance(given, Map) else None)
            ):
                return None  # The project's own code again.
        elif isinstance(run, Scalar) and (match := FETCHED.search(run.text)):
            risk = self.risk(STRONG, job, guard, events, rights)
            if risk and events & (STRONG - {"issues"}):
                after = RUNS.search(
                    run.text,
                    run.text.find("\n", match.end())
                    if "\n" in run.text[match.end() :]
                    else len(run.text),
                )
                if after:
                    self.add(
                        "stranger-code-run",
                        run,
                        risk,
                        after.start(),
                        [("", *run.at(match.start()), "fetched-here")],
                    )
                    return None
                return run, risk, "", match.start()
        return fetched

    def head(self, node, env, outputs, depth=0):
        if not isinstance(node, Scalar):
            return False
        for match in EXPRESSION.finditer(node.text):
            for name in names(match[1]):
                if HEAD.fullmatch(name):
                    return True
                if NUMBER.fullmatch(name) and re.match(r"(?:refs/)?pull/", node.text):
                    return True
                if name.startswith("env.") and depth < 4:
                    if self.head(env.get(name[4:]), env, outputs, depth + 1):
                        return True
                if name.startswith("steps.") and ".outputs." in name:
                    step, _, output = name[6:].partition(".outputs.")
                    wanted = REVISIONS.get(outputs.get(step))
                    if wanted and wanted.fullmatch(output):
                        return True
        return "format('refs/pull/" in node.text

    def running(self, step, action, folder):
        """Where this step runs files of the project: (node, offset)."""
        run = step.get("run")
        if folder:
            words = [text(step.get("working-directory")), text(run)]
            words += [text(value) for _, value in pairs(step.get("with"))]
            if not any(folder in word for word in words):
                return None
        if isinstance(run, Scalar):
            match = RUNS.search(run.text)
            if match:
                start = match.start() + len(match[0]) - len(match[0].lstrip())
                return run, start
        uses = step.get("uses")
        if action.startswith("./") or action in RUNNING_ACTIONS:
            return uses, 0
        return None


def workflow(path, document):
    """Return (spots, facts, whether all of it was followed) of one workflow."""
    found = Workflow(path, document)
    found.read()
    return list(found.spots.values()), found.facts, found.whole


def action(path, document):
    """The same for a composite action. Who can start it is known to its callers."""
    found = Workflow(path, document)
    job = document.get("runs")
    if isinstance(job, Map) and isinstance(job.get("steps"), Seq):
        found.steps(job.get("steps"), job, Guards(()), frozenset(), "no-rights", {})
    return list(found.spots.values()), found.facts, found.whole


def _target(caller, target, files):
    """The file that a call with ./ means, from the top of the repository."""
    top = caller.partition(".github/")[0] if ".github/" in caller else ""
    name = target.partition("@")[0].removeprefix("./").strip("/")
    tries = (
        name,
        f"{name}/action.yml",
        f"{name}/action.yaml",
        "action.yml" if not name else "",
    )
    return next(
        (top + entry for entry in tries if entry and top + entry in files), None
    )


def connect(files):
    """Follow text into workflows and actions of the project. files is {path: Reading}."""
    waiting, seen = [], set()
    for path, reading in files.items():
        for call in reading.facts.calls:
            if call.severity:
                waiting.append(
                    (path, call, call, [(path, call.line, call.column, "passed-here")])
                )
    while waiting:
        path, call, origin, steps = waiting.pop()
        target = _target(path, call.target, files)
        key = target, call.name, origin.severity, origin.certainty
        if target is None or key in seen or len(steps) > 6:
            continue
        seen.add(key)
        facts = files[target].facts
        for kind, line, column in facts.inputs.get(call.name, ()):
            spots = files[target].spots
            if not any(
                (s.kind, s.line, s.column) == (kind, line, column) for s in spots
            ):
                spots.append(
                    Spot(
                        kind,
                        line,
                        column,
                        origin.certainty,
                        origin.severity,
                        origin.reason,
                        list(steps),
                    )
                )
        for other in facts.calls:
            if call.name in other.sources:
                waiting.append(
                    (
                        target,
                        other,
                        origin,
                        [*steps, (target, other.line, other.column, "passed-here")],
                    )
                )
