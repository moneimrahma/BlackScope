"""Rules for Supabase: tables, policies, views and storage in SQL files.

The files of one project are read in their order, as the database would run them, and
what counts is what is left at the end.
"""

import re
from array import array
from bisect import bisect_right
from dataclasses import dataclass, field

from .weakness_logic import Condition
from .weakness_spots import CHECK, FOUND, Spot

TOKEN = re.compile(
    r"(?P<space>\s+|--[^\n]*)|(?P<long>/\*)|(?P<dollar>\$(?:[A-Za-z_]\w*)?\$)"
    r"|(?P<text>[eE]'(?:[^'\\]|\\[\s\S]|'')*+'|'(?:[^']|'')*+')|(?P<name>\"(?:[^\"]|\"\")*+\")"
    r"|(?P<word>[^\W\d][\w$]*)|(?P<number>\d[\w.]*)|(?P<mark>->>|->|::|[<>!=]=|<>|\|\||[^\w\s'\"])"
)
LONG = re.compile(r"/\*|\*/")
SIGNS = re.compile(
    r"(?i)\bauth\s*\.\s*(?:uid|jwt|role|users)\b|\bstorage\s*\.\s*(?:objects|buckets)\b|"
    r"\b(?:to|from)\s+(?:anon|authenticated|service_role)\b|\bsupabase"
)
FOLDER = re.compile(r"(?:^|(?<=/))supabase/")
LEFT_OUT = re.compile(
    r"(?i)(?:^|/)supabase/tests?/|(?:\.|[-_/])down\.sql\Z|(?:^|/)(?:rollbacks?|down)/"
)
# Tables and buckets with these words are rarely meant for everyone.
PRIVATE = re.compile(
    r"(?i)(?:^|[_\W])(?:user|profile|account|customer|client|member|patient|employee|order|"
    r"payment|invoice|receipt|billing|subscription|transaction|message|chat|conversation|"
    r"email|contact|lead|address(?:e)?|token|secret|key|credential|session|password|private|"
    r"document|contract|medical|health|salary|passport|identity|kyc|notification|audit|log)s?"
    r"(?=[_\W]|\Z)"
)
# Columns that tell something about a person, whatever the name of the table is.
PERSONAL = re.compile(
    r"(?:\w+_)?(?:e_?mail|phone|phone_number|mobile|password|password_hash|access_token|"
    r"refresh_token|api_key|secret|birth_?da(?:y|te)|date_of_birth|dob|ssn|iban|salary|"
    r"passport(?:_number)?|ip_address|card_number|tax_id|diagnosis)(?:_address)?"
)
CLOSED, LIMITED, SIGNED, OPEN = range(4)
WRITES = frozenset(("insert", "update", "delete", "all"))


class Token(str):
    """The text of a word in small letters, with its place. kind tells names apart."""

    __slots__ = ("kind", "start", "value")

    def __new__(cls, text, kind, start, value=None):
        word = super().__new__(cls, text)
        word.kind, word.start = kind, start
        word.value = text if value is None else value
        return word


def tokens(source, base=0):
    """Return (tokens, whether all of it was read). Comments are left out."""
    found, position, size = [], 0, len(source)
    while position < size:
        match = TOKEN.match(source, position)
        if not match:
            return found, False
        kind, end = match.lastgroup, match.end()
        if kind == "long":
            depth = 1
            for mark in LONG.finditer(source, end):
                depth += 1 if mark[0] == "/*" else -1
                if not depth:
                    end = mark.end()
                    break
            if depth:
                return found, False
        elif kind == "dollar":
            close = source.find(match[0], end)
            if close < 0:
                return found, False
            found.append(Token("$body$", "body", base + end, source[end:close]))
            end = close + len(match[0])
        elif kind == "text":
            found.append(
                Token(
                    "$text$", "text", base + position, match[0].strip("eE").strip("'")
                )
            )
        elif kind == "name":
            name = match[0][1:-1]
            found.append(
                Token(name.lower() if name else "$name$", "name", base + position)
            )
        elif kind != "space":
            found.append(Token(match[0].lower(), kind, base + position))
        position = end
    return found, True


class TooMuch(Exception):
    """The SQL of a project is too large to be judged together."""


class Budget:
    """What all SQL of one project may cost."""

    def __init__(self, words=6_000_000, visits=5_000_000):
        self.words, self.visits = words, visits

    def spend(self, words=0, visits=0):
        self.words -= words
        self.visits -= visits
        if min(self.words, self.visits) < 0:
            raise TooMuch


class Script:
    """The words of one file in a small form. All files are kept until the end."""

    __slots__ = ("words", "kinds", "places", "values", "starts")
    KINDS = ("word", "name", "text", "body", "mark", "number")

    def __init__(self, parts, starts):
        self.words = "\0".join(str(word).replace("\0", " ") for word in parts)
        self.kinds = bytes(map(self._kind, parts))
        self.places = array("I", (word.start for word in parts))
        self.values = {
            i: word.value for i, word in enumerate(parts) if word.value != str(word)
        }
        self.starts = array("I", starts)

    def _kind(self, word):
        return self.KINDS.index(word.kind) if word.kind in self.KINDS else 0

    def tokens(self):
        if not self.kinds:
            return []
        rows = zip(self.words.split("\0"), self.kinds, self.places, strict=True)
        return [
            Token(word, self.KINDS[kind], start, self.values.get(i))
            for i, (word, kind, start) in enumerate(rows)
        ]


def statements(parts):
    start = 0
    for index, word in enumerate(parts):
        if word == ";":
            if index > start:
                yield parts[start:index]
            start = index + 1
    if start < len(parts):
        yield parts[start:]


DISABLES = re.compile(r"(?i)\bdisable\b")
# Rights of "public" hold for everyone and stay when anon or authenticated lose theirs.
VISITORS = frozenset(("anon", "authenticated", "public"))
# Supabase gives rights to anon and authenticated by name, and none to "public".
USUAL = frozenset(("public",))


@dataclass(slots=True)
class Table:
    place: tuple
    secured: bool = False
    unread: frozenset = USUAL  # roles that may not read it
    kept_from: frozenset = USUAL  # roles that may do nothing with it
    dropped: bool = False
    switched_off: tuple | None = None
    policies: dict = field(default_factory=dict)
    personal: bool = False  # a column such as email
    hidden: bool = False  # visitors got rights to other columns only


@dataclass(slots=True)
class Policy:
    place: tuple
    command: str = "all"
    roles: tuple = ("public",)
    restrictive: bool = False
    using: tuple | None = None  # (openness, whether it trusts data of the user)
    check: tuple | None = None


@dataclass(slots=True)
class View:
    place: tuple
    sources: set
    invoker: bool
    stored: bool = False
    own: bool = False  # shows only the rows of the one who asks
    unread: frozenset = USUAL  # roles that may not read it
    kept_from: frozenset = USUAL  # roles that may do nothing with it


class Database:
    """The state after every statement so far."""

    def __init__(self, exposed=("public",), budget=None):
        self.budget = budget or Budget()
        self.closed = {}  # schema to the roles that get nothing from its new tables
        self.opened = frozenset()  # roles that get rights from every new table
        self.exposed = frozenset(exposed)
        self.tables, self.views, self.buckets = {}, {}, []
        self.schema, self.automatic, self.loops = "public", False, False
        self.place = None

    # Reading names

    def name(self, parts, index):
        """(schema.table, next index)."""
        if index >= len(parts):
            return "", index
        first = str(parts[index])
        if index + 2 < len(parts) and parts[index + 1] == ".":
            return f"{first}.{parts[index + 2]}", index + 3
        return f"{self.schema}.{first}", index + 1

    @staticmethod
    def after(parts, index, *words):
        """The index behind these words, or index if they do not stand there."""
        end = index + len(words)
        return end if [str(t) for t in parts[index:end]] == list(words) else index

    def run(self, parts, place):
        """One statement. place gives (path, line, column) of a word."""
        self.at = place
        first = str(parts[0])
        method = getattr(self, "_" + first, None) if first.isidentifier() else None
        if first in (
            "create",
            "alter",
            "drop",
            "revoke",
            "grant",
            "set",
            "do",
            "insert",
        ):
            method(parts)

    # Statements

    def _set(self, parts):
        if "search_path" in parts[:3] and len(parts) > 3:
            name = parts[3]
            named = str(name) if name.kind != "text" else name.value.lower()
            if named not in ("$user", ""):
                self.schema = named

    def _do(self, parts):
        for word in parts:
            if word.kind == "body":
                self._inside(word)

    def _inside(self, body):
        """Code in the database. Tables it finds by itself are taken as secured."""
        text = body.value.lower()
        if "row level security" not in text:
            return
        if "execute" in text and re.search(r"format\s*\(|\|\|", text):
            if not DISABLES.search(text):
                for entry in self._public():
                    if isinstance(entry, Table):
                        entry.secured = True
            return
        inner, _ = tokens(body.value, body.start)
        for part in statements(inner):
            while part and part[0] in ("begin", "then", "else", "declare", "loop"):
                part = part[1:]
            for index, word in enumerate(part):
                if (
                    word == "alter"
                    and self.after(part, index, "alter", "table") > index
                ):
                    self._alter(part[index:])
                    break

    def _public(self):
        """All tables and views that the interface shows."""
        self.budget.spend(visits=len(self.tables) + len(self.views))
        for known in (self.tables, self.views):
            for name, entry in known.items():
                if name.startswith("public."):
                    yield entry

    def _create(self, parts):
        index = self.after(parts, 1, "or", "replace")
        while index < len(parts) and parts[index] in (
            *("temp", "temporary", "local", "global", "unlogged", "recursive"),
            *("materialized", "constraint", "foreign"),
        ):
            if parts[index] in ("temp", "temporary"):
                return
            index += 1
        kind = parts[index] if index < len(parts) else ""
        index += 1
        if kind == "table":
            index = self.after(parts, index, "if", "not", "exists")
            name, _ = self.name(parts, index)
            table = self.tables.get(name)
            if table is None or table.dropped:
                if index < len(parts):
                    closed = self.closed.get(name.partition(".")[0], USUAL)
                    self.tables[name] = Table(
                        self.at(parts[0]),
                        secured=self.automatic,
                        personal=self._personal(parts),
                        unread=closed - self.opened,
                        kept_from=closed - self.opened,
                    )
        elif kind == "policy":
            self._policy(parts, index)
        elif kind == "view":
            index = self.after(parts, index, "if", "not", "exists")
            self._view(parts, index, "materialized" in parts[:index])
        elif kind in ("function", "procedure"):
            for word in parts:
                if word.kind == "body" and "row level security" in word.value.lower():
                    self.loops = True
        elif kind == "event" and self.loops:
            # A trigger that secures each new table.
            self.automatic = True

    @staticmethod
    def _personal(parts):
        """Whether a column of a new table holds something about a person."""
        depth, first = 0, False
        for word in parts:
            if first and depth == 1 and PERSONAL.fullmatch(word):
                return True
            depth += (word == "(") - (word == ")")
            first = word in ("(", ",")
        return False

    def _policy(self, parts, index):
        if index >= len(parts):
            return
        label = str(parts[index])
        on = next((i for i in range(index, len(parts)) if parts[i] == "on"), None)
        if on is None:
            return
        name, index = self.name(parts, on + 1)
        policy = Policy(self.at(parts[0]))
        self._terms(policy, parts, index)
        self._table(name).policies[label] = policy

    def _table(self, name):
        if name not in self.tables:
            # Made elsewhere, such as in the web console or by Supabase itself.
            self.tables[name] = Table((), secured=True)
        return self.tables[name]

    def _terms(self, policy, parts, index):
        depth, end = 0, len(parts)
        while index < end:
            word = parts[index]
            if word == "as":
                policy.restrictive = parts[index + 1 : index + 2] == ["restrictive"]
            elif word == "for" and index + 1 < end:
                policy.command = str(parts[index + 1])
                index += 1
            elif word == "to":
                roles = []
                index += 1
                while index < end and parts[index] not in ("using", "with"):
                    if parts[index] != ",":
                        roles.append(str(parts[index]))
                    index += 1
                policy.roles = tuple(roles)
                continue
            elif word == "(":
                start, depth = index, 1
                while index + 1 < end and depth:
                    index += 1
                    depth += (parts[index] == "(") - (parts[index] == ")")
                inside = parts[start + 1 : index]
                if parts[start - 1] == "using":
                    policy.using = openness(inside), _own_data(inside)
                elif parts[start - 1] == "check":
                    policy.check = openness(inside), _own_data(inside)
            index += 1

    def _view(self, parts, index, stored):
        name, index = self.name(parts, index)
        body = next(
            (i for i in range(index, len(parts)) if parts[i] == "as"), len(parts)
        )
        head = " ".join(
            str(t) if t.kind != "text" else t.value.lower() for t in parts[index:body]
        )
        invoker = bool(
            re.search(r"security_invoker(?: = (?:true|on|1|yes))?(?: [,)]|\Z)", head)
        )
        sources = set()
        for i in range(body, len(parts) - 1):
            if parts[i] in ("from", "join"):
                sources.add(self.name(parts, i + 1)[0])
        self.views[name] = View(
            self.at(parts[0]), sources, invoker, stored, _own_rows(parts[body:])
        )

    def _alter(self, parts):
        kind, index = parts[1] if len(parts) > 1 else "", 2
        if kind == "policy" and len(parts) > 4:
            label = str(parts[2])
            name, index = self.name(parts, 4)
            policy = self._table(name).policies.get(label)
            if policy and "rename" not in parts:
                self._terms(policy, parts, index)
        elif kind == "view":
            name, index = self.name(parts, self.after(parts, 2, "if", "exists"))
            line = " ".join(map(str, parts[index:]))
            if name in self.views and "security_invoker" in line:
                self.views[name].invoker = "reset" not in line and not re.search(
                    "= (?:false|off|0)", line
                )
        elif kind == "table":
            self._alter_table(parts, index)
        elif kind == "default" and "tables" in parts and "all" in parts:
            self._defaults([str(t) for t in parts])

    def _defaults(self, parts):
        """What new tables grant from now on.

        Supabase grants the rights in the schema and for the role postgres, so only a
        statement for both takes them away. Migrations run as postgres.
        """
        word = next((w for w in parts if w in ("revoke", "grant")), None)
        head = parts[: parts.index(word)] if word else []
        end = "to" if word == "grant" else "from"
        if end not in parts:
            return
        if not word or "for" in head and "postgres" not in head[head.index("for") :]:
            return
        roles = VISITORS & set(parts[max(i for i, w in enumerate(parts) if w == end) :])
        if "schema" not in head:
            # Rights for all schemas add to those of one schema.
            both = self.opened | roles
            self.opened = both if word == "grant" else self.opened - roles
            return
        names = head[head.index("schema") + 1 :]
        if "for" in names:
            names = names[: names.index("for")]
        for name in set(names) - {","}:
            old = self.closed.get(name, USUAL)
            self.closed[name] = old | roles if word == "revoke" else old - roles

    def _alter_table(self, parts, index):
        index = self.after(parts, index, "if", "exists")
        index = self.after(parts, index, "only")
        name, index = self.name(parts, index)
        known = name in self.tables
        table = self._table(name)
        line = " ".join(map(str, parts[index:]))
        if parts[index : index + 1] == ["add"]:
            at = self.after(parts, index + 1, "column")
            at = self.after(parts, at, "if", "not", "exists")
            if at < len(parts) and PERSONAL.fullmatch(parts[at]):
                table.personal = True
        if "enable row level security" in line:
            table.secured, table.switched_off = True, None
        elif "disable row level security" in line:
            table.secured, table.dropped = False, False
            table.switched_off = table.place = self.at(parts[0])
        elif line.startswith("rename to ") and known:
            self.tables[name.rpartition(".")[0] + "." + str(parts[index + 2])] = (
                self.tables.pop(name)
            )
        elif line.startswith("set schema ") and known:
            self.tables[str(parts[index + 2]) + "." + name.rpartition(".")[2]] = (
                self.tables.pop(name)
            )

    def _drop(self, parts):
        kind = parts[1] if len(parts) > 1 else ""
        index = self.after(parts, 2, "if", "exists")
        if kind == "policy" and index < len(parts):
            label = str(parts[index])
            name, _ = self.name(parts, index + 2)
            if name in self.tables:
                self.tables[name].policies.pop(label, None)
        elif kind in ("table", "view"):
            while index < len(parts):
                name, index = self.name(parts, index)
                if kind == "table" and name in self.tables:
                    self.tables[name].dropped = True
                    self.tables[name].policies = {}
                elif kind == "view":
                    self.views.pop(name, None)
                if parts[index : index + 1] != [","]:
                    break
                index += 1
        elif kind == "schema" and index < len(parts):
            self.budget.spend(visits=len(self.tables))
            for name, table in self.tables.items():
                if name.startswith(f"{parts[index]}."):
                    table.dropped = True

    def _rights(self, parts, taken):
        line = " ".join(map(str, parts))
        word = "from" if taken else "to"
        if "on" not in parts or word not in parts:
            return
        named = {str(t) for t in parts[len(parts) - parts[::-1].index(word) :]}
        roles = VISITORS & named
        on = parts.index("on") + 1
        some = "(" in parts[:on]  # rights to single columns
        if some and taken:
            return
        harmless = some and not any(map(PERSONAL.fullmatch, parts[:on]))
        rights = {str(t) for t in parts[:on]}
        reading = bool(rights & {"all", "select"})
        everything = "all" in rights or rights >= {
            "select",
            "insert",
            "update",
            "delete",
        }

        def change(entry):
            if taken:
                entry.unread |= roles if reading else set()
                entry.kept_from |= roles if everything else set()
            else:
                if roles and reading and isinstance(entry, Table):
                    if not harmless:
                        entry.hidden = False
                    elif entry.unread == VISITORS:
                        entry.hidden = True
                entry.unread -= roles if reading else set()
                entry.kept_from -= roles

        if re.search(r" on all tables in schema (?:[\w ,]*\b)?public\b", line):
            for entry in self._public():
                change(entry)
            return
        if parts[on] in ("function", "schema", "sequence", "all", "routine", "type"):
            return
        index = self.after(parts, on, "table")
        while index < len(parts):
            name, index = self.name(parts, index)
            for known in (self.tables, self.views):
                if name in known:
                    change(known[name])
            if parts[index : index + 1] != [","]:
                break
            index += 1

    def _revoke(self, parts):
        self._rights(parts, True)

    def _grant(self, parts):
        self._rights(parts, False)

    def _insert(self, parts):
        """insert into storage.buckets (id, name, public) values ('x', 'x', true)"""
        if [str(t) for t in parts[1:5]] != ["into", "storage", ".", "buckets"]:
            return
        groups, current = [], None
        for word in parts[5:]:
            if word == "(" and current is None:
                current = []
            elif word == ")" and current is not None:
                groups.append(current)
                current = None
            elif current is not None and word != ",":
                current.append(word)
        columns = groups[0] if groups else []
        if "public" not in columns:
            return
        for values in groups[1:]:
            if (
                len(values) == len(columns)
                and values[columns.index("public")] == "true"
            ):
                names = [t.value for t in values if t.kind == "text"]
                self.buckets.append((self.at(values[0]), names))


# Judging conditions

ROLE_CALLS = ("auth", ".", "role", "(", ")")


def _stripped(parts):
    """Leave out brackets, "select" and casts around the only value of a part."""
    parts = list(parts)
    while "::" in parts:
        index = parts.index("::")
        del parts[index : index + 2]
    while len(parts) > 2 and parts[0] == "(" and parts[-1] == ")":
        parts = parts[1:-1]
    if parts and parts[0] == "select":
        parts = parts[1:]
        if len(parts) > 2 and parts[-2] == "as":
            parts = parts[:-2]
    return parts


def _openness(parts, negated):
    parts = _stripped(parts)
    if not parts:
        return LIMITED
    line = "".join(str(t) if t.kind != "text" else f"'{t.value}'" for t in parts)
    if line in ("true", "1=1", "'t'"):
        return CLOSED if negated else OPEN
    if line in ("false", "1=0", "1=2"):
        return OPEN if negated else CLOSED
    line = line.replace("(selectauth.uid())", "auth.uid()").replace(
        "(selectauth.role())", "auth.role()"
    )
    if negated:
        return LIMITED
    if line in (
        "auth.uid()isnotnull",
        "auth.role()='authenticated'",
        "auth.role()isnotnull",
    ):
        return SIGNED
    if line in ("auth.role()='anon'", "auth.role()in('anon','authenticated')"):
        return OPEN
    if re.fullmatch(r"\(?auth\.jwt\(\)->>'role'\)?='authenticated'", line):
        return SIGNED
    if re.fullmatch(
        r"(?:(?:storage\.)?objects\.)?bucket_id=(?:any\(.*\)|'[^']*')|bucket_id(?:in|=any)\(.*\)",
        line,
    ):
        return OPEN
    return LIMITED


def openness(parts):
    """Whom a condition lets in: nobody, some, everyone with an account, or everyone."""
    if not parts:
        return OPEN
    if "case" in parts or "between" in parts:
        return LIMITED
    return Condition(parts, _openness, max, min, LIMITED, ("and", "or", "not")).answer()


def _own_data(parts):
    """Whether a condition trusts data that users can change about themselves."""
    return any(
        word.kind == "text"
        and word.value.lower() in ("user_metadata", "raw_user_meta_data")
        or word == "raw_user_meta_data"
        for word in parts or ()
    )


def _own_rows(parts):
    """Whether a view compares a column with the account of the one who asks."""
    words = [str(t) if t.kind != "text" else "'" for t in parts]
    if words.count("where") != 1 or words.count("select") > 2:
        return False
    where = words.index("where")
    # With a second table, the account can belong to a row of that one.
    if (
        words.count("from") != 1
        or "join" in words
        or "," in words[words.index("from") : where]
    ):
        return False
    line = " ".join(words[where + 1 :])
    line = line.replace("( select auth . uid ( ) )", "auth . uid ( )")
    if re.search(r"(?:^| )(?:or|not|union|case|select)(?: |$)", line):
        return False
    column = r"\w+(?: \. \w+)?"
    return bool(
        re.search(
            rf"(?:^|and |\( ){column} = auth \. uid \( \)(?= |$)|"
            rf"(?:^|and |\( )auth \. uid \( \) = {column}(?= |$)",
            line,
        )
    )


def judged(database):
    """Yield (path, Spot) for the state at the end."""
    for name, table in database.tables.items():
        schema, _, short = name.partition(".")
        short = name if schema == "storage" else short
        if table.dropped:
            continue
        if schema in database.exposed and not table.secured and table.place:
            path, *place = table.place
            if table.kept_from != VISITORS:
                kind = (
                    "policies-switched-off" if table.policies else "table-without-rules"
                )
                if table.switched_off:
                    kind = "table-rules-disabled"
                yield path, Spot(kind, *place, FOUND, "public-key"), short
        guarded = any(p.restrictive for p in table.policies.values())
        if schema in database.exposed or name == "storage.objects":
            if table.secured:
                for policy in table.policies.values():
                    away = (
                        table.unread if policy.command == "select" else table.kept_from
                    )
                    if policy.command == "select" and away == VISITORS:
                        continue
                    spot = _policy_spot(
                        name,
                        policy,
                        guarded or away == VISITORS,
                        table.personal and not table.hidden,
                    )
                    if spot:
                        yield policy.place[0], spot, short
    for name, view in database.views.items():
        schema, _, short = name.partition(".")
        if schema not in database.exposed or view.invoker or view.unread == VISITORS:
            continue
        path, *place = view.place
        kind = "stored-view-open" if view.stored else "view-without-rules"
        if "auth.users" in view.sources:
            yield (
                path,
                Spot("view-shows-accounts", *place, FOUND, "public-key"),
                short,
            )
        elif not (view.own and not view.stored) and any(
            source in database.tables
            and database.tables[source].secured
            and database.tables[source].place
            and not _readable(database.tables[source])
            for source in view.sources
        ):
            yield (
                path,
                Spot(kind, *place, CHECK, "public-key"),
                short,
            )
    for place, names in database.buckets:
        if any(PRIVATE.search(name) for name in names):
            yield (
                place[0],
                Spot("public-bucket", *place[1:], CHECK, "public-files"),
                None,
            )


def _level(terms):
    return terms[0] if terms else OPEN


def _readable(table):
    """Whether everyone may read all rows anyway."""
    return any(
        policy.command in ("select", "all")
        and _level(policy.using) == OPEN
        and not {"service_role"}.issuperset(policy.roles)
        for policy in table.policies.values()
    )


def _policy_spot(name, policy, guarded, personal=False):
    if policy.restrictive:
        return None
    outside = {"public", "anon", "authenticated"} & set(policy.roles)
    if not outside:
        return None
    strangers = bool(outside & {"public", "anon"})
    if any(terms and terms[1] for terms in (policy.using, policy.check)):
        return Spot(
            "policy-trusts-user-data",
            *policy.place[1:],
            FOUND,
            "account-takeover",
        )
    command, storage = policy.command, name == "storage.objects"
    if command == "insert":
        level = _level(policy.check)
    elif (
        command in ("update", "all")
        and policy.using is None
        and policy.check is not None
    ):
        level = _level(policy.check)
    else:
        level = _level(policy.using)
    if level == OPEN and not strangers:
        level = SIGNED
    place, short = policy.place[1:], name.partition(".")[2]
    certainty = CHECK if guarded else FOUND
    if level < SIGNED:
        return None
    if command == "select":
        if storage or not (personal or PRIVATE.search(short)):
            return None  # Such as the products of a shop.
        reason = "public-key" if level == OPEN else "any-account"
        return Spot("policy-everyone-reads", *place, CHECK, reason)
    if command == "insert":
        if level == SIGNED:
            return Spot("policy-anyone-adds", *place, CHECK, "any-account")
        return Spot("policy-anyone-adds", *place, CHECK, "public-key")
    if level == OPEN:
        return Spot("policy-everyone-writes", *place, certainty, "public-key")
    return Spot("policy-everyone-writes", *place, certainty, "any-account")


# Files


def config(source):
    """(functions without a sign-in check as (line), exposed schemas or None)."""
    section, open_functions, schemas = "", [], None
    for row, line in enumerate(source.split("\n"), 1):
        line = line.partition("#")[0].strip() if '"' not in line else line.strip()
        if match := re.fullmatch(r"\[([^\[\]]+)\]", line):
            section = match[1].strip()
        elif section.startswith("functions.") and re.fullmatch(
            r"verify_jwt\s*=\s*false", line
        ):
            open_functions.append(row)
        elif section == "api":
            if match := re.match(r"schemas\s*=\s*\[(.*?)\]", line):
                schemas = re.findall(r"[\"']([^\"']+)[\"']", match[1])
            elif re.fullmatch(r"enabled\s*=\s*false", line):
                schemas = []
    return open_functions, schemas


def group(path):
    """The Supabase folder a file belongs to, or None."""
    match = FOLDER.search(path)
    return path[: match.end()] if match else None


def home(path):
    """What the file belongs to: a Supabase folder, or the files beside it."""
    folder, _, name = path.rpartition("/")
    if name.lower() in ("migration.sql", "up.sql"):
        folder = folder.rpartition("/")[0]  # Each migration has a folder of its own.
    return group(path) or "beside " + folder


def touched(script):
    """The words of the statements in a file that can change who sees a table."""
    words = set()
    for statement in statements(script.tokens()):
        if statement[0] in ("alter", "revoke", "drop") or "policy" in statement[1:2]:
            words.update(str(word).lower() for word in statement)
        for word in statement:
            if word.kind == "body" and "row level security" in word.value.lower():
                words.add(ANY)
    return words


ANY = "*"  # Code that finds its tables when it runs.


def wanted(path):
    return path.lower().endswith(".sql") and not LEFT_OUT.search(path)


def signs(source):
    return bool(SIGNS.search(source))


PART = re.compile(r"(?:^|/)(migrations|schemas)/|(?:^|/)seed[^/]*\.sql\Z")


def ordered(paths):
    """Migrations by their names, which begin with a date, then the other parts.

    Beside migrations, scripts in other folders are run by hand or by tests.
    """
    parts = {path: PART.search(path) for path in paths}
    if not any(match and match[1] == "migrations" for match in parts.values()):
        return sorted(paths)
    kept = [path for path, match in parts.items() if match]
    return sorted(kept, key=lambda path: (parts[path][1] != "migrations", path))


def run(files, schemas=None, budget=None):
    """files: {path: Script}. Yield (path, Spot, subject). It can raise TooMuch."""
    exposed = ("public",) if schemas is None else schemas
    database = Database(
        [s for s in exposed if s not in ("graphql_public", "storage")], budget
    )
    for path in ordered(files):
        script = files[path]
        database.budget.spend(words=len(script.kinds))
        parts, starts = script.tokens(), script.starts
        database.schema = "public"

        def place(word, path=path, starts=starts):
            line = bisect_right(starts, word.start)
            return path, line, word.start - starts[line - 1] + 1

        for statement in statements(parts):
            database.run(statement, place)
    yield from judged(database)
