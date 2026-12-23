"""How a language tells the input-flow engine what its libraries do.

One Rules object for each language. Every name is the full name that
weakness_names gives, without ".default". What a call returns is named by the call:
sqlite3.connect() is the connection, and sqlite3.connect().cursor() its cursor. kinds
gives such an object a short name, so that one rule covers all that behave the same:

    kinds = {"sqlite3.connect()": "sql", "sql.cursor()": "sql"}
    sinks = {"sql.execute": (Sink("sql-injection", (0, "sql"), "...", "sqlite3.execute"),)}

A name that starts with "*." is a method of an object that nobody knows. It is only
tried if nothing else is known about the object, and its result can only be a check.
"""

from dataclasses import dataclass, field

# Which part of a value the input has to reach.
ANY = "any"  # anywhere in the text
HOST = "host"  # a fixed scheme and host in front of the input make it safe
START = "start"  # any fixed text in front of the input makes it safe
FOLDER = "folder"  # anywhere, and two dots alone do harm as well
TEXT = "text"  # as it is or in a longer text, not only handed to some library
WORDED = "worded"  # in a text that begins like an SQL command
WHOLE = "whole"  # only the value itself, such as an object used as a query
# Steps of the way that input takes.
PASSED = "It is handed to a function of the project"
GIVEN = "The function hands it back"
TAGS = "tags"  # behind text with a tag
ALL = frozenset(("*",))  # in clean: for every rule


@dataclass(slots=True, frozen=True)
class Source:
    """what: BlackScope's words for a step, such as "Input: query of the request".

    An attribute, entry or method result of a source is input as well. kind: body,
    field, query, path, header, cookie, file, or input if none of these fits. What was
    stored first is of the kind stored, and its results are checks.
    """

    what: str
    kind: str = "input"
    clean: frozenset = frozenset()  # rules for which this input is harmless


@dataclass(slots=True, frozen=True)
class Sink:
    """args: positions and names of arguments. "*" is every argument. Text with dots
    goes into an object that is written in the call: "0.data.role" is the entry role of
    the entry data of the first argument.

    (0, "a.b") is the same with its parts apart, for names that hold a dot.

    kinds: only input of these kinds counts, such as ("body",). Empty means all.

    when: {position or name: values}, which have to be written in the call, such as
    {"shell": (True,)}. unless: the same, and one of them makes the call safe.
    missing: names of which at least one has to be absent, such as "Loader".
    api: the fixed name for the result, such as pg.query, with the library first.
    """

    rule: str
    args: tuple
    what: str
    api: str
    part: str = ANY
    when: dict = field(default_factory=dict, hash=False)
    unless: dict = field(default_factory=dict, hash=False)
    missing: tuple = ()
    kinds: tuple = ()
    framework: str | None = None
    cwe: int | None = None
    check: str | None = None  # a question: the result is then a check, not found


@dataclass(slots=True, frozen=True)
class Clean:
    """The result of this call is safe for these rules, whatever went in."""

    rules: frozenset = ALL


@dataclass(slots=True, frozen=True)
class Guard:
    """The call is a test. Where it holds, the argument is safe for these rules.

    arg: position, or -1 for the object before the dot. name: of the argument. holds: the result that is safe.
    """

    rules: frozenset = ALL
    arg: int = 0
    holds: bool = True
    name: str | None = None


@dataclass(slots=True)
class Rules:
    """language: as in weakness_code.

    sources, sinks, cleaners, guards and kinds go by full name. sinks has a tuple of
    Sink for each name. An entry of assigned is a property that is a sink when it is
    set, such as "*.innerHTML", or a JSX attribute as "<>.dangerouslySetInnerHTML".
    drops: library calls whose result has nothing to do with what went in, such as a
    count. Any other library call gives input back if an argument or its object is input.
    """

    language: str
    sources: dict = field(default_factory=dict)
    sinks: dict = field(default_factory=dict)
    cleaners: dict = field(default_factory=dict)
    guards: dict = field(default_factory=dict)
    kinds: dict = field(default_factory=dict)
    assigned: dict = field(default_factory=dict)
    drops: frozenset = frozenset()
    # Beginnings of names whose results never hold input as text, such as query builders.
    builders: tuple = ()
    # Decorators by full name. The arguments of the function below are input.
    handlers: dict = field(default_factory=dict)
    # {decorator: Sink} for what the function below gives back to the visitor. when
    # and unless are about the arguments of the decorator.
    views: dict = field(default_factory=dict)
    # Methods of unknown objects whose arguments come out again. None means all.
    carries: frozenset | None = None
    # Beginnings of names of functions that give back the text they get, or a part of it.
    texts: tuple = ()
    # Objects that an operator keeps, such as the path in Path(x) / y.
    keeps: frozenset = frozenset()
    # {name of a parameter: (library that the file imports, what the parameter is)}
    params: dict = field(default_factory=dict)
    # Calls that call a function they get, by its position, and give back its result.
    gives: dict = field(default_factory=dict)
    # Types that make an argument of a handler harmless, or that are no input.
    plain: frozenset = frozenset()
    # Input in a field counts for the object it was put into, not for its whole class.
    # It can also be a function of the flow and the class (path, name).
    apart: object = False
    # Whether every call of the project is known, so that a value which no caller shows
    # comes from the project itself. It is not asked who can set it.
    closed: bool = False
    # shared(name): whether a function gives an object that the whole app uses, such as
    # its settings. What one function puts into that is not followed to its other parts.
    shared: object = None
    # vague(name) says that nothing is known about a library function. What comes out of
    # it may not be input any more, so a result that depends on it is a check.
    vague: object = None
    # Functions of the language: starts(flow) says which parameters hold input, special
    # works out calls by name, proofs says what a test by such a call shows.
    starts: object = None
    special: dict = field(default_factory=dict)
    proofs: dict = field(default_factory=dict)
    # Those of them, and of the guards, that throw where the test does not hold.
    refuses: frozenset = frozenset()
    # {name of a call: what the function gets that it is given, by position}
    hands: dict = field(default_factory=dict)
    # Methods whose result can hold their arguments. If it is empty, all can. Functions
    # of a library always can, but a method of an object that a call made, such as
    # client.get(x), or of an unknown one, only if it is listed here.
    passes: frozenset = frozenset()
    # proves(flow, unit, kind): the rules that a function of the project settles by its
    # name or by what it calls, such as isPrivateAddress. kind is "test" where its
    # result was tested, "done" where it returned, and "" for the result itself.
    proves: object = None
    # says(name): the same for a function that is out of sight, such as sanitizePath.
    says: object = None
    # doubts(name, holds): the labels of what a function out of sight was asked about,
    # if its result was holds.
    doubts: object = None
    # idle(unit): whether a function of the project only asks if a file is there, so that
    # its name says nothing about what it was given.
    idle: object = None
    # Whether inner functions that nothing calls are most often routes, which run later.
    serves: bool = False
    # settles(flow, unit, full name of a source): rules for which it is safe there
    settles: object = None
    # excused(flow, unit, site, sink): whether something else at this place makes the
    # call harmless, such as a content type that is no page. A text is a question.
    excused: object = None
    # wonders(flow, unit, sink, way): a question if a result that is certain so far can
    # still be meant like this, or if nothing shows that the code runs.
    wonders: object = None
    # admits(flow, unit): whether only administrators get to this function.
    admits: object = None
    # weighed(sink, args): the sinks that stand for this one, where it depends on what is
    # written in the call how much input can do there.
    weighed: object = None
    # asks(sink, base, whole, way): a question if a result is not certain, because the
    # way is long or because such a call is often meant. whole: nothing stands around the
    # input. Questions about the same input are then asked once.
    asks: object = None
    # weighs(linked, steps): the same for a result that is certain so far, asked at the
    # end. linked: what weakness_code.LINK made of the files, None without one.
    weighs: object = None
    # member(flow, unit, kind, path): entries for what an object of a class (path, name)
    # of the project has from the library that the class is based on. None if it is
    # not known here.
    member: object = None
    # {name of a call: function of the flow, the unit and the call}: the rules for which a
    # value is safe that is described this way, such as Field(pattern="[a-z]+").
    promises: dict = field(default_factory=dict)
    # Decorators of a method that checks the fields of a model which they name.
    validators: frozenset = frozenset()


# A detector can add to the rules of the engine without a flow of its own. It has a dict
# EXTRA = {language: Rules}, and the engine reports what reaches those sinks.
