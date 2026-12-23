"""Which methods of a Java project a visitor can reach, and what they get from him."""

import re
from dataclasses import dataclass, field, replace

from . import weakness_java_patterns as patterns
from .weakness_java_rules import (
    BODY,
    COOKIE,
    FIELD,
    FILE,
    HEADER,
    PATH_PART,
    QUERY,
)
from .weakness_java_units import plain, textual

SEGMENT = "segment"  # as in weakness_flow
SPRING, JAXRS, SERVLET = "Spring MVC", "JAX-RS", "Servlet"
MAPPINGS = {
    "RequestMapping": None,
    "GetMapping": "GET",
    "PostMapping": "POST",
    "PutMapping": "PUT",
    "DeleteMapping": "DELETE",
    "PatchMapping": "PATCH",
}
METHODS = frozenset("GET POST PUT DELETE PATCH HEAD OPTIONS".split())
SERVLETS = {
    "doGet": "GET",
    "doPost": "POST",
    "doPut": "PUT",
    "doDelete": "DELETE",
    "service": "ANY",
}
GIVEN = {
    "RequestParam": QUERY,
    "PathVariable": PATH_PART,
    "RequestBody": BODY,
    "RequestHeader": HEADER,
    "CookieValue": COOKIE,
    "ModelAttribute": FIELD,
    "RequestPart": FILE,
    "MatrixVariable": PATH_PART,
    "QueryParam": QUERY,
    "PathParam": PATH_PART,
    "FormParam": FIELD,
    "FormDataParam": FIELD,
    "HeaderParam": HEADER,
    "CookieParam": COOKIE,
    "MatrixParam": PATH_PART,
    "BeanParam": FIELD,
}
# Spring gives one part of the address, and no server lets a slash into it.
ONE_PART = replace(PATH_PART, clean=frozenset((SEGMENT,)))
# Annotations that say nothing about where a value comes from.
SILENT = frozenset(
    "Valid Validated NotNull NotBlank NotEmpty Nullable NonNull Size Min Max Pattern "
    "Parameter ApiParam Schema DateTimeFormat Param Email Length Positive DefaultValue "
    "PositiveOrZero SuppressWarnings Encoded Range Digits".split()
)
# Classes that a framework gives to a method by itself.
OWN = frozenset(
    "Principal Authentication HttpSession Model ModelMap BindingResult Errors Locale "
    "RedirectAttributes SessionStatus Pageable Sort UriComponentsBuilder UserDetails "
    "HttpServletRequest HttpServletResponse ServletRequest ServletResponse WebRequest "
    "ServerWebExchange ServerHttpRequest ServerHttpResponse HttpHeaders UriInfo "
    "SecurityContext MultipartFile Part AsyncResponse Request".split()
)

UPLOADS = ("MultipartFile", "Part", "FilePart")


@dataclass(slots=True)
class Handler:
    """unit: the method. marks and above: annotations of the method and its class.

    inputs: {number of the parameter: Source}. valid: {number: type} for those whose
    fields the framework tests by their annotations. page: what it returns is the answer.
    view: what it returns is the name of a page, or an address after redirect:.
    """

    unit: object
    framework: str
    method: str
    pattern: str
    marks: list
    above: list
    inputs: dict = field(default_factory=dict)
    valid: dict = field(default_factory=dict)
    page: bool = False
    view: bool = False


def named(marks):
    return {name.rpartition(".")[2]: values for name, values in marks}


def values(marks, name, *keys):
    given = marks.get(name, {})
    for key in keys:
        if given.get(key):
            return [v for v in given[key] if isinstance(v, str)]
    return []


def handlers(space):
    found = []
    for path, facts in space.files.items():
        for name, shape in facts.classes.items():
            above = named(shape.marks)
            if "FeignClient" in above or "HttpExchange" in above:
                continue
            for numbers in shape.methods.values():
                for number in numbers:
                    unit = facts.units[number]
                    for one in _handler(space, (path, name), shape, above, unit):
                        found.append(one)
    unique = {}
    for one in found:
        known = unique.get(one.unit.id)
        if known is None or len(one.inputs) > len(known.inputs):
            unique[one.unit.id] = one
    return [*unique.values()]


def _handler(space, kind, shape, above, unit):
    marks = named(unit.notes)
    mapping = next((n for n in MAPPINGS if n in marks), None)
    verb = next((n for n in METHODS if n in marks), None)
    if mapping:
        yield from _mapped(space, kind, shape, above, unit, marks, mapping, verb)
    elif verb or "Path" in marks and "Path" in above:
        yield from _mapped(space, kind, shape, above, unit, marks, None, verb)
    elif shape.name and unit.name.rpartition(".")[2] in SERVLETS and not unit.open:
        if any("Servlet" in base[1] for base in space.bases(kind) if base[0] is None):
            pattern = values(above, "WebServlet", "value", "urlPatterns")
            verb = SERVLETS[unit.name.rpartition(".")[2]]
            yield Handler(
                *(unit, SERVLET, verb, " ".join(pattern), unit.notes, shape.marks)
            )


def _mapped(space, kind, shape, above, unit, marks, mapping, verb):
    if mapping:
        verbs = [v.rpartition(".")[2] for v in values(marks, mapping, "method")]
        method = MAPPINGS[mapping] or (verbs[0] if len(verbs) == 1 else "ANY")
        front = values(above, "RequestMapping", "value", "path")
        pattern = values(marks, mapping, "value", "path")
        framework = SPRING
    else:
        method, framework = verb or "ANY", JAXRS
        front, pattern = values(above, "Path", "value"), values(marks, "Path", "value")
    pattern = "/".join(p.strip("/") for p in (*front[:1], *pattern[:1]) if p)
    if unit.open or shape.kind == "interface":
        # The annotations stand in an interface, and the code in a class below it.
        name, count = unit.name.rpartition(".")[2], len(unit.params) - 1
        for sub in space.subs(kind):
            for other in space.declared(sub, name, count):
                if not other.open:
                    more = space.shape(sub)
                    both = named([*shape.marks, *more.marks])
                    yield _filled(
                        *(space, other, unit, framework, method, pattern),
                        *(both, [*unit.notes, *other.notes]),
                        [*shape.marks, *more.marks],
                    )
        return
    yield _filled(
        *(space, unit, unit, framework, method, pattern),
        *(above, unit.notes, shape.marks),
    )


def _filled(space, unit, signed, framework, method, pattern, above, marks, all_above):
    """signed: the method with the annotations of the parameters."""
    one = Handler(unit, framework, method, pattern, marks, all_above)
    own = named(marks)
    for number, name in enumerate(unit.params):
        if name == "this" and unit.owner:
            continue
        kind = unit.types.get(number, ("",))[0]
        other = signed.params[number] if number < len(signed.params) else name
        given = [*unit.given.get(name, ()), *signed.given.get(other, ())]
        given = named(given)
        within = unit.within.get(number, ())
        source = _source(space, unit, framework, kind, within, given)
        if source is PATH_PART:
            wanted = values(given, "PathVariable", "value", "name")
            wanted = wanted or values(given, "PathParam", "value") or [name]
            if framework == SPRING and "{*" not in pattern:
                source = ONE_PART
            clean = source.clean | narrow(pattern, wanted[0])
            source = replace(source, clean=clean)
        if source is not None:
            tested = "Validated" in named(all_above) and patterns.promised(given)
            if tested:
                source = replace(source, clean=source.clean | tested)
            one.inputs[number] = source
            # With names of groups it is not known which rules are asked.
            groups = given.get("Validated", {}).get("value")
            if "Valid" in given or "Validated" in given and not groups:
                one.valid[number] = kind
    if framework == SPRING:
        body = "ResponseBody" in own or "ResponseBody" in above
        body = body or "RestController" in above
        kinds = values(own, _first(own), "produces")
        if not kinds or any("html" in k.lower() for k in kinds):
            one.page = body
        one.view = not body
    else:
        kinds = values(own, "Produces", "value") or values(above, "Produces", "value")
        one.page = any("html" in k.lower() for k in kinds)
    return one


def narrow(pattern, name):
    """The rules for which this part is safe, if the address says which signs it can
    have, as in {id: [a-z]+}."""
    found = re.search(
        r"\{" + re.escape(name) + r"\s*:((?:[^{}]|\{[^{}]*\})*)\}", pattern
    )
    text = found[1].strip() if found else ""
    return patterns.safe(patterns.allows(text), text) if text else frozenset()


def _first(marks):
    return next((name for name in MAPPINGS if name in marks), "")


def _source(space, unit, framework, kind, within, marks):
    name = kind.removesuffix("[]")
    last = name.rpartition(".")[2]
    if plain(name) and kind != "byte[]" or last in OWN:
        return None
    target = space.resolve(unit.id[0], name)
    known = target is not None and target.path is not None
    if known:
        shape = space.shape((target.path, target.name))
        if shape is None or shape.kind == "enum":
            return None
    if any(one.rpartition(".")[2] in UPLOADS for one in within):
        return FILE
    for mark, source in GIVEN.items():
        if mark in marks:
            return BODY if source is FILE and known else source
    if not set(marks) <= SILENT:
        return None
    if framework == JAXRS:
        return BODY if known or last in ("String", "InputStream") else None
    if textual(name) and last == "String":
        return QUERY
    return FIELD if known and shape.kind in ("class", "record") else None
