"""What Python code gets from stores and downloads, and what it sends as data."""

from .weakness_rules import TAGS, Sink, Source
from .weakness_units import NOTHING, entry

ALL = frozenset(
    "path-traversal ssrf xss open-redirect sql-injection command-injection "
    "code-injection unsafe-deserialization".split()
)
LISTED = Source(
    "Input: name inside an archive or a bucket", "stored", ALL - {"path-traversal"}
)
FETCHED = Source("Input: downloaded file", "stored", ALL - {"unsafe-deserialization"})
TOOL = Source("Input: argument of a tool that a model calls", "tool")
SCHEMAS = frozenset(("schema", "parameters", "input_schema", "args_schema"))
HANDLERS = frozenset(("handler", "func", "function", "fn"))
MARKED = "Markup that was put together by hand is sent as data"


def names(flow, unit, site, receiver, args, named):
    """bucket.list(prefix=x): whoever writes to the bucket chooses the names in it."""
    if "prefix" not in named:
        return None
    return {entry(("input", LISTED.kind, LISTED.what, "~bucket.list()")): ()}


def download(flow, unit, site, receiver, args, named):
    """client.download(x) gives the place of a file, or what is in it."""
    result = {entry(("input", FETCHED.kind, FETCHED.what, "~store.download()")): ()}
    given = flow.solve(unit, flow.object(site))
    if any(e[1][0] == "input" and e[1][1] == "file" for e in given):
        return None
    flow.through(unit, site, "?.download", receiver, args, named, NOTHING, result)
    return result


def opened(flow, unit, site, receiver, args, named):
    """A file is as safe to load as the place it is read from."""
    labels = ALL - {"unsafe-deserialization"}
    first = args[0][0] if args else named.get("file", {})
    result = {entry(("name", "open()")): ()}
    for (at, base, path, _, lead, clean), trail in first.items():
        if base[0] in ("input", "param") and not at:
            result[at, base, path, False, lead, clean | labels] = trail
    return result


def data(api):
    """{"text": "<b>" + name + "</b>"} is markup for the page that asks for it."""
    sinks = (Sink("xss", (0, "data"), MARKED, api, TAGS, kinds=("stored",)),)

    def give(flow, unit, site, receiver, args, named):
        def every(value):
            return {((), *item[1:]): trail for item, trail in value.items()}

        args = [(every(value), spread) for value, spread in args]
        named = {name: every(value) for name, value in named.items()}
        flow.sink(unit, site, sinks, args, named)
        return None

    return give


def tools(flow, unit):
    """register(name="read", schema=READ, handler=read): a model calls this function."""
    for site in unit.sites:
        if not SCHEMAS & {*site.named}:
            continue
        for name in HANDLERS & {*site.named}:
            for item in flow.solve(unit, site.named[name]):
                if item[1][0] == "unit" and not item[0] and not item[2]:
                    yield item[1][1]


STORES = {
    **{f"*.{n}": names for n in ("list", "list_objects", "list_blobs", "list_keys")},
    **{
        f"*.{n}": download
        for n in ("download", "download_file", "download_artifacts", "fetch_file")
    },
    **{
        f"huggingface_hub.{n}": download
        for n in ("hf_hub_download", "snapshot_download")
    },
    "open": opened,
    "io.open": opened,
    "django.http.JsonResponse": data("django.JsonResponse"),
    "rest_framework.response.Response": data("rest_framework.Response"),
    "flask.jsonify": data("flask.jsonify"),
}
