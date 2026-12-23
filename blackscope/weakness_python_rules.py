"""What the web frameworks and libraries of Python do with input."""

from .weakness_python import PROMISES, PROOFS, SPECIAL, doubts, idle, proves, says
from .weakness_python_calls import (
    ASSIGNED,
    BUILDERS,
    CLEANERS,
    CONNECTIONS,
    GUARDS,
    HTTP,
    SINKS,
    page,
    weighs,
)
from .weakness_python_files import ALL, FETCHED, LISTED, STORES, TOOL
from .weakness_python_objects import OBJECTS, apart, excused, member, settles, starts
from .weakness_rules import Rules, Source
from .weakness_templates import RENDERS

QUERY = Source("Input: part of the address of the request", "query")
BODY = Source("Input: body of the request", "body")
FIELD = Source("Input: field of the request", "field")
HEADER = Source("Input: header of the request", "header")
COOKIE = Source("Input: cookie of the request", "cookie")
FILE = Source("Input: uploaded file", "file")
# Django keeps only the last part of the name of a file.
NAMED = Source(FILE.what, "file", frozenset(("path-traversal",)))
ANYTHING = Source("Input: argument of a route", "input")

# A record that a visitor may have written before. A name that the server gives a file
# is stored as well, and so are addresses that somebody saved to be opened.
KEPT = frozenset(("path-traversal", "open-redirect"))
STORED = Source("Input: value from a stored record", "stored", KEPT)
# What a middleware puts into each request: records of whoever uses the page.
THEIRS = Source(
    STORED.what,
    "stored",
    frozenset(("ssrf", "sql-injection", "command-injection", "code-injection")) | KEPT,
)
MADE = Source(STORED.what, "stored", ALL)
OWNERS = (
    *("event", "organizer", "organization", "tenant", "team", "site", "user"),
    *("project", "workspace", "account", "company", "customer", "shop"),
)
DJANGO = {
    "GET": QUERY,
    "POST": FIELD,
    "body": BODY,
    "data": BODY,
    "query_params": QUERY,
    "headers": HEADER,
    "META": HEADER,
    "COOKIES": COOKIE,
    "FILES": NAMED,
    **dict.fromkeys(OWNERS, THEIRS),
    **{f"{name}.{key}": MADE for name in OWNERS for key in ("id", "pk", "slug")},
}
FLASK = {
    "args": QUERY,
    "form": FIELD,
    "values": FIELD,
    "json": BODY,
    "get_json()": BODY,
    "data": BODY,
    "get_data()": BODY,
    "headers": HEADER,
    "cookies": COOKIE,
    "files": FILE,
    "view_args": QUERY,
    "query_string": QUERY,
    "stream": BODY,
    "referrer": HEADER,
    "user_agent": HEADER,
}
STARLETTE = {
    "query_params": QUERY,
    "path_params": QUERY,
    "headers": HEADER,
    "cookies": COOKIE,
    "json()": BODY,
    "body()": BODY,
    "form()": FIELD,
    # Of a web socket.
    "receive_text()": BODY,
    "receive_json()": BODY,
    "receive_bytes()": BODY,
    "iter_text()": BODY,
    "iter_json()": BODY,
}
AIOHTTP = {
    "query": QUERY,
    "rel_url.query": QUERY,
    "match_info": QUERY,
    "headers": HEADER,
    "cookies": COOKIE,
    "json()": BODY,
    "text()": BODY,
    "read()": BODY,
    "post()": FIELD,
}
BOTTLE = {
    "query": QUERY,
    "GET": QUERY,
    "params": FIELD,
    "forms": FIELD,
    "POST": FIELD,
    "json": BODY,
    "body": BODY,
    "headers": HEADER,
    "cookies": COOKIE,
    "get_cookie()": COOKIE,
    "get_header()": HEADER,
    "files": FILE,
}
TORNADO = {
    "get_argument()": FIELD,
    "get_arguments()": FIELD,
    "get_query_argument()": QUERY,
    "get_query_arguments()": QUERY,
    "get_body_argument()": FIELD,
    "get_body_arguments()": FIELD,
    "get_cookie()": COOKIE,
    "path_args": QUERY,
    "path_kwargs": QUERY,
    "request.body": BODY,
    "request.arguments": FIELD,
    "request.query_arguments": QUERY,
    "request.body_arguments": FIELD,
    "request.headers": HEADER,
    "request.files": FILE,
    "request.cookies": COOKIE,
}


def named(first, table):
    return {f"{first}.{name}": source for name, source in table.items()}


SOURCES = {
    **named("flask.request", FLASK),
    **named("quart.request", FLASK),
    **named("django.request", DJANGO),
    "~view.kwargs": QUERY,
    "~view.args": QUERY,
    **named("starlette.request", STARLETTE),
    **named("aiohttp.request", AIOHTTP),
    **named("bottle.request", BOTTLE),
    **named("tornado.web.RequestHandler()", TORNADO),
    "flask_restful.reqparse.RequestParser().parse_args()": FIELD,
    "flask_restx.reqparse.RequestParser().parse_args()": FIELD,
    **{
        f"{module}.{kind}().data": FIELD
        for module in ("wtforms", "wtforms.fields", "flask_wtf.file")
        for kind in ("StringField", "TextAreaField", "HiddenField", "URLField")
    },
    **{f"flask_wtf.file.{n}().data": FILE for n in ("FileField", "MultipleFileField")},
    "~form.text": FIELD,
    "~record.text": STORED,
    "~bucket.list()": LISTED,
    "~store.download()": FETCHED,
    **{f"~sql.{n}()": STORED for n in ("fetchall", "fetchone", "fetchmany")},
    "zipfile.ZipFile().namelist()": LISTED,
    "zipfile.ZipFile().infolist()": LISTED,
    "tarfile.open().getnames()": LISTED,
    "tarfile.open().getmembers()": LISTED,
    "boto3.client().list_objects_v2()": LISTED,
    "boto3.client().list_objects()": LISTED,
    "boto3.resource().Bucket().objects": LISTED,
    "google.cloud.storage.Client().list_blobs()": LISTED,
    "google.cloud.storage.Client().bucket().list_blobs()": LISTED,
}
# Parts of a request that the visitor does not choose.
SERVER = tuple(
    "flask.request." + name
    for name in (
        "method environ remote_addr endpoint blueprint host host_url url_root "
        "base_url url path full_path script_root scheme is_json is_secure url_rule "
        "content_type content_length mimetype"
    ).split()
)
KINDS = {
    **CONNECTIONS,
    **{
        f"{name}()": "django.request"
        for name in (
            "django.http.HttpRequest",
            "django.http.request.HttpRequest",
            "django.core.handlers.wsgi.WSGIRequest",
            "rest_framework.request.Request",
        )
    },
    **{
        f"{module}.{name}()": "starlette.request"
        for module in ("fastapi", "fastapi.requests", "starlette.requests")
        for name in ("Request", "HTTPConnection")
    },
    **{
        f"{module}.WebSocket()": "starlette.request"
        for module in ("fastapi", "fastapi.websockets", "starlette.websockets")
    },
    "aiohttp.web.Request()": "aiohttp.request",
    "aiohttp.web_request.Request()": "aiohttp.request",
    "fastapi.FastAPI()": "fastapi.app",
    "fastapi.APIRouter()": "fastapi.app",
    "fastapi.routing.APIRouter()": "fastapi.app",
    **{
        f"{module}.{name}()": "flask.app"
        for module in ("flask", "flask.blueprints", "quart", "flask_openapi3")
        for name in ("Flask", "Blueprint", "Quart", "OpenAPI", "APIBlueprint")
    },
    "aiohttp.web.RouteTableDef()": "aiohttp.app",
    "bottle.Bottle()": "bottle",
    "bottle.default_app()": "bottle",
    "mcp.server.fastmcp.FastMCP()": "~tools",
    "mcp.server.FastMCP()": "~tools",
    "fastmcp.FastMCP()": "~tools",
    **{name: "flask.server" for name in SERVER},
}
GIVERS = (
    *("urllib.parse.", "os.path.", "posixpath.", "base64.", "html.", "textwrap."),
    *("io.", "zlib.", "gzip.", "bz2.", "lzma.", "brotli.", "tarfile.", "zipfile."),
    *("string.", "unicodedata.", "pathlib.", "re.", "copy.", "itertools.", "next"),
)
PAGES = ("fastapi.responses.HTMLResponse", "starlette.responses.HTMLResponse")
# Methods of texts. What another method makes of its arguments is not known.
TEXTS = frozenset(
    "format format_map join replace encode decode strip lstrip rstrip lower upper title "
    "capitalize split rsplit splitlines partition rpartition removeprefix removesuffix "
    "expandtabs zfill ljust rjust center translate get pop getlist read getvalue json "
    "dict model_dump items keys values group groups geturl as_posix joinpath".split()
)
RULES = Rules(
    "python",
    SOURCES,
    SINKS,
    CLEANERS,
    GUARDS,
    KINDS,
    handlers={
        **{f"fastapi.app.{n}": ANYTHING for n in (*HTTP, "api_route", "websocket")},
        **{f"flask.app.{n}": QUERY for n in ("route", *HTTP)},
        **{f"fastapi.{n}": ANYTHING for n in ("Depends", "Security")},
        **{f"bottle.{n}": QUERY for n in ("route", *HTTP)},
        "~tools.tool": TOOL,
        "~tools.resource": TOOL,
        "langchain_core.tools.tool": TOOL,
        "langchain.tools.tool": TOOL,
    },
    views={
        **{f"flask.app.{n}": page("flask.view") for n in ("route", *HTTP)},
        **{f"bottle.{n}": page("bottle.view") for n in ("route", *HTTP)},
        **{
            f"fastapi.app.{n}": page(
                "fastapi.HTMLResponse", when={"response_class": PAGES}
            )
            for n in (*HTTP, "api_route")
        },
    },
    validators=frozenset(
        f"pydantic.{name}"
        for name in (
            "field_validator",
            "validator",
            "model_validator",
            "root_validator",
        )
    ),
    promises=PROMISES,
    proves=proves,
    says=says,
    doubts=doubts,
    idle=idle,
    serves=True,
    refuses=frozenset(("*.relative_to", "uuid.UUID", "int", "float")),
    carries=TEXTS,
    texts=GIVERS,
    keeps=frozenset(("pathlib.Path()",)),
    params={"request": ("django", "django.request")},
    gives={"fastapi.Depends": 0, "fastapi.Security": 0},
    plain=frozenset(
        (
            *(
                f"pydantic.{n}"
                for n in (
                    "UUID1",
                    "UUID3",
                    "UUID4",
                    "UUID5",
                    "PositiveInt",
                    "NonNegativeInt",
                    "conint",
                    "EmailStr",
                )
            ),
            "int",
            "float",
            "bool",
            "uuid.UUID",
            "typing.Literal",
            "typing_extensions.Literal",
            "datetime.date",
            "datetime.datetime",
            "decimal.Decimal",
            "fastapi.Request",
            "starlette.requests.Request",
            "fastapi.Response",
            "fastapi.BackgroundTasks",
            "sqlalchemy.orm.Session",
            "sqlalchemy.ext.asyncio.AsyncSession",
        )
    ),
    special={**SPECIAL, **OBJECTS, **STORES, **RENDERS},
    assigned=ASSIGNED,
    starts=starts,
    member=member,
    excused=excused,
    weighs=weighs,
    apart=apart,
    settles=settles,
    builders=BUILDERS,
    proofs=PROOFS,
    drops=frozenset(
        (
            *(
                "*.in_",
                "*.not_in",
                "*.notin_",
                "*.like",
                "*.ilike",
                "*.is_",
                "*.filter_by",
            ),
            *("*.get_or_404", "*.first_or_404", "*.objects.filter"),
            "*.query",
            *("*.connect", "*.cursor", "*.temporary_file_path"),
            "*.commit",
            "*.get_absolute_url",
            "print",
            "flask.jsonify",
            "flask.render_template",
            "django.shortcuts.render",
        )
    ),
)
