"""What the web frameworks and libraries of Python do with input."""

from .weakness_python import PROOFS, SPECIAL
from .weakness_rules import HOST, START, Clean, Guard, Rules, Sink, Source

QUERY = Source("Input: part of the address of the request", "query")
BODY = Source("Input: body of the request", "body")
FIELD = Source("Input: field of the request", "field")
HEADER = Source("Input: header of the request", "header")
COOKIE = Source("Input: cookie of the request", "cookie")
FILE = Source("Input: uploaded file", "file")
ANYTHING = Source("Input: argument of a route", "input")

SQL = "Input becomes part of the text of an SQL command"
SHELL = "Input becomes part of a shell command"
PROGRAM = "Input chooses the program that is started"
CODE = "Input is run as Python code"
TEMPLATE = "Input is used as the source of a template"
PATH = "Input chooses the path of a file"
FETCH = "Input chooses the address of a request that the server makes"
MARKUP = "Input is marked as safe markup"
SENT = "Input chooses where the visitor is sent"
LOADED = "Input is loaded with a loader that can run code"


def sql(api, *args):
    return (Sink("sql-injection", args or (0,), SQL, api, cwe=89),)


def path(api, *args):
    return (Sink("path-traversal", args or (0,), PATH, api),)


def fetch(api, *args):
    return (Sink("ssrf", args or (0, "url"), FETCH, api, HOST),)


def loads(api, **more):
    return (Sink("unsafe-deserialization", (0,), LOADED, api, **more),)


def shell(api):
    when = {"shell": (True,)}
    return (
        Sink("command-injection", (0, "args", "0.0"), SHELL, api, when=when),
        Sink("command-injection", ("0.0", "args.0"), PROGRAM, api, START),
    )


HTTP = ("get", "post", "put", "patch", "delete", "head", "options")
DRIVERS = (
    "sqlite3",
    "psycopg2",
    "psycopg",
    "pymysql",
    "MySQLdb",
    "pyodbc",
    "mysql.connector",
    "aiosqlite",
    "asyncpg",
    "cx_Oracle",
    "oracledb",
    "duckdb",
)
SUBPROCESS = ("run", "call", "check_call", "check_output", "Popen")

SOURCES = {
    "flask.request": FIELD,
    "flask.request.args": QUERY,
    "flask.request.form": FIELD,
    "flask.request.values": FIELD,
    "flask.request.json": BODY,
    "flask.request.get_json()": BODY,
    "flask.request.data": BODY,
    "flask.request.get_data()": BODY,
    "flask.request.headers": HEADER,
    "flask.request.cookies": COOKIE,
    "flask.request.files": FILE,
    "django.request.GET": QUERY,
    "django.request.POST": FIELD,
    "django.request.body": BODY,
    "django.request.data": BODY,
    "django.request.query_params": QUERY,
    "django.request.headers": HEADER,
    "django.request.META": HEADER,
    "django.request.COOKIES": COOKIE,
    "django.request.FILES": FILE,
    "starlette.request.query_params": QUERY,
    "starlette.request.path_params": QUERY,
    "starlette.request.headers": HEADER,
    "starlette.request.cookies": COOKIE,
    "starlette.request.json()": BODY,
    "starlette.request.body()": BODY,
    "starlette.request.form()": FIELD,
}
# Parts of a request that the visitor does not choose.
SERVER = tuple(
    "flask.request." + name
    for name in (
        "method environ remote_addr endpoint blueprint referrer host host_url url_root "
        "base_url url path full_path script_root scheme is_json is_secure url_rule "
        "content_type content_length mimetype user_agent"
    ).split()
)
KINDS = {
    "django.http.HttpRequest()": "django.request",
    "django.http.request.HttpRequest()": "django.request",
    "rest_framework.request.Request()": "django.request",
    "fastapi.Request()": "starlette.request",
    "starlette.requests.Request()": "starlette.request",
    "fastapi.requests.Request()": "starlette.request",
    "fastapi.FastAPI()": "fastapi.app",
    "fastapi.APIRouter()": "fastapi.app",
    "flask.Flask()": "flask.app",
    "flask.Blueprint()": "flask.app",
    **{name: "flask.server" for name in SERVER},
    **{f"{driver}.connect()": "sql" for driver in DRIVERS},
    "asyncpg.create_pool()": "sql",
    "psycopg2.pool.SimpleConnectionPool().getconn()": "sql",
    "django.db.connection": "sql",
    "django.db.connections.*": "sql",
    "django.db.connections.default": "sql",
    "sql.cursor()": "sql",
    "sql.acquire()": "sql",
    "sql.connection()": "sql",
    "sqlalchemy.create_engine()": "alchemy",
    "sqlalchemy.engine.create_engine()": "alchemy",
    "sqlalchemy.ext.asyncio.create_async_engine()": "alchemy",
    "sqlalchemy.orm.sessionmaker()": "alchemy.maker",
    "sqlalchemy.orm.scoped_session()": "alchemy",
    "sqlalchemy.ext.asyncio.async_sessionmaker()": "alchemy.maker",
    "alchemy.maker()": "alchemy",
    "sqlalchemy.orm.Session()": "alchemy",
    "sqlmodel.Session()": "alchemy",
    "sqlalchemy.ext.asyncio.AsyncSession()": "alchemy",
    "alchemy.connect()": "alchemy",
    "alchemy.begin()": "alchemy",
    "flask_sqlalchemy.SQLAlchemy()": "alchemy",
    "alchemy.session": "alchemy",
    "alchemy.engine": "alchemy",
    "alchemy.text": "sqlalchemy.text",
    "requests.Session()": "requests",
    "requests.session()": "requests",
    "aiohttp.ClientSession()": "aiohttp",
    "jinja2.Environment()": "jinja",
}
SINKS = {
    **{
        f"sql.{n}": sql("sql." + n, 0, "sql", "query")
        for n in (
            "execute",
            "executemany",
            "executescript",
            "mogrify",
            "fetch",
            "fetchrow",
            "fetchval",
        )
    },
    "sqlalchemy.text": sql("sqlalchemy.text"),
    "sqlalchemy.sql.text": sql("sqlalchemy.text"),
    "psycopg.sql.SQL": sql("psycopg.sql.SQL"),
    "psycopg2.sql.SQL": sql("psycopg2.sql.SQL"),
    "alchemy.execute": sql("sqlalchemy.execute"),
    "alchemy.exec_driver_sql": sql("sqlalchemy.exec_driver_sql"),
    "django.db.models.expressions.RawSQL": sql("django.RawSQL"),
    "*.raw": sql("django.raw"),
    "os.system": (Sink("command-injection", (0,), SHELL, "os.system"),),
    "os.popen": (Sink("command-injection", (0,), SHELL, "os.popen"),),
    "subprocess.getoutput": (
        Sink("command-injection", (0,), SHELL, "subprocess.getoutput"),
    ),
    "subprocess.getstatusoutput": (
        Sink("command-injection", (0,), SHELL, "subprocess.getstatusoutput"),
    ),
    "asyncio.create_subprocess_shell": (
        Sink("command-injection", (0,), SHELL, "asyncio.create_subprocess_shell"),
    ),
    **{f"subprocess.{n}": shell("subprocess." + n) for n in SUBPROCESS},
    "eval": (Sink("code-injection", (0,), CODE, "python.eval", cwe=94),),
    "exec": (Sink("code-injection", (0,), CODE, "python.exec", cwe=94),),
    "flask.render_template_string": (
        Sink(
            "code-injection", (0,), TEMPLATE, "flask.render_template_string", cwe=1336
        ),
    ),
    "jinja2.Template": (
        Sink("code-injection", (0,), TEMPLATE, "jinja2.Template", cwe=1336),
    ),
    "jinja.from_string": (
        Sink("code-injection", (0,), TEMPLATE, "jinja2.from_string", cwe=1336),
    ),
    "django.template.Template": (
        Sink("code-injection", (0,), TEMPLATE, "django.Template", cwe=1336),
    ),
    "open": path("python.open", 0, "file"),
    "io.open": path("python.open", 0, "file"),
    "aiofiles.open": path("aiofiles.open"),
    **{
        f"os.{n}": path("os." + n)
        for n in ("remove", "unlink", "rmdir", "makedirs", "listdir", "rename")
    },
    "shutil.rmtree": path("shutil.rmtree"),
    "shutil.copy": path("shutil.copy", 0, 1),
    "shutil.move": path("shutil.move", 0, 1),
    "flask.send_file": path("flask.send_file"),
    "fastapi.responses.FileResponse": path("fastapi.FileResponse", 0, "path"),
    "starlette.responses.FileResponse": path("fastapi.FileResponse", 0, "path"),
    "django.http.FileResponse": (),
    "flask.send_from_directory": path("flask.send_from_directory", 0, "directory"),
    **{f"requests.{n}": fetch("requests." + n) for n in HTTP},
    "requests.request": fetch("requests.request", 1, "url"),
    **{f"httpx.{n}": fetch("httpx." + n) for n in HTTP},
    "httpx.request": fetch("httpx.request", 1, "url"),
    **{f"aiohttp.{n}": fetch("aiohttp." + n) for n in HTTP},
    "urllib.request.urlopen": fetch("urllib.urlopen"),
    "urllib.request.Request": fetch("urllib.Request"),
    "markupsafe.Markup": (Sink("xss", (0,), MARKUP, "markupsafe.Markup"),),
    "flask.Markup": (Sink("xss", (0,), MARKUP, "markupsafe.Markup"),),
    "django.utils.safestring.mark_safe": (
        Sink("xss", (0,), MARKUP, "django.mark_safe"),
    ),
    "fastapi.responses.HTMLResponse": (
        Sink(
            "xss",
            (0, "content"),
            "Input is sent as a page without escaping",
            "fastapi.HTMLResponse",
        ),
    ),
    "django.http.HttpResponse": (
        Sink(
            "xss",
            (0, "content"),
            "Input is sent as a page without escaping",
            "django.HttpResponse",
            unless={"content_type": ("text/plain", "application/json", "text/csv")},
        ),
    ),
    "flask.redirect": (
        Sink("open-redirect", (0, "location"), SENT, "flask.redirect", HOST),
    ),
    "werkzeug.utils.redirect": (
        Sink("open-redirect", (0,), SENT, "flask.redirect", HOST),
    ),
    "django.shortcuts.redirect": (
        Sink("open-redirect", (0,), SENT, "django.redirect", HOST),
    ),
    "django.http.HttpResponseRedirect": (
        Sink("open-redirect", (0,), SENT, "django.redirect", HOST),
    ),
    "fastapi.responses.RedirectResponse": (
        Sink("open-redirect", (0, "url"), SENT, "fastapi.RedirectResponse", HOST),
    ),
    "starlette.responses.RedirectResponse": (
        Sink("open-redirect", (0, "url"), SENT, "fastapi.RedirectResponse", HOST),
    ),
    **{
        f"{m}.{n}": loads(f"{m}.{n}")
        for m in ("pickle", "dill", "cloudpickle", "marshal", "_pickle")
        for n in ("loads", "load")
    },
    "jsonpickle.decode": loads("jsonpickle.decode"),
    "yaml.unsafe_load": loads("yaml.unsafe_load"),
    "yaml.load": (
        Sink(
            "unsafe-deserialization",
            (0,),
            LOADED,
            "yaml.load",
            when={"Loader": ("yaml.Loader", "yaml.UnsafeLoader", "yaml.CLoader")},
        ),
        Sink(
            "unsafe-deserialization",
            (0,),
            LOADED,
            "yaml.load",
            when={1: ("yaml.Loader", "yaml.UnsafeLoader", "yaml.CLoader")},
        ),
    ),
}
# Values that these get are bound, never text of the command.
BUILDERS = (
    *(
        f"{module}.{name}"
        for module in ("sqlalchemy", "sqlalchemy.sql", "sqlalchemy.future", "sqlmodel")
        for name in (
            *("select(", "insert(", "update(", "delete(", "func.", "and_", "or_"),
            *("not_", "desc", "asc", "bindparam", "case", "literal(", "exists"),
        )
    ),
    *(
        "sqlalchemy.dialects.",
        "alchemy.query",
        "alchemy.select",
        "alchemy.session.query",
    ),
    *("psycopg.sql.", "psycopg2.sql."),
)
FILES = frozenset(("path-traversal",))
WEB = frozenset(("ssrf", "open-redirect"))
CLEANERS = {
    **dict.fromkeys(
        (
            "int",
            "float",
            "bool",
            "len",
            "uuid.UUID",
            "hash",
            "ord",
            "isinstance",
            "decimal.Decimal",
            "datetime.datetime.fromisoformat",
            "datetime.date.fromisoformat",
            "ipaddress.ip_address",
        ),
        Clean(),
    ),
    **dict.fromkeys(
        (
            "html.escape",
            "markupsafe.escape",
            "flask.escape",
            "django.utils.html.escape",
            "bleach.clean",
            "nh3.clean",
            "django.utils.html.format_html",
        ),
        Clean(frozenset(("xss",))),
    ),
    "shlex.quote": Clean(frozenset(("command-injection",))),
    **dict.fromkeys(
        ("werkzeug.utils.secure_filename", "os.path.basename"), Clean(FILES)
    ),
    **dict.fromkeys(("flask.url_for", "django.urls.reverse"), Clean(WEB)),
    **dict.fromkeys(
        ("urllib.parse.quote", "urllib.parse.quote_plus", "urllib.parse.urlencode"),
        Clean(WEB | FILES | {"xss"}),
    ),
}
GUARDS = {
    "*.is_relative_to": Guard(FILES, -1),
    **dict.fromkeys(
        ("*.isdigit", "*.isalnum", "*.isdecimal", "*.isnumeric", "*.isidentifier"),
        Guard(arg=-1),
    ),
    "django.utils.http.url_has_allowed_host_and_scheme": Guard(WEB, name="url"),
}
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
    },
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
    special=SPECIAL,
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
            "*.commit",
            "print",
            "flask.jsonify",
            "flask.render_template",
            "django.shortcuts.render",
        )
    ),
)
