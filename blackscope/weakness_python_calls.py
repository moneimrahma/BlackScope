"""Calls of Python libraries that do harm with input, and calls that make it safe."""

from .weakness_rules import (
    ANY,
    FOLDER,
    HOST,
    START,
    TAGS,
    TEXT,
    WHOLE,
    WORDED,
    Clean,
    Guard,
    Sink,
)
from .weakness_units import WORKED_OUT

SQL = "Input becomes part of the text of an SQL command"
QUERY = "Input chooses the operators of a database query"
SHELL = "Input becomes part of a shell command"
PROGRAM = "Input chooses the program that is started"
CODE = "Input is run as Python code"
MODULE = "Input chooses which module is loaded and run"
TEMPLATE = "Input is used as the source of a template"
PATH = "Input chooses the path of a file"
UNPACKED = "Names inside an uploaded archive choose where files are written"
FETCH = "Input chooses the address of a request that the server makes"
ANY_ADDRESS = (
    "May the visitor choose any address here, also one inside your own network?"
)
MARKUP = "Input is marked as safe markup"
SENT = "Input chooses where the visitor is sent"
PAGE = "Input is sent as a page without escaping"
LOADED = "Input is loaded with a loader that can run code"
# A stranger does not choose the other kinds for a visitor.
OFFERED = "query", "field", "body", "input"


def sql(api, *args, part=ANY):
    return (Sink("sql-injection", args or (0,), SQL, api, part, cwe=89),)


def mongo(api, sure):
    """sure: no other library has a method of that name."""
    args = *((0, "filter") if sure else ()), "0.*", "filter.*"
    where = "Input becomes part of code that the database runs"
    return (
        Sink("sql-injection", ("0.$where", "filter.$where"), where, api, cwe=943),
        Sink("sql-injection", args, QUERY, api, WHOLE, kinds=("body",), cwe=943),
    )


SENT_FILE = "path_or_file", "filename_or_fp"  # the second in Flask before 2.0


def path(api, *args, part=ANY):
    return (Sink("path-traversal", args or (0,), PATH, api, part),)


def fetch(api, *args):
    return (Sink("ssrf", args or (0, "url"), FETCH, api, HOST),)


def weighs(_, steps):
    """Many programs fetch any address on purpose, and the code does not show it."""
    return ANY_ADDRESS if steps[-1].what == FETCH else None


def loads(api, *args, **more):
    return (Sink("unsafe-deserialization", args or (0,), LOADED, api, **more),)


def shell(api, *args):
    return (Sink("command-injection", args or (0,), SHELL, api),)


def starts(api, *args):
    return (Sink("command-injection", args or (0,), PROGRAM, api, START),)


def runs(api, what=CODE, cwe=94):
    return (Sink("code-injection", (0,), what, api, cwe=cwe),)


def sends(api, *args):
    return (Sink("open-redirect", args or (0,), SENT, api, HOST, kinds=OFFERED),)


def marks(api):
    return (Sink("xss", (0,), MARKUP, api),)


def page(api, *args, **more):
    """A page made of input. Only an address or a form can hold it for a visitor, but
    what was stored before is sent to everybody."""
    kinds = "query", "field", "input"
    args = args or (0,)
    return (
        Sink("xss", args, PAGE, api, TEXT, kinds=kinds, **more),
        Sink("xss", args, PAGE, api, TAGS, kinds=("stored",), **more),
    )


SHELLS = {
    "0.0": ("sh", "bash", "zsh", "/bin/sh", "/bin/bash", "/usr/bin/bash", "cmd"),
    "0.1": ("-c", "-lc", "-ec", "-ic", "/c", "/C"),
}


def program(api):
    when = {"shell": (True,)}
    return (
        Sink("command-injection", (0, "args", "0.0"), SHELL, api, when=when),
        Sink("command-injection", ("0.0", "args.0"), PROGRAM, api, START),
        # ["sh", "-c", text]
        Sink("command-injection", ("0.2",), SHELL, api, when=SHELLS),
    )


DATA = (
    *(
        "text",
        "text/plain",
        "application/json",
        "text/csv",
        "application/pdf",
        "text/css",
    ),
    *("application/xml", "text/xml", "application/octet-stream", "text/event-stream"),
    *("application/javascript", "text/javascript", "text/calendar", "application/zip"),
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
    "aiomysql",
    "asyncpg",
    "cx_Oracle",
    "oracledb",
    "duckdb",
)
SUBPROCESS = ("run", "call", "check_call", "check_output", "Popen")
OLD = "yaml.Loader", "yaml.UnsafeLoader", "yaml.CLoader"
# Methods that get the text of a command, whatever the object is.
EXECUTES = (
    *("execute", "executemany", "executescript", "exec", "execute_sql", "exec_sql"),
    *("fetch", "fetchrow", "fetchval", "fetch_all", "fetch_one", "fetch_val"),
    *("query", "run_query", "read_sql", "raw_sql", "select_all", "select_one"),
)
MONGO = (
    *("find", "find_one", "find_one_and_update", "find_one_and_delete"),
    *("find_one_and_replace", "delete_one", "delete_many", "update_one"),
    *("update_many", "replace_one", "count_documents"),
)
# Short names for what the libraries make.
CONNECTIONS = {
    **{f"{driver}.connect()": "~sql" for driver in DRIVERS},
    **{
        name: "~sql"
        for name in (
            "sqlite3.Connection()",
            "sqlite3.Cursor()",
            "psycopg.Connection()",
            "psycopg.AsyncConnection()",
            "psycopg.AsyncConnection.connect()",
            "psycopg.Connection.connect()",
            "psycopg2.extensions.connection()",
            "psycopg2.extensions.cursor()",
            "asyncpg.Connection()",
            "asyncpg.Pool()",
            "asyncpg.create_pool()",
            "asyncpg.pool.Pool()",
            "aiosqlite.Connection()",
            "psycopg2.pool.SimpleConnectionPool().getconn()",
            "psycopg2.pool.ThreadedConnectionPool().getconn()",
            "psycopg_pool.ConnectionPool().connection()",
            "psycopg_pool.AsyncConnectionPool().connection()",
            "django.db.connection",
            "django.db.connections.*",
            "django.db.connections.default",
            "~sql.cursor()",
            "~sql.acquire()",
            "~sql.connection()",
            "~sql.execute()",
            "~alchemy.raw_connection()",
        )
    },
    **{
        f"{module}.{name}()": "~alchemy"
        for module in (
            *("sqlalchemy", "sqlalchemy.engine", "sqlalchemy.orm", "sqlmodel"),
            *("sqlalchemy.ext.asyncio", "sqlalchemy.orm.session", "sqlmodel.orm"),
            *("sqlalchemy.engine.base", "sqlmodel.ext.asyncio.session"),
        )
        for name in (
            *("create_engine", "create_async_engine", "scoped_session", "Session"),
            *("AsyncSession", "Engine", "Connection", "AsyncConnection", "AsyncEngine"),
        )
    },
    **{
        f"{module}.{name}()": "~alchemy.maker"
        for module in ("sqlalchemy.orm", "sqlalchemy.ext.asyncio")
        for name in ("sessionmaker", "async_sessionmaker")
    },
    **{
        name: "~alchemy"
        for name in (
            "~alchemy.maker()",
            "~alchemy.maker.begin()",
            "~alchemy.connect()",
            "~alchemy.begin()",
            "~alchemy.connection()",
            "~alchemy.session",
            "~alchemy.engine",
            "flask_sqlalchemy.SQLAlchemy()",
            "flask_sqlalchemy.session.Session()",
        )
    },
    "~alchemy.text": "sqlalchemy.text",
    "requests.Session()": "requests",
    "requests.session()": "requests",
    "requests.sessions.Session()": "requests",
    "aiohttp.ClientSession()": "aiohttp",
    "httpx.Client()": "httpx",
    "httpx.AsyncClient()": "httpx",
    **{
        f"urllib3.{name}()": "~pool"
        for name in ("PoolManager", "ProxyManager", "poolmanager.PoolManager")
    },
    "jinja2.Environment()": "~jinja",
    "jinja2.environment.Environment()": "~jinja",
    **{
        f"pathlib.{kind}().{n}": "pathlib.Path()"
        for kind in ("Path", "PosixPath")
        for n in ("resolve()", "absolute()", "joinpath()", "expanduser()", "parent")
    },
}
SINKS = {
    **{
        f"*.{n}": sql("sql." + n, *(0, "sql", "query", "statement"), part=WORDED)
        for n in EXECUTES
    },
    **{
        f"~sql.{n}": sql("sql." + n, 0, "sql", "query")
        for n in (
            *("execute", "executemany", "executescript"),
            *("fetch", "fetchrow", "fetchval", "execute_fetchall"),
        )
    },
    "sqlalchemy.text": sql("sqlalchemy.text"),
    "sqlalchemy.sql.text": sql("sqlalchemy.text"),
    "sqlalchemy.sql.expression.text": sql("sqlalchemy.text"),
    "sqlalchemy.literal_column": sql("sqlalchemy.literal_column"),
    "sqlalchemy.sql.literal_column": sql("sqlalchemy.literal_column"),
    "psycopg.sql.SQL": sql("psycopg.sql.SQL"),
    "psycopg2.sql.SQL": sql("psycopg2.sql.SQL"),
    "~alchemy.execute": sql("sqlalchemy.execute"),
    "~alchemy.exec": sql("sqlalchemy.execute"),
    "~alchemy.scalar": sql("sqlalchemy.execute"),
    "~alchemy.scalars": sql("sqlalchemy.execute"),
    "~alchemy.exec_driver_sql": sql("sqlalchemy.exec_driver_sql"),
    "django.db.models.expressions.RawSQL": sql("django.RawSQL"),
    **{
        f"pandas.{n}": sql("pandas." + n, 0, "sql")
        for n in ("read_sql", "read_sql_query")
    },
    "*.raw": sql("django.raw"),
    "*.extra": sql("django.extra", *("where.*", "select.*", "tables.*", "order_by.*")),
    **{f"*.{n}": mongo("pymongo." + n, n != "find") for n in MONGO},
    **{f"os.{n}": shell("os." + n) for n in ("system", "popen")},
    "subprocess.getoutput": shell("subprocess.getoutput"),
    "subprocess.getstatusoutput": shell("subprocess.getstatusoutput"),
    "asyncio.create_subprocess_shell": shell("asyncio.create_subprocess_shell"),
    "asyncio.create_subprocess_exec": starts("asyncio.create_subprocess_exec"),
    **{f"subprocess.{n}": program("subprocess." + n) for n in SUBPROCESS},
    **{
        f"os.{n}": (
            *starts("os." + n),
            Sink("command-injection", (3,), SHELL, "os." + n, when={2: ("-c",)}),
        )
        for n in ("execv", "execve", "execvp", "execvpe", "execl", "execlp", "execle")
    },
    "pexpect.spawn": shell("pexpect.spawn"),
    "pexpect.run": shell("pexpect.run"),
    "eval": runs("python.eval"),
    "exec": runs("python.exec"),
    "importlib.import_module": (
        Sink("code-injection", (0,), MODULE, "importlib.import_module", START, cwe=94),
    ),
    "flask.render_template_string": runs(
        "flask.render_template_string", TEMPLATE, 1336
    ),
    "jinja2.Template": runs("jinja2.Template", TEMPLATE, 1336),
    "~jinja.from_string": runs("jinja2.from_string", TEMPLATE, 1336),
    "mako.template.Template": runs("mako.Template", TEMPLATE, 1336),
    # It runs no code, but it reads what the page knows, if someone renders it.
    "django.template.Template": (
        Sink(
            "code-injection",
            (0,),
            TEMPLATE,
            "django.Template",
            cwe=1336,
            check="Who can write this template? Whoever does reads what the page knows.",
        ),
    ),
    "open": path("python.open", 0, "file"),
    "io.open": path("python.open", 0, "file"),
    "*.open_file": path("open_file"),
    "codecs.open": path("python.open", 0, "filename"),
    "aiofiles.open": path("aiofiles.open"),
    **{
        f"os.{n}": path("os." + n)
        for n in (
            *("remove", "unlink", "rmdir", "mkdir", "makedirs", "listdir", "scandir"),
            "open",
        )
    },
    **{f"os.{n}": path("os." + n, 0, 1) for n in ("rename", "replace", "link")},
    **{
        f"*.{n}": path("pathlib.Path." + n, "this")
        for n in ("read_text", "read_bytes", "write_text", "write_bytes")
    },
    **{
        f"pathlib.Path().{n}": path("pathlib.Path." + n, "this")
        for n in ("open", "unlink", "rmdir", "mkdir", "iterdir", "rename", "touch")
    },
    # An uploaded file that is kept under a name.
    "*.save": path("file.save", 0, "dst"),
    "django.core.files.storage.default_storage.save": (),
    "shutil.rmtree": path("shutil.rmtree"),
    **{
        f"shutil.{n}": path("shutil." + n, 0, 1)
        for n in ("copy", "copy2", "copyfile", "copytree", "move")
    },
    "shutil.unpack_archive": path("shutil.unpack_archive", 1, "extract_dir"),
    **{
        f"tarfile.{made}().{n}": (
            Sink(
                "path-traversal",
                ("this",),
                UNPACKED,
                "tarfile." + n,
                missing=("filter",),
            ),
        )
        for made in ("open", "TarFile", "TarFile.open")
        for n in ("extractall", "extract")
    },
    "flask.send_file": path("flask.send_file", 0, *SENT_FILE),
    "fastapi.responses.FileResponse": path("fastapi.FileResponse", 0, "path"),
    "starlette.responses.FileResponse": path("fastapi.FileResponse", 0, "path"),
    "aiohttp.web.FileResponse": path("aiohttp.FileResponse", 0, "path"),
    "django.http.FileResponse": (),
    "flask.send_from_directory": path(
        "flask.send_from_directory", 0, "directory", part=FOLDER
    ),
    **{
        f"{module}.{n}": fetch(f"{module}.{n}")
        for module in ("requests", "httpx", "aiohttp")
        for n in HTTP
    },
    "aiohttp.ws_connect": fetch("aiohttp.ws_connect"),
    **{
        f"{module}.{n}": fetch(f"{module}.{n}", 1, "url")
        for module in ("requests", "httpx", "aiohttp")
        for n in ("request", "stream")
    },
    "~pool.request": fetch("urllib3.request", 1, "url"),
    "~pool.urlopen": fetch("urllib3.request", 1, "url"),
    "urllib3.request": fetch("urllib3.request", 1, "url"),
    "urllib.request.urlopen": fetch("urllib.urlopen"),
    "urllib.request.urlretrieve": fetch("urllib.urlretrieve"),
    "urllib.request.Request": fetch("urllib.Request"),
    "feedparser.parse": fetch("feedparser.parse"),
    **{
        f"boto3.{n}": fetch("boto3." + n, "endpoint_url")
        for n in (
            *("client", "resource", "session.Session().client", "Session().client"),
            *("session.Session().resource", "Session().resource"),
        )
    },
    "markupsafe.Markup": marks("markupsafe.Markup"),
    "flask.Markup": marks("markupsafe.Markup"),
    **{
        f"django.utils.{n}": marks("django.mark_safe")
        for n in ("safestring.mark_safe", "safestring.SafeString", "html.mark_safe")
    },
    "django.utils.html.format_html": marks("django.format_html"),
    **{
        f"{module}.responses.HTMLResponse": (
            *page("fastapi.HTMLResponse", 0, "content"),
        )
        for module in ("fastapi", "starlette")
    },
    **{
        f"django.http.{n}": (
            *page(
                "django.HttpResponse",
                *(0, "content"),
                unless={"content_type": DATA, "mimetype": DATA, 1: DATA},
            ),
        )
        for n in ("HttpResponse", "HttpResponseBadRequest", "HttpResponseNotFound")
    },
    **{
        name: (
            *page(
                "flask.Response",
                *(0, "response"),
                unless={"content_type": DATA, "mimetype": DATA, 3: DATA},
            ),
        )
        for name in ("flask.Response", "werkzeug.wrappers.Response")
    },
    "flask.make_response": (*page("flask.make_response", 0, "0.0"),),
    "aiohttp.web.Response": (
        *page(
            "aiohttp.Response", "text", "body", when={"content_type": ("text/html",)}
        ),
    ),
    "tornado.web.RequestHandler().write": (*page("tornado.write"),),
    "flask.redirect": sends("flask.redirect", 0, "location"),
    "werkzeug.utils.redirect": sends("flask.redirect"),
    "django.shortcuts.redirect": sends("django.redirect"),
    "django.http.HttpResponseRedirect": sends("django.redirect"),
    "django.http.HttpResponsePermanentRedirect": sends("django.redirect"),
    "tornado.web.RequestHandler().redirect": sends("tornado.redirect", 0, "url"),
    "bottle.redirect": sends("bottle.redirect"),
    **{
        f"aiohttp.web.HTTP{n}": sends("aiohttp.redirect", 0, "location")
        for n in ("Found", "SeeOther", "MovedPermanently", "TemporaryRedirect")
    },
    **{
        f"{module}.responses.RedirectResponse": sends(
            "fastapi.RedirectResponse", 0, "url"
        )
        for module in ("fastapi", "starlette")
    },
    **{
        f"{m}.{n}": loads(f"{m}.{n}")
        for m in ("pickle", "dill", "cloudpickle", "marshal", "_pickle", "joblib")
        for n in ("loads", "load")
    },
    "pickle.Unpickler": loads("pickle.Unpickler"),
    "pandas.read_pickle": loads("pandas.read_pickle"),
    "numpy.load": loads("numpy.load", when={"allow_pickle": (True,)}),
    "torch.load": loads("torch.load", unless={"weights_only": (True,)}),
    "jsonpickle.decode": loads("jsonpickle.decode"),
    "*.load_pickle": loads("load_pickle"),
    "yaml.unsafe_load": loads("yaml.unsafe_load"),
    "yaml.load": (
        *loads("yaml.load", when={"Loader": OLD}),
        *loads("yaml.load", when={1: OLD}),
    ),
}
# What some methods of a view give back.
REDIRECTED = sends("django.redirect")[0]
SHOWN = page("flask.view")
# Something that is set: response.headers["Location"] = x
ASSIGNED = {
    "*.Location": (
        Sink("open-redirect", (0,), SENT, "http.Location", HOST, kinds=OFFERED),
    )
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
        "~alchemy.query",
        "~alchemy.select",
        "~alchemy.session.query",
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
            "*.hexdigest",
            "*.digest",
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
            "markupsafe.Markup.escape",
            "flask.Markup.escape",
            "flask.escape",
            "django.utils.html.escape",
            "bleach.clean",
            "nh3.clean",
            "nh3.Cleaner().clean",
            "bleach.Cleaner().clean",
            "bleach.sanitizer.Cleaner().clean",
            "lxml.html.clean.clean_html",
            "lxml.html.clean.Cleaner().clean_html",
            "lxml_html_clean.clean_html",
            "lxml_html_clean.Cleaner().clean_html",
            "django.utils.html.format_html",
        ),
        Clean(frozenset(("xss",))),
    ),
    "shlex.quote": Clean(frozenset(("command-injection",))),
    **dict.fromkeys(
        ("werkzeug.utils.secure_filename", "os.path.basename"), Clean(FILES)
    ),
    **dict.fromkeys(
        (
            *(f"os.path.{n}" for n in ("realpath", "abspath", "normpath")),
            *("posixpath.normpath", "posixpath.realpath", "*.resolve"),
        ),
        Clean(frozenset((WORKED_OUT,))),
    ),
    # They encode < and quotes in what stands behind the host.
    **dict.fromkeys(("flask.url_for", "django.urls.reverse"), Clean(WEB | {"xss"})),
    **dict.fromkeys(
        (
            *("urllib.parse.quote", "urllib.parse.quote_plus", "*.urlencode"),
            "urllib.parse.urlencode",
        ),
        Clean(WEB | FILES | {"xss"}),
    ),
}
GUARDS = {
    **dict.fromkeys(
        ("*.isdigit", "*.isalnum", "*.isdecimal", "*.isnumeric", "*.isidentifier"),
        Guard(arg=-1),
    ),
    "django.utils.http.url_has_allowed_host_and_scheme": Guard(WEB, name="url"),
    **dict.fromkeys(("uuid.UUID", "int", "float"), Guard()),
}
