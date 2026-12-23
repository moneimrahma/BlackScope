"""What the web frameworks and libraries of JavaScript and TypeScript do with input.

Short names stand for objects that many libraries have in the same form:

    node.request, node.response    Express, Next.js pages, Fastify, Connect, plain http
    fetch.request, fetch.url       Request of Next.js routes, Hono, Remix and SvelteKit
    pgdb, mysqldb, sqlitedb, ...   an open database, whichever way it was opened
"""

import re

from . import weakness_units
from .weakness_rules import (
    HOST,
    START,
    WHOLE,
    WORDED,
    Clean,
    Guard,
    Rules,
    Sink,
    Source,
)

QUERY = Source("Input: part of the address of the request", "query")
PATH_PART = Source("Input: part of the path of the request", "path")
PLACE = Source("Input: path of the address of the request", "place")
BODY = Source("Input: body of the request", "body")
FIELD = Source("Input: field of a form", "field")
HEADER = Source("Input: header of the request", "header")
COOKIE = Source("Input: cookie of the request", "cookie")
FILE = Source("Input: name of an uploaded file", "file")
ARCHIVED = Source("Input: name of a file inside an archive", "file")
ARGUMENT = Source("Input: argument of a server action", "body")
MESSAGE = Source("Input: message of a visitor over a socket", "body")
MODEL = Source("Input: text that a language model wrote", weakness_units.MODEL)
# Text of an address that is still encoded, so without <, quotes or a slash of its own.
SEGMENT = Source("Input: part of the path of the request", "segment")
RAW = Source("Input: part of the address of the request", "raw")
# Input in the browser. It never reaches a dangerous call on the server by itself.
BROWSER = "browser"
ADDRESS = Source("Input: part of the address of the page", BROWSER)
OWN = Source("Input: part of the address of the page", "own")
POSTED = Source(weakness_units.POSTED, BROWSER)
SERVER = tuple(
    "body field query path place segment raw header cookie file input".split()
)
# What somebody else can put into the browser of a visitor, with < and quotes in it
MARKED = tuple("body field query path file input".split())
LINKED = (
    *(kind for kind in SERVER if kind not in ("header", "cookie", "file")),
    BROWSER,
)
# Query texts and bodies can hold objects such as {"$ne": null}. A path part cannot.
OBJECTS = ("body", "query", "input")

SQL = "Input becomes part of the text of an SQL command"
OPERATOR = "Input can bring its own operators into a database query"
WHERE = "Input becomes part of code that the database runs"
FILTER = "Input becomes part of the text of a database filter"
SHELL = "Input becomes part of a shell command"
PROGRAM = "Input chooses the program that is started"
CODE = "Input is run as code"
TEMPLATE = "Input is used as the source of a template"
LOCALS = "Input chooses the settings of the template engine"
PATH = "Input chooses the path of a file"
FETCH = "Input chooses the address of a request that the server makes"
MARKUP = "Input is put into a page as markup"
ANSWER = "Input is sent to the visitor as a page"
SENT = "Input chooses where the visitor is sent"
LOADED = "Input is loaded with a loader that can run code"

TEXT = "text"  # a label: this is text or a number, not an object


def sql(api, *args, what=SQL, **more):
    cwe = 943 if what == WHERE else 89
    return (Sink("sql-injection", args or (0,), what, api, cwe=cwe, **more),)


def operators(api, *args):
    return (
        Sink(
            "sql-injection",
            args or (0,),
            OPERATOR,
            api,
            WHOLE,
            kinds=OBJECTS,
            cwe=943,
        ),
    )


NAMING = tuple(kind for kind in SERVER if kind != "segment")


def path(api, *args, **more):
    return (Sink("path-traversal", args or (0,), PATH, api, kinds=NAMING, **more),)


def fetched(api, *args):
    args = args or (0, "0.url", "0.uri", "0.href")
    return (Sink("ssrf", args, FETCH, api, HOST, kinds=SERVER),)


def sent(api, *args, **more):
    return (Sink("open-redirect", args or (0,), SENT, api, HOST, kinds=LINKED, **more),)


def markup(api, *args, what=MARKUP, **more):
    written = (weakness_units.MODEL,) if what == MARKUP else ()
    more.setdefault("kinds", (*MARKED, BROWSER, *written))
    return (Sink("xss", args or (0,), what, api, **more),)


def code(api, *args, what=CODE, **more):
    cwe = 1336 if what in (TEMPLATE, LOCALS) else 94
    return (Sink("code-injection", args or (0,), what, api, cwe=cwe, **more),)


def shell(api, *args):
    return (Sink("command-injection", args or (0,), SHELL, api),)


SHELLS = (
    "sh",
    "bash",
    "zsh",
    "cmd",
    "cmd.exe",
    "powershell",
    "pwsh",
    "/bin/sh",
    "/bin/bash",
)


def spawned(api):
    return (
        Sink("command-injection", (0,), PROGRAM, api, START),
        *(
            Sink("command-injection", (0, "1.*"), SHELL, api, when={shell: (True,)})
            for shell in ("2.shell", "1.shell")
        ),
        Sink("command-injection", ("1.*",), SHELL, api, when={0: SHELLS}),
    )


def each(names, value):
    return dict.fromkeys(names, value)


def methods(start, names, make):
    """{start.name: make("start.name")} for objects with several such methods."""
    return {f"{start}.{name}": make(f"{start}.{name}") for name in names}


HTTP = ("get", "post", "put", "patch", "delete", "head", "options", "request", "del")
ROUTED = (
    "get",
    "post",
    "put",
    "patch",
    "delete",
    "all",
    "use",
    "head",
    "options",
    "del",
)

# What a request holds

SOURCES = {
    "node.request.query": QUERY,
    "node.request.params": PATH_PART,
    "node.request.param()": QUERY,
    "node.request.body": BODY,
    "node.request.rawBody": BODY,
    "node.request.headers": HEADER,
    "node.request.header()": HEADER,
    "node.request.get()": HEADER,
    "node.request.cookies": COOKIE,
    "node.request.signedCookies": COOKIE,
    "node.request.url": RAW,
    "node.request.originalUrl": RAW,
    "node.request.path": PLACE,
    "node.request.file.originalname": FILE,
    "node.request.files": FILE,
    "node.request.file()": FILE,
    "fetch.request.json()": BODY,
    "fetch.request.text()": BODY,
    "fetch.request.arrayBuffer()": BODY,
    "fetch.request.body": BODY,
    "fetch.request.formData()": FIELD,
    "fetch.request.headers": HEADER,
    "fetch.request.cookies": COOKIE,
    "fetch.url.searchParams": QUERY,
    "fetch.url.search": RAW,
    "fetch.url.href": RAW,
    "fetch.url.query": QUERY,
    "fetch.url.pathname": PLACE,
    "next.props.params": PATH_PART,
    "next.props.searchParams": QUERY,
    "next.page.params": SEGMENT,
    "next.page.searchParams": QUERY,
    "next.context.query": QUERY,
    "next.context.params": PATH_PART,
    "next/headers.headers()": HEADER,
    "next/headers.cookies()": COOKIE,
    "hono.request.query()": QUERY,
    "hono.request.queries()": QUERY,
    "hono.request.param()": PATH_PART,
    "hono.request.header()": HEADER,
    "hono.request.json()": BODY,
    "hono.request.text()": BODY,
    "hono.request.parseBody()": FIELD,
    "hono.request.formData()": FIELD,
    "hono.request.valid()": BODY,
    "hono.request.url": RAW,
    "hono.request.path": PLACE,
    "hono/cookie.getCookie()": COOKIE,
    "koa.context.query": QUERY,
    "koa.context.querystring": QUERY,
    "koa.context.params": PATH_PART,
    "koa.context.headers": HEADER,
    "koa.context.get()": HEADER,
    "koa.context.url": RAW,
    "koa.context.path": PLACE,
    "koa.request.body": BODY,
    "koa.request.query": QUERY,
    "koa.request.headers": HEADER,
    "koa.request.files": FILE,
    "koa.context.cookies.get()": COOKIE,
    "route.args.params": PATH_PART,
    "h3.getQuery()": QUERY,
    "h3.readBody()": BODY,
    "h3.getRouterParam()": PATH_PART,
    "h3.getRouterParams()": PATH_PART,
    "h3.getHeader()": HEADER,
    "h3.getCookie()": COOKIE,
    "trpc.args.input": BODY,
    "trpc.args.rawInput": BODY,
    "apollo.args": BODY,
    "socket.data": MESSAGE,
    "lambda.event.body": BODY,
    "lambda.event.queryStringParameters": QUERY,
    "lambda.event.pathParameters": PATH_PART,
    "lambda.event.headers": HEADER,
    "unzipper.entry.path": ARCHIVED,
    "unzipper.Open.buffer().files.*.path": ARCHIVED,
    "unzipper.Open.file().files.*.path": ARCHIVED,
    "yauzl.entry.fileName": ARCHIVED,
    "tar.header.name": ARCHIVED,
    # In the browser
    "location.search": ADDRESS,
    "location.hash": ADDRESS,
    "location.href": OWN,
    "document.URL": OWN,
    "document.documentURI": OWN,
    "document.referrer": ADDRESS,
    "window.name": ADDRESS,
    "next/navigation.useSearchParams()": ADDRESS,
    **{
        f"{library}.{name}": MODEL
        for library in ("ai/react", "@ai-sdk/react", "@ai-sdk/vue", "@ai-sdk/svelte")
        for name in ("useCompletion().completion", "useChat().messages")
    },
    "ai.generateText().text": MODEL,
    "next/router.useRouter().query": ADDRESS,
    "react-router-dom.useSearchParams()": ADDRESS,
    "react-router-dom.useParams()": ADDRESS,
    "react-router.useSearchParams()": ADDRESS,
    "react-router.useLocation().search": ADDRESS,
    "react-router.useLocation().hash": ADDRESS,
    "react-router-dom.useLocation().search": ADDRESS,
    "react-router-dom.useLocation().hash": ADDRESS,
    "react-router.useParams()": ADDRESS,
    "browser.message.data": POSTED,
    # Vue, Nuxt, Svelte and Astro
    **{f"vue.route.{part}": ADDRESS for part in ("query", "params", "hash")},
    "$route.query": ADDRESS,
    "$route.params": ADDRESS,
    "$route.hash": ADDRESS,
    "svelte.page.url.searchParams": ADDRESS,
    "svelte.page.url.hash": ADDRESS,
    "svelte.page.params": ADDRESS,
    "Astro.url.searchParams": QUERY,
    "Astro.url.search": RAW,
    "Astro.url.href": RAW,
    "Astro.params": PATH_PART,
    "Astro.cookies.get()": COOKIE,
}

QUERIES = (
    "from select insert update delete upsert eq neq gt gte lt lte like ilike is in contains "
    "order limit range match not schema rpc single maybeSingle returns abortSignal"
).split()
SQL_BUILDERS = (
    "createQueryBuilder select addSelect from where andWhere orWhere leftJoin innerJoin "
    "leftJoinAndSelect innerJoinAndSelect groupBy orderBy addOrderBy having andHaving set "
    "setParameters setParameter update delete insert into values limit offset take skip"
).split()

KINDS = {
    # Requests by their written type
    "express.Request()": "node.request",
    "express.Response()": "node.response",
    "express-serve-static-core.Request()": "node.request",
    "express-serve-static-core.Response()": "node.response",
    "next.NextApiRequest()": "node.request",
    "next.NextApiResponse()": "node.response",
    "fastify.FastifyRequest()": "node.request",
    "fastify.FastifyReply()": "node.response",
    "http.IncomingMessage()": "node.request",
    "http.ServerResponse()": "node.response",
    "next/server.NextRequest()": "fetch.request",
    "next/server.userAgent()": "next.agent",
    "next.GetServerSidePropsContext()": "next.context",
    "next.context.req": "node.request",
    "next.context.res": "node.response",
    "hono.Context()": "hono.context",
    "hono.context.req": "hono.request",
    "hono.request.raw": "fetch.request",
    "koa.Context()": "koa.context",
    "koa.ParameterizedContext()": "koa.context",
    "koa.context.request": "koa.request",
    "koa.context.req": "node.request",
    "koa.context.response": "koa.context",
    "fetch.request.clone()": "fetch.request",
    "fetch.request.nextUrl": "fetch.url",
    "fetch.url.clone()": "fetch.url",
    "route.args.request": "fetch.request",
    "route.args.url": "fetch.url",
    "route.args.cookies.get()": "route.cookie",
    "node.request.raw": "node.request",
    "node.request.req": "node.request",
    "node.request.res": "node.response",
    "node.response.req": "node.request",
    **each(
        [
            f"node.response.{name}()"
            for name in (
                "status code type contentType set header cookie clearCookie attachment "
                "vary links append setHeader location"
            ).split()
        ],
        "node.response",
    ),
    "node.response.raw": "node.response",
    "node.response.cookies": "node.response.set",
    # Parts of a request that the visitor does not choose, or that are only tested
    "node.request.headers.host": "node.host",
    "node.request.hostname": "node.host",
    "node.request.host": "node.host",
    "node.request.body.length": "node.length",
    # The browser
    "window.location": "location",
    "document.location": "location",
    "self.location": "location",
    "globalThis.location": "location",
    "window.document": "document",
    "top.location": "location",
    "parent.location": "location",
    # Applications and routers
    "express()": "node.app",
    "express.default()": "node.app",
    "express.Router()": "node.app",
    "express.application": "node.app",
    "node.app.route()": "node.app",
    "fastify()": "node.app",
    "fastify.fastify()": "node.app",
    "fastify.Fastify()": "node.app",
    "fastify.FastifyInstance()": "node.app",
    "express.Express()": "node.app",
    "express.Application()": "node.app",
    "restify.createServer()": "node.app",
    "next-connect()": "node.app",
    "next-connect.createRouter()": "node.app",
    "hono.Hono()": "hono.app",
    "@hono/zod-openapi.OpenAPIHono()": "hono.app",
    "koa-router()": "koa.app",
    "@koa/router()": "koa.app",
    "koa()": "koa.app",
    "socket.io.Server()": "socketio",
    "socketio.of()": "socketio",
    "ws.WebSocketServer()": "ws.server",
    "ws.Server()": "ws.server",
    # PostgreSQL and drivers with the same calls
    "pg.Pool()": "pgdb",
    "pg.Client()": "pgdb",
    "pgdb.connect()": "pgdb",
    "@neondatabase/serverless.Pool()": "pgdb",
    "@neondatabase/serverless.Client()": "pgdb",
    "@neondatabase/serverless.neon()": "neon",
    "@vercel/postgres.db": "pgdb",
    "@vercel/postgres.sql": "neon",
    "@vercel/postgres.createPool()": "pgdb",
    "@vercel/postgres.createClient()": "pgdb",
    "pg-promise()()": "pgpromise",
    "postgres()": "postgresjs",
    # MySQL
    **each(
        [
            f"{lib}.{make}()"
            for lib in ("mysql", "mysql2", "mysql2/promise", "mariadb", "promise-mysql")
            for make in ("createConnection", "createPool")
        ],
        "mysqldb",
    ),
    "mysqldb.promise()": "mysqldb",
    "mysqldb.getConnection()": "mysqldb",
    "@planetscale/database.connect()": "mysqldb",
    "@planetscale/database.Client()": "mysqldb",
    # SQLite and others
    "sqlite3.Database()": "sqlitedb",
    "sqlite3.verbose()": "sqlite3",
    "sqlite.open()": "sqlitedb",
    "better-sqlite3()": "sqlitedb",
    "better-sqlite3.Database()": "sqlitedb",
    "sqlite.DatabaseSync()": "sqlitedb",
    "bun:sqlite.Database()": "sqlitedb",
    "expo-sqlite.openDatabaseSync()": "sqlitedb",
    "@libsql/client.createClient()": "libsql",
    "@libsql/client/web.createClient()": "libsql",
    "mssql.Request()": "mssqldb",
    "mssql.ConnectionPool()": "mssqlpool",
    "mssql.connect()": "mssqlpool",
    "mssqlpool.connect()": "mssqlpool",
    "mssqlpool.request()": "mssqldb",
    "mssqldb.input()": "mssqldb",
    "snowflake-sdk.createConnection()": "snowflake",
    "@clickhouse/client.createClient()": "clickhouse",
    "cassandra-driver.Client()": "cassandra",
    # Database toolkits
    "@prisma/client.PrismaClient()": "prisma",
    "prisma.$extends()": "prisma",
    "knex()": "knex",
    "knex.knex()": "knex",
    "knex.transaction()": "knex",
    "sequelize()": "sequelizedb",
    "sequelize.Sequelize()": "sequelizedb",
    "sequelize-typescript.Sequelize()": "sequelizedb",
    "typeorm.DataSource()": "typeormdb",
    "typeorm.createConnection()": "typeormdb",
    "typeorm.getConnection()": "typeormdb",
    "typeorm.getManager()": "typeormdb",
    "typeorm.EntityManager()": "typeormdb",
    "typeorm.Repository()": "typeormdb",
    "typeorm.getRepository()": "typeormdb",
    "typeormdb.manager": "typeormdb",
    "typeormdb.getRepository()": "typeormdb",
    "typeormdb.createQueryRunner()": "typeormdb",
    **{f"typeormdb.{name}()": "typeormdb" for name in SQL_BUILDERS},
    # Document databases
    "mongoose.model()": "mongo",
    "mongoose.models.*": "mongo",
    "mongoose.Model()": "mongo",
    "mongoose.default.model()": "mongo",
    "mongodb.MongoClient()": "mongoclient",
    "mongodb.MongoClient.connect()": "mongoclient",
    "mongoclient.connect()": "mongoclient",
    "mongoclient.db()": "mongodatabase",
    "mongodb.Db()": "mongodatabase",
    "mongodatabase.collection()": "mongo",
    "mongodatabase.db()": "mongodatabase",
    "marsdb.Collection()": "mongo",
    "nedb()": "mongo",
    "@seald-io/nedb()": "mongo",
    "monk().get()": "mongo",
    "monk().create()": "mongo",
    "mongoose.connection.collection()": "mongo",
    "mongoose.connection.db": "mongodatabase",
    # Supabase
    "@supabase/supabase-js.createClient()": "supabase",
    "@supabase/ssr.createServerClient()": "supabase",
    "@supabase/ssr.createBrowserClient()": "supabase",
    "@supabase/auth-helpers-nextjs.createRouteHandlerClient()": "supabase",
    "@supabase/auth-helpers-nextjs.createServerComponentClient()": "supabase",
    "@supabase/auth-helpers-nextjs.createServerActionClient()": "supabase",
    "@supabase/auth-helpers-nextjs.createMiddlewareClient()": "supabase",
    "@supabase/auth-helpers-nextjs.createPagesServerClient()": "supabase",
    "@supabase/supabase-js.SupabaseClient()": "supabase",
    **{f"supabase.{name}()": "supabase" for name in QUERIES},
    # Vue, Nuxt, Svelte and Astro
    "vue-router.useRoute()": "vue.route",
    "useRoute()": "vue.route",
    "this.$route": "vue.route",
    "#imports.useRoute()": "vue.route",
    "#app.useRoute()": "vue.route",
    "$app/stores.page": "svelte.page",
    "$app/state.page": "svelte.page",
    "Astro.request": "fetch.request",
    # Clients for requests
    "axios.create()": "axios",
    "got.extend()": "got",
    "ky.create()": "ky",
    "ky.extend()": "ky",
    # Other
    "util.promisify(child_process.exec)": "child_process.exec",
    "next/router.useRouter()": "next.router",
    "next/navigation.useRouter()": "next.router",
    "next/router.default": "next.router",
    "react-router-dom.useNavigate()": "react.navigate",
    "react-router.useNavigate()": "react.navigate",
    "vm2.VM()": "vm2box",
    "vm2.NodeVM()": "vm2box",
    "liquidjs.Liquid()": "liquid",
    "nunjucks.configure()": "nunjucks",
    "nunjucks.Environment()": "nunjucks",
    "eta.Eta()": "eta",
    "fs.promises": "fs/promises",
    "fs-extra": "fs",
    "fs-extra.promises": "fs/promises",
    "graceful-fs": "fs",
    "original-fs": "fs",
    "lodash.default": "lodash",
}
KINDS["next.router.query"] = "next/router.useRouter().query"

FILES = (
    "readFile readFileSync createReadStream createWriteStream writeFile writeFileSync "
    "appendFile appendFileSync unlink unlinkSync rm rmSync rmdir rmdirSync readdir "
    "readdirSync mkdir mkdirSync open openSync opendir truncate chmod chmodSync readJson "
    "readJsonSync readJSON writeJson writeJsonSync outputFile outputFileSync outputJson "
    "remove removeSync ensureDir ensureDirSync emptyDir emptyDirSync ensureFile"
).split()
TWO_FILES = "rename renameSync copyFile copyFileSync cp cpSync symlink symlinkSync link move moveSync copy copySync".split()
MONGO = (
    "find findOne findOneAndUpdate findOneAndDelete findOneAndReplace findOneAndRemove "
    "updateOne updateMany update deleteOne deleteMany remove countDocuments count exists "
    "distinct replaceOne where"
).split()
RAW = (
    "whereRaw andWhereRaw orWhereRaw havingRaw andHavingRaw orHavingRaw orderByRaw "
    "groupByRaw joinRaw fromRaw columnRaw"
).split()
COMMANDS = (
    "query",
    "execute",
    "executeQuery",
    "executeSql",
    "queryRaw",
    "rawQuery",
    "runQuery",
    "prepare",
    "run",
    "unsafe",
)
TYPES = (
    "text/html",
    "text/html; charset=utf-8",
    "text/html;charset=utf-8",
    "text/html; charset=UTF-8",
    "text/html;charset=UTF-8",
    "application/xhtml+xml",
    "image/svg+xml",
)
TYPE_KEYS = ("content-type", "Content-Type", "Content-type")


def answered(api):
    return tuple(
        Sink("xss", (0,), ANSWER, api, kinds=MARKED, when={f"1.headers.{key}": TYPES})
        for key in TYPE_KEYS
    )


SINKS = {
    # SQL
    **{
        f"{kind}.{name}": sql(f"{api}.{name}", 0, "0.text", "0.sql", "0.query")
        for kind, api, names in (
            ("pgdb", "pg", ("query",)),
            ("mysqldb", "mysql", ("query", "execute")),
            (
                "sqlitedb",
                "sqlite",
                ("run", "get", "all", "each", "exec", "prepare", "query"),
            ),
            ("libsql", "libsql", ("execute", "executeMultiple")),
            ("mssqldb", "mssql", ("query", "batch")),
            ("mssqlpool", "mssql", ("query", "batch")),
            ("cassandra", "cassandra", ("execute",)),
            ("clickhouse", "clickhouse", ("query", "exec", "command")),
            (
                "pgpromise",
                "pg-promise",
                (
                    "query",
                    "any",
                    "one",
                    "none",
                    "many",
                    "oneOrNone",
                    "manyOrNone",
                    "result",
                    "multi",
                ),
            ),
            ("sequelizedb", "sequelize", ("query",)),
            ("typeormdb", "typeorm", ("query",)),
        )
        for name in names
    },
    "snowflake.execute": sql("snowflake.execute", "0.sqlText"),
    "neon": sql("neon.sql"),
    "neon.query": sql("neon.query"),
    "neon.unsafe": sql("neon.unsafe"),
    "postgresjs.unsafe": sql("postgres.unsafe"),
    "*.$queryRawUnsafe": sql("prisma.$queryRawUnsafe"),
    "*.$executeRawUnsafe": sql("prisma.$executeRawUnsafe"),
    "@prisma/client.Prisma.raw": sql("prisma.raw"),
    "drizzle-orm.sql.raw": sql("drizzle.sql.raw"),
    "drizzle-orm/sql.sql.raw": sql("drizzle.sql.raw"),
    "kysely.sql.raw": sql("kysely.sql.raw"),
    "knex.raw": sql("knex.raw"),
    "knex.schema.raw": sql("knex.raw"),
    **{f"*.{name}": sql(f"knex.{name}") for name in RAW},
    "sequelize.literal": sql("sequelize.literal"),
    "sequelize.Sequelize.literal": sql("sequelize.literal"),
    "sequelizedb.literal": sql("sequelize.literal"),
    "sequelize-typescript.Sequelize.literal": sql("sequelize.literal"),
    **{
        f"typeormdb.{name}": sql(f"typeorm.{name}")
        for name in ("where", "andWhere", "orWhere", "having", "andHaving", "orHaving")
    },
    "supabase.or": (
        Sink("sql-injection", (0,), FILTER, "supabase.or", cwe=943, kinds=SERVER),
    ),
    # Whatever the object is, a text like this can only be meant for a database.
    **{f"*.{name}": sql("database.query", part=WORDED) for name in COMMANDS},
    # Document databases
    **{
        f"mongo.{name}": (
            *operators(f"mongodb.{name}", 0, "0.*", "0.$or.*", "0.$and.*"),
            *sql(f"mongodb.{name}", "0.$where", what=WHERE),
        )
        for name in MONGO
    },
    "mongo.aggregate": operators("mongodb.aggregate", 0),
    # Whatever the object is, this field only means one thing.
    **{
        f"*.{name}": sql(f"mongodb.{name}", "0.$where", what=WHERE)
        for name in MONGO
        if name.startswith("find") or name == "count"
    },
    # Shell
    "child_process.exec": shell("child_process.exec"),
    "child_process.execSync": shell("child_process.execSync"),
    **{
        f"child_process.{name}": spawned(f"child_process.{name}")
        for name in ("spawn", "spawnSync", "execFile", "execFileSync", "fork")
    },
    "cross-spawn()": spawned("cross-spawn"),
    "cross-spawn.sync": spawned("cross-spawn.sync"),
    "execa.execaCommand": shell("execa.execaCommand"),
    "execa.execaCommandSync": shell("execa.execaCommandSync"),
    "execa.command": shell("execa.command"),
    "execa.commandSync": shell("execa.commandSync"),
    "execa": spawned("execa"),
    "execa.execa": spawned("execa"),
    "shelljs.exec": shell("shelljs.exec"),
    "node-pty.spawn": spawned("node-pty.spawn"),
    "bun.Bun.spawn": (
        Sink("command-injection", ("0.0",), PROGRAM, "Bun.spawn", START),
    ),
    # Code and templates
    "eval": code("eval"),
    "Function": code("Function", "*"),
    "vm.runInNewContext": code("vm.runInNewContext"),
    "vm.runInThisContext": code("vm.runInThisContext"),
    "vm.runInContext": code("vm.runInContext"),
    "vm.Script": code("vm.Script"),
    "vm.compileFunction": code("vm.compileFunction"),
    "vm2box.run": code("vm2.run"),
    "mathjs.eval": code("mathjs.eval"),
    "ejs.render": code("ejs.render", what=TEMPLATE),
    "ejs.compile": code("ejs.compile", what=TEMPLATE),
    "pug.render": code("pug.render", what=TEMPLATE),
    "pug.compile": code("pug.compile", what=TEMPLATE),
    "jade.render": code("jade.render", what=TEMPLATE),
    "jade.compile": code("jade.compile", what=TEMPLATE),
    "handlebars.compile": code("handlebars.compile", what=TEMPLATE),
    "handlebars.precompile": code("handlebars.precompile", what=TEMPLATE),
    "nunjucks.renderString": code("nunjucks.renderString", what=TEMPLATE),
    "nunjucks.compile": code("nunjucks.compile", what=TEMPLATE),
    "lodash.template": code("lodash.template", what=TEMPLATE),
    "lodash/template": code("lodash.template", what=TEMPLATE),
    "underscore.template": code("underscore.template", what=TEMPLATE),
    "dot.template": code("dot.template", what=TEMPLATE),
    "eta.renderString": code("eta.renderString", what=TEMPLATE),
    "node.response.render": code(
        "express.render", 1, what=LOCALS, part=WHOLE, kinds=OBJECTS, framework="express"
    ),
    # Files
    **{f"fs.{name}": path(f"fs.{name}") for name in FILES},
    **{f"fs/promises.{name}": path(f"fs.{name}") for name in FILES},
    **{f"fs.{name}": path(f"fs.{name}", 0, 1) for name in TWO_FILES},
    **{f"fs/promises.{name}": path(f"fs.{name}", 0, 1) for name in TWO_FILES},
    "node.response.sendFile": path(
        "express.sendFile", framework="express", missing=("root",)
    ),
    "node.response.sendfile": path("express.sendfile", framework="express"),
    "node.response.download": path("express.download", framework="express"),
    "koa-send()": path("koa-send", 1, missing=("root",)),
    "Bun.file": path("Bun.file"),
    "Deno.readFile": path("Deno.readFile"),
    "Deno.readTextFile": path("Deno.readTextFile"),
    # Requests of the server
    "fetch": fetched("fetch"),
    "$fetch": fetched("$fetch"),
    "ofetch.ofetch": fetched("ofetch"),
    "node-fetch": fetched("node-fetch"),
    "node-fetch.fetch": fetched("node-fetch"),
    "cross-fetch": fetched("cross-fetch"),
    "cross-fetch.fetch": fetched("cross-fetch"),
    "isomorphic-fetch": fetched("isomorphic-fetch"),
    "undici.fetch": fetched("undici.fetch"),
    "undici.request": fetched("undici.request"),
    "undici.stream": fetched("undici.stream"),
    "axios": fetched("axios", 0, "0.url", "0.baseURL"),
    "axios.getUri": (),
    "got": fetched("got"),
    "ky": fetched("ky"),
    "needle": fetched("needle", 1),
    "request": fetched("request"),
    "request-promise": fetched("request-promise"),
    "request-promise-native": fetched("request-promise"),
    "superagent": fetched("superagent", 1),
    **{
        f"{library}.{name}": fetched(f"{library}.{name}", 0, "0.url", "0.uri")
        for library in (
            "axios",
            "got",
            "ky",
            "needle",
            "request",
            "superagent",
            "request-promise",
        )
        for name in (*HTTP, "stream")
    },
    **{
        f"{library}.{name}": fetched(f"{library}.{name}", 0, "0.host", "0.hostname")
        for library in (
            "http",
            "https",
            "follow-redirects.http",
            "follow-redirects.https",
        )
        for name in ("get", "request")
    },
    "*.goto": fetched("page.goto", 0),
    # Pages
    "node.response.send": markup(
        "express.send", what=ANSWER, kinds=MARKED, framework="express"
    ),
    "node.response.write": markup("http.write", what=ANSWER, kinds=MARKED),
    "node.response.end": markup("http.end", what=ANSWER, kinds=MARKED),
    "hono.context.html": markup(
        "hono.html", what=ANSWER, kinds=MARKED, framework="hono"
    ),
    "hono/html.raw": markup("hono.raw", framework="hono"),
    "Response": answered("Response"),
    "next/server.NextResponse": answered("NextResponse"),
    "document.write": markup("document.write"),
    "document.writeln": markup("document.writeln"),
    "*.insertAdjacentHTML": markup("insertAdjacentHTML", 1),
    "*.createContextualFragment": markup("createContextualFragment"),
    "$().html": markup("jquery.html"),
    "jquery().html": markup("jquery.html"),
    "html-react-parser": markup("html-react-parser"),
    "handlebars.SafeString": markup("handlebars.SafeString"),
    "*.bypassSecurityTrustHtml": markup("angular.bypassSecurityTrustHtml"),
    # Where a visitor is sent
    "vHtml": markup("vue.v-html"),
    "svelteHtml": markup("svelte.@html"),
    "astroHtml": markup("astro.set:html"),
    "Astro.redirect": sent("Astro.redirect"),
    "node.response.redirect": (
        *sent("express.redirect", 0, framework="express"),
        *sent("express.redirect", 1, framework="express"),
    ),
    "node.response.location": sent("express.location", framework="express"),
    "node.response.setHeader": sent(
        "http.setHeader", 1, when={0: ("Location", "location")}
    ),
    "node.response.header": sent(
        "http.setHeader", 1, when={0: ("Location", "location")}
    ),
    "node.response.set": sent("http.setHeader", 1, when={0: ("Location", "location")}),
    "node.response.writeHead": sent(
        "http.writeHead", "1.Location", "1.location", "2.Location"
    ),
    "next/navigation.redirect": sent("next.redirect", framework="nextjs"),
    "next/navigation.permanentRedirect": sent(
        "next.permanentRedirect", framework="nextjs"
    ),
    "next/server.NextResponse.redirect": sent(
        "NextResponse.redirect", framework="nextjs"
    ),
    "Response.redirect": sent("Response.redirect"),
    "hono.context.redirect": sent("hono.redirect", framework="hono"),
    "koa.context.redirect": sent("koa.redirect", framework="koa"),
    "@remix-run/node.redirect": sent("remix.redirect", framework="remix"),
    "react-router.redirect": sent("react-router.redirect", framework="remix"),
    "@sveltejs/kit.redirect": sent("sveltekit.redirect", 1, framework="sveltekit"),
    "h3.sendRedirect": sent("h3.sendRedirect", 1, framework="nuxt"),
    "next.router.push": sent("next.router.push", framework="nextjs"),
    "next.router.replace": sent("next.router.replace", framework="nextjs"),
    "location.assign": sent("location.assign"),
    "location.replace": sent("location.replace"),
    # Loaders
    "node-serialize.unserialize": (
        Sink("unsafe-deserialization", (0,), LOADED, "node-serialize.unserialize"),
    ),
    "funcster.deepDeserialize": (
        Sink("unsafe-deserialization", (0,), LOADED, "funcster.deepDeserialize"),
    ),
    "cryo.parse": (Sink("unsafe-deserialization", (0,), LOADED, "cryo.parse"),),
    "js-yaml.load": (
        Sink(
            "unsafe-deserialization",
            (0,),
            LOADED,
            "js-yaml.load",
            when={"1.schema": ("js-yaml.DEFAULT_FULL_SCHEMA", "js-yaml-js-types.all")},
        ),
    ),
}
ASSIGNED = {
    "*.innerHTML": markup("innerHTML"),
    "*.outerHTML": markup("outerHTML"),
    "*.srcdoc": markup("srcdoc"),
    "<>.dangerouslySetInnerHTML": markup("react.dangerouslySetInnerHTML", "0.__html"),
    "<>.srcDoc": markup("react.srcDoc"),
    "<>.href": (Sink("open-redirect", (0,), SENT, "react.href", START, kinds=LINKED),),
    "location.href": sent("location.href"),
    "location": sent("location"),
    "window.location": sent("location"),
    "document.location": sent("location"),
}

# What makes input safe

ESCAPED = Clean(frozenset(("xss",)))
ONE_PART = Clean(frozenset(("xss", "path-traversal", "ssrf", "open-redirect")))
ONE_NAME = Clean(frozenset(("path-traversal", TEXT)))
QUOTED = Clean(frozenset(("command-injection", TEXT)))
IS_TEXT = Clean(frozenset((TEXT,)))
SAFE = Clean()
CLEANERS = {
    **{
        f"{library}.{name}": Clean(frozenset((weakness_units.WORKED_OUT, TEXT)))
        for library in ("path", "path.posix", "path.win32", "path/posix", "path/win32")
        for name in ("join", "resolve", "normalize")
    },
    **each(
        ("fs.realpathSync", "fs.realpath", "fs/promises.realpath"),
        Clean(frozenset((weakness_units.WORKED_OUT, TEXT))),
    ),
    **each(
        (
            *("Number", "parseInt", "parseFloat", "BigInt", "Boolean", "Date"),
            *("Number.parseInt", "Number.parseFloat", "isNaN", "Math.floor"),
            *(
                "Math.round",
                "Math.min",
                "Math.max",
                "Math.abs",
                "Math.ceil",
                "Math.trunc",
            ),
            *(
                "typeof",
                "crypto.randomUUID",
                "mongoose.Types.ObjectId",
                "mongodb.ObjectId",
            ),
            *("mongoose.Types.ObjectId.createFromHexString", "Date.parse"),
            *("bcrypt.hash", "bcrypt.hashSync", "bcryptjs.hash", "bcryptjs.hashSync"),
            *("bcrypt.compare", "bcryptjs.compare", "argon2.hash", "argon2.verify"),
            *(
                "slugify",
                "@sindresorhus/slugify",
                "jsonwebtoken.verify",
                "jose.jwtVerify",
            ),
            *(
                "*.digest",
                "*.getTime",
                "*.toISOString",
                "*.toFixed",
                "*.toLocaleDateString",
            ),
        ),
        SAFE,
    ),
    "String": IS_TEXT,
    **each(
        [
            f"*.{name}"
            for name in (
                "toString toLowerCase toUpperCase toLocaleLowerCase trim trimStart "
                "trimEnd slice substring substr split charAt normalize padStart padEnd"
            ).split()
        ],
        IS_TEXT,
    ),
    "badge-maker.makeBadge": ESCAPED,
    "hono/html.html": ESCAPED,
    "handlebars.view": ESCAPED,
    "encodeURIComponent": ONE_PART,
    "encodeURI": Clean(frozenset(("xss",))),
    "querystring.escape": ONE_PART,
    # These put the address of the site in front.
    "@nextcloud/router.generateUrl": Clean(frozenset(("ssrf", "open-redirect"))),
    "path.basename": ONE_NAME,
    "path.posix.basename": ONE_NAME,
    "path.extname": Clean(frozenset(("path-traversal", "ssrf", "open-redirect"))),
    "sanitize-filename": ONE_NAME,
    "filenamify": ONE_NAME,
    "shell-quote.quote": QUOTED,
    "shell-escape": QUOTED,
    "shescape.quote": QUOTED,
    **each(
        (
            *(
                "dompurify.sanitize",
                "isomorphic-dompurify.sanitize",
                "DOMPurify.sanitize",
            ),
            *("sanitize-html", "xss", "xss.filterXSS", "escape-html", "he.encode"),
            *("he.escape", "html-entities.encode", "lodash.escape", "lodash/escape"),
            *("validator.escape", "underscore.escape", "ejs.escapeXML"),
            *("handlebars.escapeExpression", "handlebars.Utils.escapeExpression"),
            *(
                "react-dom/server.renderToString",
                "react-dom/server.renderToStaticMarkup",
            ),
            *(
                "react-dom/server.renderToPipeableStream",
                "react-dom/server.renderToReadableStream",
            ),
            *("serialize-javascript", "devalue", "jsesc", "lodash.escapeRegExp"),
        ),
        ESCAPED,
    ),
    **each(
        (
            *("mysql.escape", "mysql2.escape", "mysqldb.escape", "sqlstring.escape"),
            *(
                "mysql.escapeId",
                "mysql2.escapeId",
                "mysqldb.escapeId",
                "pg.escapeLiteral",
            ),
            *("pg.escapeIdentifier", "pgdb.escapeLiteral", "pgdb.escapeIdentifier"),
            *(
                "sequelizedb.escape",
                "pg-format",
                "pg-format.literal",
                "pg-format.ident",
            ),
            *("mongo-sanitize", "express-mongo-sanitize.sanitize", "sqlstring.format"),
            *("mysql.format", "mysql2.format"),
        ),
        Clean(frozenset(("sql-injection",))),
    ),
}
# What a test says about the value it looks at
GUARDS = {
    **each(
        (
            *("Number.isInteger", "Number.isSafeInteger", "Number.isFinite"),
            *(
                "uuid.validate",
                "semver.valid",
                "mongoose.Types.ObjectId.isValid",
                "mongodb.ObjectId.isValid",
            ),
            *("mongoose.isValidObjectId", "validator.isUUID", "validator.isInt"),
            *("validator.isNumeric", "validator.isAlphanumeric", "validator.isAlpha"),
            *("validator.isMongoId", "validator.isIn", "validator.isHexadecimal"),
        ),
        Guard(),
    ),
    "isNaN": Guard(holds=False),
    "Number.isNaN": Guard(holds=False),
    "path.isAbsolute": Guard(frozenset(), holds=False),
}
# Calls whose result says something about the input, but does not hold it
DROPS = frozenset(
    (
        *("swr", "swr/immutable", "swr/infinite", "@tanstack/react-query.useQuery"),
        *(
            "react-query.useQuery",
            "@tanstack/react-query.useMutation",
            "ts-pattern.match",
            "child_process.spawn",
            "child_process.fork",
        ),
        *(
            "*.length",
            "*.includes",
            "*.indexOf",
            "*.startsWith",
            "*.endsWith",
            "*.test",
        ),
        *(
            "*.has",
            "*.some",
            "*.every",
            "*.localeCompare",
            "*.hasOwnProperty",
            "*.size",
        ),
        *("*.findIndex", "*.lastIndexOf", "*.charCodeAt", "*.search", "*.equals"),
        *(
            "Array.isArray",
            "Object.hasOwn",
            "console.*",
            "*.emit",
            "*.status",
            "*.next",
        ),
        *("localStorage.getItem", "sessionStorage.getItem", "*.getItem"),
        *("*.findUnique", "*.findFirst", "*.findMany", "*.findOne", "*.findById"),
        *("*.findUniqueOrThrow", "*.findFirstOrThrow", "*.create", "*.createMany"),
        *("*.update", "*.updateMany", "*.upsert", "*.delete", "*.deleteMany", "*.save"),
        *(
            "*.findByPk",
            "*.findAll",
            "*.findOneBy",
            "*.findOneAndUpdate",
            "*.updateOne",
        ),
        *(
            "*.findByIdAndUpdate",
            "*.deleteOne",
            "*.insertOne",
            "*.insertMany",
            "*.count",
        ),
        *(
            "*.aggregate",
            "*.groupBy",
            "*.$transaction",
            "*.query",
            "*.execute",
            "*.fetch",
        ),
        *("fetch", "axios", "axios.get", "axios.post", "axios.request", "axios.put"),
        *("got", "got.get", "got.post", "node-fetch", "fs.readFile", "fs.readFileSync"),
        *("fs.createReadStream", "fs-extra.readFile", "fs-extra.createReadStream"),
        *("*.getObject", "*.readFile", "*.createReadStream", "*.download"),
        *("fs/promises.readFile", "fs.existsSync", "fs.statSync", "*.verify", "*.sign"),
        *("jsonwebtoken.sign", "stripe.webhooks.constructEvent", "*.constructEvent"),
        *("*.isValid", "*.exec", "*.redirect", "*.json", "Response.json"),
        *(
            "next/server.NextResponse.json",
            "*.log",
            "*.info",
            "*.warn",
            "*.error",
            "*.debug",
        ),
        *(
            "Response",
            "next/server.NextResponse",
            "Error",
            "TypeError",
            "*.rpc",
            "*.send",
        ),
        *("*.sendMail", "*.getServerSession", "*.auth", "*.getUser", "*.getSession"),
    )
) - {"*.json", "*.exec"} | {"*.post", "*.put", "*.patch"}


# A short name begins with ~, so that it is never taken for a name in the code.
REAL = {
    *("axios", "got", "ky", "fs", "fs/promises", "lodash", "sqlite3", "location"),
    *("document", "child_process.exec", "next/router.useRouter().query", "nunjucks"),
}
SHORT = {kind for kind in KINDS.values() if kind not in REAL} | {
    *(
        "next.props",
        "next.page",
        "route.args",
        "trpc.args",
        "apollo.args",
        "socket",
        "lambda.event",
    ),
    *("unzipper.entry", "yauzl.entry", "tar.header", "browser.message", "h3.event"),
}


def short(name):
    parts = re.split(r"(?=[.(])", name)
    for size in range(len(parts), 0, -1):
        if "".join(parts[:size]) in SHORT:
            return "~" + name
    return name


def marked(table):
    return {short(key): value for key, value in table.items()}


RULES = Rules(
    language="javascript",
    sources=marked(SOURCES),
    sinks=marked(SINKS),
    cleaners=marked(CLEANERS),
    guards=marked(GUARDS),
    kinds={short(key): short(kind) for key, kind in KINDS.items()},
    assigned=marked(ASSIGNED),
    drops=DROPS,
)
