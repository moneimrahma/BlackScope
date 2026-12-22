"""What the web frameworks and libraries of Go do with input.

Names are those that go_link writes: the import path without its major version, the type
and the method. A name with > in it has more in it that go_link has seen in the code.
"""

import re

from . import go_doubts, go_patterns
from .go_checks import excused, proves
from .weakness_rules import (
    FOLDER,
    GIVEN,
    HOST,
    PASSED,
    START,
    Clean,
    Guard,
    Rules,
    Sink,
    Source,
)

QUERY = Source("Input: query of the request", "query")
ROUTE = Source("Input: part of the address of the request", "path")
PLACE = Source("Input: path of the address of the request", "path")
ADDRESS = Source("Input: address of the request", "path")
FIELD = Source("Input: field of the request", "field")
BODY = Source("Input: body of the request", "body")
HEADER = Source("Input: header of the request", "header")
COOKIE = Source("Input: cookie of the request", "cookie")
FILE = Source("Input: uploaded file", "file")
ENTRY = Source(go_doubts.ENTRY, "file")
MESSAGE = Source("Input: message of a web socket", "body")

SQL = "Input becomes part of the text of an SQL command"
CONDITION = "Input is used as a condition, and GORM takes text there as SQL"
FILTER = "Input chooses the operator of a database query"
SHELL = "Input becomes part of a shell command"
PROGRAM = "Input chooses the program that is started"
TEMPLATE = "Input is used as the source of a template"
LINKS = "Can this link lead out of the folder?"
AUTHOR = "May everybody who can send this write templates that the server runs?"
CODE = "Input is run as code"
PATH = "Input chooses the path of a file"
FETCH = "Input chooses the address of a request that the server makes"
MARKUP = "Input is marked as safe markup"
PAGE = "Input is written into a page without escaping"
DATABASE = "Is this the order of a database query?"
SENT = "Input chooses where the visitor is sent"

HTTP = "net/http.Request"
GIN = "github.com/gin-gonic/gin.Context"
ECHO = "github.com/labstack/echo.Context"
FIBER = "github.com/gofiber/fiber.Ctx"
CHI = "github.com/go-chi/chi"
ROUTER = "github.com/julienschmidt/httprouter"


def calls(kind, source, names):
    return {f"{kind}.{name}()": source for name in names.split()}


SOURCES = {
    **calls(HTTP, FIELD, "FormValue PostFormValue Form PostForm MultipartForm"),
    **calls(HTTP, FILE, "FormFile MultipartReader"),
    **calls(HTTP, BODY, "Body GetBody"),
    **calls(HTTP, HEADER, "Header Referer UserAgent Host BasicAuth"),
    **calls(HTTP, COOKIE, "Cookie Cookies CookiesNamed"),
    **calls(HTTP, ROUTE, "PathValue RequestURI URL.RawPath URL.EscapedPath"),
    **calls(HTTP, PLACE, "URL.Path"),
    **calls(HTTP, QUERY, "URL.Query URL.RawQuery"),
    # The address as a whole has no host of its own on a server.
    **calls(HTTP, ADDRESS, "URL URL.String URL.RequestURI"),
    **calls(GIN, ROUTE, "Param Params"),
    **calls(
        GIN, QUERY, "Query DefaultQuery GetQuery QueryArray GetQueryArray QueryMap"
    ),
    **calls(GIN, QUERY, "GetQueryMap ShouldBindQuery BindQuery"),
    **calls(GIN, FIELD, "PostForm DefaultPostForm GetPostForm PostFormArray"),
    **calls(GIN, FIELD, "GetPostFormArray PostFormMap GetPostFormMap Bind ShouldBind"),
    **calls(GIN, FIELD, "BindWith ShouldBindWith MustBindWith"),
    **calls(GIN, FILE, "FormFile MultipartForm"),
    **calls(GIN, HEADER, "GetHeader ShouldBindHeader BindHeader"),
    **calls(GIN, COOKIE, "Cookie"),
    **calls(GIN, BODY, "GetRawData BindJSON ShouldBindJSON BindXML ShouldBindXML"),
    **calls(GIN, BODY, "BindYAML ShouldBindYAML ShouldBindBodyWith"),
    **calls(GIN, ROUTE, "BindUri ShouldBindUri"),
    **calls(ECHO, ROUTE, "Param ParamValues"),
    **calls(ECHO, QUERY, "QueryParam QueryParams QueryString"),
    **calls(ECHO, FIELD, "FormValue FormParams Bind"),
    **calls(ECHO, FILE, "FormFile MultipartForm"),
    **calls(ECHO, COOKIE, "Cookie Cookies"),
    "github.com/labstack/echo.DefaultBinder.Bind()": FIELD,
    **calls(FIBER, ROUTE, "Params AllParams ParamsParser Path OriginalURL"),
    **calls(FIBER, QUERY, "Query Queries QueryParser"),
    **calls(FIBER, FIELD, "FormValue"),
    **calls(FIBER, FILE, "FormFile MultipartForm"),
    **calls(FIBER, HEADER, "Get GetReqHeaders Hostname"),
    **calls(FIBER, COOKIE, "Cookies"),
    **calls(FIBER, BODY, "Body BodyRaw BodyParser"),
    **calls(CHI, ROUTE, "URLParam URLParamFromCtx"),
    **calls(f"{CHI}.Context", ROUTE, "URLParam"),
    "github.com/gorilla/mux.Vars()": ROUTE,
    f"{ROUTER}.Params.ByName()": ROUTE,
    f"{ROUTER}.Param.Value()": ROUTE,
    "github.com/gorilla/websocket.Conn.ReadMessage()": MESSAGE,
    "github.com/gorilla/websocket.Conn.ReadJSON()": MESSAGE,
    "github.com/coder/websocket.Conn.Read()": MESSAGE,
    "nhooyr.io/websocket.Conn.Read()": MESSAGE,
    "golang.org/x/net/websocket.Conn.Read()": MESSAGE,
    "github.com/manyminds/api2go.Request.QueryParams()": QUERY,
    "github.com/artpar/api2go.Request.QueryParams()": QUERY,
    "archive/zip.File.Name()": ENTRY,
    "archive/zip.FileHeader.Name()": ENTRY,
    "archive/tar.Header.Name()": ENTRY,
    "archive/tar.Header.Linkname()": ENTRY,
}


# Where one part of the address cannot hold a slash. See go_link.SEGMENTS.
PART = Source(ROUTE.what, "segment")
SOURCES |= {
    f"{name}>segment()": PART
    for name in (
        *(f"{GIN}.Param", f"{FIBER}.Params", f"{ROUTER}.Params.ByName"),
        *(f"{CHI}.URLParam", "github.com/gorilla/mux.Vars"),
    )
}


def sinks(rule, what, part, *groups, **more):
    """Each group: the type with its library, the methods, positions of arguments."""
    found = {}
    for kind, names, args in groups:
        library = kind.rpartition("/")[2]
        for name in names.split():
            api = f"{library}.{name}"
            entry = Sink(
                rule, args, what, api, **({"part": part} if part else {}), **more
            )
            found.setdefault(f"{kind}.{name}", []).append(entry)
    return found


SQLS = ("database/sql", "github.com/jmoiron/sqlx")
PGX = ("github.com/jackc/pgx", "github.com/jackc/pgx/pgxpool")
GORMS = ("gorm.io/gorm.DB", "github.com/jinzhu/gorm.DB")
XORMS = tuple(
    f"{library}.{kind}"
    for library in ("xorm.io/xorm", "github.com/go-xorm/xorm")
    for kind in ("Session", "Engine", "EngineGroup", "Interface")
)
XORM_CONDITIONS = "SQL Query QueryString QueryInterface Exec Where And Or"
SQUIRREL = "github.com/Masterminds/squirrel"
PLAIN = "Query QueryRow Exec Prepare"
WITH_CONTEXT = "QueryContext QueryRowContext ExecContext PrepareContext"
SHELLS = tuple(
    folder + name
    for folder in ("", "/bin/", "/usr/bin/", "/usr/local/bin/")
    for name in ("sh", "bash", "zsh", "dash", "ash", "ksh")
) + ("cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh")
FLAGS = ("-c", "/c", "/C", "-lc", "-ec", "-Command", "-command", "-xc", "-exc", "-euc")
ARGUMENTS = tuple(range(2, 6))
# Every kind of input that can hold a slash.
WHOLE_PATHS = ("query", "field", "body", "header", "cookie", "file", "path", "input")
# What somebody else can send to a visitor of a page, unlike cookies and headers.
SENT_BY_OTHERS = ("query", "field", "path", "segment", "body", "file", "input")
FILES = "Open OpenFile Create ReadFile WriteFile Remove Mkdir MkdirAll"


def tables():
    found = {}
    several = [
        sinks(
            "sql-injection",
            SQL,
            None,
            *(
                (f"{lib}.{kind}", PLAIN, (0,))
                for lib in SQLS
                for kind in ("DB", "Tx", "Conn")
            ),
            *(
                (f"{lib}.{kind}", WITH_CONTEXT, (1,))
                for lib in SQLS
                for kind in ("DB", "Tx", "Conn")
            ),
            *(
                (f"{SQLS[1]}.{kind}", names, args)
                for kind in ("DB", "Tx")
                for names, args in (
                    ("Queryx QueryRowx NamedQuery NamedExec MustExec Preparex", (0,)),
                    ("PrepareNamed", (0,)),
                    ("QueryxContext QueryRowxContext NamedExecContext", (1,)),
                    ("NamedQueryContext MustExecContext PreparexContext", (1,)),
                    ("Get Select", (1,)),
                    ("GetContext SelectContext", (2,)),
                )
            ),
            *(
                (f"{lib}.{kind}", "Query QueryRow Exec", (1,))
                for lib in PGX
                for kind in ("Conn", "Tx", "Pool")
            ),
            *(
                (kind, names, args)
                for kind in GORMS
                for names, args in (
                    ("Raw Exec Where Or Not Having Joins Order Select Group", (0,)),
                    ("Table Pluck Distinct", (0,)),
                )
            ),
            ("gorm.io/gorm", "Expr", (0,)),
            ("github.com/jinzhu/gorm", "Expr", (0,)),
            *(
                (
                    kind,
                    f"{XORM_CONDITIONS} OrderBy GroupBy Having Select Table Sql",
                    (0,),
                )
                for kind in XORMS
            ),
            ("xorm.io/builder", "Expr", (0,)),
            (SQUIRREL, "Expr Select", (0,)),
            (f"{SQUIRREL}.?", "Where OrderBy Having From Join LeftJoin Suffix", (0,)),
            (f"{SQUIRREL}.?", "Prefix GroupBy Column Columns", (0,)),
            (
                f"{SQUIRREL}.SelectBuilder",
                "Where OrderBy Having From Join Suffix",
                (0,),
            ),
            (f"{SQUIRREL}.SelectBuilder", "LeftJoin Prefix GroupBy Column", (0,)),
            (f"{SQUIRREL}.UpdateBuilder", "Where OrderBy Suffix Prefix", (0,)),
            (f"{SQUIRREL}.DeleteBuilder", "Where OrderBy Suffix Prefix", (0,)),
            ("github.com/doug-martin/goqu", "L", (0,)),
            ("github.com/uptrace/bun", "Safe", (0,)),
            ("github.com/uptrace/bun.DB", "NewRaw", (0,)),
            ("github.com/pocketbase/dbx", "NewExp", (0,)),
            ("github.com/pocketbase/dbx.DB", "NewQuery", (0,)),
            ("github.com/pocketbase/dbx.Builder", "NewQuery", (0,)),
            cwe=89,
        ),
        {
            f"*.sql>{number}": (Sink("sql-injection", (number,), SQL, "sql", cwe=89),)
            for number in (0, 1)
        },
        {
            "*.Order>text": (
                Sink("sql-injection", (0,), SQL, "sql", cwe=89, check=DATABASE),
            )
        },
        sinks(
            "sql-injection",
            CONDITION,
            None,
            *(
                (kind, "First Last Take Find Delete FirstOrInit", (1,))
                for kind in GORMS
            ),
            cwe=89,
        ),
        sinks(
            "command-injection",
            SHELL,
            None,
            ("os/exec", "Command", ARGUMENTS),
            when={0: SHELLS, 1: FLAGS},
        ),
        sinks(
            "command-injection",
            SHELL,
            None,
            ("os/exec", "CommandContext", tuple(n + 1 for n in ARGUMENTS)),
            when={1: SHELLS, 2: FLAGS},
        ),
        sinks(
            "command-injection",
            PROGRAM,
            START,
            ("os/exec", "Command", (0,)),
            ("os/exec", "CommandContext", (1,)),
            ("syscall", "Exec", (0,)),
            ("os", "StartProcess", (0,)),
        ),
        sinks(
            "code-injection",
            TEMPLATE,
            None,
            ("html/template.Template", "Parse", (0,)),
            ("text/template.Template", "Parse", (0,)),
            cwe=1336,
            check=AUTHOR,
        ),
        sinks(
            "code-injection",
            CODE,
            None,
            ("github.com/dop251/goja.Runtime", "RunString RunScript", (0, 1)),
            ("github.com/robertkrimen/otto.Otto", "Run Eval", (0,)),
            ("github.com/yuin/gopher-lua.LState", "DoString", (0,)),
            ("github.com/traefik/yaegi/interp.Interpreter", "Eval", (0,)),
            ("plugin", "Open", (0,)),
            cwe=94,
        ),
        sinks(
            "path-traversal",
            PATH,
            None,
            ("os", FILES, (0,)),
            ("os", "Symlink Link", (1,)),
            ("os", "Chmod Truncate", (0,)),
            ("io/ioutil", "ReadFile WriteFile", (0,)),
            (GIN, "SaveUploadedFile", (1,)),
            ("github.com/spf13/afero", "ReadFile WriteFile", ()),
            (ECHO, "File Attachment Inline", (0,)),
            (FIBER, "SendFile Download", (0,)),
            (FIBER, "SaveFile", (1,)),
            kinds=WHOLE_PATHS,
        ),
        sinks(
            "path-traversal",
            PATH,
            None,
            ("os", "Symlink Link", (0,)),
            check=LINKS,
        ),
        # Here two dots alone, as one part of the address, already do harm.
        sinks(
            "path-traversal",
            PATH,
            FOLDER,
            ("os", "RemoveAll ReadDir DirFS", (0,)),
            ("os", "Rename", (0, 1)),
            ("io/ioutil", "ReadDir", (0,)),
            ("path/filepath", "Walk WalkDir", (0,)),
        ),
        # ServeFile itself refuses an address with .. in it, but knows no other input.
        sinks(
            "path-traversal",
            PATH,
            None,
            ("net/http", "ServeFile", (2,)),
            (GIN, "File FileAttachment", (0,)),
            kinds=("query", "field", "body", "header", "cookie", "file"),
        ),
        sinks(
            "ssrf",
            FETCH,
            HOST,
            ("net/http", "Get Head Post PostForm", (0,)),
            ("net/http.Client", "Get Head Post PostForm", (0,)),
            ("net/http", "NewRequest", (1,)),
            ("net/http", "NewRequestWithContext", (2,)),
            ("net/http/httputil", "NewSingleHostReverseProxy", (0,)),
            (
                "github.com/go-resty/resty.Request",
                "Get Post Put Patch Delete Head",
                (0,),
            ),
            ("github.com/go-resty/resty.?", "Get Post Put Patch Delete Head", (0,)),
            ("github.com/gocolly/colly.Collector", "Visit", (0,)),
            ("github.com/gorilla/websocket.Dialer", "Dial", (0,)),
            ("github.com/gorilla/websocket.Dialer", "DialContext", (1,)),
            ("github.com/valyala/fasthttp", "Get Post", (1,)),
        ),
        sinks(
            "ssrf",
            FETCH,
            START,
            ("net", "Dial DialTimeout", (1,)),
            ("net.Dialer", "Dial", (1,)),
            ("net.Dialer", "DialContext", (2,)),
        ),
        sinks(
            "xss",
            MARKUP,
            None,
            ("html/template", "HTML JS HTMLAttr JSStr Srcset CSS", (0,)),
            kinds=SENT_BY_OTHERS,
        ),
        sinks(
            "xss",
            PAGE,
            None,
            (ECHO, "HTML HTMLBlob", (1,)),
            (ECHO, "Blob>html", (2,)),
            (GIN, "Data>html", (2,)),
            ("net/http.ResponseWriter", "Write>html", (0,)),
            ("fmt", "Fprintf>html Fprint>html Fprintln>html", ("*",)),
            ("io", "WriteString>html", (1,)),
            ("text/template.Template", "Execute>html", (1,)),
            ("text/template.Template", "ExecuteTemplate>html", (2,)),
            ("github.com/gin-gonic/gin.ResponseWriter", "WriteString>html", (0,)),
            kinds=SENT_BY_OTHERS,
        ),
        sinks(
            "xss",
            PAGE,
            None,
            ("text/template.Template", "Execute>net/http.ResponseWriter", (1,)),
            ("text/template.Template", "ExecuteTemplate>net/http.ResponseWriter", (2,)),
            check="Does this template write a page? text/template does not escape.",
        ),
        # Without a content type Go looks at the first bytes to find out what it sends.
        sinks(
            "xss",
            PAGE,
            START,
            ("net/http.ResponseWriter", "Write", (0,)),
            ("io", "WriteString>net/http.ResponseWriter", (1,)),
            ("fmt", "Fprint>net/http.ResponseWriter", (1,)),
            ("fmt", "Fprintln>net/http.ResponseWriter", (1,)),
            kinds=("query", "field", "path", "segment", "body"),
        ),
        sinks(
            "open-redirect",
            SENT,
            HOST,
            ("net/http", "Redirect", (2,)),
            (GIN, "Redirect", (1,)),
            (ECHO, "Redirect", (1,)),
            (FIBER, "Redirect", (0,)),
            ("net/http.Header", "Set>location Add>location", (1,)),
            kinds=("query", "field", "body"),
        ),
    ]
    for table in several:
        for name, entries in table.items():
            found[name] = (*found.get(name, ()), *entries)
    return found


ANY_PATH = Clean(frozenset(("path-traversal",)))
NO_MARKUP = Clean(frozenset(("xss",)))
NOT_INPUT = Clean()
ENCODED = Clean(frozenset(("path-traversal", "xss", "open-redirect", "ssrf")))
TIDY = Clean(frozenset(("without dots",)))
CLEANERS = {
    **dict.fromkeys(("path.Clean", "path/filepath.Clean"), TIDY),
    # What comes out of it never starts with two slashes.
    "path.Join": Clean(frozenset(("without dots", "open-redirect"))),
    **dict.fromkeys(("path/filepath.Join", "path/filepath.Abs"), TIDY),
    "path/filepath.EvalSymlinks": TIDY,
    "builtin.number": NOT_INPUT,
    "builtin.piece": Clean(frozenset(("segment",))),
    "builtin.vague": Clean(frozenset(("vague",))),
    "path.Base": ANY_PATH,
    "path/filepath.Base": ANY_PATH,
    "path.Ext": ANY_PATH,
    "path/filepath.Ext": ANY_PATH,
    "path.Clean>rooted": ANY_PATH,
    "path.Dir>rooted": ANY_PATH,
    "path/filepath.Dir>rooted": ANY_PATH,
    "path/filepath.Clean>rooted": ANY_PATH,
    "path.Join>rooted": Clean(frozenset(("path-traversal", "open-redirect"))),
    "path/filepath.Join>rooted": ANY_PATH,
    "path/filepath.Localize": ANY_PATH,
    "github.com/cyphar/filepath-securejoin.SecureJoin": ANY_PATH,
    "mime/multipart.FileHeader.Filename": ANY_PATH,
    "mime/multipart.Part.FileName": ANY_PATH,
    "html.EscapeString": NO_MARKUP,
    # The path is encoded again, and browsers encode the rest before they send it.
    "net/url.URL.String": NO_MARKUP,
    "html/template.HTMLEscapeString": NO_MARKUP,
    "html/template.HTMLEscaper": NO_MARKUP,
    "html/template.JSEscapeString": NO_MARKUP,
    "text/template.HTMLEscapeString": NO_MARKUP,
    "github.com/microcosm-cc/bluemonday.Policy.Sanitize": NO_MARKUP,
    "github.com/microcosm-cc/bluemonday.Policy.SanitizeBytes": NO_MARKUP,
    "github.com/microcosm-cc/bluemonday.Policy.SanitizeReader": NO_MARKUP,
    **{
        f"regexp.Regexp.{name}>{code}": Clean(rules)
        for name in ("ReplaceAllString", "ReplaceAllLiteralString")
        for code, rules in go_patterns.named().items()
        if rules
    },
    "github.com/gorilla/feeds.Feed.ToRss": NO_MARKUP,
    "github.com/gorilla/feeds.Feed.ToAtom": NO_MARKUP,
    "github.com/gorilla/feeds.Feed.ToJSON": NO_MARKUP,
    "strings.TrimLeft>/": Clean(frozenset(("open-redirect",))),
    # The address of a route of the app, whose parts are filled in.
    f"{ECHO.rpartition('.')[0]}.Echo.Reverse": Clean(frozenset(("open-redirect",))),
    f"{ECHO.rpartition('.')[0]}.Echo.URI": Clean(frozenset(("open-redirect",))),
    # It comes from a table of the system.
    "mime.ExtensionsByType": NOT_INPUT,
    "net/url.QueryEscape": ENCODED,
    "net/url.PathEscape": ENCODED,
    "net/url.Values.Encode": ENCODED,
    "golang.org/x/oauth2.Config.AuthCodeURL": ENCODED,
    "encoding/json.Marshal": NO_MARKUP,
    "encoding/json.MarshalIndent": NO_MARKUP,
    "encoding/hex.EncodeToString": NOT_INPUT,
    "encoding/base64.Encoding.EncodeToString": NOT_INPUT,
    "github.com/lib/pq.QuoteIdentifier": Clean(frozenset(("sql-injection",))),
    "github.com/lib/pq.QuoteLiteral": Clean(frozenset(("sql-injection",))),
    "github.com/jackc/pgx.Identifier.Sanitize": Clean(frozenset(("sql-injection",))),
}
FOR_PATHS = frozenset(("path-traversal",))
DOUBT = frozenset(("vague",))
VALIDATES = "Validate ValidateStruct Struct StructCtx StructPartial ValidateCtx"
FOR_HOSTS = frozenset(("open-redirect", "ssrf"))
GUARDS = {
    "strings.HasPrefix>folder": Guard(frozenset(("path-traversal", "ssrf")), 0, True),
    # Only together with "without dots", see TIDY.
    "strings.HasPrefix>start": Guard(frozenset(("in a folder", "vague")), 0, True),
    # "/srv/files-old" begins with "/srv/files" as well.
    "strings.HasPrefix>bare": Guard(frozenset(("vague",)), 0, True),
    # Both together make sure that an address stays on this site.
    "strings.HasPrefix>/": Guard(frozenset(("begins with /",)), 0, True),
    "strings.HasPrefix>//": Guard(frozenset(("does not begin with //",)), 0, False),
    "strings.HasPrefix>host": Guard(FOR_HOSTS, 0, True),
    "strings.HasPrefix>..": Guard(FOR_PATHS, 0, False),
    # "a/../../b" does not begin with two dots.
    "strings.HasPrefix>..?": Guard(frozenset(("vague",)), 0, False),
    "net/url.URL.Host>is": Guard(FOR_HOSTS, 0, True),
    "builtin.has": Guard(arg=0),
    "path/filepath.IsLocal": Guard(FOR_PATHS, 0, True),
    "io/fs.ValidPath": Guard(FOR_PATHS, 0, True),
    "strings.Contains>..": Guard(FOR_PATHS, 0, False),
    "strings.ContainsAny": Guard(FOR_PATHS, 0, False),
    "slices.Contains": Guard(arg=1),
    **{
        f"{name}>{'' if holds else 'not '}{code}": Guard(rules, number, holds)
        for number, name in enumerate(
            ("regexp.Regexp.MatchString", "regexp.MatchString")
        )
        for holds in (True, False)
        for code, rules in go_patterns.named().items()
    },
    # What a library of rules says about a whole record is not looked at.
    **{f"*.{name}": Guard(DOUBT, 0, False) for name in VALIDATES.split()},
    # The pattern comes from somewhere else.
    "regexp.Regexp.MatchString>unknown": Guard(frozenset(("vague",)), 0, True),
    "regexp.MatchString>unknown": Guard(frozenset(("vague",)), 1, True),
}
FAR = "Does one of the functions on the way check this input?"
CHOICE = "Is whoever sends this meant to choose any file?"
ANYWHERE = "May everybody who can send this let the server open any address, also in its own network?"
RUNS = "Is whoever sends this meant to choose the program?"
STATEMENTS = re.compile(
    r"\.(?:Exec|Query|QueryRow|Raw|Queryx|NewRaw|MustExec)(?:Context)?$"
)
STATEMENT = "Is whoever sends this meant to write whole statements?"
OPENED = "Can somebody else let a visitor open this page with input of their choice?"
CLEANED = "Does a router take .. out of this path before, as http.ServeMux does?"
DOTS = "Can this one part of the address be two dots and nothing else?"
PACKED = "Can somebody whom you do not trust make this archive, and are names with .. in them refused before?"
TRUSTED = "Can only people whom you trust enter this markup?"

ASKED = {ENTRY.what: PACKED, PLACE.what: CLEANED}


def asks(sink, base, whole, way):
    """On projects that were never seen before, input that went through one function at
    most was nearly always as dangerous as it looked. Longer ways were often checked in
    a place that was not understood, and many apps open addresses that people enter."""
    handed = sum(step.what == PASSED for step in way)
    back = sum(step.what == GIVEN for step in way)
    if sink.what == FETCH:
        return ANYWHERE
    if sink.what == PROGRAM and handed:
        return RUNS
    if sink.what == PATH and whole and handed:
        return CHOICE
    if sink.what == PATH and base[2] in ASKED:
        return ASKED[base[2]]
    if sink.api == "os.Rename" and base[1] == PART.kind:
        return DOTS
    if sink.what == MARKUP:
        return TRUSTED
    if sink.what == SQL and whole and STATEMENTS.search(sink.api):
        return STATEMENT
    if sink.rule in ("xss", "open-redirect") and handed + back:
        return FAR
    if sink.rule == "xss":
        return OPENED
    return FAR if handed > 1 or handed + back > 2 else None


def weighs(linked, steps):
    if linked.doubts is None:
        linked.doubts = go_doubts.Doubts(linked.world)
    kinds = {SENT: go_doubts.SENT, PAGE: go_doubts.PAGE}
    return linked.doubts.question(steps, vague, kinds.get(steps[-1].what))


DROPS = frozenset(
    (
        *(
            "net/http.Request.Context",
            "net/http.Request.Method",
            "net/http.Request.TLS",
        ),
        *("net/http.Request.ParseForm", "net/http.Request.ParseMultipartForm"),
        *("strings.Contains", "strings.HasPrefix", "strings.HasSuffix", "errors.New"),
        *("crypto/sha256.Sum256", "crypto/md5.Sum", "crypto/sha1.Sum"),
        *("golang.org/x/crypto/bcrypt.GenerateFromPassword", "hash.Hash.Sum"),
        *("os.Getenv", "os.LookupEnv", "os.ReadFile", "os.Open", "os.Create"),
        *("os.File.Name", "os.File.Stat"),
        *("os.Stat", "os.Lstat", "os.OpenFile", "io/ioutil.ReadFile", "os.ReadDir"),
        *("github.com/google/uuid.Parse", "github.com/google/uuid.MustParse"),
        *("time.Parse", "net.ParseIP", "github.com/golang-jwt/jwt.Parse"),
        *("github.com/golang-jwt/jwt.ParseWithClaims", f"{GIN}.Get", f"{GIN}.MustGet"),
        *(f"{GIN}.GetString", f"{GIN}.GetInt", f"{GIN}.ClientIP", f"{ECHO}.Get"),
        *("context.Context.Value", f"{ECHO}.RealIP", f"{FIBER}.IP", f"{FIBER}.Locals"),
        *("net/http.Client.Do", "*.Open", "*.Stat", "net/http.Client.CheckRedirect"),
        *("golang.org/x/oauth2.Config.Exchange", "io/fs.ReadFile", "strings.Count"),
        *("image.DecodeConfig", "image.Decode", "net/http.DetectContentType"),
        *("fmt.Errorf", "github.com/pkg/errors.New", "github.com/pkg/errors.Wrap"),
        *("net/http.Request.WithContext", "net/http.Request.Clone"),
        # Conditions of query builders, which send the value apart from the text.
        *(f"*.{name}" for name in "Eq Neq NotEq Gt Gte Lt Lte Like ILike".split()),
        *("github.com/doug-martin/goqu.Ex{}", "github.com/doug-martin/goqu.V"),
    )
)

# Libraries that hand on what they get, as their rules above expect.
KNOWN = (
    *("golang.org/x/", GIN.rpartition(".")[0], ECHO.rpartition(".")[0], CHI),
    *(FIBER.rpartition(".")[0], "github.com/gorilla/", ROUTER, "github.com/samber/lo"),
    *("gorm.io/", "github.com/jinzhu/", "github.com/jmoiron/", "github.com/jackc/"),
    *("github.com/pkg/errors", "github.com/spf13/cast", "github.com/goccy/"),
    *("github.com/json-iterator/", "github.com/mitchellh/", "gopkg.in/yaml"),
    *("github.com/go-resty/", "github.com/spf13/afero"),
)


STANDARD = tuple(
    "archive/ bufio. builtin. bytes. context. embed. encoding/ errors. fmt. html io maps. "
    "mime net os path reflect. regexp. slices. sort. strconv. strings. text/ unicode "
    "unique.".split()
)


def vague(name):
    """The standard library has no dot in the first part of its names."""
    if name.startswith("golang.org/x/oauth2"):
        return True  # answers of another server
    return name.startswith("?") or (
        "." in name.partition("/")[0] and "/" in name and not name.startswith(KNOWN)
    )


MAKES = re.compile(
    r"(?i)(?:new|make|create|build|init|open|start|begin|from|with|parse)"
)


def shared(name):
    """What makes an object says so by its name in Go, as in NewQuery."""
    return not MAKES.match(name.rpartition(".")[2])


RULES = Rules(
    "go",
    sources=SOURCES,
    sinks=tables(),
    cleaners=CLEANERS,
    guards=GUARDS,
    drops=DROPS,
    apart=True,
    closed=True,
    shared=shared,
    vague=vague,
    # What such a call gets as text is a sink of its own. The rest goes in as a value.
    builders=(f"{SQUIRREL}.", "xorm.io/builder."),
    # A method of an object of which nothing is known, such as records.Find(id), gives
    # back something else than its arguments, unless its name says that it is a text.
    carries=frozenset(
        "String Text Bytes Format Sprintf Sprint Join Replace ReplaceAll Trim TrimSpace "
        "Lower Upper ToLower ToUpper Concat Append Render Execute Build Path URL".split()
    ),
    texts=(*STANDARD, *KNOWN),
    proves=proves,
    excused=excused,
    asks=asks,
    weighs=weighs,
)
