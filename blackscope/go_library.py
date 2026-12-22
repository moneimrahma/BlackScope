"""Types of common Go libraries, as far as following a value through them needs it.

Each line gives a function, method or field and the type of what it returns or holds.
Paths have no major version. A name that is not listed has an unknown type, and calls on
its result still say which library they belong to.
"""

HTTP = """
net/http.Request.URL = *net/url.URL
net/http.Request.Header = net/http.Header
net/http.Request.Trailer = net/http.Header
net/http.Request.Body = io.ReadCloser
net/http.Request.Form = net/url.Values
net/http.Request.PostForm = net/url.Values
net/http.Request.MultipartForm = *mime/multipart.Form
net/http.Request.Host = string
net/http.Request.Method = string
net/http.Request.RequestURI = string
net/http.Request.RemoteAddr = string
net/http.Request.TLS = *crypto/tls.ConnectionState
net/http.Request.Pattern = string
net/http.Request.Response = *net/http.Response
net/http.Request.FormValue = string
net/http.Request.PostFormValue = string
net/http.Request.PathValue = string
net/http.Request.Referer = string
net/http.Request.UserAgent = string
net/http.Request.BasicAuth = string, string, bool
net/http.Request.Cookie = *net/http.Cookie, error
net/http.Request.Cookies = []*net/http.Cookie
net/http.Request.CookiesNamed = []*net/http.Cookie
net/http.Request.Context = context.Context
net/http.Request.WithContext = *net/http.Request
net/http.Request.Clone = *net/http.Request
net/http.Request.FormFile = mime/multipart.File, *mime/multipart.FileHeader, error
net/http.Request.MultipartReader = *mime/multipart.Reader, error
net/http.Request.ParseForm = error
net/http.Request.ParseMultipartForm = error
net/http.Header.Get = string
net/http.Header.Values = []string
net/http.Header.Clone = net/http.Header
net/http.Cookie.Value = string
net/http.Cookie.Name = string
net/http.Cookie.Path = string
net/http.ResponseWriter.Header = net/http.Header
net/http.ResponseWriter.Write = int, error
net/http.Response.Body = io.ReadCloser
net/http.Response.Header = net/http.Header
net/http.Response.Request = *net/http.Outgoing
net/http.Response.Status = string
net/http.Response.StatusCode = int
net/http.NewRequest = *net/http.Outgoing, error
net/http.NewRequestWithContext = *net/http.Outgoing, error
net/http.Get = *net/http.Response, error
net/http.Head = *net/http.Response, error
net/http.Post = *net/http.Response, error
net/http.PostForm = *net/http.Response, error
net/http.Client.Get = *net/http.Response, error
net/http.Client.Head = *net/http.Response, error
net/http.Client.Post = *net/http.Response, error
net/http.Client.PostForm = *net/http.Response, error
net/http.Client.Do = *net/http.Response, error
net/http.Client.Transport = net/http.RoundTripper
net/http.DefaultClient = *net/http.Client
net/http.DefaultTransport = net/http.RoundTripper
net/http.DefaultServeMux = *net/http.ServeMux
net/http.Server.Handler = net/http.Handler
net/http.NewServeMux = *net/http.ServeMux
net/http.FileServer = net/http.Handler
net/http.FileServerFS = net/http.Handler
net/http.StripPrefix = net/http.Handler
net/http.TimeoutHandler = net/http.Handler
net/http.NotFoundHandler = net/http.Handler
net/http.RedirectHandler = net/http.Handler
net/http.MaxBytesHandler = net/http.Handler
net/http.MaxBytesReader = io.ReadCloser
net/http.FileSystem.Open = net/http.File, error
net/http.StatusText = string
net/http/httputil.NewSingleHostReverseProxy = *net/http/httputil.ReverseProxy
net/http/httputil.DumpRequest = []byte, error
net/http/httputil.ProxyRequest.In = *net/http.Request
net/http/httputil.ProxyRequest.Out = *net/http.Request
net/url.URL.Path = string
net/url.URL.RawPath = string
net/url.URL.RawQuery = string
net/url.URL.Host = string
net/url.URL.Scheme = string
net/url.URL.Opaque = string
net/url.URL.Fragment = string
net/url.URL.User = *net/url.Userinfo
net/url.URL.Query = net/url.Values
net/url.URL.Hostname = string
net/url.URL.Port = string
net/url.URL.String = string
net/url.URL.EscapedPath = string
net/url.URL.RequestURI = string
net/url.URL.IsAbs = bool
net/url.URL.Parse = *net/url.URL, error
net/url.URL.JoinPath = *net/url.URL
net/url.URL.ResolveReference = *net/url.URL
net/url.Values.Get = string
net/url.Values.Has = bool
net/url.Values.Encode = string
net/url.Parse = *net/url.URL, error
net/url.ParseRequestURI = *net/url.URL, error
net/url.ParseQuery = net/url.Values, error
net/url.JoinPath = string, error
net/url.QueryEscape = string
net/url.PathEscape = string
net/url.QueryUnescape = string, error
net/url.PathUnescape = string, error
mime/multipart.Form.File = map[string][]*mime/multipart.FileHeader
mime/multipart.Form.Value = map[string][]string
mime/multipart.FileHeader.Filename = string
mime/multipart.FileHeader.Size = int64
mime/multipart.FileHeader.Header = net/textproto.MIMEHeader
mime/multipart.FileHeader.Open = mime/multipart.File, error
mime/multipart.Reader.NextPart = *mime/multipart.Part, error
mime/multipart.Reader.ReadForm = *mime/multipart.Form, error
mime/multipart.Part.FileName = string
mime/multipart.Part.FormName = string
net/http/cgi.Handler.Path = string
"""

ROUTERS = """
github.com/go-chi/chi.NewRouter = *github.com/go-chi/chi.Mux
github.com/go-chi/chi.NewMux = *github.com/go-chi/chi.Mux
github.com/go-chi/chi.Mux.With = github.com/go-chi/chi.Router
github.com/go-chi/chi.Mux.Group = github.com/go-chi/chi.Router
github.com/go-chi/chi.Mux.Route = github.com/go-chi/chi.Router
github.com/go-chi/chi.Router.With = github.com/go-chi/chi.Router
github.com/go-chi/chi.Router.Group = github.com/go-chi/chi.Router
github.com/go-chi/chi.Router.Route = github.com/go-chi/chi.Router
github.com/go-chi/chi.URLParam = string
github.com/go-chi/chi.URLParamFromCtx = string
github.com/go-chi/chi.RouteContext = *github.com/go-chi/chi.Context
github.com/go-chi/chi.Context.URLParam = string
github.com/gorilla/mux.NewRouter = *github.com/gorilla/mux.Router
github.com/gorilla/mux.Vars = map[string]string
github.com/gorilla/mux.Router.Handle = *github.com/gorilla/mux.Route
github.com/gorilla/mux.Router.HandleFunc = *github.com/gorilla/mux.Route
github.com/gorilla/mux.Router.Methods = *github.com/gorilla/mux.Route
github.com/gorilla/mux.Router.Path = *github.com/gorilla/mux.Route
github.com/gorilla/mux.Router.PathPrefix = *github.com/gorilla/mux.Route
github.com/gorilla/mux.Router.Host = *github.com/gorilla/mux.Route
github.com/gorilla/mux.Router.Name = *github.com/gorilla/mux.Route
github.com/gorilla/mux.Router.NewRoute = *github.com/gorilla/mux.Route
github.com/gorilla/mux.Router.StrictSlash = *github.com/gorilla/mux.Router
github.com/gorilla/mux.Router.SkipClean = *github.com/gorilla/mux.Router
github.com/gorilla/mux.Router.UseEncodedPath = *github.com/gorilla/mux.Router
github.com/gorilla/mux.Route.Subrouter = *github.com/gorilla/mux.Router
github.com/gorilla/mux.Route.Methods = *github.com/gorilla/mux.Route
github.com/gorilla/mux.Route.Path = *github.com/gorilla/mux.Route
github.com/gorilla/mux.Route.PathPrefix = *github.com/gorilla/mux.Route
github.com/gorilla/mux.Route.Name = *github.com/gorilla/mux.Route
github.com/gorilla/mux.Route.Queries = *github.com/gorilla/mux.Route
github.com/gorilla/mux.Route.Headers = *github.com/gorilla/mux.Route
github.com/gorilla/mux.Route.Schemes = *github.com/gorilla/mux.Route
github.com/gorilla/mux.Route.Host = *github.com/gorilla/mux.Route
github.com/gorilla/mux.Route.MatcherFunc = *github.com/gorilla/mux.Route
github.com/gorilla/mux.Route.Handler = *github.com/gorilla/mux.Route
github.com/gorilla/mux.Route.HandlerFunc = *github.com/gorilla/mux.Route
github.com/julienschmidt/httprouter.New = *github.com/julienschmidt/httprouter.Router
github.com/julienschmidt/httprouter.Params.ByName = string
github.com/julienschmidt/httprouter.ParamsFromContext = github.com/julienschmidt/httprouter.Params
github.com/gorilla/sessions.Store.Get = *github.com/gorilla/sessions.Session, error
github.com/gorilla/sessions.CookieStore.Get = *github.com/gorilla/sessions.Session, error
github.com/gorilla/sessions.NewCookieStore = *github.com/gorilla/sessions.CookieStore
github.com/gorilla/sessions.CookieStore.Options = *github.com/gorilla/sessions.Options
github.com/gorilla/sessions.Session.Options = *github.com/gorilla/sessions.Options
github.com/gorilla/sessions.Session.Values = map[any]any
github.com/gorilla/websocket.Upgrader.Upgrade = *github.com/gorilla/websocket.Conn, error
github.com/gorilla/websocket.Conn.ReadMessage = int, []byte, error
"""

GIN = """
github.com/gin-gonic/gin.New = *github.com/gin-gonic/gin.Engine
github.com/gin-gonic/gin.Default = *github.com/gin-gonic/gin.Engine
github.com/gin-gonic/gin.Engine.Group = *github.com/gin-gonic/gin.RouterGroup
github.com/gin-gonic/gin.Engine.RouterGroup = github.com/gin-gonic/gin.RouterGroup
github.com/gin-gonic/gin.RouterGroup.Group = *github.com/gin-gonic/gin.RouterGroup
github.com/gin-gonic/gin.IRouter.Group = *github.com/gin-gonic/gin.RouterGroup
github.com/gin-gonic/gin.Engine.Use = *github.com/gin-gonic/gin.Engine
github.com/gin-gonic/gin.RouterGroup.Use = *github.com/gin-gonic/gin.RouterGroup
github.com/gin-gonic/gin.Context.Request = *net/http.Request
github.com/gin-gonic/gin.Context.Writer = github.com/gin-gonic/gin.ResponseWriter
github.com/gin-gonic/gin.Context.Params = github.com/gin-gonic/gin.Params
github.com/gin-gonic/gin.Context.Param = string
github.com/gin-gonic/gin.Context.Query = string
github.com/gin-gonic/gin.Context.DefaultQuery = string
github.com/gin-gonic/gin.Context.GetQuery = string, bool
github.com/gin-gonic/gin.Context.QueryArray = []string
github.com/gin-gonic/gin.Context.GetQueryArray = []string, bool
github.com/gin-gonic/gin.Context.QueryMap = map[string]string
github.com/gin-gonic/gin.Context.PostForm = string
github.com/gin-gonic/gin.Context.DefaultPostForm = string
github.com/gin-gonic/gin.Context.GetPostForm = string, bool
github.com/gin-gonic/gin.Context.PostFormArray = []string
github.com/gin-gonic/gin.Context.PostFormMap = map[string]string
github.com/gin-gonic/gin.Context.FormFile = *mime/multipart.FileHeader, error
github.com/gin-gonic/gin.Context.MultipartForm = *mime/multipart.Form, error
github.com/gin-gonic/gin.Context.GetHeader = string
github.com/gin-gonic/gin.Context.GetRawData = []byte, error
github.com/gin-gonic/gin.Context.Cookie = string, error
github.com/gin-gonic/gin.Context.ClientIP = string
github.com/gin-gonic/gin.Context.RemoteIP = string
github.com/gin-gonic/gin.Context.ContentType = string
github.com/gin-gonic/gin.Context.FullPath = string
github.com/gin-gonic/gin.Context.HandlerName = string
github.com/gin-gonic/gin.Context.Copy = *github.com/gin-gonic/gin.Context
github.com/gin-gonic/gin.Context.Get = any, bool
github.com/gin-gonic/gin.Context.MustGet = any
github.com/gin-gonic/gin.Context.GetString = string
github.com/gin-gonic/gin.Context.GetInt = int
github.com/gin-gonic/gin.Context.GetInt64 = int64
github.com/gin-gonic/gin.Context.GetUint = uint
github.com/gin-gonic/gin.Context.GetUint64 = uint64
github.com/gin-gonic/gin.Context.GetBool = bool
github.com/gin-gonic/gin.Context.Bind = error
github.com/gin-gonic/gin.Context.BindJSON = error
github.com/gin-gonic/gin.Context.ShouldBind = error
github.com/gin-gonic/gin.Context.ShouldBindJSON = error
github.com/gin-gonic/gin.Context.ShouldBindQuery = error
github.com/gin-gonic/gin.Context.ShouldBindUri = error
github.com/gin-gonic/gin.Context.Error = *github.com/gin-gonic/gin.Error
github.com/gin-gonic/gin.WrapF = github.com/gin-gonic/gin.HandlerFunc
github.com/gin-gonic/gin.WrapH = github.com/gin-gonic/gin.HandlerFunc
github.com/gin-gonic/gin.BasicAuth = github.com/gin-gonic/gin.HandlerFunc
github.com/gin-contrib/sessions.Default = github.com/gin-contrib/sessions.Session
"""

ECHO = """
github.com/labstack/echo.New = *github.com/labstack/echo.Echo
github.com/labstack/echo.Echo.Group = *github.com/labstack/echo.Group
github.com/labstack/echo.Group.Group = *github.com/labstack/echo.Group
github.com/labstack/echo.Echo.IPExtractor = github.com/labstack/echo.IPExtractor
github.com/labstack/echo.Context.Request = *net/http.Request
github.com/labstack/echo.Context.Echo = *github.com/labstack/echo.Echo
github.com/labstack/echo.Context.Response = *github.com/labstack/echo.Response
github.com/labstack/echo.Context.Param = string
github.com/labstack/echo.Context.ParamValues = []string
github.com/labstack/echo.Context.QueryParam = string
github.com/labstack/echo.Context.QueryParams = net/url.Values
github.com/labstack/echo.Context.QueryString = string
github.com/labstack/echo.Context.FormValue = string
github.com/labstack/echo.Context.FormParams = net/url.Values, error
github.com/labstack/echo.Context.FormFile = *mime/multipart.FileHeader, error
github.com/labstack/echo.Context.MultipartForm = *mime/multipart.Form, error
github.com/labstack/echo.Context.Cookie = *net/http.Cookie, error
github.com/labstack/echo.Context.Cookies = []*net/http.Cookie
github.com/labstack/echo.Context.RealIP = string
github.com/labstack/echo.Context.Path = string
github.com/labstack/echo.Context.Get = any
github.com/labstack/echo.Context.Bind = error
github.com/labstack/echo.Context.Validate = error
github.com/labstack/echo.Context.Scheme = string
github.com/labstack/echo.Response.Writer = net/http.ResponseWriter
github.com/labstack/echo.NewHTTPError = *github.com/labstack/echo.HTTPError
"""

FIBER = """
github.com/gofiber/fiber.New = *github.com/gofiber/fiber.App
github.com/gofiber/fiber.App.Group = github.com/gofiber/fiber.Router
github.com/gofiber/fiber.Router.Group = github.com/gofiber/fiber.Router
github.com/gofiber/fiber.App.Use = github.com/gofiber/fiber.Router
github.com/gofiber/fiber.Router.Use = github.com/gofiber/fiber.Router
github.com/gofiber/fiber.Ctx.Params = string
github.com/gofiber/fiber.Ctx.ParamsInt = int, error
github.com/gofiber/fiber.Ctx.Query = string
github.com/gofiber/fiber.Ctx.QueryInt = int
github.com/gofiber/fiber.Ctx.QueryBool = bool
github.com/gofiber/fiber.Ctx.Queries = map[string]string
github.com/gofiber/fiber.Ctx.FormValue = string
github.com/gofiber/fiber.Ctx.FormFile = *mime/multipart.FileHeader, error
github.com/gofiber/fiber.Ctx.MultipartForm = *mime/multipart.Form, error
github.com/gofiber/fiber.Ctx.Get = string
github.com/gofiber/fiber.Ctx.Cookies = string
github.com/gofiber/fiber.Ctx.Body = []byte
github.com/gofiber/fiber.Ctx.BodyRaw = []byte
github.com/gofiber/fiber.Ctx.IP = string
github.com/gofiber/fiber.Ctx.IPs = []string
github.com/gofiber/fiber.Ctx.Hostname = string
github.com/gofiber/fiber.Ctx.Path = string
github.com/gofiber/fiber.Ctx.OriginalURL = string
github.com/gofiber/fiber.Ctx.Locals = any
github.com/gofiber/fiber.Ctx.Status = *github.com/gofiber/fiber.Ctx
github.com/gofiber/fiber.Ctx.BodyParser = error
github.com/gofiber/fiber.Ctx.QueryParser = error
"""

DATABASES = """
database/sql.Open = *database/sql.DB, error
database/sql.OpenDB = *database/sql.DB
database/sql.DB.Query = *database/sql.Rows, error
database/sql.DB.QueryContext = *database/sql.Rows, error
database/sql.DB.QueryRow = *database/sql.Row
database/sql.DB.QueryRowContext = *database/sql.Row
database/sql.DB.Exec = database/sql.Result, error
database/sql.DB.ExecContext = database/sql.Result, error
database/sql.DB.Prepare = *database/sql.Stmt, error
database/sql.DB.PrepareContext = *database/sql.Stmt, error
database/sql.DB.Begin = *database/sql.Tx, error
database/sql.DB.BeginTx = *database/sql.Tx, error
database/sql.DB.Conn = *database/sql.Conn, error
database/sql.Conn.BeginTx = *database/sql.Tx, error
database/sql.Conn.QueryContext = *database/sql.Rows, error
database/sql.Conn.QueryRowContext = *database/sql.Row
database/sql.Conn.ExecContext = database/sql.Result, error
database/sql.Conn.PrepareContext = *database/sql.Stmt, error
database/sql.Tx.Query = *database/sql.Rows, error
database/sql.Tx.QueryContext = *database/sql.Rows, error
database/sql.Tx.QueryRow = *database/sql.Row
database/sql.Tx.QueryRowContext = *database/sql.Row
database/sql.Tx.Exec = database/sql.Result, error
database/sql.Tx.ExecContext = database/sql.Result, error
database/sql.Tx.Prepare = *database/sql.Stmt, error
database/sql.Tx.PrepareContext = *database/sql.Stmt, error
database/sql.Stmt.Query = *database/sql.Rows, error
database/sql.Stmt.QueryContext = *database/sql.Rows, error
database/sql.Stmt.QueryRow = *database/sql.Row
database/sql.Stmt.QueryRowContext = *database/sql.Row
database/sql.Stmt.Exec = database/sql.Result, error
database/sql.Stmt.ExecContext = database/sql.Result, error
database/sql.Result.LastInsertId = int64, error
database/sql.Result.RowsAffected = int64, error
database/sql.Rows.Columns = []string, error
database/sql.NullString.String = string
github.com/jmoiron/sqlx.Open = *github.com/jmoiron/sqlx.DB, error
github.com/jmoiron/sqlx.Connect = *github.com/jmoiron/sqlx.DB, error
github.com/jmoiron/sqlx.ConnectContext = *github.com/jmoiron/sqlx.DB, error
github.com/jmoiron/sqlx.MustConnect = *github.com/jmoiron/sqlx.DB
github.com/jmoiron/sqlx.MustOpen = *github.com/jmoiron/sqlx.DB
github.com/jmoiron/sqlx.NewDb = *github.com/jmoiron/sqlx.DB
github.com/jmoiron/sqlx.In = string, []any, error
github.com/jmoiron/sqlx.Named = string, []any, error
github.com/jmoiron/sqlx.Rebind = string
github.com/jmoiron/sqlx.DB.Rebind = string
github.com/jmoiron/sqlx.Tx.Rebind = string
github.com/jmoiron/sqlx.DB.Beginx = *github.com/jmoiron/sqlx.Tx, error
github.com/jmoiron/sqlx.DB.BeginTxx = *github.com/jmoiron/sqlx.Tx, error
github.com/jmoiron/sqlx.DB.MustBegin = *github.com/jmoiron/sqlx.Tx
github.com/jmoiron/sqlx.DB.Queryx = *github.com/jmoiron/sqlx.Rows, error
github.com/jmoiron/sqlx.DB.QueryxContext = *github.com/jmoiron/sqlx.Rows, error
github.com/jmoiron/sqlx.DB.QueryRowx = *github.com/jmoiron/sqlx.Row
github.com/jmoiron/sqlx.DB.QueryRowxContext = *github.com/jmoiron/sqlx.Row
github.com/jmoiron/sqlx.DB.NamedQuery = *github.com/jmoiron/sqlx.Rows, error
github.com/jmoiron/sqlx.DB.Preparex = *github.com/jmoiron/sqlx.Stmt, error
github.com/jmoiron/sqlx.DB.PrepareNamed = *github.com/jmoiron/sqlx.NamedStmt, error
github.com/jmoiron/sqlx.DB.Unsafe = *github.com/jmoiron/sqlx.DB
github.com/jmoiron/sqlx.Tx.Queryx = *github.com/jmoiron/sqlx.Rows, error
github.com/jmoiron/sqlx.Tx.QueryRowx = *github.com/jmoiron/sqlx.Row
github.com/jmoiron/sqlx.Tx.Preparex = *github.com/jmoiron/sqlx.Stmt, error
github.com/jackc/pgx.Connect = *github.com/jackc/pgx.Conn, error
github.com/jackc/pgx.Conn.Begin = github.com/jackc/pgx.Tx, error
github.com/jackc/pgx.Conn.BeginTx = github.com/jackc/pgx.Tx, error
github.com/jackc/pgx.Conn.Query = github.com/jackc/pgx.Rows, error
github.com/jackc/pgx.Conn.QueryRow = github.com/jackc/pgx.Row
github.com/jackc/pgx.Tx.Query = github.com/jackc/pgx.Rows, error
github.com/jackc/pgx.Tx.QueryRow = github.com/jackc/pgx.Row
github.com/jackc/pgx/pgxpool.New = *github.com/jackc/pgx/pgxpool.Pool, error
github.com/jackc/pgx/pgxpool.NewWithConfig = *github.com/jackc/pgx/pgxpool.Pool, error
github.com/jackc/pgx/pgxpool.Connect = *github.com/jackc/pgx/pgxpool.Pool, error
github.com/jackc/pgx/pgxpool.ConnectConfig = *github.com/jackc/pgx/pgxpool.Pool, error
github.com/jackc/pgx/pgxpool.Pool.Acquire = *github.com/jackc/pgx/pgxpool.Conn, error
github.com/jackc/pgx/pgxpool.Pool.Begin = github.com/jackc/pgx.Tx, error
github.com/jackc/pgx/pgxpool.Pool.BeginTx = github.com/jackc/pgx.Tx, error
github.com/jackc/pgx/pgxpool.Pool.Query = github.com/jackc/pgx.Rows, error
github.com/jackc/pgx/pgxpool.Pool.QueryRow = github.com/jackc/pgx.Row
gorm.io/gorm.Open = *gorm.io/gorm.DB, error
gorm.io/gorm.DB.Error = error
gorm.io/gorm.DB.RowsAffected = int64
gorm.io/gorm.DB.DB = *database/sql.DB, error
gorm.io/gorm.DB.Rows = *database/sql.Rows, error
gorm.io/gorm.DB.Row = *database/sql.Row
gorm.io/gorm.DB.Transaction = error
gorm.io/gorm.DB.AutoMigrate = error
gorm.io/gorm.DB.Statement = *gorm.io/gorm.Statement
github.com/jinzhu/gorm.Open = *github.com/jinzhu/gorm.DB, error
github.com/jinzhu/gorm.DB.Error = error
github.com/jinzhu/gorm.DB.RowsAffected = int64
github.com/jinzhu/gorm.DB.DB = *database/sql.DB
github.com/jinzhu/gorm.DB.Rows = *database/sql.Rows, error
github.com/jinzhu/gorm.DB.Row = *database/sql.Row
xorm.io/xorm.NewEngine = *xorm.io/xorm.Engine, error
xorm.io/xorm.Engine.NewSession = *xorm.io/xorm.Session
github.com/go-xorm/xorm.NewEngine = *github.com/go-xorm/xorm.Engine, error
github.com/go-xorm/xorm.Engine.NewSession = *github.com/go-xorm/xorm.Session
go.mongodb.org/mongo-driver/mongo.Connect = *go.mongodb.org/mongo-driver/mongo.Client, error
go.mongodb.org/mongo-driver/mongo.Client.Database = *go.mongodb.org/mongo-driver/mongo.Database
go.mongodb.org/mongo-driver/mongo.Database.Collection = *go.mongodb.org/mongo-driver/mongo.Collection
"""

SYSTEM = """
os.Open = *os.File, error
os.OpenFile = *os.File, error
os.Create = *os.File, error
os.CreateTemp = *os.File, error
os.MkdirTemp = string, error
os.ReadFile = []byte, error
os.ReadDir = []os.DirEntry, error
os.Stat = os.FileInfo, error
os.Lstat = os.FileInfo, error
os.Getenv = string
os.LookupEnv = string, bool
os.Getwd = string, error
os.Hostname = string, error
os.TempDir = string
os.UserHomeDir = string, error
os.Args = []string
os.Stdout = *os.File
os.Stderr = *os.File
os.Stdin = *os.File
os.DirFS = io/fs.FS
os.OpenRoot = *os.Root, error
os.Root.Open = *os.File, error
os.Root.OpenFile = *os.File, error
os.Root.Create = *os.File, error
os.File.Name = string
os.File.Stat = os.FileInfo, error
os.FileInfo.Name = string
os.FileInfo.Size = int64
os.DirEntry.Name = string
os/exec.Command = *os/exec.Cmd
os/exec.CommandContext = *os/exec.Cmd
os/exec.LookPath = string, error
os/exec.Cmd.Args = []string
os/exec.Cmd.Path = string
os/exec.Cmd.Env = []string
os/exec.Cmd.Dir = string
os/exec.Cmd.Output = []byte, error
os/exec.Cmd.CombinedOutput = []byte, error
os/exec.Cmd.StdoutPipe = io.ReadCloser, error
io/ioutil.ReadFile = []byte, error
io/ioutil.ReadAll = []byte, error
io/ioutil.TempDir = string, error
io/ioutil.TempFile = *os.File, error
io/ioutil.ReadDir = []os.FileInfo, error
io.ReadAll = []byte, error
io.TeeReader = io.Reader
io.LimitReader = io.Reader
io.MultiReader = io.Reader
io.NopCloser = io.ReadCloser
bufio.NewReader = *bufio.Reader
bufio.NewWriter = *bufio.Writer
bufio.NewScanner = *bufio.Scanner
bufio.Reader.ReadString = string, error
bufio.Reader.ReadLine = []byte, bool, error
bufio.Scanner.Text = string
bufio.Scanner.Bytes = []byte
bytes.NewReader = *bytes.Reader
bytes.NewBuffer = *bytes.Buffer
bytes.NewBufferString = *bytes.Buffer
bytes.Buffer.String = string
bytes.Buffer.Bytes = []byte
bytes.TrimSpace = []byte
strings.NewReader = *strings.Reader
strings.NewReplacer = *strings.Replacer
strings.Replacer.Replace = string
strings.Builder.String = string
strings.Split = []string
strings.SplitN = []string
strings.SplitAfter = []string
strings.Fields = []string
strings.Join = string
strings.Replace = string
strings.ReplaceAll = string
strings.Trim = string
strings.TrimSpace = string
strings.TrimPrefix = string
strings.TrimSuffix = string
strings.TrimLeft = string
strings.TrimRight = string
strings.ToLower = string
strings.ToUpper = string
strings.Title = string
strings.Repeat = string
strings.Map = string
strings.Cut = string, string, bool
strings.CutPrefix = string, bool
strings.CutSuffix = string, bool
strings.Contains = bool
strings.HasPrefix = bool
strings.HasSuffix = bool
strings.EqualFold = bool
strings.Index = int
strings.LastIndex = int
strings.Count = int
fmt.Sprintf = string
fmt.Sprint = string
fmt.Sprintln = string
fmt.Errorf = error
errors.New = error
errors.Is = bool
errors.As = bool
strconv.Atoi = int, error
strconv.Itoa = string
strconv.Quote = string
strconv.ParseInt = int64, error
strconv.ParseUint = uint64, error
strconv.ParseFloat = float64, error
strconv.ParseBool = bool, error
strconv.FormatInt = string
strconv.FormatUint = string
strconv.FormatBool = string
strconv.FormatFloat = string
path.Join = string
path.Clean = string
path.Base = string
path.Dir = string
path.Ext = string
path.Split = string, string
path/filepath.Join = string
path/filepath.Clean = string
path/filepath.Base = string
path/filepath.Dir = string
path/filepath.Ext = string
path/filepath.Abs = string, error
path/filepath.Rel = string, error
path/filepath.EvalSymlinks = string, error
path/filepath.FromSlash = string
path/filepath.ToSlash = string
path/filepath.Split = string, string
path/filepath.IsLocal = bool
path/filepath.Localize = string, error
path/filepath.Glob = []string, error
archive/zip.OpenReader = *archive/zip.ReadCloser, error
archive/zip.NewReader = *archive/zip.Reader, error
archive/zip.Reader.File = []*archive/zip.File
archive/zip.ReadCloser.File = []*archive/zip.File
archive/zip.ReadCloser.Reader = archive/zip.Reader
archive/zip.File.Name = string
archive/zip.File.FileHeader = archive/zip.FileHeader
archive/zip.FileHeader.Name = string
archive/zip.File.Open = io.ReadCloser, error
archive/zip.File.FileInfo = os.FileInfo
archive/zip.File.Mode = os.FileMode
archive/tar.NewReader = *archive/tar.Reader
archive/tar.Reader.Next = *archive/tar.Header, error
archive/tar.Header.Name = string
archive/tar.Header.Linkname = string
archive/tar.Header.Typeflag = byte
archive/tar.Header.FileInfo = os.FileInfo
compress/gzip.NewReader = *compress/gzip.Reader, error
encoding/json.NewDecoder = *encoding/json.Decoder
encoding/json.NewEncoder = *encoding/json.Encoder
encoding/json.Marshal = []byte, error
encoding/json.MarshalIndent = []byte, error
encoding/json.Unmarshal = error
encoding/json.Decoder.Decode = error
encoding/xml.NewDecoder = *encoding/xml.Decoder
encoding/gob.NewDecoder = *encoding/gob.Decoder
encoding/hex.EncodeToString = string
encoding/hex.DecodeString = []byte, error
encoding/base64.StdEncoding = *encoding/base64.Encoding
encoding/base64.URLEncoding = *encoding/base64.Encoding
encoding/base64.RawURLEncoding = *encoding/base64.Encoding
encoding/base64.RawStdEncoding = *encoding/base64.Encoding
encoding/base64.Encoding.EncodeToString = string
encoding/base64.Encoding.DecodeString = []byte, error
html/template.New = *html/template.Template
html/template.Must = *html/template.Template
html/template.ParseFiles = *html/template.Template, error
html/template.ParseGlob = *html/template.Template, error
html/template.ParseFS = *html/template.Template, error
html/template.HTMLEscapeString = string
html/template.JSEscapeString = string
html/template.URLQueryEscaper = string
html/template.Template.New = *html/template.Template
html/template.Template.Lookup = *html/template.Template
html/template.Template.Funcs = *html/template.Template
html/template.Template.Option = *html/template.Template
html/template.Template.Delims = *html/template.Template
html/template.Template.Parse = *html/template.Template, error
html/template.Template.ParseFiles = *html/template.Template, error
html/template.Template.ParseGlob = *html/template.Template, error
html/template.Template.ParseFS = *html/template.Template, error
html/template.Template.Clone = *html/template.Template, error
html/template.Template.Execute = error
html/template.Template.ExecuteTemplate = error
text/template.New = *text/template.Template
text/template.Must = *text/template.Template
text/template.ParseFiles = *text/template.Template, error
text/template.ParseGlob = *text/template.Template, error
text/template.ParseFS = *text/template.Template, error
text/template.HTMLEscapeString = string
text/template.Template.New = *text/template.Template
text/template.Template.Lookup = *text/template.Template
text/template.Template.Funcs = *text/template.Template
text/template.Template.Option = *text/template.Template
text/template.Template.Delims = *text/template.Template
text/template.Template.Parse = *text/template.Template, error
text/template.Template.ParseFiles = *text/template.Template, error
text/template.Template.Clone = *text/template.Template, error
text/template.Template.Execute = error
text/template.Template.ExecuteTemplate = error
html.EscapeString = string
html.UnescapeString = string
regexp.MustCompile = *regexp.Regexp
regexp.Compile = *regexp.Regexp, error
regexp.MatchString = bool, error
regexp.Regexp.MatchString = bool
regexp.Regexp.ReplaceAllString = string
regexp.Regexp.FindString = string
regexp.Regexp.FindStringSubmatch = []string
regexp.Regexp.FindAllString = []string
time.Now = time.Time
time.Parse = time.Time, error
time.ParseDuration = time.Duration, error
time.Time.Unix = int64
time.Time.UnixNano = int64
time.Time.UnixMilli = int64
time.Time.Format = string
time.Time.String = string
time.Time.Add = time.Time
time.Time.AddDate = time.Time
time.Time.UTC = time.Time
time.Time.Sub = time.Duration
time.Since = time.Duration
context.Background = context.Context
context.TODO = context.Context
context.WithValue = context.Context
context.WithTimeout = context.Context, context.CancelFunc
context.WithCancel = context.Context, context.CancelFunc
context.WithDeadline = context.Context, context.CancelFunc
context.Context.Value = any
context.Context.Err = error
net.SplitHostPort = string, string, error
net.JoinHostPort = string
net.ParseIP = net.IP
net.LookupIP = []net.IP, error
net.LookupHost = []string, error
net.LookupAddr = []string, error
net.Dial = net.Conn, error
net.DialTimeout = net.Conn, error
net.Listen = net.Listener, error
net.Conn.RemoteAddr = net.Addr
net.Addr.String = string
net.IP.String = string
crypto/tls.Dial = *crypto/tls.Conn, error
crypto/sha256.Sum256 = []byte
crypto/hmac.New = hash.Hash
crypto/hmac.Equal = bool
crypto/subtle.ConstantTimeCompare = int
math/rand.New = *math/rand.Rand
math/rand.NewSource = math/rand.Source
math/rand.Int = int
math/rand.Intn = int
math/rand.Int63 = int64
math/rand.Int63n = int64
math/rand.Int31 = int32
math/rand.Int31n = int32
math/rand.Uint32 = uint32
math/rand.Float64 = float64
math/rand.IntN = int
math/rand.N = int
math/rand.Perm = []int
math/rand.Rand.Int = int
math/rand.Rand.Intn = int
math/rand.Rand.Int63 = int64
math/rand.Rand.Perm = []int
github.com/google/uuid.New = github.com/google/uuid.UUID
github.com/google/uuid.NewString = string
github.com/google/uuid.Parse = github.com/google/uuid.UUID, error
github.com/google/uuid.UUID.String = string
github.com/golang-jwt/jwt.Parse = *github.com/golang-jwt/jwt.Token, error
github.com/golang-jwt/jwt.ParseWithClaims = *github.com/golang-jwt/jwt.Token, error
github.com/golang-jwt/jwt.Token.Claims = github.com/golang-jwt/jwt.Claims
github.com/golang-jwt/jwt.Token.Valid = bool
github.com/golang-jwt/jwt.NewParser = *github.com/golang-jwt/jwt.Parser
github.com/golang-jwt/jwt.Parser.ParseUnverified = *github.com/golang-jwt/jwt.Token, []string, error
github.com/dgrijalva/jwt-go.Parse = *github.com/dgrijalva/jwt-go.Token, error
github.com/dgrijalva/jwt-go.ParseWithClaims = *github.com/dgrijalva/jwt-go.Token, error
github.com/dgrijalva/jwt-go.Token.Claims = github.com/dgrijalva/jwt-go.Claims
github.com/dgrijalva/jwt-go.Token.Valid = bool
github.com/microcosm-cc/bluemonday.UGCPolicy = *github.com/microcosm-cc/bluemonday.Policy
github.com/microcosm-cc/bluemonday.StrictPolicy = *github.com/microcosm-cc/bluemonday.Policy
github.com/microcosm-cc/bluemonday.Policy.Sanitize = string
github.com/microcosm-cc/bluemonday.Policy.SanitizeBytes = []byte
"""

# A type of a library that has all methods of another one.
SAME = {
    "github.com/jmoiron/sqlx.DB": "database/sql.DB",
    "github.com/jmoiron/sqlx.Tx": "database/sql.Tx",
    "github.com/jmoiron/sqlx.Rows": "database/sql.Rows",
    "github.com/jmoiron/sqlx.Row": "database/sql.Row",
    "github.com/gin-gonic/gin.ResponseWriter": "net/http.ResponseWriter",
    "github.com/gin-gonic/gin.Engine": "github.com/gin-gonic/gin.RouterGroup",
    "github.com/gin-gonic/gin.IRouter": "github.com/gin-gonic/gin.RouterGroup",
    "github.com/gin-gonic/gin.IRoutes": "github.com/gin-gonic/gin.RouterGroup",
    "github.com/go-chi/chi.Router": "github.com/go-chi/chi.Mux",
    "github.com/labstack/echo.Response": "net/http.ResponseWriter",
    "archive/zip.ReadCloser": "archive/zip.Reader",
    "archive/zip.File": "archive/zip.FileHeader",
    "mime/multipart.File": "io.ReadCloser",
    "github.com/jackc/pgx/pgxpool.Conn": "github.com/jackc/pgx.Conn",
    "net/textproto.MIMEHeader": "net/http.Header",
}
# Methods that return the object itself, so that a chain of calls keeps its type.
CHAINED = frozenset(
    (
        "gorm.io/gorm.DB",
        "github.com/jinzhu/gorm.DB",
        "xorm.io/xorm.Session",
        "github.com/go-xorm/xorm.Session",
    )
)
# Types of libraries that are maps or lists, with the type of an entry.
ENTRIES = {
    "net/http.Header": "[]string",
    "net/url.Values": "[]string",
    "net/textproto.MIMEHeader": "[]string",
    "github.com/gin-gonic/gin.Params": "github.com/gin-gonic/gin.Param",
    "github.com/gin-gonic/gin.H": "any",
    "github.com/julienschmidt/httprouter.Params": "github.com/julienschmidt/httprouter.Param",
}
# Functions of libraries that call a function they get, with the types of its parameters.
CALLBACKS = {
    "github.com/go-chi/chi.Mux.Route": ("github.com/go-chi/chi.Router",),
    "github.com/go-chi/chi.Mux.Group": ("github.com/go-chi/chi.Router",),
}


def _split(text):
    parts, level, start = [], 0, 0
    for i, char in enumerate(text):
        level += (char == "[") - (char == "]")
        if char == "," and not level:
            parts.append(text[start:i].strip())
            start = i + 1
    return [*parts, text[start:].strip()]


BASIC = frozenset(
    "any bool byte comparable complex64 complex128 error float32 float64 int int8 int16 "
    "int32 int64 rune string uint uint8 uint16 uint32 uint64 uintptr".split()
)


def shape(text):
    """The type that is written in the tables above, see go_types."""
    if text.startswith("*"):
        return ("pointer", shape(text[1:]))
    if text.startswith("[]"):
        return ("list", shape(text[2:]))
    if text.startswith("map["):
        end = text.index("]")
        return ("map", shape(text[4:end]), shape(text[end + 1 :]))
    return ("basic", text) if text in BASIC else ("named", text, ())


def _table():
    found = {}
    for text in (HTTP, ROUTERS, GIN, ECHO, FIBER, DATABASES, SYSTEM):
        for line in text.strip().split("\n"):
            name, _, kinds = line.partition(" = ")
            shapes = [shape(kind) for kind in _split(kinds)]
            found[name] = shapes[0] if len(shapes) == 1 else ("tuple", *shapes)
    # A request that the program itself sends holds nothing from a visitor.
    for name in [n for n in found if n.startswith("net/http.Request.")]:
        found[name.replace(".Request.", ".Outgoing.")] = found[name]
    return found


TYPES = _table()
ITEMS = {name: shape(text) for name, text in ENTRIES.items()}


def member(kind, name):
    """The full name of a method or field of a library type, and its type."""
    for _ in range(3):
        full = f"{kind}.{name}"
        if full in TYPES:
            return full, TYPES[full]
        if kind not in SAME:
            break
        kind = SAME[kind]
    return None
