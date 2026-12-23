"""Fixes for Go, Java and files that are not code, by the names in weakness_advice.

The key of a fix is a library, a framework, a language, or for files the kind of
setting, such as "docker.user". Hosts under example.com stand for those of the project.
"""

from .weakness_fix import fix

PKG = "https://pkg.go.dev/"
JAVA = "https://docs.oracle.com/en/java/javase/25/docs/api/"
SERVLET = "https://jakarta.ee/specifications/servlet/6.1/apidocs/jakarta.servlet/jakarta/servlet/http/"
SPRING = "https://docs.spring.io/spring-"
BOOT = SPRING + "boot/"
SECURITY = SPRING + "security/reference/servlet/"
FRAMEWORK = SPRING + "framework/reference/"
DOCKER = "https://docs.docker.com/"
FIREBASE = "https://firebase.google.com/docs/"
SOURCES = {
    "go-injection": ("Go, SQL injection", "https://go.dev/doc/database/sql-injection"),
    "gorm": ("GORM, security", "https://gorm.io/docs/security.html"),
    "go-exec": ("Go, os/exec", PKG + "os/exec"),
    "go-root": ("Go, os.Root", "https://go.dev/blog/osroot"),
    "go-http": ("Go, net/http", PKG + "net/http"),
    "go-template": ("Go, html/template", PKG + "html/template"),
    "go-hmac": ("Go, crypto/hmac", PKG + "crypto/hmac"),
    "go-rand": ("Go, crypto/rand", PKG + "crypto/rand"),
    "go-xml": ("Go, encoding/xml", PKG + "encoding/xml"),
    "go-json": ("Go, encoding/json", PKG + "encoding/json"),
    "go-url": ("Go, net/url", PKG + "net/url"),
    "go-os": ("Go, os", PKG + "os"),
    "go-tls-config": ("Go, crypto/tls", PKG + "crypto/tls"),
    "go-sql": ("Go, database/sql", PKG + "database/sql"),
    "go-modules": (
        "Go, managing dependencies",
        "https://go.dev/doc/modules/managing-dependencies",
    ),
    "go-jwt": ("golang-jwt 5", PKG + "github.com/golang-jwt/jwt/v5"),
    "chi": ("chi 5, middleware", PKG + "github.com/go-chi/chi/v5/middleware"),
    "gin": ("Gin", PKG + "github.com/gin-gonic/gin"),
    "gin-proxies": (
        "Gin, trusted proxies",
        "https://gin-gonic.com/en/docs/server-config/trusted-proxies/",
    ),
    "echo-address": ("Echo, IP address", "https://echo.labstack.com/guide/ip-address/"),
    "java-statement": (
        "Java 25, PreparedStatement",
        JAVA + "java.sql/java/sql/PreparedStatement.html",
    ),
    "java-process": (
        "Java 25, ProcessBuilder",
        JAVA + "java.base/java/lang/ProcessBuilder.html",
    ),
    "java-path": ("Java 25, Path", JAVA + "java.base/java/nio/file/Path.html"),
    "java-filter": (
        "Java 25, ObjectInputFilter",
        JAVA + "java.base/java/io/ObjectInputFilter.html",
    ),
    "java-xml": (
        "Java 25, DocumentBuilderFactory",
        JAVA + "java.xml/javax/xml/parsers/DocumentBuilderFactory.html",
    ),
    "java-random": (
        "Java 25, SecureRandom",
        JAVA + "java.base/java/security/SecureRandom.html",
    ),
    "java-digest": (
        "Java 25, MessageDigest",
        JAVA + "java.base/java/security/MessageDigest.html",
    ),
    "java-mac": ("Java 25, Mac", JAVA + "java.base/javax/crypto/Mac.html"),
    "servlet-request": (
        "Jakarta Servlet 6.1, HttpServletRequest",
        SERVLET + "HttpServletRequest.html",
    ),
    "servlet-cookie": ("Jakarta Servlet 6.1, Cookie", SERVLET + "Cookie.html"),
    "java-http": (
        "Java 25, HttpClient",
        JAVA + "java.net.http/java/net/http/HttpClient.html",
    ),
    "java-uri": ("Java 25, URI", JAVA + "java.base/java/net/URI.html"),
    "spring-jdbc": ("Spring, JDBC", FRAMEWORK + "data-access/jdbc/core.html"),
    "mybatis": (
        "MyBatis, mapper files",
        "https://mybatis.org/mybatis-3/sqlmap-xml.html",
    ),
    "spring-expressions": (
        "Spring, expressions",
        FRAMEWORK + "core/expressions/evaluation.html",
    ),
    "spring-binding": (
        "Spring, data binding",
        FRAMEWORK + "core/validation/data-binding.html",
    ),
    "spring-escape": (
        "Spring, HtmlUtils",
        SPRING
        + "framework/docs/current/javadoc-api/org/springframework/web/util/HtmlUtils.html",
    ),
    "spring-requests": (
        "Spring Security, requests",
        SECURITY + "authorization/authorize-http-requests.html",
    ),
    "spring-methods": (
        "Spring Security, methods",
        SECURITY + "authorization/method-security.html",
    ),
    "spring-jwt": (
        "Spring Security, JWT",
        SECURITY + "oauth2/resource-server/jwt.html",
    ),
    "spring-csrf": ("Spring Security, CSRF", SECURITY + "exploits/csrf.html"),
    "spring-headers": ("Spring Security, headers", SECURITY + "exploits/headers.html"),
    "spring-cors": ("Spring Security, CORS", SECURITY + "integrations/cors.html"),
    "spring-properties": (
        "Spring Boot, application properties",
        BOOT + "appendix/application-properties/index.html",
    ),
    "spring-proxy": ("Spring Boot, web server", BOOT + "how-to/webserver.html"),
    "spring-actuator": (
        "Spring Boot, actuator endpoints",
        BOOT + "reference/actuator/endpoints.html",
    ),
    "thymeleaf": (
        "Thymeleaf 3.1",
        "https://www.thymeleaf.org/doc/tutorials/3.1/usingthymeleaf.html",
    ),
    "supabase-rls": (
        "Supabase, row level security",
        "https://supabase.com/docs/guides/database/postgres/row-level-security",
    ),
    "supabase-storage": (
        "Supabase, access to storage",
        "https://supabase.com/docs/guides/storage/security/access-control",
    ),
    "firestore": (
        "Firestore, conditions in rules",
        FIREBASE + "firestore/security/rules-conditions",
    ),
    "firestore-structure": (
        "Firestore, structure of rules",
        FIREBASE + "firestore/security/rules-structure",
    ),
    "postgres-policy": (
        "PostgreSQL, CREATE POLICY",
        "https://www.postgresql.org/docs/current/sql-createpolicy.html",
    ),
    "firebase-open-rules": (
        "Firestore, rules that are too open",
        FIREBASE + "firestore/security/insecure-rules",
    ),
    "firebase-database": (
        "Firebase Realtime Database, rules",
        FIREBASE + "database/security/rules-conditions",
    ),
    "firebase-storage": (
        "Firebase Storage, rules",
        FIREBASE + "storage/security/rules-conditions",
    ),
    "docker-practices": (
        "Docker, best practices for images",
        DOCKER + "build/building/best-practices/",
    ),
    "docker-secrets": ("Docker, secrets in builds", DOCKER + "build/building/secrets/"),
    "docker-context": ("Docker, build context", DOCKER + "build/concepts/context/"),
    "docker-ports": (
        "Docker, publishing ports",
        DOCKER + "engine/network/port-publishing/",
    ),
    "docker-security": ("Docker, security", DOCKER + "engine/security/"),
    "compose-secrets": (
        "Docker Compose, secrets",
        DOCKER + "compose/how-tos/use-secrets/",
    ),
    "compose-services": (
        "Docker Compose, services",
        DOCKER + "reference/compose-file/services/",
    ),
    "supabase-functions": (
        "Supabase, sign-in for functions",
        "https://supabase.com/docs/guides/functions/auth",
    ),
    "supabase-advisors": (
        "Supabase, advisors",
        "https://supabase.com/docs/guides/observability/advisors",
    ),
    "fly": ("Fly.io, configuration", "https://docs.fly.io/reference/configuration"),
    "curl": ("curl", "https://curl.se/docs/manpage.html"),
    "nginx-map": (
        "nginx, ngx_http_map_module",
        "https://nginx.org/en/docs/http/ngx_http_map_module.html",
    ),
    "mdn-allow-origin": (
        "MDN, Access-Control-Allow-Origin",
        "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Access-Control-Allow-Origin",
    ),
    "vercel-settings": (
        "Vercel, vercel.json",
        "https://vercel.com/docs/project-configuration/vercel-json",
    ),
    "github-workflow": (
        "GitHub Actions, workflow syntax",
        "https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax",
    ),
    "docker-run": (
        "Docker, docker container run",
        DOCKER + "reference/cli/docker/container/run/",
    ),
    "postgres-image": (
        "PostgreSQL image",
        "https://github.com/docker-library/docs/blob/master/postgres/README.md",
    ),
    "actions-checkout": ("actions/checkout", "https://github.com/actions/checkout"),
    "puppeteer": ("Puppeteer, troubleshooting", "https://pptr.dev/troubleshooting"),
    "playwright-docker": ("Playwright, Docker", "https://playwright.dev/docs/docker"),
    "nginx-headers": (
        "nginx, ngx_http_headers_module",
        "https://nginx.org/en/docs/http/ngx_http_headers_module.html",
    ),
    "npm-audit": ("npm, audit", "https://docs.npmjs.com/cli/v11/commands/npm-audit/"),
    "npm-overrides": (
        "npm, overrides",
        "https://docs.npmjs.com/cli/v11/configuring-npm/package-json/",
    ),
    "pnpm-audit": ("pnpm, audit", "https://pnpm.io/cli/audit"),
    "yarn-audit": ("Yarn, npm audit", "https://yarnpkg.com/cli/npm/audit"),
    "bun-audit": ("Bun, audit", "https://bun.com/docs/pm/cli/audit"),
    "poetry": ("Poetry, commands", "https://python-poetry.org/docs/cli/"),
    "uv": ("uv, commands", "https://docs.astral.sh/uv/reference/cli/"),
    "pdm": ("PDM, dependencies", "https://pdm-project.org/en/latest/usage/dependency/"),
    "pipenv": ("Pipenv, commands", "https://pipenv.pypa.io/en/latest/commands.html"),
    "pip-audit": ("pip-audit", "https://github.com/pypa/pip-audit"),
    "maven": (
        "Maven, dependency mechanism",
        "https://maven.apache.org/guides/introduction/introduction-to-dependency-mechanism.html",
    ),
    "gradle": (
        "Gradle, dependency constraints",
        "https://docs.gradle.org/current/userguide/dependency_constraints.html",
    ),
}

GO_TARGET = """\
var site, _ = url.Parse("https://www.example.com/")

func localTarget(input string) string {
	target, err := site.Parse(input)
	if err != nil || target.Scheme != site.Scheme || target.Host != site.Host {
		return site.String()
	}
	return target.String()
}
"""
GO_SIGN_IN = "Write one middleware that checks the session, and put it around all private routes."

FIXES = {
    "use-query-parameters": {
        "gorm": fix(
            "Write ? in Where and give the values as further arguments. Order, Select, Group and similar functions take fixed text only.",
            """\
db.Where("title = ?", title).Find(&notes)
""",
            "gorm",
        ),
        "go": fix(
            "Put placeholders into the text and give the values as further arguments. PostgreSQL uses $1, MySQL and SQLite use ?.",
            """\
rows, err := db.QueryContext(ctx, "SELECT id, title FROM notes WHERE title = $1", title)
""",
            "go-injection",
        ),
        "spring": fix(
            "Use JdbcClient with named parameters. In @Query write :name, and do not build the text of a query.",
            """\
List<Note> notes = jdbcClient.sql("SELECT id, title FROM notes WHERE title = :title")
    .param("title", title)
    .query(Note.class)
    .list();
""",
            "spring-jdbc",
        ),
        "mybatis": fix(
            "Write #{ } in place of ${ }. MyBatis then uses a placeholder. ${ } puts the text into the command as it is. For a list use foreach. For the name of a column, choose from a fixed list with choose and when.",
            """\
<select id="findNotes" resultType="Note">
  SELECT id, title FROM notes WHERE id IN
  <foreach item="id" collection="ids" open="(" separator="," close=")">#{id}</foreach>
</select>
""",
            "mybatis",
        ),
        "java": fix(
            "Use PreparedStatement with ? and set the values. In JPA write :name and use setParameter.",
            """\
try (var statement = connection.prepareStatement("SELECT id, title FROM notes WHERE title = ?")) {
    statement.setString(1, title);
    try (var rows = statement.executeQuery()) { read(rows); }
}
""",
            "java-statement",
        ),
    },
    "allow-only-plain-values-in-filters": {
        "go": fix(
            "Read the body into a struct with fixed types and build the filter from its fields. Do not read it into bson.M or a map.",
            """\
var input struct{ Email string }
if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
	http.Error(w, "wrong input", http.StatusBadRequest)
	return
}
err := users.FindOne(ctx, bson.D{{Key: "email", Value: input.Email}}).Decode(&user)
""",
            "go-json",
            "mongodb-operators",
        ),
        "java": fix(
            "Read the body into a class with fixed types and build the filter from its fields. Do not parse input as a filter document.",
            """\
var user = users.find(Filters.eq("email", input.email())).first();
""",
            "mongodb-operators",
        ),
    },
    "stop-running-input-as-command": {
        "go": fix(
            "Give exec.CommandContext the program and each argument separately. Do not start sh -c.",
            """\
out, err := exec.CommandContext(ctx, "git", "log", "--oneline", "--", fileName).Output()
""",
            "go-exec",
        ),
        "java": fix(
            "Use ProcessBuilder with a separate text for each argument. Do not start sh -c or cmd /c.",
            """\
Process process = new ProcessBuilder("git", "log", "--oneline", "--", fileName).start();
""",
            "java-process",
        ),
    },
    "stop-running-input-as-code": {
        "spring": fix(
            "Do not parse input as an expression. If users really write conditions, use SimpleEvaluationContext, which gives no access to classes.",
            """\
var context = SimpleEvaluationContext.forReadOnlyDataBinding().build();
var value = parser.parseExpression(expression).getValue(context, order);
""",
            "spring-expressions",
        ),
        "java": fix(
            "Do not give input to a ScriptEngine or an expression language, and do not load a class by a name from input. Choose the action with a switch over fixed names.",
            """\
double result = switch (name) {
    case "sum" -> first + second;
    case "difference" -> first - second;
    default -> throw new IllegalArgumentException("Unknown action");
};
""",
            "spring-expressions",
        ),
        "go": fix(
            "Choose the action from a fixed map of functions.",
            "",
        ),
    },
    "keep-input-out-of-templates": {
        "go": fix(
            "Parse only templates of the project and give the input to Execute.",
            """\
var page = template.Must(template.ParseFiles("hello.html")) // html/template

err := page.Execute(w, map[string]string{"Name": r.URL.Query().Get("name")})
""",
            "go-template",
        ),
        "spring": fix(
            "Return a fixed name of a view and put the input into the model. An input in the name of the view can be run as an expression.",
            """\
@GetMapping("/hello")
String hello(@RequestParam String name, Model model) {
    model.addAttribute("name", name);
    return "hello";
}
""",
            "thymeleaf",
        ),
        "java": fix(
            "Keep the template fixed and give the input as a named value.",
            "",
            "thymeleaf",
        ),
    },
    "keep-paths-in-their-folder": {
        "go": fix(
            "From Go 1.24, open the folder as os.Root. Every name is then opened inside it, also through links. In older versions check the name with filepath.IsLocal.",
            """\
root, err := os.OpenRoot("files")
if err != nil {
	return err
}
defer root.Close()
file, err := root.Open(name)
""",
            "go-root",
        ),
        "java": fix(
            "Resolve the name against the folder, normalize it and compare with startsWith of Path, not of String. For links inside the folder, compare toRealPath as well.",
            """\
Path folder = Path.of("files").toAbsolutePath().normalize();
Path file = folder.resolve(name).normalize();
if (file.equals(folder) || !file.startsWith(folder)) {
    throw new IllegalArgumentException("Not allowed");
}
""",
            "java-path",
        ),
    },
    "limit-addresses-the-server-calls": {
        "go": fix(
            "Compare scheme and host with a fixed list and do not follow redirects.",
            """\
var hosts = map[string]bool{"api.example.com": true}
var client = &http.Client{
	Timeout: 5 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

target, err := url.Parse(input)
if err != nil || target.Scheme != "https" || !hosts[target.Host] {
	return errors.New("not allowed")
}
response, err := client.Get(target.String())
""",
            "go-http",
            "go-url",
        ),
        "java": fix(
            "Compare scheme and host with a fixed list. HttpClient does not follow redirects by default. Leave it so. Other clients do follow them.",
            """\
URI target = URI.create(input);
if (!"https".equals(target.getScheme()) || !Set.of("api.example.com").contains(target.getRawAuthority())) {
    throw new IllegalArgumentException("Not allowed");
}
var request = HttpRequest.newBuilder(target).timeout(Duration.ofSeconds(5)).build();
""",
            "java-http",
            "java-uri",
        ),
    },
    "show-input-as-text": {
        "go": fix(
            "Use html/template in place of text/template and Fprintf. Do not turn input into template.HTML.",
            """\
import "html/template"

var page = template.Must(template.New("hello").Parse("<p>Hello {{.}}</p>"))

err := page.Execute(w, r.URL.Query().Get("name"))
""",
            "go-template",
        ),
        "spring": fix(
            "In Thymeleaf use th:text in place of th:utext. In a text that you build yourself, use HtmlUtils.htmlEscape.",
            """\
<p th:text="${name}">Name</p>
""",
            "thymeleaf",
            "spring-escape",
        ),
        "java": fix(
            "Let the template engine escape the value. In JSP use c:out or fn:escapeXml, because ${ } alone does not escape.",
            """\
<p><c:out value="${name}"/></p>
""",
            "thymeleaf",
        ),
    },
    "limit-redirect-targets": {
        "go": fix(
            "Work out the full address against your own, compare scheme and host, and use the full address.",
            GO_TARGET
            + '\nhttp.Redirect(w, r, localTarget(r.FormValue("next")), http.StatusSeeOther)\n',
            "go-url",
            "go-http",
        ),
        "java": fix(
            "Choose the target by a short name from a fixed table.",
            """\
private static final Map<String, String> TARGETS = Map.of("home", "/", "settings", "/settings");

return "redirect:" + TARGETS.getOrDefault(next, "/");
""",
            "java-uri",
        ),
    },
    "close-xml-parser": {
        "java": fix(
            "Set ACCESS_EXTERNAL_DTD to an empty text on the factory, before it makes a parser. SAXReader, SAXBuilder and XMLReader have setFeature: set disallow-doctype-decl to true there. For XMLInputFactory set SUPPORT_DTD to false.",
            """\
var factory = DocumentBuilderFactory.newInstance();
factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
var document = factory.newDocumentBuilder().parse(stream);
""",
            "java-xml",
        ),
        "go": fix(
            "Read the text with encoding/xml, which loads nothing from other places. In bindings of libxml2, leave the options for entities and document types off.",
            "",
            "go-xml",
        ),
    },
    "replace-unsafe-loader": {
        "java": fix(
            "Replace ObjectInputStream with JSON and a fixed class. If you must keep it, allow only your own classes with a filter, before the first object is read. In Jackson, do not switch default typing on. In SnakeYAML, use version 2 or later or SafeConstructor.",
            """\
var filter = ObjectInputFilter.Config.createFilter("com.example.notes.*;java.base/*;maxdepth=10;!*");
try (var input = new ObjectInputStream(stream)) {
    input.setObjectInputFilter(filter);
    return (Note) input.readObject();
}
""",
            "java-filter",
        ),
        "go": fix(
            "Read into a struct with fixed fields.",
            "",
            "go-json",
        ),
    },
    "check-sign-in": {
        "supabase.function-without-sign-in": fix(
            "Take out verify_jwt = false. The platform then refuses calls without a valid token. Keep it only for functions that are open on purpose or that a service calls, and check the signature of the service in the first lines there.",
            """\
[functions.send-report]
verify_jwt = true
""",
            "supabase-functions",
        ),
        "chi": fix(
            GO_SIGN_IN + " In chi, use Group.",
            """\
router.Group(func(private chi.Router) {
	private.Use(requireUser)
	private.Get("/notes", listNotes)
})
""",
            "chi",
        ),
        "gin": fix(
            GO_SIGN_IN
            + " In Gin, use a group. Call Abort, or the next function still runs.",
            """\
func requireUser(c *gin.Context) {
	user, err := readUser(c.Request)
	if err != nil {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "sign in first"})
		return
	}
	c.Set("user", user)
}

private := router.Group("/notes", requireUser)
private.GET("", listNotes)
""",
            "gin",
        ),
        "go": fix(
            GO_SIGN_IN + " Return after the error, or the next function still runs.",
            """\
func requireUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, err := readUser(r)
		if err != nil {
			http.Error(w, "sign in first", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r.WithContext(withUser(r.Context(), user)))
	})
}

mux.Handle("GET /notes", requireUser(http.HandlerFunc(listNotes)))
""",
            "go-http",
        ),
        "spring": fix(
            "Close everything and open single addresses. The rule for all others must be the last one.",
            """\
@Bean
SecurityFilterChain rules(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(requests -> requests
            .requestMatchers("/", "/login", "/css/**").permitAll()
            .anyRequest().authenticated())
        .formLogin(Customizer.withDefaults());
    return http.build();
}
""",
            "spring-requests",
        ),
        "java": fix(
            "Check the session in a filter in front of all private addresses, and answer 401 without calling the next filter.",
            """\
if (request.getUserPrincipal() == null) {
    response.sendError(HttpServletResponse.SC_UNAUTHORIZED);
    return;
}
chain.doFilter(request, response);
""",
            "servlet-request",
        ),
    },
    "check-role": {
        "go": fix(
            "Write a second middleware that checks the role, and put it inside the one that checks the sign-in.",
            """\
func requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if userFrom(r.Context()).Role != "admin" {
			http.Error(w, "not allowed", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

mux.Handle("DELETE /users/{id}", requireUser(requireAdmin(http.HandlerFunc(deleteUser))))
""",
            "go-http",
        ),
        "spring": fix(
            "Name the role for the addresses, before the rule for all others, or at the method with @PreAuthorize. The annotation only works with @EnableMethodSecurity.",
            """\
http.authorizeHttpRequests(requests -> requests
    .requestMatchers("/admin/**").hasRole("ADMIN")
    .anyRequest().authenticated());

@PreAuthorize("hasRole('ADMIN')")
public void deleteUser(long id) { users.deleteById(id); }
""",
            "spring-requests",
            "spring-methods",
        ),
        "java": fix(
            "Check the role in a filter or at the start of the function with isUserInRole, and answer 403 if it does not fit.",
            """\
if (!request.isUserInRole("admin")) {
    response.sendError(HttpServletResponse.SC_FORBIDDEN);
    return;
}
""",
            "servlet-request",
        ),
    },
    "tie-record-to-user": {
        "go": fix(
            "Add the owner to the condition, with the ID of the user from the session.",
            """\
row := db.QueryRowContext(ctx,
	"SELECT id, title FROM notes WHERE id = $1 AND owner_id = $2", id, user.ID)
if err := row.Scan(&note.ID, &note.Title); errors.Is(err, sql.ErrNoRows) {
	http.NotFound(w, r)
	return
}
""",
            "go-sql",
        ),
        "spring": fix(
            "Add the owner to the function of the repository, with the name from the session.",
            """\
interface Notes extends JpaRepository<Note, Long> {
    Optional<Note> findByIdAndOwnerName(Long id, String ownerName);
}

@GetMapping("/notes/{id}")
NoteView show(@PathVariable Long id, Authentication user) {
    return notes.findByIdAndOwnerName(id, user.getName()).map(NoteView::of)
        .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
}
""",
            "spring-methods",
        ),
        "java": fix(
            "Add the owner to the condition of the query, with the ID of the user from the session.",
            """\
SELECT id, title FROM notes WHERE id = ? AND owner_id = ?
""",
            "java-statement",
        ),
    },
    "verify-token": {
        "go": fix(
            "With golang-jwt, replace ParseUnverified with ParseWithClaims and name the algorithm. Stop at the start of the program if the key is empty.",
            """\
token, err := jwt.ParseWithClaims(text, &jwt.RegisteredClaims{},
	func(*jwt.Token) (any, error) { return key, nil },
	jwt.WithValidMethods([]string{"HS256"}),
	jwt.WithIssuer("https://www.example.com"),
	jwt.WithAudience("https://www.example.com"),
	jwt.WithExpirationRequired())
if err != nil {
	return err
}
""",
            "go-jwt",
        ),
        "java": fix(
            "With Spring Security, let the resource server check the tokens. It then checks the signature, the issuer and the end date. Also name the audience.",
            """\
spring.security.oauth2.resourceserver.jwt.issuer-uri=https://login.example.com
spring.security.oauth2.resourceserver.jwt.audiences=https://www.example.com
""",
            "spring-jwt",
        ),
    },
    "verify-webhook": {
        "go": fix(
            "Read the raw body, calculate the signature with the shared secret and compare with hmac.Equal. This example is for GitHub. Other senders use another header and form, so read their page.",
            """\
// At the start of the program
secret := os.Getenv("WEBHOOK_SECRET")
if secret == "" {
	log.Fatal("WEBHOOK_SECRET is not set")
}

// In the handler
body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
if err != nil {
	http.Error(w, "too large", http.StatusRequestEntityTooLarge)
	return
}
mac := hmac.New(sha256.New, []byte(secret))
mac.Write(body)
own := "sha256=" + hex.EncodeToString(mac.Sum(nil))
if !hmac.Equal([]byte(own), []byte(r.Header.Get("X-Hub-Signature-256"))) {
	http.Error(w, "bad signature", http.StatusUnauthorized)
	return
}
""",
            "go-hmac",
            "go-os",
        ),
        "java": fix(
            "Take the body as byte[], calculate the signature with Mac and the shared secret, which must not be empty, and compare with MessageDigest.isEqual.",
            """\
Mac mac = Mac.getInstance("HmacSHA256");
mac.init(new SecretKeySpec(key, "HmacSHA256"));
String own = "sha256=" + HexFormat.of().formatHex(mac.doFinal(body));
if (!MessageDigest.isEqual(own.getBytes(UTF_8), signature.getBytes(UTF_8))) {
    return ResponseEntity.status(401).build();
}
""",
            "java-digest",
            "java-mac",
        ),
    },
    "remove-secret-from-code": {
        "settings": fix(
            "Take the value out of the file. In a workflow use the secrets of GitHub, in Compose an untracked file or secrets, in Kubernetes a Secret. Give the program only the name.",
            """\
# In a GitHub workflow
env:
  MAIL_API_KEY: ${{ secrets.MAIL_API_KEY }}
""",
            "github-secure-use",
            "compose-secrets",
        ),
        "go": fix(
            "Read the value from the environment and stop at the start if it is missing.",
            """\
key, ok := os.LookupEnv("MAIL_API_KEY")
if !ok || key == "" {
	log.Fatal("MAIL_API_KEY is not set")
}
""",
            "go-os",
        ),
        "java": fix(
            "Write the name of an environment variable into the properties, without a default. Then the app does not start if it is missing.",
            """\
mail.api-key=${MAIL_API_KEY}
""",
            "spring-properties",
        ),
    },
    "close-database-rules": {
        "supabase.stored-view-open": fix(
            "Rules for rows never work for a materialized view. Take it away from the public roles and let the server read it, or keep it in a schema that the API does not show.",
            """\
revoke all on public.monthly_totals from anon, authenticated;
""",
            "supabase-advisors",
        ),
        "supabase.view-shows-accounts": fix(
            "Remove the view of auth.users. Copy only the needed columns into a table of your own with row level security.",
            """\
drop view public.people;
create table public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  name text
);
alter table public.profiles enable row level security;
""",
            "supabase-advisors",
        ),
        "supabase.storage": fix(
            "Make the bucket private if its files are not for everybody, because a public bucket gives every file to whoever has its path. Rules add up, so drop old ones that let everybody in. Then allow each person their own folder.",
            """\
update storage.buckets set public = false where id = 'documents';
drop policy if exists "NAME OF THE OPEN RULE" on storage.objects;

create policy "Own files: read" on storage.objects for select to authenticated
using (bucket_id = 'documents' and (storage.foldername(name))[1] = (select auth.uid())::text);

create policy "Own files: add" on storage.objects for insert to authenticated
with check (bucket_id = 'documents' and (storage.foldername(name))[1] = (select auth.uid())::text);
""",
            "supabase-storage",
            "postgres-policy",
        ),
        "supabase": fix(
            "Switch row level security on for the table in a new migration and write one rule for each action. Rules add up: one that lets everybody in still does so beside new ones, so list the rules of the table and drop each open one in the same migration. Without a rule nobody gets in with the public key. Do not write using (true) for private data. Do not build a rule on user_metadata, because people can change it themselves. A view does not follow these rules unless it has security_invoker = true.",
            """\
alter table public.notes enable row level security;
drop policy if exists "NAME OF THE OPEN RULE" on public.notes;

create policy "Own notes: read" on public.notes for select to authenticated
using ((select auth.uid()) = owner_id);

create policy "Own notes: add" on public.notes for insert to authenticated
with check ((select auth.uid()) = owner_id);

create policy "Own notes: change" on public.notes for update to authenticated
using ((select auth.uid()) = owner_id) with check ((select auth.uid()) = owner_id);

create policy "Own notes: delete" on public.notes for delete to authenticated
using ((select auth.uid()) = owner_id);
""",
            "supabase-rls",
            "postgres-policy",
        ),
        "firestore": fix(
            "Compare the owner in the record with the signed-in user. For a new record, check the data that comes in. If several match blocks fit, one that allows is enough, so take the open one out. Being signed in is not enough.",
            """\
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /notes/{note} {
      allow read, delete: if request.auth != null && request.auth.uid == resource.data.ownerId;
      allow create: if request.auth != null && request.auth.uid == request.resource.data.ownerId;
      allow update: if request.auth != null && request.auth.uid == resource.data.ownerId
                    && request.resource.data.ownerId == resource.data.ownerId;
    }
  }
}
""",
            "firestore",
            "firebase-open-rules",
            "firestore-structure",
        ),
        "firebase-database": fix(
            "Take .read and .write away from the top, because a permission above cannot be taken back below. Give each person their own branch.",
            """\
{
  "rules": {
    "notes": {
      "$uid": {
        ".read": "auth !== null && auth.uid === $uid",
        ".write": "auth !== null && auth.uid === $uid"
      }
    }
  }
}
""",
            "firebase-database",
        ),
        "firebase-storage": fix(
            "Give each person their own folder, and limit size and type.",
            """\
rules_version = '2';
service firebase.storage {
  match /b/{bucket}/o {
    match /users/{userId}/{file=**} {
      allow read, delete: if request.auth != null && request.auth.uid == userId;
      allow create, update: if request.auth != null && request.auth.uid == userId
                            && request.resource.size < 5 * 1024 * 1024
                            && request.resource.contentType.matches('image/(png|jpeg)');
    }
  }
}
""",
            "firebase-storage",
        ),
    },
    "check-certificates": {
        "settings": fix(
            "Take out only the option or variable that switches the check off, and keep https. For an authority of your own, name its certificate: NODE_EXTRA_CA_CERTS for Node.js, --cacert for curl.",
            "",
            "node-cli",
            "curl",
        ),
        "go": fix(
            "Take out only InsecureSkipVerify and keep the tls.Config, even if it is then empty. Without it, clients such as go-redis connect without encryption. For an authority of your own, add its certificate to RootCAs.",
            """\
pool, err := x509.SystemCertPool()
if err != nil {
	return err
}
if !pool.AppendCertsFromPEM(companyCA) {
	return errors.New("no certificate in the file")
}
config := &tls.Config{RootCAs: pool}
""",
            "go-tls-config",
        ),
        "java": fix(
            "Remove the own TrustManager and HostnameVerifier that accept everything, and keep the encrypted connection. For an authority of your own, make a trust store with its certificate.",
            """\
java -Djavax.net.ssl.trustStore=/etc/app/trust.p12 -jar app.jar
""",
            "java-http",
        ),
    },
    "use-encrypted-connection": {
        "settings": fix(
            "Load the script over https, and compare its SHA-256 before it runs.",
            """\
curl --fail --proto '=https' -o install.sh https://www.example.com/install.sh
echo "SHA256  install.sh" | sha256sum --check && sh install.sh
""",
            "curl",
        ),
        "fly": fix(
            "Switch force_https on in fly.toml.",
            """\
[http_service]
  force_https = true
""",
            "fly",
        ),
        "go": fix(
            "Change the address to https. For PostgreSQL use sslmode=verify-full, and name the certificate of its authority with sslrootcert if the provider has one of its own.",
            "",
            "go-tls-config",
        ),
        "java": fix(
            "Change the address to https. For PostgreSQL use sslmode=verify-full, and name the certificate of its authority with sslrootcert if the provider has one of its own.",
            "",
            "java-http",
        ),
    },
    "protect-session-cookie": {
        "go": fix(
            "Set the marks in http.Cookie. Go sets none of them by default.",
            """\
http.SetCookie(w, &http.Cookie{
	Name: "session", Value: value, Path: "/", MaxAge: 604800,
	HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
})
""",
            "go-http",
        ),
        "spring": fix(
            "Set the marks of the session cookie in the properties. For cookies of your own use ResponseCookie.",
            """\
server.servlet.session.cookie.http-only=true
server.servlet.session.cookie.secure=true
server.servlet.session.cookie.same-site=lax
""",
            "spring-properties",
        ),
        "java": fix(
            "Set all three marks. From Servlet 6 setAttribute knows SameSite.",
            """\
cookie.setHttpOnly(true);
cookie.setSecure(true);
cookie.setAttribute("SameSite", "Lax");
""",
            "servlet-cookie",
        ),
    },
    "close-cross-origin": {
        "nginx": fix(
            "Compare the origin with a list in a map block in the http part. An empty value sends no header.",
            """\
map $http_origin $allowed_origin {
    https://app.example.com $http_origin;
}

server {
    add_header Access-Control-Allow-Origin $allowed_origin always;
    add_header Vary Origin always;
}
""",
            "nginx-map",
            "nginx-headers",
        ),
        "headers": fix(
            "Name the one site that may call, or take both headers out. Browsers refuse a star together with cookies.",
            """\
Access-Control-Allow-Origin: https://app.example.com
""",
            "mdn-allow-origin",
        ),
        "go": fix(
            "Send Access-Control-Allow-Origin only for addresses from a fixed list, together with Vary: Origin.",
            """\
w.Header().Add("Vary", "Origin")
if origin := r.Header.Get("Origin"); origins[origin] {
	w.Header().Set("Access-Control-Allow-Origin", origin)
	w.Header().Set("Access-Control-Allow-Credentials", "true")
}
""",
            "go-http",
        ),
        "java": fix(
            "Name the addresses with setAllowedOrigins. Do not use setAllowedOriginPatterns with a star.",
            """\
var settings = new CorsConfiguration();
settings.setAllowedOrigins(List.of("https://app.example.com"));
settings.setAllowedMethods(List.of("GET", "POST", "PATCH", "DELETE"));
settings.setAllowCredentials(true);
""",
            "spring-cors",
        ),
    },
    "require-same-site-requests": {
        "go": fix(
            "From Go 1.25, put http.CrossOriginProtection around all routes.",
            """\
protection := http.NewCrossOriginProtection()
server := &http.Server{Addr: ":8080", Handler: protection.Handler(mux)}
""",
            "go-http",
        ),
        "java": fix(
            "Spring Security protects forms by default. Take out csrf disable. If a webhook needs it, leave out only its address. A page with scripts can read the token from a cookie.",
            """\
http.csrf(csrf -> csrf.ignoringRequestMatchers("/webhooks/payments"));
""",
            "spring-csrf",
        ),
    },
    "forbid-foreign-frames": {
        "headers": fix(
            "Send both headers with every page, in the server or in the settings of the hosting service.",
            """\
Content-Security-Policy: frame-ancestors 'self'
X-Frame-Options: SAMEORIGIN
""",
        ),
        "vercel": fix(
            "Add the headers in vercel.json for all pages.",
            """\
{
  "headers": [
    {
      "source": "/(.*)",
      "headers": [
        { "key": "Content-Security-Policy", "value": "frame-ancestors 'self'" },
        { "key": "X-Frame-Options", "value": "SAMEORIGIN" }
      ]
    }
  ]
}
""",
            "vercel-settings",
        ),
        "nginx": fix(
            "Add both headers in the server block. A location with add_header of its own does not take them over, so add them there again.",
            """\
add_header Content-Security-Policy "frame-ancestors 'self'" always;
add_header X-Frame-Options SAMEORIGIN always;
""",
            "nginx-headers",
        ),
        "go": fix(
            "Add both headers in a middleware around all pages.",
            """\
w.Header().Set("Content-Security-Policy", "frame-ancestors 'self'")
w.Header().Set("X-Frame-Options", "SAMEORIGIN")
""",
            "go-http",
        ),
        "java": fix(
            "Spring Security forbids every frame by default. Take out frameOptions disable. If your own pages use frames, allow the same origin only.",
            """\
http.headers(headers -> headers.frameOptions(frames -> frames.sameOrigin()));
""",
            "spring-headers",
        ),
    },
    "limit-by-true-address": {
        "gin": fix(
            "Gin trusts every proxy by default. Name your own, or use nil if there is none. Then ClientIP is right.",
            """\
if err := router.SetTrustedProxies([]string{"10.0.0.5"}); err != nil {
	log.Fatal(err)
}
""",
            "gin-proxies",
        ),
        "echo": fix(
            "Tell Echo how to find the address. Without a proxy use ExtractIPDirect. Behind a proxy with a private address use ExtractIPFromXFFHeader. In version 4 the default believes the visitor.",
            """\
e.IPExtractor = echo.ExtractIPDirect()
""",
            "echo-address",
        ),
        "chi": fix(
            "Replace middleware.RealIP, which believes the visitor and is marked as outdated. Choose exactly one of the ClientIPFrom functions that fits your setup, and read the address with GetClientIP.",
            """\
router.Use(middleware.ClientIPFromXFF("10.0.0.0/8")) // the range of your proxies
address := middleware.GetClientIP(r.Context())
""",
            "chi",
        ),
        "go": fix(
            "Without a proxy use r.RemoteAddr. Behind one, read the header that your own proxy overwrites, and only that one.",
            """\
address, _, err := net.SplitHostPort(r.RemoteAddr)
""",
            "go-http",
        ),
        "java": fix(
            "Let the server read the forwarded address and use request.getRemoteAddr(). Do not read the header yourself. In Spring Boot 4 the setting is the one below. In Spring Boot 3 it is server.forward-headers-strategy=native.",
            """\
server.request.header.forwarded.strategy=web-server
""",
            "spring-proxy",
        ),
    },
    "use-strong-random": {
        "go": fix(
            "Replace math/rand with crypto/rand. From Go 1.24, rand.Text gives a text with at least 128 bits.",
            """\
import "crypto/rand"

link := rand.Text()
""",
            "go-rand",
        ),
        "java": fix(
            "Replace Random, Math.random and ThreadLocalRandom with SecureRandom.",
            """\
byte[] bytes = new byte[32];
new SecureRandom().nextBytes(bytes);
String link = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
""",
            "java-random",
        ),
    },
    "switch-debug-off": {
        "settings": fix(
            "Take the debug variable out of the settings of the live app, and start the server that is made for it: next build and next start for Next.js, Gunicorn for Flask and Django.",
            "",
            "flask-debug",
            "django-deploy",
        ),
        "gin": fix(
            "Start the live app with GIN_MODE=release.",
            "GIN_MODE=release ./app\n",
            "gin",
        ),
        "go": fix(
            "Do not register net/http/pprof on the server for visitors. Serve it on a second server that listens on localhost only.",
            "",
            "go-http",
        ),
        "java": fix(
            "Switch the H2 console off in the live profile, and open only the health check of the actuator.",
            """\
spring.h2.console.enabled=false
management.endpoints.web.exposure.include=health
""",
            "spring-properties",
            "spring-actuator",
        ),
    },
    "hide-error-details": {
        "go": fix(
            "Write the error to the log and send a fixed text. Do not send err.Error().",
            """\
slog.Error("the report failed", "error", err)
http.Error(w, "something went wrong", http.StatusInternalServerError)
""",
            "go-http",
        ),
        "java": fix(
            "Leave stack traces and messages out of the answers. In Spring Boot 4 the names are the ones below. In Spring Boot 3 they begin with server.error.",
            """\
spring.web.error.include-stacktrace=never
spring.web.error.include-message=never
""",
            "spring-properties",
        ),
    },
    "drop-container-rights": {
        "docker.privileged": fix(
            "Take out privileged: true and cap_add. If a tool needs one right, add exactly that one, after cap_drop.",
            """\
services:
  app:
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
""",
            "docker-run",
            "docker-security",
        ),
        "docker.mount": fix(
            "Take out the mount of /var/run/docker.sock, of / and of other folders of the host. Whoever can use the socket controls the whole server. For data use a named volume.",
            """\
services:
  app:
    volumes:
      - uploads:/app/data
volumes:
  uploads:
""",
            "docker-security",
            "compose-services",
        ),
        "docker.port": fix(
            "Take out ports of the database. Other services in the same Compose file reach it by its name without them. If you need it on this machine, open it for 127.0.0.1 only. A port that Docker opens can pass by the firewall of the machine.",
            """\
services:
  db:
    ports:
      - "127.0.0.1:5432:5432"
""",
            "docker-ports",
        ),
        "browser.sandbox": fix(
            "Take out --no-sandbox and --disable-setuid-sandbox. Run the browser as a normal user. In a container it also needs a seccomp profile that allows user namespaces, which Playwright publishes for its image.",
            """\
docker run --rm --init --ipc=host --user pwuser --security-opt seccomp=seccomp_profile.json IMAGE
""",
            "playwright-docker",
            "puppeteer",
        ),
        "docker.user": fix(
            "Make a user in the image and switch to it before the start command. Give it only the folders that the app writes to. The official images of Node.js already have the user node.",
            """\
# Debian and Ubuntu
RUN groupadd --system app && useradd --system --no-log-init --gid app app
RUN mkdir -p /app/data && chown app:app /app/data
USER app

# Images of Node.js
RUN mkdir -p /app/data && chown node:node /app/data
USER node
""",
            "docker-practices",
        ),
    },
    "keep-secret-out-of-image": {
        "docker": fix(
            "Take the value out of ENV, ARG and COPY. For the build use a secret mount. For the running app give it at the start. Write .env, .git and key files into .dockerignore.",
            """\
# Dockerfile
RUN --mount=type=secret,id=npmrc,target=/root/.npmrc npm ci

# Build
docker build --secret id=npmrc,src=$HOME/.npmrc -t app .

# Start
docker run --env-file /etc/app/app.env app
""",
            "docker-secrets",
            "docker-context",
            "docker-practices",
        ),
        "compose": fix(
            "Take the value out of the Compose file. Name a variable, or give it as a secret, which the service then reads as a file.",
            """\
services:
  db:
    image: postgres:18
    environment:
      POSTGRES_PASSWORD_FILE: /run/secrets/db_password
    secrets: [db_password]
secrets:
  db_password:
    file: ./secrets/db_password.txt # not in Git
""",
            "compose-secrets",
            "postgres-image",
        ),
    },
    "keep-event-text-out-of-scripts": {
        "github": fix(
            "Put the expression into env and use the variable in double quotes. In actions/github-script read process.env.TITLE.",
            """\
permissions:
  contents: read
jobs:
  title:
    runs-on: ubuntu-latest
    steps:
      - name: Check the title
        env:
          TITLE: ${{ github.event.pull_request.title }}
        run: |
          echo "Title: $TITLE"
""",
            "github-secure-use",
        ),
    },
    "do-not-run-foreign-code": {
        "github": fix(
            "Build and test with pull_request. If a job must have write rights for a label or comment, keep pull_request_target for that job alone, without checkout of the pull request. Do not set allow-unsafe-pr-checkout.",
            """\
on: pull_request
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - run: npm ci && npm test
""",
            "github-target",
            "github-secure-use",
            "actions-checkout",
        ),
    },
    "update-package": {
        "npm": fix(
            "For a package of your own list, install the version. For one that another package brings in, update that one, or let npm audit fix do it. overrides in package.json is the last way.",
            """\
npm install NAME@VERSION
npm audit fix
npm audit
""",
            "npm-audit",
            "npm-overrides",
        ),
        "pnpm": fix(
            "For a package of your own list, update it. For one that another package brings in, update that one, or let pnpm audit --fix write overrides, then install.",
            """\
pnpm update NAME@VERSION
pnpm audit --fix && pnpm install
pnpm audit
""",
            "pnpm-audit",
        ),
        "yarn": fix(
            "Raise the package in all places of the lock file. For one that another package brings in, update that one, or use resolutions in package.json.",
            """\
yarn up NAME@VERSION
yarn npm audit --recursive
""",
            "yarn-audit",
        ),
        "bun": fix(
            "Let Bun update inside the allowed ranges first. --latest also goes to new main versions.",
            """\
bun audit fix
bun audit
""",
            "bun-audit",
        ),
        "uv": fix(
            "Raise only this package in the lock file. If the project limits the version, change pyproject.toml first.",
            """\
uv lock --upgrade-package NAME==VERSION
uv sync
uv audit
""",
            "uv",
        ),
        "poetry": fix(
            "For a package of your own list use add. For one that another package brings in, update it in the lock file.",
            """\
poetry add "NAME>=VERSION"
poetry update NAME
""",
            "poetry",
        ),
        "pdm": fix(
            "Update only this package. If the project limits the version, change pyproject.toml first.",
            """\
pdm update NAME
""",
            "pdm",
        ),
        "pipenv": fix(
            "Raise only this package in the lock file and install from it.",
            """\
pipenv upgrade "NAME>=VERSION"
pipenv sync
""",
            "pipenv",
        ),
        "pip": fix(
            "Change the version in the file of requirements, install and check. If the file is made by a tool such as pip-compile, change its source and make it again.",
            """\
python -m pip install -r requirements.txt
pip-audit -r requirements.txt
""",
            "pip-audit",
        ),
        "go": fix(
            "Raise the module and tidy up.",
            """\
go get NAME@vVERSION
go mod tidy
""",
            "go-modules",
        ),
        "maven": fix(
            "Raise the version in pom.xml. For a package that another one brings in, set the version under dependencyManagement.",
            "",
            "maven",
        ),
        "gradle": fix(
            "Raise the version. For a package that another one brings in, set it under constraints.",
            "",
            "gradle",
        ),
    },
    "set-price-on-server": {
        "go": fix(
            "Read the ID from the request and everything else from the database or the session.",
            """\
product, err := findProduct(ctx, input.ProductID)
if err != nil || input.Quantity < 1 || input.Quantity > 100 {
	http.Error(w, "wrong order", http.StatusBadRequest)
	return
}
amount := product.Price * int64(input.Quantity)
""",
            "go-json",
        ),
        "java": fix(
            "Read the ID from the request and everything else from the database or the session.",
            """\
record OrderInput(long productId, @Min(1) @Max(100) int quantity) {}

Product product = products.findById(input.productId())
    .orElseThrow(() -> new ResponseStatusException(HttpStatus.BAD_REQUEST));
long amount = product.getPrice() * input.quantity();
""",
            "spring-binding",
        ),
    },
    "name-allowed-fields": {
        "go": fix(
            "Read into a small struct with only the fields that may be changed, not into the type of the database.",
            """\
var input struct {
	Name string
	City string
}
decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
decoder.DisallowUnknownFields()
if err := decoder.Decode(&input); err != nil {
	http.Error(w, "wrong fields", http.StatusBadRequest)
	return
}
""",
            "go-json",
        ),
        "java": fix(
            "Take a record with only the fields that may be changed, not the class of the database.",
            """\
record ProfileInput(@Size(max = 100) String name, @Size(max = 100) String city) {}

@PatchMapping("/me")
void change(@Valid @RequestBody ProfileInput input, Authentication user) {
    profiles.change(user.getName(), input.name(), input.city());
}
""",
            "spring-binding",
        ),
    },
    "limit-uploads": {
        "go": fix(
            "Limit the body before you read it, look at the first bytes for the type, and make the name yourself.",
            """\
r.Body = http.MaxBytesReader(w, r.Body, 5<<20)
file, _, err := r.FormFile("avatar")
if err != nil {
	http.Error(w, "send a picture up to 5 MB", http.StatusBadRequest)
	return
}
defer file.Close()
start := make([]byte, 512)
count, _ := io.ReadFull(file, start)
endings := map[string]string{"image/png": ".png", "image/jpeg": ".jpg"}
ending, ok := endings[http.DetectContentType(start[:count])]
if !ok {
	http.Error(w, "send a PNG or JPEG", http.StatusBadRequest)
	return
}
name := rand.Text() + ending // crypto/rand
""",
            "go-http",
            "go-rand",
        ),
        "java": fix(
            "Set the size in the properties, check the type and make the name yourself. Do not use getOriginalFilename for the path.",
            """\
spring.servlet.multipart.max-file-size=5MB
spring.servlet.multipart.max-request-size=6MB

String ending = Map.of("image/png", ".png", "image/jpeg", ".jpg").get(String.valueOf(file.getContentType()));
if (ending == null) throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
file.transferTo(folder.resolve(UUID.randomUUID() + ending));
""",
            "spring-properties",
        ),
    },
    "return-only-public-fields": {
        "go": fix(
            'Send a small struct with the public fields. As a second net, mark private fields with json:"-".',
            """\
type UserView struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

err := json.NewEncoder(w).Encode(UserView{ID: user.ID, Name: user.Name})
""",
            "go-json",
        ),
        "java": fix(
            "Return a record with the public fields, not the class of the database.",
            """\
record UserView(long id, String name) {
    static UserView of(User user) {
        return new UserView(user.getId(), user.getName());
    }
}
""",
        ),
    },
    "keep-private-data-out-of-logs": {
        "go": fix(
            "Log the ID, not the struct or the request.",
            """\
slog.Info("signed in", "user", user.ID)
""",
        ),
        "java": fix(
            "Log the ID, not the object. Leave private fields out of toString, also in records and with Lombok.",
            """\
log.info("User {} signed in", user.getId());
""",
        ),
    },
    "limit-workflow-rights": {
        "github": fix(
            "Write permissions at the top with read rights only, and add single rights to the job that needs them.",
            """\
permissions:
  contents: read
jobs:
  label:
    permissions:
      pull-requests: write
""",
            "github-workflow",
            "github-secure-use",
        ),
    },
    "pin-actions": {
        "github": fix(
            "Write the full commit behind the @, and the version as a comment. Look the commit up in the repository of the action itself, not in a copy. Dependabot can raise both.",
            """\
- uses: OWNER/ACTION@FULL_COMMIT # v2.3.1
""",
            "github-secure-use",
        ),
    },
}
