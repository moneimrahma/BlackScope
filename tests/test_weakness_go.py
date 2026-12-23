import tempfile
import textwrap
import unittest
from pathlib import Path

from blackscope import weakness_scan
from tests.apart import setUpModule  # noqa: F401


def scan(files):
    with tempfile.TemporaryDirectory() as folder:
        for name, text in {
            "go.mod": "module shop.example/app\n\ngo 1.24\n",
            **files,
        }.items():
            path = Path(folder, name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(textwrap.dedent(text).lstrip("\n"))
        return weakness_scan.scan(folder)


def line_of(files, path, text):
    lines = textwrap.dedent(files[path]).lstrip("\n").split("\n")
    return next(n for n, line in enumerate(lines, 1) if text in line)


OLD = {
    "go.mod": "module shop.example/app\n\ngo 1.21\n"
}  # numbers without a random start


class Go(unittest.TestCase):
    def check(self, files, *expected, complete=True):
        """expected: (rule, certainty, path, part of the line)."""
        result = scan(files)
        self.assertEqual((result["failed"], result["complete"]), ([], complete), result)
        self.assertEqual(
            sorted(
                (e["class"], e["certainty"], e["path"], e["line"])
                for e in result["entries"]
            ),
            sorted((r, c, p, line_of(files, p, text)) for r, c, p, text in expected),
            [e["steps"] for e in result["entries"]],
        )
        return result["entries"]

    def handler(self, body, *expected, imports="", more="", complete=True):
        """The body of one net/http handler."""
        names = "".join(f'\t"{name}"\n' for name in ["net/http", *imports.split()])
        text = (
            f"package main\n\nimport (\n{names})\n\n{more}\n"
            "func show(w http.ResponseWriter, r *http.Request) {\n"
            + textwrap.dedent(body).strip("\n")
            + '\n}\n\nfunc main() {\n\thttp.HandleFunc("/show", show)\n}\n'
        )
        return self.check(
            {"main.go": text},
            *((r, c, "main.go", part) for r, c, part in expected),
            complete=complete,
        )


class Beside(Go):
    def test_templates_of_python_do_not_end_the_scan(self):
        page = """
            from flask import Flask, render_template, request

            app = Flask(__name__)


            @app.get("/a")
            def show():
                return render_template("a.html", about=request.args.get("about"))


            @app.get("/b")
            def kept():
                note = Note.query.get(1)
                return render_template("b.html", note=note.text)
        """
        files = {
            "app.py": textwrap.dedent(page),
            "templates/a.html": "<p>{{ about|safe }}</p>",
            "templates/b.html": "<p>{{ note|safe }}</p>",
        }
        main = 'package main\n\nimport "net/http"\n\nfunc main() {\n\thttp.ListenAndServe(":80", nil)\n}\n'
        for more in ({}, {"main.go": main}):
            result = scan(files | more)
            self.assertEqual(result["failed"], [])
            self.assertIn(
                "templates/a.html", [entry["path"] for entry in result["entries"]]
            )


class Flow(Go):
    def shop(self, query):
        return {
            "main.go": """
                package main

                import (
                    "database/sql"

                    "github.com/gin-gonic/gin"

                    "shop.example/app/internal/api"
                    "shop.example/app/internal/store"
                )

                func main() {
                    db, _ := sql.Open("pgx", "")
                    server := &api.Server{Items: store.New(db)}
                    r := gin.Default()
                    r.GET("/items", server.List)
                }
            """,
            "internal/api/api.go": """
                package api

                import (
                    "net/http"

                    "github.com/gin-gonic/gin"
                )

                type Items interface {
                    Search(name, order string) ([]string, error)
                }

                type Server struct{ Items Items }

                func (s *Server) List(c *gin.Context) {
                    found, err := s.Items.Search(c.Query("name"), c.DefaultQuery("sort", "id"))
                    if err != nil {
                        c.Status(http.StatusInternalServerError)
                        return
                    }
                    c.JSON(http.StatusOK, found)
                }
            """,
            "internal/store/store.go": """
                package store

                import (
                    "database/sql"
                    "fmt"
                )

                type Items struct{ db *sql.DB }

                func New(db *sql.DB) *Items { return &Items{db: db} }

                func column(name string) string {
                    switch name {
                    case "price", "name":
                        return name
                    }
                    return "id"
                }

                func (s *Items) Search(name, order string) ([]string, error) {
                    query := "SELECT name FROM items WHERE name = $1 ORDER BY id"
                    QUERY
                    rows, err := s.db.Query(query, name)
                    if err != nil {
                        return nil, err
                    }
                    defer rows.Close()
                    return nil, nil
                }

                var _ = fmt.Sprint
            """.replace("QUERY", query),
        }

    def test_input_is_followed_through_packages_and_interfaces(self):
        sink = "sql-injection", "found", "internal/store/store.go", "s.db.Query("
        (entry,) = self.check(
            self.shop(
                'query = fmt.Sprintf("SELECT name FROM items ORDER BY %s", order)'
            ),
            sink,
        )
        self.assertEqual(entry["steps"][0]["path"], "internal/api/api.go")
        self.check(self.shop('query += " AND kind = \'" + name + "\'"'), sink)

    def test_parameters_and_fixed_columns_are_safe(self):
        self.check(self.shop(""))
        self.check(
            self.shop('query = "SELECT name FROM items ORDER BY " + column(order)')
        )

    def test_commands(self):
        self.handler(
            """
            host := r.FormValue("host")
            exec.Command("sh", "-c", "ping "+host).Run()
            exec.Command("ping", "-c", "1", host).Run()
            """,
            ("command-injection", "found", '"sh"'),
            imports="os/exec",
        )

    def test_a_path_is_kept_inside_its_folder(self):
        read = "\n    data, _ := os.ReadFile(name)\n    _ = data"
        start = 'name := filepath.Join("/srv/files", r.FormValue("name"))\n'
        found = "path-traversal", "found", "os.ReadFile"
        both = "os path/filepath"
        self.handler(start + read, found, imports=both)
        self.handler(
            start
            + 'if !strings.HasPrefix(name, "/srv/files/") {\n    return\n}'
            + read,
            imports=both + " strings",
        )
        self.handler(
            'name := filepath.Join("/srv/files", filepath.Base(r.FormValue("name")))'
            + read,
            imports=both,
        )
        self.handler(
            'name := r.FormValue("name")\nif !filepath.IsLocal(name) {\n    return\n}'
            + read,
            imports=both,
        )

    def test_a_folder_beside_the_right_one_begins_with_the_same_text(self):
        self.handler(
            """
            name := filepath.Join(root, r.FormValue("name"))
            if !strings.HasPrefix(name, root) {
                return
            }
            os.Remove(name)
            """,
            ("path-traversal", "check", "os.Remove"),
            imports="os path/filepath strings",
            more='var root = os.Getenv("FILES")',
        )
        self.handler(
            """
            name := filepath.Join(root, r.FormValue("name"))
            if !strings.HasPrefix(name, root+string(os.PathSeparator)) {
                return
            }
            os.Remove(name)
            """,
            imports="os path/filepath strings",
            more='var root = os.Getenv("FILES")',
        )

    def test_a_function_that_compares_the_start_of_a_path(self):
        body = """
            name := root + r.FormValue("name")
            if !accepts(name) {
                return
            }
            os.ReadFile(name)
        """
        more = """
            const root = "/srv/files"

            func accepts(name string) bool {
            \treturn strings.HasPrefix(CLEAN, root+"/")
            }
        """
        more, both = textwrap.dedent(more), "os path/filepath strings"
        cleaned = more.replace("CLEAN", "filepath.Clean(name)")
        found = "path-traversal", "check", "os.ReadFile"
        self.handler(body, imports=both, more=cleaned)
        # Files in /srv/files-private pass this one.
        self.handler(body, found, imports=both, more=cleaned.replace('+"/"', ""))
        self.handler(
            """
            name := "/srv/files/" + r.FormValue("name")
            if !strings.HasPrefix(name, "/srv/files/") {
                return
            }
            os.ReadFile(name)
            """,
            ("path-traversal", "check", "os.ReadFile"),
            imports="os strings",
        )

    def archive(self, test):
        return {
            "unpack/unpack.go": """
                package unpack

                import (
                    "archive/zip"
                    "errors"
                    "io"
                    "os"
                    "path/filepath"
                    "strings"
                )

                func Unpack(source, folder string) error {
                    archive, err := zip.OpenReader(source)
                    if err != nil {
                        return err
                    }
                    for _, f := range archive.File {
                        TEST
                        target, err := os.Create(filepath.Join(folder, f.Name))
                        if err != nil {
                            return err
                        }
                        content, _ := f.Open()
                        io.Copy(target, content)
                    }
                    return nil
                }

                var _ = errors.New(strings.ToLower(""))
            """.replace("TEST", test)
        }

    def test_names_in_an_archive(self):
        self.check(
            self.archive(""),
            ("path-traversal", "check", "unpack/unpack.go", "os.Create"),
        )
        self.check(
            self.archive(
                'if strings.Contains(f.Name, "..") { return errors.New("bad name") }'
            )
        )

    def test_addresses(self):
        self.handler(
            """
            target := r.URL.Query().Get("to")
            http.Get(target)
            http.Get("https://api.shop.example/items/" + target)
            http.Redirect(w, r, target, http.StatusFound)
            http.Redirect(w, r, "/items/"+target, http.StatusFound)
            """,
            ("ssrf", "check", "http.Get(target)"),
            ("open-redirect", "found", "r, target,"),
        )
        self.handler(
            """
            target := r.URL.Query().Get("to")
            if !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") {
                target = "/"
            }
            http.Redirect(w, r, target, http.StatusFound)
            """,
            imports="strings",
        )

    def test_markup(self):
        self.handler(
            """
            fmt.Fprintf(w, "<h1>%s</h1>", r.FormValue("a"))
            fmt.Fprintf(w, "<p>%s</p>", html.EscapeString(r.FormValue("b")))
            fmt.Fprintf(w, "<p>%d</p>", len(r.FormValue("c")))
            """,
            ("xss", "check", '"a"'),
            imports="fmt html",
        )
        self.handler(
            """
            w.Header().Set("Content-Type", "text/plain")
            fmt.Fprintf(w, "<h1>%s</h1>", r.FormValue("a"))
            """,
            imports="fmt",
        )

    def test_a_page_from_the_template_package_that_does_not_escape(self):
        body = """
            w.Header().Set("Content-Type", "text/html")
            page.Execute(w, map[string]string{"Name": r.FormValue("name")})
        """
        more = (
            'var page = template.Must(template.New("page").Parse("<b>{{.Name}}</b>"))'
        )
        self.handler(
            body, ("xss", "check", "page.Execute"), imports="text/template", more=more
        )
        self.handler(body, imports="html/template", more=more)

    def test_what_another_library_returns_is_a_question(self):
        (entry,) = self.handler(
            """
            id := slug.Make(r.FormValue("id"))
            db.Query("SELECT 1 FROM items WHERE id = '" + id + "'")
            """,
            ("sql-injection", "check", "db.Query"),
            imports="database/sql words.example/slug",
            more="var db *sql.DB",
        )
        self.assertTrue(entry["question"])

    def test_errors_hold_no_input(self):
        self.handler(
            """
            number, err := strconv.Atoi(r.FormValue("n"))
            if err != nil {
                w.Header().Set("Content-Type", "text/html")
                fmt.Fprintf(w, "<p>%s %d</p>", err.Error(), number)
            }
            """,
            imports="fmt strconv",
        )

    def test_a_database_of_an_unknown_type(self):
        self.handler(
            """
            query := "SELECT id FROM items WHERE name = '" + r.FormValue("a") + "'"
            store.Query(query)
            store.Query("SELECT id FROM items WHERE name = $1", r.FormValue("b"))
            store.Find().Order(r.FormValue("c"))
            """,
            ("sql-injection", "found", "store.Query(query)"),
            ("sql-injection", "check", '"c"'),
            imports="shop.example/other/database",
            more="var store = database.Open()",
        )

    def test_a_file_that_a_program_wrote_is_read(self):
        files = self.shop('query = "SELECT name FROM items ORDER BY " + order')
        path = "internal/store/store.go"
        files[path] = "// Code generated by a tool. DO NOT EDIT.\n" + textwrap.dedent(
            files[path]
        ).lstrip("\n")
        self.check(files, ("sql-injection", "found", path, "s.db.Query("))

    def test_a_broken_file_is_named(self):
        result = scan({"main.go": "package main\nfunc main() { if }\n"})
        self.assertFalse(result["complete"])
        self.assertEqual([e["path"] for e in result["skipped"]["entries"]], ["main.go"])


class Checks(Go):
    """Functions of the project that make a value harmless."""

    def test_a_function_that_lets_only_letters_through(self):
        more = """
            func letters(text string) string {
            	return strings.Map(func(r rune) rune {
            		if (r < 'a' || r > 'z') && r != '-'EXTRA {
            			return -1
            		}
            		return r
            	}, text)
            }

            func plain(text string) bool {
            	for i := 0; i < len(text); i++ {
            		if text[i] < '0' || text[i] > '9' {
            			return false
            		}
            	}
            	return true
            }
        """
        more = textwrap.dedent(more)
        body = """
            os.Remove("files/" + letters(r.FormValue("a")))
            if b := r.FormValue("b"); plain(b) {
                os.Remove("files/" + b)
            }
        """
        self.handler(body, imports="os strings", more=more.replace("EXTRA", ""))
        self.handler(
            body,
            ("path-traversal", "found", '"files/" + letters'),
            imports="os strings",
            more=more.replace("EXTRA", " && r != '/'"),
        )

    def test_the_place_below_a_folder(self):
        more = """
            func inside(base, name string) (string, error) {
            	full := filepath.Join(base, name)
            	below, err := filepath.Rel(base, full)
            	if err != nil || strings.HasPrefix(below, ".."+string(filepath.Separator)) {
            		return "", errors.New("outside")
            	}
            	return full, nil
            }
        """
        body = """
            path, err := inside("files", r.FormValue("a"))
            if err != nil {
                return
            }
            os.Remove(path)
        """
        imports = "errors os path/filepath strings"
        self.handler(body, imports=imports, more=textwrap.dedent(more))

    def test_a_name_that_promises_a_check_is_a_question(self):
        more = """
            func isValidName(name string) bool { return len(name) < 20 }
        """
        self.handler(
            """
            if name := r.FormValue("a"); isValidName(name) {
                os.Remove("files/" + name)
            }
            """,
            ("path-traversal", "check", "os.Remove"),
            imports="os",
            more=textwrap.dedent(more),
        )

    def test_only_the_right_answer_of_a_check_counts(self):
        more = """
            func plain(text string) bool {
            \tfor _, one := range text {
            \t\tif one < '0' || one > '9' {
            \t\t\treturn false
            \t\t}
            \t}
            \treturn true
            }

            func digits(text string) error {
            \tfor _, one := range text {
            \t\tswitch {
            \t\tcase unicode.IsDigit(one), one == '-':
            \t\tdefault:
            \t\t\treturn errors.New("no digit")
            \t\t}
            \t}
            \treturn nil
            }

            func anyLetter(text string) bool {
            \tfor _, one := range text {
            \t\tif unicode.IsLetter(one) {
            \t\t\treturn true
            \t\t}
            \t}
            \treturn false
            }
        """
        imports, more = "errors os unicode", textwrap.dedent(more)
        for test, sure in (
            ("plain(name)", True),
            ("!plain(name)", False),
            ("digits(name) == nil", True),
            ("digits(name) != nil", False),
            ("anyLetter(name)", False),
            ("!anyLetter(name)", False),
        ):
            with self.subTest(test):
                expected = ("path-traversal", "check", "os.Remove")
                self.handler(
                    'name := r.FormValue("a")\nif TEST {\n    os.Remove(name)\n}'.replace(
                        "TEST", test
                    ),
                    *(() if sure else (expected,)),
                    imports=imports,
                    more=more,
                )

    def test_a_text_that_is_only_built_again_if_something_is_wrong(self):
        more = """
            func token(text string) string {
            \tfor i := 0; i < len(text); i++ {
            \t\tb := text[i]
            \t\tif (b < '0' || b > '9') && (b < 'a' || b > 'z') && b != '-' {
            \t\t\tkept := make([]byte, 0, len(text))
            \t\t\tfor j := 0; j < len(text); j++ {
            \t\t\t\tc := text[j]
            \t\t\t\tif (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || c == '-'EXTRA {
            \t\t\t\t\tkept = append(kept, c)
            \t\t\t\t}
            \t\t\t}
            \t\t\treturn GIVEN
            \t\t}
            \t}
            \treturn text
            }
        """
        more = textwrap.dedent(more)
        for extra, given, sure in (
            ("", "string(kept)", True),
            (" || c == '/'", "string(kept)", False),
            ("", "text", False),
        ):
            with self.subTest(given + extra):
                expected = "path-traversal", "found", "os.Remove"
                self.handler(
                    'os.Remove("files/" + token(r.FormValue("a")))',
                    *(() if sure else (expected,)),
                    imports="os",
                    more=more.replace("EXTRA", extra).replace("GIVEN", given),
                )

    def test_a_loop_that_does_not_see_or_change_each_sign(self):
        checked = "if c < 'a' || c > 'z' { return false }"
        for name, more in {
            "case": """
                func token(text string) string {
                \tkept := []byte(text)
                \tfor i, c := range kept {
                \t\tif c >= 'A' && c <= 'Z' { kept[i] = c + 32 }
                \t}
                \treturn string(kept)
                }
            """,
            "old": """
                func token(text string) string {
                \tkept := ""
                \tfor _, c := range text {
                \t\tif c >= 'a' && c <= 'z' { kept += string(c) }
                \t}
                \tprintln(kept)
                \treturn text
                }
            """,
            "steps": f"""
                func plain(text string) bool {{
                \tfor i := 0; i < len(text); i += 2 {{ c := text[i]; {checked} }}
                \treturn true
                }}
            """,
            "part": f"""
                func plain(text string) bool {{
                \trest := text[3:]
                \tfor _, c := range rest {{ {checked} }}
                \treturn true
                }}
            """,
            "other": f"""
                func plain(text string) bool {{
                \tnames := "abc"
                \tfor _, c := range names {{ {checked} }}
                \treturn len(text) > 2
                }}
            """,
        }.items():
            with self.subTest(name):
                body = 'os.Remove("files/" + token(r.FormValue("a")))'
                if "plain" in more:
                    body = 'if a := r.FormValue("a"); plain(a) { os.Remove(a) }'
                self.handler(
                    body,
                    ("path-traversal", "found", "os.Remove"),
                    imports="os",
                    more=textwrap.dedent(more),
                )

    def test_two_dots_behind_the_name_of_a_folder(self):
        body = """
            name := GIVEN
            if !strings.HasPrefix(name, "/srv/files/") {
                return
            }
            os.ReadFile(name)
        """
        both = "os path/filepath strings"
        for given, sure in (
            ('r.FormValue("name")', False),
            ('filepath.Clean(r.FormValue("name"))', True),
        ):
            with self.subTest(given):
                expected = "path-traversal", "check", "os.ReadFile"
                self.handler(
                    body.replace("GIVEN", given),
                    *(() if sure else (expected,)),
                    imports=both,
                )

    def test_a_dialer_of_another_client(self):
        more = """
            func dial(ctx context.Context, network, address string) (net.Conn, error) {
            \thost, _, _ := net.SplitHostPort(address)
            \tif net.ParseIP(host).IsPrivate() {
            \t\treturn nil, errors.New("not allowed")
            \t}
            \treturn (&net.Dialer{}).DialContext(ctx, network, address)
            }
        """
        self.handler(
            """
            client := &http.Client{Transport: &http.Transport{DialContext: dial}}
            client.Get(r.FormValue("a"))
            http.Get(r.FormValue("b"))
            plain.Get(r.FormValue("c"))
            transport := &http.Transport{DialContext: dial}
            strict := &http.Client{Transport: transport}
            strict.Get(r.FormValue("d"))
            """,
            ("ssrf", "check", 'http.Get(r.FormValue("b"))'),
            ("ssrf", "check", 'plain.Get(r.FormValue("c"))'),
            imports="context errors net",
            more=textwrap.dedent(more) + "\nvar plain = &http.Client{}\n",
        )

    def test_a_dialer_that_refuses_addresses(self):
        more = """
            var client = &http.Client{Transport: &http.Transport{DialContext: dial}}

            func dial(ctx context.Context, network, address string) (net.Conn, error) {
            	host, _, _ := net.SplitHostPort(address)
            	if CHECK {
            		return nil, errors.New("not allowed")
            	}
            	return (&net.Dialer{}).DialContext(ctx, network, address)
            }
        """
        more = textwrap.dedent(more)
        body = 'client.Get(r.FormValue("a"))'
        imports = "context errors net"
        check = "net.ParseIP(host).IsPrivate()"
        self.handler(body, imports=imports, more=more.replace("CHECK", check))
        self.handler(
            body,
            ("ssrf", "check", "client.Get"),
            imports=imports,
            more=more.replace("CHECK", 'network == "udp"'),
        )

    def test_what_is_put_into_an_address(self):
        self.handler(
            """
            http.Get(strings.ReplaceAll(base, "NAME", r.FormValue("a")))
            http.Get(strings.ReplaceAll(r.FormValue("b"), " ", ""))
            """,
            ("ssrf", "check", '"b"'),
            imports="os strings",
            more='var base = os.Getenv("BASE")',
        )

    def test_a_function_that_is_handed_over(self):
        """Its arguments keep their places."""
        more = """
            func each(call func(file, name string), r *http.Request) {
            	call(r.FormValue("a"), "fixed")
            }
        """
        self.handler(
            """
            each(func(file, name string) { os.Remove("files/" + name) }, r)
            each(func(file, name string) { os.Remove("other/" + file) }, r)
            """,
            ("path-traversal", "found", "other/"),
            imports="os",
            more=textwrap.dedent(more),
        )

    def test_patterns_that_a_text_has_to_fit(self):
        body = """
            name := r.FormValue("a")
            if TEST {
            \treturn
            }
            os.Remove("files/" + name)
        """
        for pattern, good, sure in (
            ("^[a-z0-9-]+$", True, True),
            ("[a-z0-9]+", True, False),
            ("^[a-z]+|x$", True, False),
            ("^.*$", True, False),
            (r"^[\w.-]+/[\w.-]+$", True, False),
            (r"^[\w-]+\.txt$", True, True),
            (r"^[\w/-]+$", True, False),
            (r"^\w[\w/-]*$", True, True),
            (r"[^\w-]", False, True),
            (r"[^\w./-]", False, False),
            (r"\.\.", False, True),
            (r"^[a-z0-9-]+$", False, False),
        ):
            with self.subTest(pattern, good=good):
                test = f"{'!' if good else ''}pattern.MatchString(name)"
                self.handler(
                    textwrap.dedent(body).replace("TEST", test),
                    *(() if sure else (("path-traversal", "found", "os.Remove"),)),
                    imports="os regexp",
                    more=f"var pattern = regexp.MustCompile(`{pattern}`)",
                )

    def test_a_check_of_what_a_getter_gives(self):
        self.handler(
            """
            cookie, err := r.Cookie("id")
            if err != nil || !plain(cookie.Value) || !plain(r.FormValue("a")) {
            \treturn
            }
            os.Remove("files/" + cookie.Value)
            os.Remove("files/" + r.FormValue("a"))
            os.Remove("files/" + r.FormValue("b"))
            """,
            ("path-traversal", "found", 'r.FormValue("b"))'),
            imports="os",
            more=textwrap.dedent("""
                func plain(text string) bool {
                \tfor i := range len(text) {
                \t\tfits := text[i] >= 'a' && text[i] <= 'z'
                \t\tif !fits {
                \t\t\treturn false
                \t\t}
                \t}
                \treturn true
                }
            """),
        )

    def test_a_list_that_a_loop_makes_anew(self):
        body = """
            names := strings.Split(r.FormValue("a"), ",")
            for i, name := range names {
            \tLOOP
            }
            for _, name := range names {
            \tos.Remove("files/" + name)
            }
        """
        found = "path-traversal", "found", 'os.Remove("files/" + name)'
        for loop, sure in (
            ("names[i] = filepath.Base(name)", True),
            ("if i > 2 { continue }; names[i] = filepath.Base(name)", False),
            ("if i > 2 { names[i] = filepath.Base(name) }", False),
            ('if name == "" { names[i] = "x" } else { names[i] = "y" }', True),
            ("names[0] = filepath.Base(name)", False),
        ):
            with self.subTest(loop):
                self.handler(
                    textwrap.dedent(body).replace("LOOP", loop),
                    *(() if sure else (found,)),
                    imports="os path/filepath strings",
                )

    def test_markup_whose_parts_are_escaped_by_their_kind(self):
        more = """
            func escaped(given []any) []any {
            \tparts := slices.Clone(given)
            \tfor i, part := range parts {
            \t\tswitch part := part.(type) {
            \t\tcase nil, int, template.HTML:
            \t\tcase KIND:
            \t\t\tparts[i] = template.HTMLEscapeString(part)
            \t\tdefault:
            \t\t\tDEFAULT
            \t\t}
            \t}
            \treturn parts
            }

            func markup(text string, given ...any) template.HTML {
            \treturn template.HTML(fmt.Sprintf(text, escaped(given)...))
            }
        """
        more = textwrap.dedent(more).replace("KIND", "string")
        rest = "parts[i] = template.HTMLEscapeString(fmt.Sprint(part))"
        body = 'fmt.Fprint(w, markup("<b>%s</b>", r.FormValue("a")))'
        for default, sure in ((rest, True), ("println(i)", False)):
            text = more.replace("DEFAULT", default)
            result = scan(
                {
                    "main.go": 'package main\n\nimport (\n\t"fmt"\n'
                    '\t"html/template"\n\t"net/http"\n\t"slices"\n)\n'
                    + text
                    + "func show(w http.ResponseWriter, r *http.Request) {\n\t"
                    + body
                    + '\n}\n\nfunc main() {\n\thttp.HandleFunc("/", show)\n}\n'
                }
            )
            self.assertEqual(not result["entries"], sure, result["entries"])

    def test_code_that_is_nested_too_deep(self):
        cases = "\n".join(f'case "{i}":\n\tb += "a"' for i in range(1500))
        self.handler(
            f'b := r.FormValue("a")\nswitch b {{\n{cases}\n}}\nos.Remove(b)',
            ("path-traversal", "found", "os.Remove"),
            imports="os",
        )
        self.handler(
            'os.Remove(r.FormValue("a"))',
            ("path-traversal", "found", "os.Remove"),
            imports="os",
            more="var deep = b" + ".c" * 900,
            complete=False,
        )

    def test_helpers_of_tests(self):
        helper = """
            package apptest

            import (
            \t"net/http"
            \t"net/http/httptest"
            \t"os"
            )

            func Serve(w http.ResponseWriter, r *http.Request) {
            \tos.Remove(r.FormValue("a"))
            }

            func Start() *httptest.Server {
            \treturn httptest.NewServer(http.HandlerFunc(Serve))
            }
        """
        own = {"go.mod": "module example.test/app\n", "apptest/server.go": helper}
        used = """
            package main

            import (
            \t"net/http"

            \t"example.test/app/apptest"
            )

            func main() {
            \thttp.HandleFunc("/", apptest.Serve)
            \thttp.ListenAndServe(":8080", nil)
            }
        """
        self.check(own)
        found = "path-traversal", "found", "apptest/server.go", "os.Remove"
        self.check({**own, "main.go": used}, found)
        # An app can answer requests with a recorder as well.
        self.handler(
            'os.Remove(r.FormValue("a"))',
            ("path-traversal", "found", "os.Remove"),
            imports="os net/http/httptest",
            more="func record() { httptest.NewRecorder() }",
        )

    def test_a_part_of_the_address_holds_no_slash(self):
        files = {
            "main.go": """
                package main

                import (
                	"os"

                	"github.com/gin-gonic/gin"
                )

                func part(c *gin.Context) {
                	os.ReadFile("notes/" + c.Param("name") + ".txt")
                	os.RemoveAll("drafts/" + c.Param("name"))
                }

                func rest(c *gin.Context) {
                	os.ReadFile("files/" + c.Param("rest"))
                }

                func main() {
                	r := gin.Default()
                	r.GET("/notes/:name", part)
                	r.GET("/files/*rest", rest)
                	r.Run()
                }
            """
        }
        rule = "path-traversal", "found", "main.go"
        self.check(files, (*rule, "RemoveAll"), (*rule, '"files/"'))
        files["main.go"] = files["main.go"].replace(
            "r := gin.Default()", "r := gin.Default(); r.UseRawPath = true"
        )
        self.check(
            files, (*rule, "RemoveAll"), (*rule, '"files/"'), (*rule, '"notes/"')
        )

    def test_a_pattern_that_takes_signs_away(self):
        more = """
            var others = regexp.MustCompile(`[^\\w.\\-]+`)
            var db *sql.DB
        """
        body = """
            name := others.ReplaceAllString(r.FormValue("sort"), "")
            db.Query("SELECT * FROM colours ORDER BY " + name)
        """
        imports, more = "database/sql regexp", textwrap.dedent(more)
        self.handler(body, imports=imports, more=more)
        self.handler(
            body,
            ("sql-injection", "found", "ORDER BY"),
            imports=imports,
            more=more.replace("[^", "[^'"),
        )

    def test_a_function_that_takes_a_record_or_its_name(self):
        more = """
            type Shelf struct{ Name string }

            var db *sql.DB

            func find(one any) *Shelf {
            	switch found := one.(type) {
            	case *Shelf:
            		return found
            	case string:
            		shelf := &Shelf{}
            		db.QueryRow("SELECT name FROM shelf WHERE id = $1", found).Scan(&shelf.Name)
            		return shelf
            	}
            	return nil
            }
        """
        self.handler(
            """
            shelf := find(r.FormValue("shelf"))
            db.Query("SELECT * FROM " + shelf.Name)
            """,
            imports="database/sql",
            more=textwrap.dedent(more),
        )

    def test_what_a_method_puts_into_its_object(self):
        more = """
            type Query struct{ text string }

            var db *sql.DB
            var one = &Query{}

            func NewQuery() *Query { return &Query{} }
            func Settings() *Query { return one }

            func (q *Query) Add(part string) { q.text += part }
            func (q *Query) Run() { db.Query("SELECT * FROM colours " + q.text) }
        """
        body = """
            q := NewQuery()
            q.Add(r.FormValue("sort"))
            q.Run()
        """
        imports, more = "database/sql", textwrap.dedent(more)
        found = "sql-injection", "check", "SELECT * FROM colours"
        self.handler(body, found, imports=imports, more=more)
        body = body.replace("NewQuery()", "Settings()")
        self.handler(body, imports=imports, more=more)

    def test_a_call_that_ends_the_function(self):
        more = """
            type Page struct{ shop string }

            func (p *Page) enter(w http.ResponseWriter, r *http.Request) error {
            	p.shop = r.FormValue("shop")
            	return nil
            }

            func (p *Page) leave(w http.ResponseWriter, r *http.Request) error {
            	http.Redirect(w, r, p.shop, 302)
            	return nil
            }

            func serve(w http.ResponseWriter, r *http.Request) error {
            	page := &Page{shop: "/"}
            	if r.Method == "POST" {
            		return page.enter(w, r)
            	}
            	return page.leave(w, r)
            }
        """
        self.handler("serve(w, r)", more=textwrap.dedent(more))

    def test_arguments_that_are_put_behind_the_program(self):
        body = """
            command := []string{"convert", "in", "out"}
            for i := range command {
                if i == FIRST {
                    continue
                }
                command[i] = r.FormValue("name")
            }
            exec.Command(command[0], command[1:]...)
        """
        self.handler(body.replace("FIRST", "0"), imports="os/exec")
        self.handler(
            body.replace("FIRST", "1"),
            ("command-injection", "found", "exec.Command"),
            imports="os/exec",
        )

    def test_an_error_beside_a_result_speaks_for_what_was_given(self):
        body = """
            to := r.FormValue("to")
            key, err := look(to)
            if err != nil {
                return
            }
            http.Redirect(w, r, to+"?key="+key, 302)
        """
        more = """
            func look(to string) (string, error) {
            \tif to != "/a" {
            \t\treturn "", errors.New("unknown")
            \t}
            \treturn "key", nil
            }
        """
        more = textwrap.dedent(more)
        self.handler(body, imports="errors", more=more)
        self.handler(
            body.replace("err != nil", 'key == ""'),
            ("open-redirect", "check", "http.Redirect"),
            imports="errors",
            more=more,
        )

    def test_a_function_inside_sees_what_was_tested_before_it(self):
        body = """
            ask := Ask{To: r.FormValue("to"), Back: r.FormValue("back")}
            if !known(ask.To) {
                return
            }
            leave := func(text string) {
                http.Redirect(w, r, ask.To, 302)
            }
            leave("bye")
        """
        more = """
            type Ask struct{ To, Back string }

            func known(to string) bool {
            \tfor _, one := range []string{"/a", "/b"} {
            \t\tif one == to {
            \t\t\treturn true
            \t\t}
            \t}
            \treturn false
            }
        """
        more = textwrap.dedent(more)
        self.handler(body, more=more)
        self.handler(
            body.replace("ask.To, 302", "ask.Back, 302"),
            ("open-redirect", "found", "ask.Back, 302"),
            more=more,
        )

    def test_a_page_that_a_handler_sends_by_hand(self):
        files = {
            "main.go": """
                package main

                import (
                    "fmt"
                    "html"

                    "github.com/gin-gonic/gin"
                )

                func page(title string) string {
                    return fmt.Sprintf("<h1>%s</h1>", title)
                }

                func main() {
                    r := gin.Default()
                    r.GET("/a", func(c *gin.Context) {
                        c.Data(200, "text/html", []byte(page(c.Query("name"))))
                        c.Data(200, "text/html", []byte(page(html.EscapeString(c.Query("name")))))
                        c.Data(200, "text/plain", []byte(page(c.Query("name"))))
                    })
                }
            """
        }
        self.check(files, ("xss", "check", "main.go", '"text/html", []byte(page(c.'))


class Doubts(Go):
    """A test of the app that nobody can judge from outside makes a result a question."""

    def test_input_that_is_looked_up(self):
        more = """
            type Entry struct{ Name, Folder string }

            var known []Entry
            var index = map[string]Entry{}

            func find(name string) *Entry {
            \tfor i := range known {
            \t\tif known[i].Name == name {
            \t\t\treturn &known[i]
            \t\t}
            \t}
            \treturn nil
            }
        """
        more = textwrap.dedent(more)
        for test in (
            "entry := find(name)\nif entry == nil {\n\treturn\n}",
            "if find(name) == nil {\n\treturn\n}",
            'if index[name].Folder == "" {\n\treturn\n}',
            "var entry *Entry\nfor _, one := range known {\n\tif one.Name == name {\n"
            "\t\tentry = &one\n\t}\n}\nif entry == nil {\n\treturn\n}",
        ):
            with self.subTest(test):
                self.handler(
                    f'name := r.FormValue("name")\n{test}\n'
                    'os.Remove("/srv/files/" + name)',
                    ("path-traversal", "check", "os.Remove"),
                    imports="os",
                    more=more,
                )

    def test_the_path_of_a_cookie_is_no_test(self):
        self.handler(
            """
            c := &http.Cookie{Name: "color", Value: "red"}
            c.Path = "/"
            seen := map[string]bool{}
            seen["a"], *c = true, http.Cookie{}
            http.SetCookie(w, c)
            http.Redirect(w, r, r.FormValue("next"), 302)
            """,
            ("open-redirect", "found", "http.Redirect"),
        )

    def test_a_path_that_a_router_may_have_cleaned(self):
        self.handler(
            """
            os.Remove("/srv/files" + r.URL.Path)
            """,
            ("path-traversal", "check", "os.Remove"),
            imports="os",
        )

    def test_input_that_loses_signs_or_was_registered(self):
        self.handler(
            """
            name := strings.Map(func(r rune) rune {
                if r == '/' {
                    return -1
                }
                return r
            }, r.FormValue("name"))
            os.Remove("/srv/files/" + name)
            """,
            ("path-traversal", "check", "os.Remove"),
            imports="os strings",
        )
        self.handler(
            """
            name := strings.Map(unicode.ToLower, r.FormValue("name"))
            os.Remove("/srv/files/" + name)
            """,
            ("path-traversal", "found", "os.Remove"),
            imports="os strings unicode",
        )
        self.handler(
            """
            if r.URL.Path != "/app.js" && r.URL.Path != "/app.css" {
                r.URL.Path = "/index.html"
            }
            os.Remove(filepath.Join("/srv/files", r.URL.Path))
            """,
            ("path-traversal", "check", "os.Remove"),
            imports="os path/filepath",
        )
        self.handler(
            """
            page := r.FormValue("page")
            if page != "a.html" && page != "b.html" {
                page = "a.html"
            }
            os.Remove(filepath.Join("/srv/files", page))
            """,
            imports="os path/filepath",
        )
        self.handler(
            'http.Redirect(w, r, path.Join("/", r.FormValue("next")), 302)',
            imports="path",
        )
        for text, *found in (
            ("here.String()",),
            ('here.Query().Get("q")', ("xss", "check", "w.Write")),
        ):
            self.handler(
                """
                here := *r.URL
                w.Header().Set("Content-Type", "text/html")
                w.Write([]byte("<a href='" + TEXT + "'>again</a>"))
                """.replace("TEXT", text),
                *found,
            )
        for name, certainty in (
            ("next", "found"),
            ("redirect_uri", "check"),
            ("state", "check"),
        ):
            self.handler(
                f'http.Redirect(w, r, r.FormValue("{name}"), 302)',
                ("open-redirect", certainty, "http.Redirect"),
            )

    def test_a_part_of_an_address_that_browsers_encode(self):
        self.handler(
            """
            w.Header().Set("Content-Type", "text/html")
            w.Write([]byte("<form action='/ask?" + r.URL.RawQuery + "'>"))
            """,
            ("xss", "check", "w.Write"),
        )

    def test_a_path_that_cannot_leave_its_folder(self):
        for text in (
            'filepath.Join("/srv/files", path.Dir(r.URL.EscapedPath()))',
            'filepath.Join("/srv/files", path.Clean(r.URL.Path))',
        ):
            self.handler(f"os.Remove({text})", imports="os path path/filepath")
        self.handler(
            'os.Remove(filepath.Join("/srv/files", path.Dir(r.FormValue("name"))))',
            ("path-traversal", "found", "os.Remove"),
            imports="os path path/filepath",
        )
        self.handler(
            """
            target := filepath.Join("/srv/files", r.FormValue("name"))
            if !filepath.HasPrefix(target, "/srv/files/") {
                return
            }
            os.Remove(target)
            """,
            imports="os path/filepath",
        )

    def test_a_file_system_that_has_an_end(self):
        text = """
            package main

            import (
                "io/fs"

                "github.com/gofiber/fiber/v3"
            )

            var pages fs.FS

            func main() {
                app := fiber.New()
                app.Get("/page", func(c fiber.Ctx) error {
                    return c.SendFile(c.Query("name")MORE)
                })
            }
        """
        inside = text.replace("MORE", ", fiber.SendFile{FS: pages}")
        self.check({"main.go": inside})
        self.check(
            {"main.go": text.replace("MORE", "")},
            ("path-traversal", "found", "main.go", "c.SendFile"),
        )

    def test_examples_and_programs_that_are_run_by_hand(self):
        text = """
            package main

            import (
                "net/http"
                "os"
            )

            func main() {
                http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
                    os.Remove(r.FormValue("name"))
                })
            }
        """
        text = textwrap.dedent(text).lstrip()
        path = "examples/shop/main.go"
        self.check({path: text}, ("path-traversal", "check", path, "os.Remove"))
        self.check({"main.go": text}, ("path-traversal", "found", "main.go", "os.Rem"))
        self.check({"main.go": "//go:build ignore\n\n" + text})

    def test_a_folder_named_like_tests_that_the_app_uses(self):
        remove = """
            package mocks

            import (
                "net/http"
                "os"
            )

            func Remove(w http.ResponseWriter, r *http.Request) {
                os.Remove("/srv/files/" + r.FormValue("name"))
            }
        """
        main = """
            package main

            import (
                "net/http"

                "shop.example/app/mocks"
            )

            func main() { http.HandleFunc("/remove", mocks.Remove) }
        """
        files = {
            "go.mod": "module shop.example/app\n",
            "main.go": main,
            "mocks/remove.go": remove,
        }
        self.check(files, ("path-traversal", "found", "mocks/remove.go", "os.Remove"))

    def test_tests_that_are_no_checks(self):
        more = """
            var limit = 90

            func note(name string) error { return nil }
        """
        more = textwrap.dedent(more)
        for test in (
            'if name == "" {\n\treturn\n}',
            "if len(name) > limit {\n\treturn\n}",
            "if err := note(name); err != nil {\n\tprintln(err)\n}",
            'other := r.FormValue("other")\nif note(other) != nil {\n\treturn\n}',
            'if _, err := os.Stat("/srv/files/" + name); err != nil {\n\treturn\n}',
        ):
            with self.subTest(test):
                self.handler(
                    f'name := r.FormValue("name")\n{test}\n'
                    'if err := os.Remove("/srv/files/" + name); err != nil {\n\treturn\n}',
                    ("path-traversal", "found", "os.Remove"),
                    imports="os",
                    more=more,
                )

    def test_a_call_inside_of_a_test(self):
        more = "func allowed(name string) bool { return len(name) < limit }\n"
        self.handler(
            """
            name := r.FormValue("name")
            if allowed(name) {
                os.Remove("/srv/files/" + name)
            }
            """,
            ("path-traversal", "check", "os.Remove"),
            imports="os",
            more=more + "\nvar limit = 90\n",
        )

    def test_a_test_in_the_function_before(self):
        more = """
            type Request struct{ Name, Colour string }

            func known(name string) bool { return names[name] != nil }
            func drop(name string) { os.Remove("/srv/files/" + name) }

            var names = map[string]*Request{}
        """
        more = textwrap.dedent(more)
        for field, certainty in (("Name", "check"), ("Colour", "found")):
            with self.subTest(field):
                self.handler(
                    f"""
                    var asked Request
                    if err := json.NewDecoder(r.Body).Decode(&asked); err != nil {{
                        return
                    }}
                    if !known(asked.{field}) {{
                        return
                    }}
                    drop(asked.Name)
                    """,
                    ("path-traversal", certainty, "os.Remove"),
                    imports="encoding/json os",
                    more=more,
                )

    def test_a_handler_that_no_route_has(self):
        files = {
            "main.go": """
                package main

                import (
                    "net/http"
                    "os"
                )

                func old(w http.ResponseWriter, r *http.Request) {
                    os.Remove("/srv/files/" + r.FormValue("name"))
                }

                func main() {
                    http.ListenAndServe(":8080", nil)
                }
            """
        }
        self.check(files, ("path-traversal", "check", "main.go", "os.Remove"))

    def test_quotes_that_are_doubled(self):
        self.handler(
            """
            name := strings.ReplaceAll(r.FormValue("name"), "'", "''")
            db.Query("SELECT id FROM shops WHERE name = '" + name + "'")
            db.Query("SELECT id FROM shops ORDER BY " + r.FormValue("sort"))
            """,
            ("sql-injection", "check", "WHERE name"),
            ("sql-injection", "found", "ORDER BY"),
            imports="database/sql strings",
            more="var db *sql.DB",
        )

    def test_a_field_for_whole_statements(self):
        self.handler(
            'db.Exec(r.FormValue("statement"))',
            ("sql-injection", "check", "db.Exec"),
            imports="database/sql",
            more="var db *sql.DB",
        )

    def test_a_middleware_that_reads_the_same_part_of_the_address(self):
        text = """
            package main

            import (
                "net/http"
                "os"
            )

            func member(next http.HandlerFunc) http.HandlerFunc {
                return func(w http.ResponseWriter, r *http.Request) {
                    if shops[r.PathValue("PART")] == nil {
                        return
                    }
                    next(w, r)
                }
            }

            var shops = map[string]*int{}

            func remove(w http.ResponseWriter, r *http.Request) {
                shop := r.PathValue("shop")
                os.RemoveAll("/srv/files/" + shop)
            }

            func main() {
                http.HandleFunc("DELETE /{shop}", member(remove))
            }
        """
        for part, certainty in (("shop", "check"), ("colour", "found")):
            with self.subTest(part):
                self.check(
                    {"main.go": text.replace("PART", part)},
                    ("path-traversal", certainty, "main.go", "os.RemoveAll"),
                )

    def test_markup_and_addresses_of_the_app(self):
        self.handler(
            """
            page.Execute(w, template.HTML(r.FormValue("head")))
            kinds, _ := mime.ExtensionsByType(r.FormValue("kind"))
            os.Remove("/srv/files/one" + kinds[0])
            """,
            ("xss", "check", "template.HTML(r"),
            imports="html/template mime os",
            more='var page = template.Must(template.New("a").Parse("{{.}}"))',
        )


class Settings(Go):
    def test_cookies_and_origins(self):
        self.handler(
            """
            http.SetCookie(w, &http.Cookie{Name: "session", Value: r.FormValue("a")})
            http.SetCookie(w, &http.Cookie{Name: "session", Value: "", MaxAge: -1})
            http.SetCookie(w, &http.Cookie{Name: "color", Value: r.FormValue("b")})
            http.SetCookie(w, &http.Cookie{Name: "session", Value: "x", HttpOnly: true})
            """,
            ("unsafe-cookie-or-cors", "found", '"a"'),
        )
        self.handler(
            """
            next, _ := http.NewRequest("GET", "https://shop.example/", nil)
            next.AddCookie(&http.Cookie{Name: "session", Value: r.FormValue("a")})
            """
        )
        allow = """
            ORIGIN
            w.Header().Set("Access-Control-Allow-Origin", origin)
            w.Header().Set("Access-Control-Allow-Credentials", "true")
        """
        asked = allow.replace("ORIGIN", 'origin := r.Header.Get("Origin")')
        cookie = """
            func enter(w http.ResponseWriter) {
            \thttp.SetCookie(w, &http.Cookie{Name: "session", Value: made(), HttpOnly: true, MORE})
            }
        """
        for more, certainty in (
            ("", "check"),
            (cookie.replace("MORE", "Secure: true"), "found"),
            (cookie.replace("MORE", "SameSite: http.SameSiteLaxMode"), "check"),
        ):
            self.handler(
                asked,
                ("unsafe-cookie-or-cors", certainty, "Allow-Origin"),
                more=textwrap.dedent(more),
            )
        self.handler(allow.replace("ORIGIN", 'origin := "https://shop.example"'))
        self.check(
            {
                "live.go": """
                    package live

                    import (
                        "net/http"

                        "github.com/gorilla/websocket"
                    )

                    var open = websocket.Upgrader{
                        CheckOrigin: func(r *http.Request) bool { return true },
                    }
                    var checked = websocket.Upgrader{
                        CheckOrigin: func(r *http.Request) bool { return r.Host == "a" },
                    }
                """
            },
            ("unsafe-cookie-or-cors", "check", "live.go", "var open"),
        )

    def test_connections_that_accept_everybody(self):
        self.check(
            {
                "client.go": """
                    package client

                    import "crypto/tls"

                    type Options struct{ Insecure bool }

                    var always = &tls.Config{
                        InsecureSkipVerify: true,
                    }

                    func New(o Options) *tls.Config {
                        found := &tls.Config{InsecureSkipVerify: o.Insecure}
                        if o.Insecure {
                            found.InsecureSkipVerify = true
                        }
                        return found
                    }
                """
            },
            ("unsafe-transport", "check", "client.go", "InsecureSkipVerify: true"),
            (
                "unsafe-transport",
                "check",
                "client.go",
                "found.InsecureSkipVerify = true",
            ),
        )

    def test_a_connection_made_in_a_function(self):
        def client(rows, *more):
            text = 'package client\n\nimport (\n\t"crypto/tls"\n\t"net/http"\n)\n\n'
            text += "func Open() *http.Client {\n\tkept := http.Client{\n"
            text += "\t\tCheckRedirect: nil,\n\t\tTransport: &http.Transport{\n"
            text += "\t\t\tTLSClientConfig: &tls.Config{\n"
            text += "".join(f"\t\t\t\t{row},\n" for row in rows)
            return (
                text + "\t\t\t},\n\t\t},\n\t}\n\treturn &kept\n}\n\nvar open = Open\n"
            )

        skip, path = "InsecureSkipVerify: true", "checkout/client.go"
        for rows, certainty in (
            ([skip], "found"),
            ([skip, "Certificates: nil"], "check"),
        ):
            self.check(
                {path: client(rows)}, ("unsafe-transport", certainty, path, skip)
            )
        read = client([skip]).replace(
            "\treturn &kept",
            "\tanswer, _ := kept.Get(place)\n\tseen = answer.TLS.PeerCertificates\n\treturn &kept",
        )
        self.check({path: read}, ("unsafe-transport", "check", path, skip))
        self.check({"cmd/e2e-shop/main.go": client([skip])})

    def test_a_connection_for_trying_things_out(self):
        text = """
            package client

            import (
                "crypto/tls"
                "net/http"
            )

            var run = NAME

            func NAME() {
                http.DefaultTransport = &http.Transport{
                    TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
                }
            }
        """
        for name, certainty in (("connect", "found"), ("useLocalTesting", "check")):
            self.check(
                {"client.go": text.replace("NAME", name)},
                ("unsafe-transport", certainty, "client.go", "InsecureSkipVerify"),
            )

    def test_code_that_does_not_run_or_is_for_administrators(self):
        shop = """
            package main

            import (
                "database/sql"

                "github.com/gin-gonic/gin"
                "guards.example/guard"
                "shop.example/app/used"
            )

            var db *sql.DB

            func show(c *gin.Context) {
                db.Query("SELECT * FROM items WHERE id = " + c.Query("id"))
            }

            func main() {
                used.Start()
                r := gin.New()
                r.GET("/items", LAYERshow)
                r.Run()
            }
        """
        client = """
            package PLACE

            import (
                "crypto/tls"
                "net/http"
            )

            func Start() {
                http.DefaultTransport = &http.Transport{
                    TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
                }
            }
        """
        for layer, place, first, second in (
            ("", "used", "found", "found"),
            ("RequireAdmin(), ", "used", "check", "found"),
            ('RequireRole("admin"), ', "used", "check", "found"),
            ('guard.RequireRole("admin"), ', "used", "check", "found"),
            ('guard.RequireRole("member"), ', "used", "found", "found"),
            ('RequireRole("member", "admin"), ', "used", "check", "found"),
            ("", "left", "found", "check"),
        ):
            path = f"{place}/client.go"
            with self.subTest(layer=layer, place=place):
                result = scan(
                    {
                        "main.go": shop.replace("LAYER", layer),
                        path: client.replace("PLACE", place),
                        "auth.go": """
                            package main

                            import "github.com/gin-gonic/gin"

                            func RequireAdmin() gin.HandlerFunc { return check }
                            func RequireRole(names ...string) gin.HandlerFunc { return check }
                            func check(c *gin.Context) { c.Next() }
                        """,
                    }
                )
                self.assertEqual(result["failed"], [])
                said = {e["class"]: e["certainty"] for e in result["entries"]}
                self.assertEqual(said["sql-injection"], first)
                self.assertEqual(said["unsafe-transport"], second)
                if first == "check":
                    (asked,) = (
                        e["question"]
                        for e in result["entries"]
                        if e["class"] == "sql-injection"
                    )
                    self.assertEqual(
                        asked,
                        "A check for a role was seen before this. Whom does it let in?",
                    )

    def test_numbers_among_arguments_and_keys(self):
        text = """
            package main

            import (
                "math/rand"

                "github.com/gin-gonic/gin"
            )

            func Authenticate(role string, level int) gin.HandlerFunc {
                return func(c *gin.Context) { c.Next() }
            }

            func show(c *gin.Context) {
                c.JSON(200, map[int]int{7: rand.Intn(9)})
            }

            func main() {
                r := gin.New()
                r.GET("/items", Authenticate("ROLE_ADMIN", 5), show)
                r.Run()
            }
        """
        self.assertEqual(scan(OLD | {"main.go": text})["failed"], [])

    def test_random_numbers(self):
        files = {
            "text/text.go": """
                package text

                import (
                    crypto "crypto/rand"
                    "math/rand"
                )

                func Random(n int) string {
                    found := make([]byte, n)
                    for i := range found {
                        found[i] = byte('a' + rand.Intn(26))
                    }
                    return string(found)
                }

                func Safe(n int) string {
                    found := make([]byte, n)
                    crypto.Read(found)
                    return string(found)
                }
            """,
            "account/account.go": """
                package account

                import (
                    "math/rand"
                    "time"

                    "shop.example/app/text"
                )

                type User struct{ ResetToken, Color string }

                var run = Reset

                func Reset(u *User) {
                    u.Color = text.Random(6)
                    u.ResetToken = text.Random(32)
                    sessionToken := text.Safe(32)
                    _ = sessionToken
                }

                func RefreshToken() string {
                    time.Sleep(time.Duration(rand.Intn(100)) * time.Millisecond)
                    return text.Safe(10)
                }
            """,
        }
        (entry,) = self.check(
            OLD | files,
            ("weak-random", "found", "account/account.go", "u.ResetToken"),
        )
        self.assertEqual(entry["steps"][0]["path"], "text/text.go")

    def test_random_numbers_with_a_start_that_nobody_knows(self):
        text = """
            package account

            import "RAND"

            var run = fill

            func fill(u *User) {
                u.Token = rand.Uint64()
            }
        """
        path = "account/account.go"
        seed = {
            "start.go": """
                package main

                import (
                    "math/rand"
                    "time"

                    _ "shop.example/app/account"
                )

                func main() {
                    rand.Seed(time.Now().UnixNano())
                }
            """
        }
        for name, goes, more, certainty in (
            ("math/rand", 21, {}, "found"),
            ("math/rand", 22, {}, "check"),
            ("math/rand", 23, seed, "found"),
            ("math/rand", 24, seed, "check"),
            ("math/rand/v2", 22, {}, "check"),
        ):
            with self.subTest(name=name, goes=goes, seed=bool(more)):
                self.check(
                    {
                        "go.mod": f"module shop.example/app\n\ngo 1.{goes}\n",
                        path: text.replace("RAND", name),
                        **more,
                    },
                    ("weak-random", certainty, path, "rand.Uint64"),
                )
        own = text.replace("RAND", "math/rand").replace(
            "rand.Uint64()", "rand.New(rand.NewSource(1)).Uint64()"
        )
        self.check({path: own}, ("weak-random", "found", path, "Uint64"))

    def test_who_relies_on_a_random_number(self):
        text = """
            package account

            import "math/rand"

            type User struct{ Password, Label, Salt string }

            func randomToken() string {
                found := make([]byte, 20)
                for i := range found {
                    found[i] = byte('a' + rand.Intn(26))
                }
                return string(found)
            }

            func fill(u *User) {
                u.FIELD = randomToken()
            }
        """
        path = "account/account.go"
        for name, certainty in (("Password", "found"), ("Label", "check")):
            self.check(
                OLD | {path: text.replace("FIELD", name)},
                ("weak-random", certainty, path, "rand.Intn"),
            )
        plain = text.replace("randomToken", "letters").replace("FIELD", "Salt")
        self.check({path: plain})
        shown = {"simulation/account.go": text.replace("FIELD", "Password")}
        self.check(shown)

    def test_a_cookie_that_only_holds_the_state_of_a_sign_in(self):
        for name, *found in (
            ("oauthstate",),
            ("session", ("unsafe-cookie-or-cors", "found", "http.SetCookie")),
        ):
            self.handler(
                """
                made := create()
                http.SetCookie(w, &http.Cookie{Name: "NAME", Value: made})
                """.replace("NAME", name),
                *found,
                more="func create() string { return stored.Next() }",
            )


APP = """
    package main

    import (
        "database/sql"
        "net/http"

        "github.com/go-chi/chi/v5"

        "shop.example/app/auth"
    )

    type App struct{ db *sql.DB }

    func main() {
        app := &App{}
        r := chi.NewRouter()
        r.Post("/login", app.login)
        ROUTES
    }

    func (a *App) login(w http.ResponseWriter, r *http.Request) {}

    func (a *App) invoice(w http.ResponseWriter, r *http.Request) {
        user := auth.CurrentUser(r)
        a.db.QueryRow("SELECT total FROM invoices WHERE id = $1 AND user_id = $2",
            chi.URLParam(r, "id"), user.ID)
    }

    func (a *App) anyInvoice(w http.ResponseWriter, r *http.Request) {
        a.db.QueryRow("SELECT total FROM invoices WHERE id = $1", chi.URLParam(r, "id"))
    }

    func (a *App) remove(w http.ResponseWriter, r *http.Request) {
        a.db.Exec("DELETE FROM invoices WHERE number = $1", r.FormValue("number"))
    }
"""
AUTH = """
    package auth

    import (
        "context"
        "net/http"
    )

    type User struct {
        ID   int
        Role string
    }

    type key struct{}

    func CurrentUser(r *http.Request) *User {
        user, _ := r.Context().Value(key{}).(*User)
        return user
    }

    func Required(next http.Handler) http.Handler {
        return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
            user := load(r)
            if user == nil {
                http.Error(w, "sign in", http.StatusUnauthorized)
                return
            }
            next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), key{}, user)))
        })
    }

    func Admin(next http.Handler) http.Handler {
        return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
            if CurrentUser(r).Role != "admin" {
                http.Error(w, "no", http.StatusForbidden)
                return
            }
            next.ServeHTTP(w, r)
        })
    }

    func load(r *http.Request) *User { return nil }
"""


class Access(Go):
    def routes(self, text, *expected):
        text = textwrap.indent(textwrap.dedent(text).strip("\n"), " " * 8).strip()
        files = {"main.go": APP.replace("ROUTES", text), "auth/auth.go": AUTH}
        return self.check(files, *((r, c, "main.go", part) for r, c, part in expected))

    def test_everything_is_checked(self):
        self.routes(
            """
            r.Group(func(r chi.Router) {
                r.Use(auth.Required)
                r.Get("/invoices/{id}", app.invoice)
                r.With(auth.Admin).Get("/all/{id}", app.anyInvoice)
                r.With(auth.Admin).Delete("/invoices", app.remove)
            })
            """
        )

    def test_a_role_that_is_handed_to_a_middleware(self):
        more = """
            func authenticate(role string) func(http.Handler) http.Handler {
                return func(next http.Handler) http.Handler {
                    return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
                        _, claims, err := jwtauth.FromContext(r.Context())
                        if err != nil {
                            http.Error(w, "no", http.StatusUnauthorized)
                            return
                        }
                        for _, one := range claims["groups"].([]string) {
                            if one == role {
                                next.ServeHTTP(w, r)
                            }
                        }
                    })
                }
            }

            func main() {"""
        text = textwrap.dedent(APP).replace(
            "ROUTES",
            'r.With(authenticate("ROLE")).Get("/all/{id}", app.anyInvoice)',
        )
        text = text.replace("func main() {", textwrap.dedent(more).strip())
        jwt = '"net/http"\n\n\t"github.com/go-chi/jwtauth/v5"'
        text = text.replace('"net/http"', jwt)
        question = "missing-owner-check", "check", "main.go", 'WHERE id = $1",'
        for role, *found in (("ROLE_USER", question), ("ROLE_ADMIN",)):
            with self.subTest(role):
                files = {"main.go": text.replace('"ROLE"', f'"{role}"')}
                self.check({**files, "auth/auth.go": AUTH}, *found)

    def test_a_route_without_a_sign_in(self):
        self.routes(
            """
            r.Group(func(r chi.Router) {
                r.Use(auth.Required)
                r.Get("/invoices/{id}", app.invoice)
            })
            r.Get("/export/{id}", app.anyInvoice)
            """,
            ("missing-sign-in-check", "check", '"/export/{id}"'),
        )
        self.routes(
            """
            r.Group(func(r chi.Router) {
                r.Use(auth.Required)
                r.Get("/invoices/{id}", app.invoice)
                r.With(auth.Admin).Delete("/invoices", app.remove)
            })
            r.Post("/clear", app.remove)
            """,
            ("missing-sign-in-check", "check", '"/clear"'),
        )

    def test_a_record_of_somebody_else(self):
        self.routes(
            """
            r.Use(auth.Required)
            r.Get("/export/{id}", app.anyInvoice)
            """,
            ("missing-owner-check", "check", 'WHERE id = $1",'),
        )

    def test_a_route_that_asks_for_no_role_unlike_those_beside_it(self):
        entries = self.routes(
            """
            r.Use(auth.Required)
            r.With(auth.Admin).Post("/prices", app.remove)
            r.With(auth.Admin).Post("/stock", app.remove)
            r.With(auth.Admin).Post("/staff", app.remove)
            r.Post("/clear", app.remove)
            """,
            ("missing-role-check", "check", '"/clear"'),
            ("missing-owner-check", "check", "DELETE FROM"),
        )
        self.assertTrue(all("needs-sign-in" in e["facts"] for e in entries))

    def test_a_server_that_is_wrapped_as_a_whole(self):
        text = """
            package main

            import (
                "database/sql"
                "net/http"
            )

            var db *sql.DB

            func remove(w http.ResponseWriter, r *http.Request) {
                db.Exec("DELETE FROM invoices WHERE id = $1", r.PathValue("id"))
            }

            func requireKey(next http.Handler) http.Handler { return guard{next} }

            type guard struct{ http.Handler }

            func main() {
                mux := http.NewServeMux()
                mux.HandleFunc("POST /invoices/{id}/delete", remove)
                http.ListenAndServe(":8080", WRAPPED)
            }
        """
        open_ = ("missing-sign-in-check", "check", "main.go", "mux.HandleFunc")
        self.check({"main.go": text.replace("WRAPPED", "mux")}, open_)
        self.check({"main.go": text.replace("WRAPPED", "requireKey(mux)")})
        kept = "var kept http.Handler = mux\n\tkept = requireKey(kept)\n\t"
        lines = 'http.ListenAndServe(":8080", kept)'
        self.check(
            {
                "main.go": text.replace(
                    'http.ListenAndServe(":8080", WRAPPED)', kept + lines
                )
            }
        )
        # A check around another server says nothing about this one.
        other = 'staff := http.NewServeMux()\n\tgo http.ListenAndServe(":81", requireKey(staff))\n\t'
        self.check(
            {
                "main.go": text.replace(
                    "http.Listen", other + "http.Listen", 1
                ).replace("WRAPPED", "mux")
            },
            open_,
        )
        default = text.replace("mux := http.NewServeMux()", "").replace(
            "mux.H", "http.H"
        )
        add = ("missing-sign-in-check", "check", "main.go", "http.HandleFunc")
        self.check({"main.go": default.replace("WRAPPED", "nil")}, add)
        wrapped = default.replace("WRAPPED", "requireKey(http.DefaultServeMux)")
        self.check({"main.go": wrapped})

    def test_a_token_that_is_only_read(self):
        text = """
            package main

            import (
                "net/http"

                "github.com/golang-jwt/jwt/v5"
            )

            func show(w http.ResponseWriter, r *http.Request) {
                claims := jwt.MapClaims{}
                jwt.NewParser().ParseUnverified(r.Header.Get("Authorization"), claims)
            }

            func main() { http.HandleFunc("/show", show) }
        """
        self.check(
            {"main.go": text},
            ("unverified-token-or-webhook", "check", "main.go", "ParseUnverified"),
        )

    def test_a_limit_by_an_address_that_visitors_choose(self):
        text = """
            package main

            import "net/http"

            type limiter struct{ seen map[string]int }

            func (l *limiter) allow(address string) bool {
                l.seen[address]++
                return l.seen[address] < 5
            }

            var attempts = &limiter{seen: map[string]int{}}

            func login(w http.ResponseWriter, r *http.Request) {
                if !attempts.allow(ADDRESS) {
                    http.Error(w, "later", http.StatusTooManyRequests)
                }
            }

            func main() { http.HandleFunc("/login", login) }
        """
        self.check(
            {"main.go": text.replace("ADDRESS", 'r.Header.Get("X-Forwarded-For")')},
            (
                "spoofable-or-shared-client-address",
                "check",
                "main.go",
                "attempts.allow",
            ),
        )
        self.check({"main.go": text.replace("ADDRESS", "r.Host")})

    def test_an_app_without_any_sign_in_is_a_question(self):
        self.routes(
            'r.Get("/export/{id}", app.anyInvoice)',
            ("missing-sign-in-check", "check", '"/export/{id}"'),
        )

    def test_who_shows_a_token_and_whose_records_these_are(self):
        files = {
            "main.go": """
                package main

                import (
                	"database/sql"
                	"net/http"

                	"github.com/gin-gonic/gin"
                )

                var db *sql.DB

                type Album struct{ ID, Title, OwnerID string }

                func memberOf(shown string) (id string) {
                	db.QueryRow("SELECT member FROM keys WHERE key = ?", shown).Scan(&id)
                	return
                }

                func password(c *gin.Context) {
                	id := memberOf(c.GetHeader("Authorization"))
                	if id == "" {
                		c.JSON(http.StatusUnauthorized, nil)
                		return
                	}
                	db.Exec("UPDATE members SET password = ? WHERE id = ?", c.PostForm("new"), id)
                }

                func drop(c *gin.Context) {
                	id := memberOf(c.GetHeader("Authorization"))
                	if id == "" {
                		c.JSON(http.StatusUnauthorized, nil)
                		return
                	}
                	album := Album{ID: c.Param("id")}
                	LOOK
                	db.Exec("DELETE FROM albums WHERE id = ?", album.ID)
                }

                func main() {
                	r := gin.Default()
                	r.POST("/password", password)
                	r.DELETE("/albums/:id", drop)
                	r.Run()
                }
            """
        }
        look = (
            "row := db.QueryRow("
            '"SELECT title FROM albums WHERE id = ? AND owner_id = ?", album.ID, id); '
            "if row.Scan(&album.Title) != nil { return }"
        )
        text = files["main.go"]
        files["main.go"] = text.replace("LOOK", look)
        self.check(files)
        files["main.go"] = text.replace("LOOK", "")
        self.check(files, ("missing-owner-check", "check", "main.go", "DELETE FROM"))

    def test_a_helper_that_asks_for_a_role(self):
        files = {
            "main.go": """
                package main

                import (
                	"github.com/gin-contrib/sessions"
                	"github.com/gin-gonic/gin"
                	"gorm.io/gorm"
                )

                var db *gorm.DB

                type Order struct {
                	ID     int
                	UserID int
                }

                func ask(c *gin.Context, least int) {
                	role := sessions.Default(c).Get("role")
                	if role == nil {
                		c.Abort()
                		return
                	}
                	if role.(int) < least {
                		c.Abort()
                		return
                	}
                	c.Set("id", sessions.Default(c).Get("id"))
                }

                func AdminAuth() gin.HandlerFunc {
                	return func(c *gin.Context) { ask(c, 10) }
                }

                func UserAuth() gin.HandlerFunc {
                	return func(c *gin.Context) { ask(c, 1) }
                }

                func remove(c *gin.Context) {
                	db.Where("id = ?", c.Param("id")).Delete(&Order{})
                }

                func mine(c *gin.Context) {
                	var orders []Order
                	db.Where("user_id = ?", c.GetInt("id")).Find(&orders)
                	c.JSON(200, orders)
                }

                func main() {
                	r := gin.Default()
                	r.DELETE("/orders/:id", AdminAuth(), remove)
                	r.GET("/orders/mine", UserAuth(), mine)
                	r.Run()
                }
            """
        }
        self.check(files)
        files["main.go"] = files["main.go"].replace(
            '"/orders/:id", AdminAuth()', '"/orders/:id", UserAuth()'
        )
        self.check(
            files, ("missing-owner-check", "check", "main.go", "Delete(&Order{})")
        )

    def test_an_app_that_can_be_closed_to_the_public(self):
        closed = """
            type Shop struct{ private bool }

            func (s *Shop) reads(next http.HandlerFunc) http.HandlerFunc {
                return func(w http.ResponseWriter, r *http.Request) {
                    if s.private {
                        if auth.CurrentUser(r) == nil {
                            http.Error(w, "sign in", http.StatusUnauthorized)
                            return
                        }
                    }
                    next(w, r)
                }
            }
        """
        text = """
            shop := &Shop{}
            r.Get("/invoices/{id}", shop.reads(app.anyInvoice))
        """
        text = textwrap.indent(textwrap.dedent(text).strip("\n"), " " * 8).strip()
        files = {
            "main.go": APP.replace("ROUTES", text) + closed.replace("\n    ", "\n"),
            "auth/auth.go": AUTH,
        }
        self.check(files)
        files["main.go"] = files["main.go"].replace("if s.private {", "{")
        self.check(
            files, ("missing-owner-check", "check", "main.go", 'WHERE id = $1",')
        )

    def test_what_everybody_may_see_of_others(self):
        self.routes(
            """
            r.Use(auth.Required)
            r.Get("/profiles/{id}", app.anyInvoice)
            """,
            ("missing-owner-check", "check", 'WHERE id = $1",'),
        )

    def test_a_line_that_adds_a_route_to_several_groups(self):
        more = """
            func add(r chi.Router, path string, handler http.HandlerFunc) {
                r.Post(path, handler)
            }

            func empty(w http.ResponseWriter, r *http.Request) {}
        """
        groups = """
            add(r, "/one", empty)
            r.Group(func(r chi.Router) {
                r.Use(auth.Required)
                add(r, "/two", empty)
                r.Post("/three", empty)
                r.Post("/four", empty)
                r.Post("/five", empty)
            })
        """
        groups = textwrap.indent(textwrap.dedent(groups).strip("\n"), " " * 8).strip()
        text = APP.replace("ROUTES", groups) + more.replace("\n    ", "\n")
        self.check({"main.go": text, "auth/auth.go": AUTH})
        text = text.replace('add(r, "/one", empty)', 'r.Post("/one", empty)')
        self.check(
            {"main.go": text, "auth/auth.go": AUTH},
            ("missing-sign-in-check", "check", "main.go", '"/one"'),
        )

    def test_a_check_that_is_handed_to_a_wrapper(self):
        more = """
            func bind(check func(*http.Request)) func(http.Handler) http.Handler {
                return func(next http.Handler) http.Handler {
                    return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
                        check(r)
                        next.ServeHTTP(w, r)
                    })
                }
            }

            func tokenAuthorization(r *http.Request) {}
            func writesLog(r *http.Request) {}
            func empty(w http.ResponseWriter, r *http.Request) {}
        """
        groups = """
            r.With(bind(tokenAuthorization)).Post("/one", empty)
            r.Group(func(r chi.Router) {
                r.Use(auth.Required)
                r.Post("/two", empty)
                r.Post("/three", empty)
                r.Post("/four", empty)
            })
        """
        groups = textwrap.indent(textwrap.dedent(groups).strip("\n"), " " * 8).strip()
        text = APP.replace("ROUTES", groups) + more.replace("\n    ", "\n")
        self.check({"main.go": text, "auth/auth.go": AUTH})
        self.check(
            {
                "main.go": text.replace("bind(tokenAuthorization)", "bind(writesLog)"),
                "auth/auth.go": AUTH,
            },
            ("missing-sign-in-check", "check", "main.go", '"/one"'),
        )

    def test_a_difference_that_is_only_written_down(self):
        text = APP.replace(
            "ROUTES", 'r.With(auth.Required).Get("/invoices/{id}", app.anyInvoice)'
        ).replace(
            "    func (a *App) anyInvoice(w http.ResponseWriter, r *http.Request) {",
            """    func (a *App) anyInvoice(w http.ResponseWriter, r *http.Request) {
        if auth.CurrentUser(r).ID != chi.URLParam(r, "user") {
            log.Print("somebody else")
            LEAVE
        }""",
        )
        for goes_on in ("", 'w.Write([]byte("no"))'):
            self.check(
                {"main.go": text.replace("LEAVE", goes_on), "auth/auth.go": AUTH},
                ("missing-owner-check", "check", "main.go", 'WHERE id = $1",'),
            )
        self.check({"main.go": text.replace("LEAVE", "return"), "auth/auth.go": AUTH})


if __name__ == "__main__":
    unittest.main()
