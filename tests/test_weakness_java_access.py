import tempfile
import unittest
from pathlib import Path

from blackscope import weakness_scan
from tests.apart import setUpModule  # noqa: F401


def missing(files):
    with tempfile.TemporaryDirectory() as folder:
        for name, text in files.items():
            path = Path(folder, name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        result = weakness_scan.scan(folder)
    assert not result["failed"], result["failed"]
    assert result["complete"], result["skipped"]
    return result["entries"]


WEB = "import org.springframework.web.bind.annotation.*;\n"
NOTE = """package shop; import javax.persistence.*;
@Entity public class Note { private Long id; private Long userId; private String text; }
"""
NOTES = """package shop; import org.springframework.data.jpa.repository.JpaRepository;
public interface NoteRepository extends JpaRepository<Note, Long> { }
"""
CHAIN = """package shop; import org.springframework.security.config.annotation.web.builders.HttpSecurity;
@Configuration class Security {
  @Bean SecurityFilterChain chain(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(a -> a.requestMatchers("/open/**").permitAll()
        .requestMatchers("/admin/**").hasRole("ADMIN")
        RULE);
    return http.build();
  }
}
"""
SIGNED = CHAIN.replace("RULE", ".anyRequest().authenticated()")


class JavaAccess(unittest.TestCase):
    def check(self, files, *expected):
        entries = missing(files)
        self.assertEqual(
            sorted((e["class"], e["line"], e["certainty"]) for e in entries),
            sorted(expected),
            [(e["path"], e["steps"]) for e in entries],
        )

    def notes(self, body, *expected, chain=SIGNED, front="/notes", more=""):
        """Lines of the body begin with 5."""
        files = {
            "shop/Note.java": NOTE,
            "shop/NoteRepository.java": NOTES,
            "shop/NoteController.java": "package shop;\n"
            + WEB
            + f'@RestController @RequestMapping("{front}") class NoteController {{\n'
            + "  private NoteRepository notes;\n"
            + body
            + "\n}\n",
        }
        if chain:
            files["shop/Security.java"] = chain
        if more:
            files["shop/More.java"] = more
        self.check(files, *expected)

    DELETE = '  @DeleteMapping("/{id}") void delete(@PathVariable Long id) {\n    notes.deleteById(id); }'

    def test_record_of_others(self):
        self.notes(self.DELETE, ("missing-owner-check", 6, "check"))

    def test_the_user_is_asked_for(self):
        self.notes(
            """  @DeleteMapping("/{id}") void delete(@PathVariable Long id, Principal principal) {
    Note note = notes.findById(id).get();
    if (!note.getOwner().equals(principal.getName())) { throw new Refused(); }
    notes.deleteById(id); }"""
        )

    def test_what_is_done_with_the_user(self):
        for user, body, count in (
            ("Principal user", "", 1),
            ("Principal user", "log.info(user.getName());", 1),
            (
                "@AuthenticationPrincipal User user",
                'log.info("by " + user.getId());',
                1,
            ),
            ("Principal user", "guard.may(user, id);", 0),
            (
                "@AuthenticationPrincipal User user",
                "if (notes.findById(id).get().getUserId() != user.getId()) { throw new Refused(); }",
                0,
            ),
            (
                "Principal user",
                "notes.findById(id).filter(n -> n.getOwner().equals(user.getName())).orElseThrow();",
                0,
            ),
        ):
            with self.subTest(body):
                text = f'  @DeleteMapping("/{{id}}") void delete(@PathVariable Long id, {user}) {{ {body}\n    notes.deleteById(id); }}'
                self.notes(text, *[("missing-owner-check", 6, "check")] * count)

    def test_addresses_that_are_not_understood(self):
        rule = '.regexMatchers("/(notes|lists)/.*").KIND'
        for kind, *expected in (
            ("authenticated()",),
            ('hasRole("EDITOR")',),
            ("permitAll()", ("missing-owner-check", 6, "check")),
        ):
            more = ".anyRequest().authenticated()"
            chain = CHAIN.replace("RULE", rule.replace("KIND", kind) + more)
            self.notes(self.DELETE, *expected, chain=chain)
        chain = CHAIN.replace("RULE", rule.replace("KIND", "authenticated()"))
        self.notes(self.DELETE, chain=chain)
        rule = '.regexMatchers("/ADDRESS/.*").hasRole("EDITOR")' + more
        for address, *expected in (
            ("notes",),
            ("lists", ("missing-owner-check", 6, "check")),
        ):
            chain = CHAIN.replace("RULE", rule.replace("ADDRESS", address))
            self.notes(self.DELETE, *expected, chain=chain)

    def test_the_folder_itself(self):
        rule = '.regexMatchers("/notes/.*").permitAll().anyRequest().authenticated()'
        body = "  @DeleteMapping void delete(@RequestParam Long id) {\n    notes.deleteById(id); }"
        chain = CHAIN.replace("RULE", rule)
        self.notes(body, ("missing-owner-check", 6, "check"), chain=chain)

    def test_roles(self):
        self.notes(self.DELETE, front="/admin/notes")
        self.notes("  @PreAuthorize(\"hasRole('ADMIN')\")\n" + self.DELETE)

    def test_open_on_purpose(self):
        self.notes(
            self.DELETE, ("missing-sign-in-check", 5, "check"), front="/open/notes"
        )

    def test_nothing_in_front(self):
        chain = CHAIN.replace("RULE", '.requestMatchers("/account/**").authenticated()')
        self.notes(self.DELETE, ("missing-sign-in-check", 5, "check"), chain=chain)

    def test_interceptors(self):
        guard = """package shop;
public class LoginInterceptor implements HandlerInterceptor {
  public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object o) {
    if (request.getSession().getAttribute("user") == null) { response.sendRedirect("/login"); return false; }
    return true; } }
"""
        config = """package shop;
@Configuration class Web implements WebMvcConfigurer {
  @Autowired private LoginInterceptor loginInterceptor;
  public void addInterceptors(InterceptorRegistry registry) {
    registry.addInterceptor(loginInterceptor).addPathPatterns("PATH"); } }
"""
        self.notes(
            self.DELETE,
            ("missing-sign-in-check", 5, "check"),
            chain=config.replace("PATH", "/orders/**"),
            more=guard,
        )
        self.notes(
            self.DELETE,
            ("missing-owner-check", 6, "check"),
            chain=config.replace("PATH", "/**"),
            more=guard,
        )

    def test_a_manager_that_is_not_known_says_nothing(self):
        chain = CHAIN.replace(
            "RULE",
            ".anyRequest().access(own == null ? Managers.authenticated() : own)",
        )
        self.notes(self.DELETE, chain=chain)

    def test_a_check_of_the_project_for_owners(self):
        body = self.DELETE.replace("void", '@CheckOwner(id = "#id") void')
        self.notes(body)

    def test_neighbours_need_a_role(self):
        guard = '  @RequiresPermissions("note:edit") '
        body = "\n".join(
            f'{guard}@PostMapping("/{n}") void {n}(@RequestParam Long id) {{ notes.deleteById(id); }}'
            for n in ("one", "two", "three")
        )
        self.notes(
            body
            + '\n  @PostMapping("/four") void four(@RequestParam Long id) {\n    notes.deleteById(id); }',
            ("missing-role-check", 8, "check"),
        )
        body += "\n" + body.splitlines()[0].replace("one", "none")
        for name, *expected in (
            ("rebuild", ("missing-role-check", 9, "check")),
            ("checkName",),
        ):
            four = f'  @PostMapping("/four") boolean {name}(@RequestParam String text)'
            four += " {\n    return Names.work(text); }"
            self.notes(body + "\n" + four, *expected)

    INTERCEPTOR = """package shop;
class Rights implements HandlerInterceptor, WebMvcConfigurer {
  public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
    Needs needs = ((HandlerMethod) handler).getMethodAnnotation(Needs.class);
    if (request.getSession().getAttribute("user") == null) return false;
    return true;
  }
  public void addInterceptors(InterceptorRegistry registry) {
    registry.addInterceptor(this).addPathPatterns("/**");
  }
}
"""

    def test_an_annotation_of_the_project_for_a_right(self):
        """Its setting says whether it asks, and the class that reads it registers itself."""
        route = '  @PostMapping("/{0}") {1} void {0}(@RequestParam Long id) {{ groups.remove(id); }}'
        text = "\n".join(
            [
                "package shop;",
                WEB.strip(),
                "@RestController class GroupController { private Groups groups;",
                route.format("one", "@Needs(admin = true)"),
                route.format("two", "@Needs(admin = true)"),
                "MARK " + route.format("three", "").strip(),
                "  interface Groups { void remove(Long id); } }",
            ]
        )
        role = "missing-role-check", 6, "check"
        for mark, *expected in (
            ("", role),
            ("@Needs(admin = false)", role),
            ("@Needs(admin = true)",),
            ('@Needs(admin = @Right("ADMIN"))',),
        ):
            files = {
                "shop/GroupController.java": text.replace("MARK", mark),
                "shop/Rights.java": self.INTERCEPTOR,
            }
            self.check(files, *expected)

    def test_a_stream_is_not_a_file_that_is_written(self):
        servlet = """package shop; import jakarta.servlet.http.*; import java.io.*;
class Page extends HttpServlet {
  protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
    InputStream in = Page.class.getResourceAsStream("/page.html");
    in.transferTo(response.getOutputStream());
  }
}
"""
        self.check({"shop/Page.java": servlet})
        written = servlet.replace(
            "InputStream in = Page.class.getResourceAsStream",
            "Part in = request.getPart",
        )
        written = written.replace(
            "in.transferTo(response.getOutputStream())",
            'in.transferTo(new File("/srv/a"))',
        )
        self.check({"shop/Page.java": written}, ("missing-sign-in-check", 3, "check"))

    def test_something_in_front_that_is_not_understood(self):
        """It may hold the check, so a missing check is only a question."""
        aspect = """package shop; import org.aspectj.lang.annotation.*;
@Aspect class Watch { @Before("execution(* shop..*(..))") void look() { rules.permissionOf("x"); } }"""
        own = "package shop; public @interface Members { }"
        named = self.DELETE.replace("  @Del", "  @Members @Del")
        for more, body in ((aspect, self.DELETE), (own, named)):
            with self.subTest(more=more):
                expected = "missing-owner-check", 6, "check"
                self.notes(body, expected, more=more)

    def test_the_owner_of_a_pet_does_not_sign_in(self):
        """A look-up of an owner is no question who asks. Without any sign-in the whole
        project is one question."""
        text = """package shop; import org.springframework.web.bind.annotation.*;
@RestController class PetController { NoteRepository notes; Owners owners;
  @PostMapping("/a/{id}") void a(@PathVariable Long id) { owners.findOwner(id); notes.deleteById(id); }
  @PostMapping("/b/{id}") void b(@PathVariable Long id) { owners.findOwner(id); notes.deleteById(id); }
}"""
        files = {
            "shop/Note.java": NOTE,
            "shop/NoteRepository.java": NOTES,
            "shop/PetController.java": text,
        }
        self.check(files, ("missing-sign-in-check", 3, "check"))

    def test_how_people_join(self):
        text = """package shop; import org.springframework.web.bind.annotation.*;
@RestController class JoinController { UserRepository users; NoteRepository notes;
  @PostMapping("/users") void add(@RequestBody User user) { users.save(user); }
  @GetMapping("/me") Object me(Principal principal) { return notes.findByName(principal.getName()); } }
interface UserRepository extends JpaRepository<User, Long> { }"""
        files = {
            "shop/Note.java": NOTE,
            "shop/NoteRepository.java": NOTES,
            "shop/JoinController.java": text,
        }
        self.check(files)
        # Another route that changes users with the same line is not how they join.
        change = text.replace("users.save(user); }", "keep(user); }", 1).replace(
            '  @GetMapping("/me")',
            "  void keep(User user) { users.save(user); }\n"
            '  @PutMapping("/users/{id}") void change(@PathVariable Long id, @RequestBody User user) { keep(user); }\n'
            '  @GetMapping("/me")',
        )
        files["shop/JoinController.java"] = change
        self.check(files, ("missing-sign-in-check", 5, "check"))


if __name__ == "__main__":
    unittest.main()
