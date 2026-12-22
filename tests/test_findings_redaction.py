import json
import random
import re
import string
import time
import unicodedata
import unittest
from pathlib import Path

from blackscope.findings_import import read, remote
from blackscope.findings_redact import QUOTE, _quoted, possible_secret, sanitize
from tests import test_findings
from tests.test_findings_matching import native, result, sarif

CANARY = "Zq7Canary9Xk"
# Each form hides one secret, written here as a currency sign.
SECRET = (
    'log: {\\"password\\": \\"\xa4\\"}',
    '{\\"Authorization\\": \\"Bearer \xa4\\"}',
    '{"Authorization": ["Bearer \xa4"]}',
    '{"name": "Authorization", "value": "Bearer \xa4"}',
    'Authorization: Digest username="bob", realm="x", nonce="n", response="\xa4"',
    'Authorization: OAuth oauth_consumer_key="k", oauth_token="\xa4"',
    'Authorization: Token token="\xa4"',
    'Authorization: ApiKey "\xa4"',
    "Authorization: \xa4",
    "Authorization: Acme \xa4",
    'Cookie: prefs={"a":1}; session=\xa4',
    "Cookie: name=John Smith; session=\xa4",
    "Cookie: consent; session=\xa4",
    "Cookie: a=b; session=\xa4",
    "Set-Cookie: session=\xa4; Path=/; HttpOnly",
    "Cookie: \xa4",
    "Cookie: a=b;; session=\xa4",
    "SECRET_KEY_BASE=\xa4",
    "DB_PASS=\xa4",
    "password_confirmation=\xa4",
    "DB_PASSWORD_PROD=\xa4",
    "API_TOKEN_PROD: \xa4",
    "POST /login?user[password]=\xa4",
    "POST /login?user%5Bpassword%5D=\xa4",
    "API key: \xa4",
    "Secret access key: \xa4",
    "access key = \xa4",
    "DefaultEndpointsProtocol=https;AccountName=x;AccountKey=\xa4==;EndpointSuffix=core.windows.net",
    "<password>\xa4</password>",
    "token=ghp_abcdefghijklmnopqrstuv/\xa4",
    "The admin password: correct horse \xa4",
    "DB password: correct horse \xa4",
    "password: correct horse \xa4",
    "DB_PASSWORD=abc&\xa4",
    "password='it''\xa4'",
    "password (admin): \xa4",
    "password -> \xa4",
    'password == "\xa4"',
    "| password | \xa4 |",
    "password: `\xa4`",
    "**Password:** \xa4",
    "`password`: \xa4",
    'connect(password="\xa4")',
    "define('DB_PASSWORD', '\xa4');",
    "mysql -u root -p\xa4",
    "curl -u admin:\xa4 https://x.example",
    "tool --password=\xa4",
    "tool --password \xa4",
    "tool --db-password \xa4",
    "tool --client-secret \xa4",
    "postgres://app:pa/\xa4@db.example/x",
    "postgres://app:pa#\xa4@db.example/x",
    "postgres://app:\xa4@db.example/x",
    "postgres://app:p@\xa4@db.example/x",
    "postgres://app:p'\xa4@db.example/x",
    "password: |\n  \xa4\n",
    "secret: >\n  first\n  \xa4\n",
    "---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\n\xa4\n---- END SSH2 ENCRYPTED PRIVATE KEY ----",
    "ghp_abcdefghijklmnopqrst\uff3a\uff51\uff17\uff23\uff41\uff4e\uff41\uff52\uff59\uff19\uff38\uff4b",
    "pass\ufe0fword=\xa4",
    "pass\u034fword=\xa4",
    "p\u0430ssword=\xa4",
    "pass\u200bword=\xa4",
    "password=\n\xa4",
    "https://x.example/cb?access_token=\xa4&x=1",
    "https://x.example/#access_token=\xa4",
    "id_token=\xa4",
    "https://x.blob.core.windows.net/c?sv=1&sig=\xa4",
    "X-Api-Key: \xa4",
    "Proxy-Authorization: Basic \xa4",
    "Bearer \xa4",
    "credentials: admin/\xa4",
    "username: admin password: \xa4",
    "password:\n- \xa4",
    'passwords: ["a1", "\xa4"]',
    "passwords: a1, \xa4",
    'password: "a\\"\xa4"',
    "secret: my \xa4",
    "password: is \xa4",
    "Password: Not\xa4",
    "Authorization: Bearer \xa4",
    "Authorization : Bearer \xa4",
    "authorization=Bearer%20\xa4",
    "> Authorization: Negotiate \xa4",
    '"authorization" : "AWS4-HMAC-SHA256 Credential=a/b, SignedHeaders=host, Signature=\xa4"',
    'curl -H "Authorization: Bearer \xa4" https://a.example',
    "curl -H 'Cookie: a=\"b c\"; s=\xa4' https://a.example",
    "headers['Authorization'] = 'Bearer ' + '\xa4'",
    'headers["Cookie"]="sid=\xa4"',
    'req.setRequestHeader("Authorization", "Token \xa4")',
    "('Authorization', 'Basic \xa4')",
    'HTTP_AUTHORIZATION=Digest username="a", response="\xa4"',
    "HTTP_COOKIE: theme=dark; sid=\xa4",
    'Authorization: Digest username="bob",\n  response="\xa4"',
    "Cookie: a=b;\n  session=\xa4",
    '{"headers":{"cookie":["a=1","sid=\xa4"]}}',
    '{\\\\\\"Authorization\\\\\\": \\\\\\"Bearer \xa4\\\\\\"}',
    '{"name":"Cookie","value":"sid=\xa4"}',
    '{"value":"\xa4","name":"db_password"}',
    '{"key": "API_TOKEN", "value": "\xa4"}',
    '<add key="DbPassword" value="\xa4"/>',
    "<ClientSecret>\xa4</ClientSecret>",
    '<wsse:Password Type="Text">\xa4</wsse:Password>',
    'password := "\xa4"',
    "password => '\xa4'",
    ':password => "\xa4"',
    '"password" => "\xa4"',
    "$db['password'] = '\xa4';",
    'config.password = "\xa4"',
    "PASSWORD2=\xa4",
    "db.password.prod=\xa4",
    "spring.datasource.password=\xa4",
    "clientSecretValue: \xa4",
    '"apiKey" : "\xa4"',
    "Api-Key : \xa4",
    "private key: \xa4",
    "Private key (prod): \xa4",
    "Admin password for staging: \xa4",
    "Passphrase: correct horse \xa4",
    'export SECRET_TOKEN="abc $x \xa4"',
    "password = correct horse \xa4",
    "password=abc;\xa4",
    "password=abc,\xa4",
    'password=abc"\xa4',
    'Password="abc;\xa4";Server=x',
    "Server=x;Password=\xa4;Database=y",
    "Server=x;Pwd=\xa4",
    "SharedAccessKey=\xa4;EntityPath=x",
    "password: 'it''s \xa4'",
    'password: "line \\"q\\" \xa4"',
    'passphrase: "unclosed \xa4',
    '"passwords": [\n  "a",\n  "\xa4"\n]',
    '"credentials": {"user": "a", "pass": "\xa4"}',
    "credentials: {user: a, pw: \xa4}",
    "password:\n\n\xa4",
    "password: >-\n  one\n  \xa4",
    "tokens:\n- abc\n- \xa4",
    "- password: a \xa4",
    "| API key | \xa4 |",
    "| user | a |\n| Secret token | \xa4 |",
    "**API key**: \xa4",
    "*Password:* \xa4",
    "`API_KEY` = `\xa4`",
    'Password: "\xa4", user "bob"',
    "--api-key \xa4",
    '--db-password "a \xa4"',
    "-password \xa4",
    "--client-secret=\xa4",
    "mysqldump -uroot -p\xa4 db",
    "curl --user bob:\xa4 https://a.example",
    "wget --http-password=\xa4 x",
    "https://a.example/cb#id_token=\xa4&state=1",
    "https://a.example/?a=1&reset_token=\xa4",
    "https://a.example/?user%5Bpassword%5D=\xa4&x=1",
    "POST body: user[password_confirmation]=\xa4&x=1",
    "https://a.example/f?X-Amz-Signature=\xa4",
    "redis://:\xa4@cache.example:6379/0",
    "mongodb+srv://u:p%40/\xa4@c.example/db",
    "password is \xa4",
    'the token was "\xa4"',
    "Got Bearer \xa4 from the log",
    "token=[redacted:api-key]\xa4",
    "token: [redacted:api-key] \xa4",
    "secret: [redacted:jwt]/\xa4",
    "password\uff1a\xa4",
    "\u201cpassword\u201d: \u201c\xa4\u201d",
    "p\u0430ssw\u043erd=\xa4",
    "\uff21\uff30\uff29\uff3f\uff2b\uff25\uff39\uff1d\xa4",
    "pass\U000e0100word=\xa4",
    "password=\xa4",
    "p\xe1ssword=\xa4",
    "passw\u2060ord: \xa4",
    "\u0455\u0435cr\u0435t: \xa4",
    "NPM_TOKEN: ${X}\xa4",
    "password: not \xa4",
    "password:\xa4",
    "password:    \xa4",
    "Password.....: \xa4",
    "password (admin, prod): \xa4",
    "password [prod]: \xa4",
    "access_key_id=a secret_access_key=\xa4",
    '"secretAccessKey":"\xa4"',
    "x-amz-security-token: \xa4",
    "X-Auth-Token: \xa4",
    "Set-Cookie2: a=\xa4",
    '"password":{"value":"\xa4"}',
    "password: |-\n    \xa4\nuser: bob",
    '{"password":\n"\xa4"}',
    "password='\xa4'",
    "auth_token -> \xa4",
    "SECRET: a b c d \xa4",
    "OPENAI_API_KEY \xa4",
    "aws_secret_access_key = \xa4",
    "passwd \xa4",
)
# One value per kind of secret: mixed, base64, punctuated, hexadecimal, one long word.
VALUES = (
    "Kp4vTelegraph8Rz",
    "hR7/kLm2+Qw9sTvX4b==",
    "gr4n1te!w@ve7%q",
    "b7e2d94c1fa8063e5d20b7c94a1f6e38",
    "marblefencelow",
)
KEY_ID = "AKIA" + "ABCD" * 4
BUILT = (
    f"aws_credentials: {KEY_ID}:\xa4",
    f"token={KEY_ID}/\xa4",
    "-----BEGIN RSA PRIVATE " + "KEY-----\n\xa4\n-----END RSA PRIVATE " + "KEY-----",
)
READABLE = (
    "token expired",
    "password policy: 12 characters",
    "Password policy: minimum 8 characters, no reuse",
    "secret scanning: enabled",
    "Token: the session token is not rotated after login",
    "Password: stored in plain text in the database",
    "Authorization: missing check on the invoices page",
    "Authorization: users can view the invoices of others",
    "Broken authorization in src/api.py:20",
    "Cookie: the session cookie is sent without Secure",
    "Session cookie: HttpOnly is not set on this response",
    "password_policy: weak",
    "token_type: bearer",
    "max_tokens: 4096",
    "token_count=12",
    "tokenizer: bert-base",
    "passwordless: enabled",
    "Secretary: Jane Example",
    "secret rotation: every 90 days",
    "API key rotation: quarterly",
    "token lifetime = 3600 seconds",
    "Token expiry: 3600",
    "src/auth/token.py:10",
    "src/secret.yaml: 12",
    "config/password_reset.py:33:5",
    "py/hardcoded-credentials",
    "java/hardcoded-password",
    "secrets:S6290",
    "The password field accepts 4 characters.",
    "Use a password manager and rotate each token.",
    "Leaks the token. Impact: high",
    "Basic authentication is used over HTTP",
    "Bearer tokens are logged",
    "RFC 6750 bearer token usage, RFC 7519, CWE-522",
    "Hard-coded credentials (CWE-798)",
    "password required",
    "password: required",
    "password: ${DB_PASSWORD}",
    "PASSWORD=****",
    "https://a.example/reset?page=2&sort=name",
    "Bypass: remove the cookie, then reload",
    "std::token::parse",
    "compass: north",
    "Result: pass",
    "Tests pass: 12",
    "keyboard: qwerty",
    "key: value",
    "monkey=banana",
    "Passwords are hashed with bcrypt",
    "Compare the token in constant time",
    "sha256: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "v1.2.3 on 2026-01-05T10:00:00Z at 10.0.0.1:8080",
    "Authorization: `GET /api/invoices/{id}` does not check the owner",
    "Cookie: `session` is missing the Secure and HttpOnly flags",
    "Token: JWT accepts alg=none (CWE-347)",
    "Hard-coded secret: AWS key in config/prod.env line 12",
    "Hard-coded password: app/settings.py:31",
    "Weak password: 8 characters are accepted, 12 recommended",
    "The password is MD5-hashed without a salt",
    "Credential stuffing: no rate limit on POST /login",
    "Private key: world-readable (mode 0644) at /etc/ssl/app.key",
    "Client secret: visible in the mobile app, see RFC 6749 section 10.2",
    "The token bucket refills at max_tokens: 4096 per minute in release 10.0.19045.3803.",
    "Evidence for the token problem:\n- the token stays valid after logout\n- it is in the URL",
    "| Weak password | High | 2 |",
    "| Cookie | Secure | HttpOnly |\n| session | no | yes |",
    "| Finding | Severity |\n| --- | --- |\n| Hard-coded password | High |",
    "rule,severity,file\nhardcoded-password,high,src/a.py\nweak-token,low,src/b.py",
    'password = os.environ["DB_PASSWORD"]',
    'const token = localStorage.getItem("token");',
    "if (password == null) return false;",
    "SELECT password FROM users WHERE id = ?",
    '<input type="password" name="password" autocomplete="off">',
    "password: ${{ secrets.DB_PASSWORD }}",
    "Authorization: Bearer <token>",
    "https://a.example/error?code=404 leaks a stack trace",
    "docker run -u 1000:1000 app",
    "Image app@sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "Fixed in commit 9fceb02d0ae598e95dc970b74767f19372d61af8",
    "Order 7f3e9c2a-5b1d-4e8f-a6c7-2d9b0e4f8a31 belongs to another customer",
    "GHSA-jfh8-c2jp-5v3q and CVE-2021-44228 describe the password flaw",
    "\uff46\uff55\uff4c\uff4c width and caf\xe9 \xbd stay",
)
CONTACTS = {
    "email": ("bob@mail.xn--p1ai", "bob\\@mail.example", "bob\uff20mail.example"),
    "phone": ("+1\u2011555\u2011010\u20110199", "Phone (work): 5550100199"),
    "payment-card": ("4111\u20131111\u20131111\u20131111", "4111  1111  1111  1111"),
}
REMOTE = (
    "https://evil.example/a",
    "//evil.example/a",
    "https:evil.example/a",
    "https:/evil.example/a",
    "https:\\\\evil.example\\a",
    "\\\\evil.example\\share\\a",
    "\\/evil.example/a",
    "/\\evil.example/a",
    "file://evil.example/share/a",
    "file://localhost/a",
    "file:////evil.example/a",
    "file:\\\\evil.example\\a",
    "file:%2F%2Fevil.example/a",
    "FILE://evil.example/a",
    "javascript:alert(1)",
    "java\nscript:alert(1)",
    " javascript:alert(1)",
    "javascript%3Aalert(1)",
    "%252F%252Fevil.example/a",
    "\uff48ttps://evil.example/a",
    "https\uff1a//evil.example/a",
    "\uff0f\uff0fevil.example/a",
    "data:text/html,x",
    "command:run",
    "mailto:a",
    "tel:123",
)
LOCAL = (
    "src/a.py",
    "./src/a.py",
    "../a.py",
    "/home/build/a.py",
    "C:\\src\\a.py",
    "c:/src/a.py",
    "file:///C:/src/a.py",
    "file:///src/a.py",
    "file:/src/a.py",
    "a.py:10",
    "a b/c%20d.py",
    "src//a.py",
    "100%/a.py",
)


def documented(heading):
    """Return the examples that docs/findings.md gives under one heading."""
    page = Path(__file__).parents[1] / "docs/findings.md"
    section = page.read_text().split(f"\n### {heading}\n")[1].split("\n### ")[0]
    blocks = re.findall(r"```text\n(.*?)```", section, re.S)
    return [form.strip("\n") for block in blocks for form in block.split("\n\n")]


class Documentation(unittest.TestCase):
    """The page makes exact promises, so its own examples are the test."""

    def test_every_listed_format_is_removed(self):
        forms = documented("Removed")
        self.assertGreater(len(forms), 50)
        for form in forms:
            self.assertIn("VALUE", form)
            for value in VALUES:
                for text in (form, f"Seen in the log:\n\n{form}\n\nRotate it."):
                    with self.subTest(form=form, value=value):
                        result, counts = sanitize(
                            re.sub("VALUE(?!S)", lambda _: value, text), multiline=True
                        )
                        for start in range(len(value) - 5):
                            self.assertNotIn(value[start : start + 6], result)
                        self.assertTrue(counts)

    def test_random_values_are_removed_from_every_listed_format(self):
        """At most 1 in 1,000 may stay, and at most 1 of the 80 for one format."""
        source = random.Random(48)
        forms, kept = documented("Removed"), []
        for form in forms:
            for size in (12, 16):
                for _ in range(40):
                    value = "".join(
                        source.choices(string.ascii_letters + string.digits, k=size)
                    )
                    text = re.sub("VALUE(?!S)", value, form)
                    if value in sanitize(text, multiline=True)[0]:
                        kept.append(form)
        self.assertLessEqual(len(kept), len(forms) * 80 // 1000, kept)
        self.assertLessEqual(max(map(kept.count, kept), default=0), 1, kept)

    def test_the_listed_exceptions_are_exact(self):
        loose = documented("Exceptions in these formats")
        self.assertEqual(len(loose), 11)
        self.assertLessEqual(set(loose), set(documented("Removed")))
        for form in documented("Removed"):
            for value in ("2019-04-17", "192.0.2.10", "10.0.19045", "access"):
                with self.subTest(form=form, value=value):
                    text = re.sub("VALUE(?!S)", value, form)
                    result = sanitize(text, multiline=True)[0]
                    if form in loose:
                        self.assertIn(value, result)
                        self.assertFalse(possible_secret(result))
                    elif value not in re.sub("VALUE(?!S)", "", form):
                        self.assertNotIn(value, result)
        for form in loose:
            for value in (
                "admin123",
                "3f2b8c1e-77aa-4c0d-9b1e-5d2f0a6c4e11",
                "Summer$2024x",
            ):
                with self.subTest(form=form, value=value):
                    text = form.replace("VALUE", value)
                    self.assertNotIn(value, sanitize(text, multiline=True)[0])

    def test_a_key_word_inside_the_value_protects_nothing(self):
        for form in documented("Removed"):
            for value in ("secret123", "mytoken-9Kq2x", "MyToken2024", "api_key_77x"):
                with self.subTest(form=form, value=value):
                    text = re.sub("VALUE(?!S)", lambda _: value, form)
                    self.assertNotIn(value, sanitize(text, multiline=True)[0])

    def test_a_brace_inside_a_quoted_value_does_not_end_it(self):
        for text in (
            '{"name":"DB_PASSWORD",\n"value":"a}marblefencelow"}',
            '{"value":"a}marblefencelow",\n"name":"DB_PASSWORD"}',
            "{'name': 'DB_PASSWORD',\n'value': 'a}marblefencelow'}",
        ):
            with self.subTest(text=text):
                self.assertNotIn("marblefence", sanitize(text, multiline=True)[0])

    def test_encoded_placeholders_do_not_hide_an_encoded_secret(self):
        for count in (1, 3):
            text = "password=&lt;value&gt;\n" * count
            text += "{&quot;password&quot;:&quot;marblefencelow&quot;}"
            with self.subTest(count=count):
                self.assertNotIn("marblefence", sanitize(text, multiline=True)[0])

    def test_flagged_examples_stay_and_are_flagged(self):
        forms = documented("Only flagged")
        self.assertGreater(len(forms), 5)
        for form in forms:
            with self.subTest(form=form):
                self.assertEqual(sanitize(form, multiline=True)[0], form)
                self.assertTrue(possible_secret(form))

    def test_the_examples_of_what_is_missed_are_honest(self):
        forms = documented("Neither removed nor flagged")
        self.assertEqual(len(forms), 3)
        for form in forms:
            with self.subTest(form=form):
                self.assertEqual(sanitize(form, multiline=True)[0], form)
                self.assertFalse(possible_secret(form))


class Doubt(test_findings.Findings):
    LEAK = "We could sign in with Kp4vTelegraph8Rz on the first try."

    def test_ordinary_text_is_not_flagged(self):
        for text in READABLE:
            with self.subTest(text=text):
                self.assertFalse(possible_secret(text))

    def test_a_labeled_digest_is_not_flagged_but_a_bare_one_is(self):
        digest = "0f" * 5 + "3c9d2a7b1e" + "4a5b6c7d8e9f" * 2
        for size, text in (
            (40, "The issue is fixed in %s."),
            (40, "The fix was in %s."),
            (32, "Its older hash is %s."),
            (32, "Checksum: %s"),
        ):
            with self.subTest(text=text):
                self.assertFalse(possible_secret(text % digest[:size]))
        self.assertTrue(possible_secret(f"We signed in with {digest[:32]}."))

    def test_a_marker_alone_is_not_a_reason_but_a_leftover_is(self):
        self.assertFalse(possible_secret("password=[redacted:assignment] in app.py"))
        self.assertTrue(possible_secret("token: [redacted:assignment] / x9Kq27Lw"))

    def test_flag_is_shown_everywhere_and_changes_no_state(self):
        self.start()
        document = native(
            {"source_id": "A", "component": "one", "description": self.LEAK},
            {"source_id": "B", "component": "two", "description": "Nothing here."},
        )
        imported = self.ok("import", self.key, self.private(document))
        doubtful, plain = imported["items"]
        self.assertEqual(imported["possible_secrets"], [doubtful])
        status = self.ok("status", self.key)
        self.assertEqual(status["possible_secrets"], [doubtful])
        self.assertEqual(status["checks"]["possible-secret"], 1)
        self.assertEqual(status["counts"]["external-report"], 2)
        self.assertIn("possible-secret", self.ok("show", self.key, doubtful)["checks"])
        self.assertNotIn("possible-secret", self.ok("show", self.key, plain)["checks"])
        for args in (
            ("import", self.key, self.private(document)),
            ("status", self.key),
            ("show", self.key, doubtful),
        ):
            with self.subTest(command=args[0]):
                code, text, _ = self.raw("findings", *args)
                self.assertEqual(code, 0)
                self.assertIn(f"may still contain a secret: {doubtful}", text)
                self.assertIn("start a new record without it", " ".join(text.split()))
        for form, lines in (("json", 3), ("markdown", 4), ("sarif", 6)):
            with self.subTest(form=form):
                code, text, _ = self.raw(
                    "findings", "export", self.key, "--stdout", "--format", form
                )
                top = "\n".join(text.split("\n")[:lines])
                self.assertIn(f"may still contain a secret: {doubtful}", top)

    def test_the_notice_fits_how_many_items_it_names(self):
        words = "Recovery code: Kp4vTelegraph8Rz"
        self.start(native({"description": f"{words}0"}))
        code, one, _ = self.raw("findings", "status", self.key)
        self.assertIn("Read it. If a secret is there", " ".join(one.split()))
        many = [
            {"source_id": f"B-{n}", "description": f"{words}{n}"} for n in range(12)
        ]
        self.ok("import", self.key, self.private(native(*many)))
        text = " ".join(self.raw("findings", "status", self.key)[1].split())
        self.assertIn(
            f"and 3 more, marked in blackscope findings list {self.key}. Read them.",
            text,
        )
        rows = self.raw("findings", "list", self.key)[1]
        self.assertEqual(rows.count("May still contain a secret"), 13)

    def test_nothing_flagged_is_not_called_clean(self):
        self.start(native({}))
        for args in (
            ("status", self.key),
            ("import", self.key, self.private(native({}))),
        ):
            text = " ".join(self.raw("findings", *args)[1].split())
            self.assertIn("does not mean the text is free of secrets", text)

    def test_a_typed_reason_is_checked_too(self):
        (item,) = self.start(native({}))
        self.ok("reject", self.key, item, "--by", "Ann", "--reason", self.LEAK)
        self.assertEqual(self.ok("status", self.key)["possible_secrets"], [item])


class Redaction(unittest.TestCase):
    def test_no_part_of_a_secret_is_left(self):
        for form in (*SECRET, *BUILT):
            for text in (form, f"Seen here:\n{form}"):
                with self.subTest(form=text):
                    result, counts = sanitize(text.replace("¤", CANARY), multiline=True)
                    self.assertNotIn(CANARY, unicodedata.normalize("NFKC", result))
                    self.assertTrue(counts)
                    self.assertEqual(sanitize(result, multiline=True)[0], result)

    def test_single_line_fields(self):
        for form in (*SECRET, *BUILT):
            with self.subTest(form=form):
                result, _ = sanitize(form.replace("¤", CANARY))
                self.assertNotIn(CANARY, unicodedata.normalize("NFKC", result))

    def test_security_prose_stays_readable(self):
        for text in READABLE:
            with self.subTest(text=text):
                result, counts = sanitize(text, multiline=True)
                self.assertEqual((result, counts.total()), (text, 0))

    def test_contacts_with_unusual_characters(self):
        for kind, values in CONTACTS.items():
            for value in values:
                with self.subTest(value=ascii(value)):
                    result, counts = sanitize(f"See {value} now")
                    self.assertEqual(counts, {kind: 1})
                    self.assertRegex(result, r"\ASee .*\[redacted:[a-z-]+\] now\Z")

    def test_nothing_of_a_token_is_kept(self):
        body = "Zq7Xw3" * 7
        tokens = {
            "api-key": (
                "AKIA" + "ABCD" * 4,
                "gh" + "p_" + body[:36],
                "github" + "_pat_" + body,
                "gl" + "pat-" + body[:20],
                "sk" + "_live_" + body[:24],
                "sk" + "-" + body,
                "xox" + "b-" + body,
                "AI" + "za" + body[:35],
                "np" + "m_" + body[:36],
            ),
            "jwt": (
                ".".join(("eyJ" + body[:12], "eyJ" + body[1:20], body[2:30])),
                ".".join(("eyJ" + body[:12], "eyJ" + body[1:20], "")),
            ),
        }
        for kind, values in tokens.items():
            for value in values:
                with self.subTest(kind=kind, start=value[:4]):
                    result, counts = sanitize(f"Found {value} here")
                    self.assertEqual(result, f"Found [redacted:{kind}] here")
                    self.assertEqual(counts, {kind: 1})

    def test_length_does_not_decide_what_is_secret(self):
        for size in (1, 2, 4, 7, 8, 11, 12, 13, 40):
            for value in (("x7" * 20)[:size], ("Zebra" * 8)[:size]):
                for form, expected in (
                    ("password={}", "password=#"),
                    ("password: {}", "password: #"),
                    ('{{"token": "{}"}}', '{{"token": "#"}}'),
                    ("secret='{}'", "secret='#'"),
                    (
                        "https://a.example/?token={}&x=1",
                        "https://a.example/?token=#&x=1",
                    ),
                ):
                    with self.subTest(form=form, size=size):
                        result, _ = sanitize(form.format(value))
                        self.assertEqual(
                            result.replace("[redacted:assignment]", "#"),
                            expected.format(),
                        )

    def test_characters_that_draw_nothing_are_removed(self):
        ranges = (
            (0xAD, 0xAD),
            (0x34F, 0x34F),
            (0x61C, 0x61C),
            (0x115F, 0x1160),
            (0x17B4, 0x17B5),
            (0x180B, 0x180F),
            (0x200B, 0x200F),
            (0x202A, 0x202E),
            (0x2060, 0x206F),
            (0x2800, 0x2800),
            (0x3164, 0x3164),
            (0xFE00, 0xFE0F),
            (0xFEFF, 0xFEFF),
            (0xFFA0, 0xFFA0),
            (0xFFF0, 0xFFF8),
            (0x1BCA0, 0x1BCA3),
            (0x1D173, 0x1D17A),
            (0xE0000, 0xE0FFF),
        )
        for first, last in ranges:
            unseen = "".join(map(chr, range(first, last + 1)))
            with self.subTest(first=hex(first)):
                self.assertEqual(sanitize(f"Harm{unseen}less")[0], "Harmless")

    def test_text_around_a_secret_survives(self):
        for text, expected in (
            ("Found password=hunter2x in config.py", "Found password=# in config.py"),
            ("GET /cb?token=abc123&page=2", "GET /cb?token=#&page=2"),
            ("Server=x;Password=abc;Database=y", "Server=x;Password=#;Database=y"),
            ('{"password": "a", "user": "bob"}', '{"password": "#", "user": "bob"}'),
            ("password: abc\nuser: bob", "password: #\nuser: bob"),
        ):
            with self.subTest(text=text):
                result, _ = sanitize(text, multiline=True)
                self.assertEqual(result.replace("[redacted:assignment]", "#"), expected)

    def assert_grows_with_length(self, work, size):
        """Eight times the text takes about eight times as long. Quadratic takes 64.

        A busy computer slows both sizes, so only their ratio counts. One of them can
        still be unlucky, so a bad ratio must repeat with the best time of each size.
        """

        def cost(length):
            started = time.process_time()
            work(length)
            return time.process_time() - started

        short = long = float("inf")
        for _ in range(5):
            short, long = min(short, cost(size)), min(long, cost(8 * size))
            if long < 24 * short:
                return
        self.assertLess(long, 24 * short)

    def test_a_closed_quote_is_found_without_reading_the_rest(self):
        def work(length):
            text = ('password="ab" ' * length)[:length]
            for quote in QUOTE.finditer(text):
                _quoted(text, quote.end(), quote)

        self.assert_grows_with_length(work, 40000)

    def test_hostile_text_takes_bounded_time(self):
        units = (
            "password: ",
            "password: the a of is ",
            "password=a & ",
            '"password": "',
            '\\"password\\":\\"',
            "token''@=",
            "passwordacookie''",
            "password: [",
            "password:\n",
            "password: ''",
            "authorization: ",
            "cookie: a=b; ",
            "token a b c ",
            "token.",
            "<password a ",
            "| a ",
            "x://a:",
            "mysql ",
            '"value":"a',
            'name="token" ',
            "\\",
            "1 ",
            "a@",
            "p\u0430ssword=\u00e9 ",
            "password - ",
            "- password\n",
            "password | x\n",
            "password,user\nx1y2z3,bob\n",
            "<td>password</td><td>x</td>",
            "<a password=",
            '{"name":"token",',
            "name=token value=",
            "token <<EOF\n",
            "insert into a (password) values ('x'),",
            'password "a" or ',
            "a1B2c3D4",
            "password a.b.c.d.e",
            "{",
        )
        for unit in units:

            def work(length, unit=unit):
                text = (unit * length)[:length]
                possible_secret(sanitize(text, multiline=True)[0])

            with self.subTest(unit=unit):
                self.assert_grows_with_length(work, 2500)


class Addresses(unittest.TestCase):
    def test_only_local_paths_are_kept(self):
        for uri in REMOTE:
            with self.subTest(uri=ascii(uri)):
                self.assertTrue(remote(uri))
                parsed = read(json.dumps(sarif([result(uri=uri)])).encode())
                (finding,) = parsed["findings"]
                self.assertIsNone(finding["location"])
                self.assertIsNone(finding["component"])
                self.assertFalse(finding["evidence"][0]["held"])
                self.assertNotIn("evil", json.dumps(parsed))
                self.assertEqual(parsed["ignored"]["remote_uris"], 1)
        for uri in LOCAL:
            with self.subTest(uri=uri):
                self.assertFalse(remote(uri))
                parsed = read(json.dumps(sarif([result(uri=uri)])).encode())
                self.assertEqual(parsed["findings"][0]["location"]["uri"], uri)

    def test_a_remote_base_is_dropped(self):
        document = sarif([result()])
        place = document["runs"][0]["results"][0]["locations"][0]
        place["physicalLocation"]["artifactLocation"]["uriBaseId"] = (
            "https://evil.example/"
        )
        parsed = read(json.dumps(document).encode())
        self.assertNotIn("evil", json.dumps(parsed))
        self.assertTrue(parsed["findings"][0]["place_uncertain"])


if __name__ == "__main__":
    unittest.main()
