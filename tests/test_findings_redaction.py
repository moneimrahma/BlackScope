import json
import time
import unicodedata
import unittest

from blackscope.findings_import import read, remote
from blackscope.findings_redact import sanitize
from tests.test_findings_matching import result, sarif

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

    def test_hostile_text_takes_bounded_time(self):
        units = (
            "password: ",
            "password: the a of is ",
            "password=a & ",
            '"password": "',
            '\\"password\\":\\"',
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
        )
        for unit in units:
            text = (unit * 20000)[:20000]
            started = time.process_time()
            sanitize(text, multiline=True)
            with self.subTest(unit=unit):
                self.assertLess(time.process_time() - started, 2)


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
