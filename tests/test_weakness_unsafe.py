"""Secrets and unsafe settings on fictional files.

Values that look like secrets are put together here, so that no scanner takes this file
for a leak. None of them was ever valid.
"""

import base64
import json
import pickle
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

from blackscope import weakness_code, weakness_scan, weakness_secrets, weakness_unsafe
from blackscope.weakness import File
from tests.apart import setUpModule  # noqa: F401

RANDOM = "9f8a7b6c5d4e" + "3f2a1b0c9d8e7f6a5b4c"
PASSWORD = "Winter" + "#2024x"
AWS = "AKIA" + "QZ7RMTPLKW3XNVB2"
BEGIN = "-----BEGIN PRIVATE" + " KEY-----"
BODY = "MIIEvQIBADANBgkqhkiG9w0" * 4
VALUES = {
    "RANDOM": RANDOM,
    "PASSWORD": PASSWORD,
    "AWS": AWS,
    "SAMPLE": "your-password" + "-here",
    "LOGIN": "amy@" + "shop.invalid",
    "PATH": "e2e.random" + "Password",
    "RANGE": "work:" + "^0.7.18a",
    "SETTING": "SHOP_GRANT" + "_TOKEN_2",
    "REFERENCE": "[%key:common::data" + "::password2%]",
    "FIGURE": "chargedYesterday" + "1Total",
    "FIELD": "current-" + "password",
}
STRIPE = "sk_" + "live_" + "4fQ9sVb2Lk8Rz1Xw7Tn3"


def token(**claims):
    parts = [{"alg": "HS256", "typ": "JWT"}, claims]
    found = [
        base64.urlsafe_b64encode(json.dumps(part).encode()).decode().rstrip("=")
        for part in parts
    ]
    return ".".join([*found, "q7Zt3Lm9Xc2Vb8Nk4Rw6Py1Ds5Gh0Jf"])


def fill(text):
    text = textwrap.dedent(text)
    for name, value in VALUES.items():
        text = text.replace(f"@{name}@", value)
    return text


def scan(files):
    with tempfile.TemporaryDirectory() as folder:
        for path, text in files.items():
            place = Path(folder, path)
            place.parent.mkdir(parents=True, exist_ok=True)
            place.write_text(fill(text), encoding="utf-8")
        return weakness_scan.scan(folder)


def found(files, path="src/app.ts"):
    if isinstance(files, str):
        files = {path: files}
    return [
        (e["path"], e["line"], e["api"], e["certainty"])
        for e in scan(files)["entries"]
        if e["class"] in {rule for rule, _, _, _ in weakness_unsafe.RULES.values()}
    ]


class Case(unittest.TestCase):
    def one(self, text, api, certainty="found", path="src/app.ts", line=None):
        result = found(text, path)
        self.assertEqual([entry[2:] for entry in result], [(api, certainty)], text)
        if line:
            self.assertEqual(result[0][1], line)

    def silent(self, text, path="src/app.ts"):
        self.assertEqual(found(text, path), [], text)


class Secrets(Case):
    def test_values_with_a_credential_name(self):
        for path, text in (
            ("app.ts", 'const password = "@PASSWORD@";'),
            ("app.ts", 'load({ apiKey: "@RANDOM@" });'),
            ("app.tsx", 'export const A = () => <Map apiKey={"@RANDOM@"} />;'),
            ("app.py", 'DB_PASSWORD = "@PASSWORD@"'),
            ("app.go", 'const apiKey = "@RANDOM@"'),
            ("App.java", 'String password = "@PASSWORD@";'),
            ("app.php", "define('DB_PASSWORD', '@PASSWORD@');"),
            ("app.rb", "password: '@PASSWORD@'"),
            ("app.yml", "db:\n  password: @PASSWORD@"),
            ("application.properties", "spring.datasource.password=@PASSWORD@"),
        ):
            with self.subTest(path=path, text=text):
                self.one(text, "secret.value", "check", path)

    def test_a_value_that_is_used_to_sign_in(self):
        for path, text in (
            (
                "app.ts",
                'mysql.createConnection({ user: "u", password: "@PASSWORD@" });',
            ),
            ("app.py", 'db.connect(password="@PASSWORD@")'),
            ("app.py", 'if password == "@PASSWORD@":\n    pass'),
            (".env.production", "JWT_SECRET=@RANDOM@"),
            (".env", "JWT_SECRET=@RANDOM@"),
        ):
            with self.subTest(path=path, text=text):
                self.one(text, "secret.value", path=path)

    def test_what_only_looks_like_one(self):
        for path, text in (
            ("app.ts", "const password = process.env.DB_PASSWORD;"),
            ("app.ts", 'const password = "@SAMPLE@";'),
            ("app.ts", 'const labels = { password: "Password", token: "Token" };'),
            ("app.ts", 'const inputType = { password: "@FIELD@" };'),
            ("app.ts", 'const passwordField = "user_password_2";'),
            ("app.ts", 'const TOKEN_URL = "https://auth.shop.example/token";'),
            ("app.ts", 'const publishableKey = "@RANDOM@";'),
            ("app.ts", 'fetch(url, { credentials: a ? "include" : "same-origin" });'),
            ("app.py", 'token = "NUMBER_1"'),
            ("app.py", 'password = getpass("Password: ")'),
            ("app.yml", "password: ${DB_PASSWORD}"),
            ("app.ts", '@Api({ example: { password: "@PASSWORD@" } })\nclass A {}'),
            (".env.example", "JWT_SECRET=@RANDOM@"),
            ("package-lock.json", '{"token": "@RANDOM@"}'),
            ("tests/app.test.ts", 'const password = "@PASSWORD@";'),
            ("e2e_tests/a.yml", "password: @PASSWORD@"),
            ("app.ts", 'const PreviewProps = { apiKey: "@RANDOM@" };'),
            ("app.ts", 'const REDACTED_TOKEN = "@RANDOM@";'),
            ("app.ts", "x();" * 400 + 'const o = { token: "@RANDOM@" };'),
            ("app.ts", 'const AUTH_PASSWORD = "@LOGIN@";'),
            ("app.ts", 'f("git push https://bot:$KEY@203.0.113.7/x");'),
            ("tokenFixtures.ts", 'const token = "@RANDOM@";'),
            ("values.yaml", "rootPasswordSecretKey: store-root-password"),
            ("a.py", 'class Q(BaseSettings):\n    include_secret: str = "false"'),
            (
                "package.json",
                '{"dependencies": {"@shop/server-token": "@RANGE@"}}',
            ),
            ("strings.json", '{"password": "@REFERENCE@"}'),
            ("a.json", '{"password": "@REFERENCE@"}'),
            ("app.ts", 'const o = { apiKey: "@FIGURE@" };'),
            ("Rule.php", "$x = ['password' => 'required|string|min:8'];"),
            ("app.ts", 'const o = { forgotPassword: "Forgot?" };'),
            ("app.ts", 'const o = { RANDOM_PASSWORD: "@PATH@" };'),
            ("start.sh", 'PASSWORD="shop-$$"'),
            ("app.ts", 'const ENV_GRANT_TOKEN = "@SETTING@";'),
            ("app.ts", 'const PLACEHOLDER_TOKEN = "@RANDOM@";'),
            (".env.production", 'REACT_APP_MAPS_API_KEY="@RANDOM@"'),
            ("de.json", '{"hint": "https://name:api-token@203.0.113.7/"}'),
            ("app.ts", "function f(token: string | symbol = 'item') {}"),
            ("app.ts", 'const APPS_CHALLENGE_TOKEN = "@RANDOM@";'),
            (
                "app.ts",
                'const o = { "move-auth-secret": "scripts/move-auth-secret.ts" };',
            ),
        ):
            with self.subTest(path=path, text=text):
                self.silent(text, path)

    def test_a_common_first_password_is_a_question(self):
        self.one('const o = { password: "Password12!" };', "secret.value", "check")
        # In a settings file it is there to be replaced.
        self.silent("password: Password12!", "a.yml")

    def test_a_value_that_nobody_drew_is_a_question(self):
        for path, text in (
            ("app.ts", 'const apiKey = "shop-main-store-key-v2x9";'),
            ("app.ts", 'const password = "Admin#2024";'),
        ):
            with self.subTest(text=text):
                self.one(text, "secret.value", "check", path)
        for path, text in (
            ("app.yml", "token: shop-main-store-key-v2x9"),
            (".env.agent", "PASSWORD=@PASSWORD@"),
            ("docker-compose.yml", "DB_PASSWORD: @PASSWORD@"),
            ("app.ts", "const CONF_SECRET_KEY = 'client_secret_key';"),
            ("app.ts", "const SIGNING_SECRET = 'webhook_store_v';"),
            ("app.py", "RATES = {'change_password': '4/m/user'}"),
            ("config/settings/dev.py", "SECRET_KEY = '@RANDOM@'"),
            (".ci/run.py", "password = '@PASSWORD@'"),
        ):
            with self.subTest(text=text):
                self.silent(text, path)

    def test_a_list_in_a_settings_file_is_one_question(self):
        rows = "".join(f"- token: @RANDOM@{i}\n" for i in range(4))
        self.one(rows, "secret.value", "check", "a.yml", 1)

    def test_tests_and_remarks_in_other_languages(self):
        secret = 'x := map[string]string{"token": "@RANDOM@"}'
        self.silent(f"/*\n{secret}\n*/", "a.go")
        self.one(f"/*\n*/\n{secret}", "secret.value", "check", "a.go", 3)
        secret = '    let password = "@PASSWORD@";'
        test = "#[cfg(test)]\nmod tests {\n" + secret + "\n}\n"
        self.silent(test, "a.rs")
        self.one(
            test + "fn f() {\n" + secret + "\n}", "secret.value", "check", "a.rs", 6
        )

    def test_marks_of_a_remark_in_a_text(self):
        for path, line in (
            ("a.go", 'var accept = "image/*"'),
            ("a.go", "var accept = `image/*`"),
            ("A.java", 'http.antMatchers("/api/**");'),
            ("a.php", "$accept = 'image/*';"),
            ("a.go", "x() // every image/*"),
            ("a.go", "/* one */ x() /* two */"),
        ):
            with self.subTest(line=line):
                text = line + '\npassword = "@PASSWORD@"'
                self.one(text, "secret.value", "check", path, 2)
        for line in (
            'var accept = "' + "text/plain, " * 40 + 'image/*"',
            "/* open\n" + "x" * 30_000 + " */",
        ):
            text = line + '\npassword = "@PASSWORD@"'
            self.one(text, "secret.value", "check", "a.go")
        text = '{"include": "src/*",\n"password": "@PASSWORD@"}'
        self.one(text, "secret.value", "check", "a.json", 2)

    def test_a_list_of_samples_is_one_question(self):
        rows = "".join(
            f'  {{ code: {i}, secret: "{RANDOM[i:]}" }},\n' for i in range(1, 5)
        )
        self.one(f"const orders = [\n{rows}];", "secret.value", "check", line=2)

    def test_a_list_of_accounts_is_one_result(self):
        rows = "".join(f'    "u{i}": {{"password": "@PASSWORD@"}},\n' for i in range(4))
        self.one(f"USERS = {{\n{rows}}}", "secret.value", "check", "a.py", 2)

    def test_formats(self):
        for text, api in (
            (AWS, "secret.aws-access-key"),
            (STRIPE, "secret.stripe-live-key"),
            (
                token(role="service_role", iss="supabase"),
                "secret.supabase-service-role-key",
            ),
        ):
            for path in ("a.ts", "b.rb", "c.json"):
                with self.subTest(api=api, path=path):
                    self.one(f'x("{text}")', api, path=path)

    def test_a_password_in_an_address_is_a_question(self):
        text = "postgres://shop:" + "q8Zt3Lm9Xc@203.0.113.7/x"
        self.one(f'x("{text}")', "secret.address-with-password", "check")
        text = text.replace("203.0.113.7", "db.shop.internal")
        self.one(f'x("{text}")', "secret.address-with-password", "check")

    def test_formats_that_are_public_or_samples(self):
        for text in (
            "AKIA" + "IOSFODNN7EXAMPLE",
            token(role="anon", iss="supabase"),
            token(role="service_role", iss="supabase-demo"),
            "postgres://postgres:postgres@localhost:5432/x",
            "postgres://shop:q8Zt3Lm9Xc@db:5432/x",
            "https://s3.example/x?X-Amz-Credential=" + AWS + "%2F2026",
        ):
            with self.subTest(text=text[:30]):
                self.silent(f'x("{text}")')

    def test_private_key(self):
        self.one(f"{BEGIN}\n{BODY}\n", "secret.private-key", "check", "server.pem")
        self.silent(f'x.startsWith("{BEGIN}")')
        self.one(f"{BEGIN}\n{BODY}\n", "secret.private-key", "check", "deploy/id_rsa")

    def test_a_private_key_that_a_form_shows_is_a_question(self):
        text = f'const keyPlaceholder =\n  "{BEGIN}\\n{BODY}";'
        self.one(text, "secret.private-key", "check")

    def test_a_key_in_a_tool_is_a_question(self):
        text = 'import jwt from "jsonwebtoken";\njwt.sign(x, "abc");'
        self.one(text, "secret.signing-key", "check", "scripts/record.ts")

    def test_a_key_that_says_that_it_is_for_development(self):
        text = "from flask import Flask\napp = Flask(__name__)\napp.secret_key = {}"
        self.one(text.format('"dev key"'), "secret.signing-key", "check", "a.py")

    def test_a_fixed_word_signs_tokens_in_go(self):
        use = "\nfunc f(t *jwt.Token) { t.SignedString(key) }"
        for text in (
            'var key = []byte("secret")' + use,
            "var key = []byte(`secret`)" + use,
            'func f() { t.SignedString([]byte("secret")) }',
            'var key = []byte("secret")\nvar g = generates.NewJWTAccessGenerate("", key, m)',
        ):
            with self.subTest(text=text):
                self.one(text, "secret.signing-key", path="a.go", line=1)
        for text in (
            'var key = []byte(os.Getenv("KEY"))' + use,
            'var key = []byte("secret")\nfunc f() { show(key) }',
            'var key = []byte("")\nfunc g() { key = load() }' + use,
            'var key = []byte("x")\nfunc g() { key = load() }' + use,
            '// var key = []byte("secret")' + use,
        ):
            with self.subTest(text=text):
                self.silent(text, "a.go")
        self.silent('var key = []byte("secret")' + use, "a_test.go")

    def test_a_label_of_a_fingerprint_is_no_key(self):
        text = 'import { createHmac } from "node:crypto";\ncreateHmac("sha256", "{}");'
        self.silent(text.replace("{}", "shop-label"))
        self.one(text.replace("{}", "@RANDOM@"), "secret.signing-key", "check")

    def test_a_key_that_only_hides_something_is_a_question(self):
        text = 'import jwt from "jsonwebtoken";\nconst OBSCURE_KEY = "abc";\njwt.sign(x, OBSCURE_KEY);'
        self.one(text, "secret.signing-key", "check")

    def test_a_remark_says_that_a_key_is_a_sample(self):
        text = '# It holds no actual key, only one from the docs.\nX = {"k": "@AWS@"}'
        self.one(text, "secret.aws-access-key", "check", "a.py")

    def test_keys_that_test_a_search_for_keys(self):
        self.one(
            f'const t = {{ input: "{STRIPE}" }};', "secret.stripe-live-key", "check"
        )
        kinds = (
            STRIPE,
            AWS,
            "ghp_" + "q7Zt3Lm9Xc2Vb8Nk4Rw6Py1Ds5Gh0Jf2Ka3E",
            "npm_" + "q7Zt3Lm9Xc2Vb8Nk4Rw6Py1Ds5Gh0Jf2Ka3E",
            "glpat-" + "q7Zt3Lm9Xc2Vb8Nk4Rw6",
        )
        files = {f"a{i}.ts": f'f("{kind}");' for i, kind in enumerate(kinds)}
        result = found(files)
        self.assertEqual([entry[3] for entry in result], ["check"] * 5)
        del files["a4.ts"]
        self.assertEqual(len(found(files)), 4)

    def test_what_one_result_stands_for_is_listed(self):
        def lines(files):
            return [
                (e["line"], e["certainty"], [step["line"] for step in e["steps"]])
                for e in scan(files)["entries"]
            ]

        field = "const a = { password: '@PASSWORD@' };\n"
        self.assertEqual(lines({"a.ts": field * 3}), [(1, "check", [2, 3])])
        many = lines({"a.ts": field * 40})
        self.assertEqual((len(many), len(many[0][2])), (1, 12))
        last = scan({"a.ts": field * 40})["entries"][0]["steps"][-1]["what"]
        self.assertIn("27 more places", last)
        text = "db_password: 'example'\n" + "db_password: '@RANDOM@'\n" * 3
        ((_, _, steps),) = lines({"settings.yml": text})
        self.assertEqual(len(steps), 2)
        text = f"api_token: {STRIPE}\n" + "api_token: '@RANDOM@'\n" * 3
        first, second = lines({"settings.yml": text})
        self.assertEqual((first[:2], second[0], second[2]), ((1, "found"), 2, [3, 4]))
        # A question on the same line does not take the place of a certain result.
        line = f'f("{STRIPE}"); const token = `t-${{Math.random()}}`; g({{ apiKey: "@SAMPLE@" }});'
        self.assertIn("found", [entry[1] for entry in lines({"a.ts": line})])
        # Only the two settings of one connection belong together.
        calls = "import requests\n" + "requests.post(u, json=a, verify=False)\n" * 3
        self.assertEqual([entry[0] for entry in lines({"a.py": calls})], [2, 3, 4])
        files = {f"p{i}/keys.md.txt.yml": "a: @LOGIN@" for i in range(2)}
        self.assertEqual(lines(files), [])
        key = f"{BEGIN}\n{BODY}\n"
        self.assertEqual(
            lines({"certs/a.key": key, "certs/b.key": key}), [(1, "check", [1])]
        )

    def test_keys_that_nobody_can_use(self):
        old, new = (
            token(sub="u1", exp=1_600_000_000),
            token(sub="u1", exp=9_999_999_999),
        )
        self.silent(f'x("{old}")')
        self.one(f'x("{new}")', "secret.json-web-token", "check")
        self.silent(f'x("{new}")', "api/user_test.go")
        key = f"{BEGIN}\n{BODY}\n"
        self.silent(key, "test/server.key")
        files = {"certs/a.key": key, "certs/b.key": key}
        self.assertEqual(len(found(files)), 1)

    def test_a_password_as_the_default_of_a_parameter(self):
        for path, text in (
            ("a.py", 'def f(host, password="{}"):\n    pass'),
            (
                "a.py",
                'class A:\n    def __init__(self, db_password="{}"):\n        pass',
            ),
            ("a.ts", 'export function f(host: string, password = "{}") {{}}'),
        ):
            self.one(text.format("@PASSWORD@"), "secret.value", "check", path)
            for word in ("", "password", "changeme", "your-password"):
                self.silent(text.format(word), path)

    def test_a_signing_key_as_the_default_of_a_parameter(self):
        text = "export function sign(data: string, jwtSecret = '{}') {{}}"
        for value in ("Abc!" + "defghij", "@RANDOM@"):
            self.one(text.format(value), "secret.fallback", "check")

    def test_which_side_of_a_choice_every_site_may_use(self):
        read = "read(req.cookies);\nconst live = process.env.NODE_ENV;\n"
        text = read + "cors({{ origin: {}, credentials: true }});"
        for choice in (
            'process.env.NODE_ENV === "production" ? true : allowed',
            "isDev ? allowed : true",
            "!isDev ? true : allowed",
            "isProd ? true : true",
        ):
            self.one(text.format(choice), "cors.any-origin", "check")
        for choice in (
            'process.env.NODE_ENV === "production" ? allowed : true',
            'process.env.NODE_ENV === "development" ? true : allowed',
            "isDev ? true : allowed",
        ):
            self.silent(text.format(choice))
        app = "app.add_middleware(C, allow_credentials=True, allow_origins={})\nread(request.cookies)"
        self.one(
            app.format("[a] if debug else ['*']"), "cors.any-origin", "check", "a.py"
        )

    def test_a_condition_about_something_else(self):
        text = "import requests\nif {}:\n    requests.post(url, auth=a, verify=False)"
        for test in (
            "response.ok == False", "skip_empty", "verify_email", "unauthorized",
        ):  # fmt: skip
            self.assertEqual(len(found(text.format(test), "a.py")), 1, test)
        for test in ("insecure", "verify_ssl == False", "skip_verify", "not verify"):
            self.silent(text.format(test), "a.py")

        text = "f(env.isProduction && !{} ? {{ rejectUnauthorized: false }} : false);"
        self.one(text.format("isSSLDisabled"), "tls.certificate-check")
        self.silent(text.format("disableSslVerification"))

    def test_calls_in_remarks_of_go(self):
        key = 'package a\n\nvar key = []byte("secret")\n'
        for use in (
            "// token.SignedString(key)",
            "/* first\n token.SignedString(key)\n*/",
            'var s = "token.SignedString(key)"',
            "var s = `\ntoken.SignedString(key)`",
        ):
            self.silent(f"{key}{use}\n", "a.go")
        use = 'x := "// no remark"; token.SignedString(key)'
        self.one(f"{key}func f() {{ {use} }}\n", "secret.signing-key", path="a.go")

    def test_a_handler_for_development(self):
        text = "const {} = (err, res) => {{ res.json({{ stack: err.stack }}); }};"
        self.one(text.format("sendErrorDev"), "error.stack", "check")
        self.one(text.format("sendError"), "error.stack")

    def test_settings_that_only_other_files_can_read(self):
        table = "{ mail: { tls: { rejectUnauthorized: false } } }"
        api = "tls.certificate-check"
        self.one(f"export const configs = {table};", api, "check")
        self.one(f"const configs = {table};\nexport {{ configs }};", api, "check")
        self.one(f"export const configs = {table};\nopen(configs.mail);", api)
        self.one(f"export const pool = new Pool({table});", api)
        self.one(f"module.exports = {table};", api, path="knexfile.js")

    def test_a_class_that_only_tests_make(self):
        text = (
            "{}class Sender {{\n  send(token) {{\n"
            "    return fetch('http://203.0.113.7/a', "
            "{{ headers: {{ Authorization: token }} }});\n  }}\n}}\n"
        )
        sender = text.format("export ")
        make = "import { Sender } from './sender';\nnew Sender().send(key);\n"
        for files, certainty in (
            ({}, "check"),
            ({"src/sender.test.ts": make}, "check"),
            ({"src/app.ts": make}, "found"),
            ({"src/app.ts": make.replace("{ Sender }", "{ Sender as S }")}, "found"),
            ({"src/index.ts": "export * from './sender';"}, "found"),
            ({"src/index.ts": "export { Sender } from './sender';"}, "found"),
            ({"src/app.js": "const { Sender } = require('./sender');"}, "found"),
            ({"src/app.js": "load('mail.Sender');"}, "found"),
        ):
            result = found({"src/sender.ts": sender} | files)
            self.assertEqual(
                result, [("src/sender.ts", 3, "http.credentials", certainty)], files
            )
        for start in ("export default ", "@Injectable()\nexport ", "module.exports = "):
            result = found({"src/sender.ts": text.format(start)})
            self.assertEqual([entry[3] for entry in result], ["found"], start)
        result = found({"src/sender.ts": sender.replace(" {", " extends Base {", 1)})
        self.assertEqual([entry[3] for entry in result], ["found"])
        result = found({"src/sender.ts": sender + "export { Sender as Post };"})
        self.assertEqual([entry[3] for entry in result], ["found"])
        result = found({"src/sender.ts": sender + "export const one = new Sender();"})
        self.assertEqual([entry[3] for entry in result], ["found"])
        text = (
            "import requests\nclass Sender:\n    def send(self, token):\n"
            "        requests.post('http://203.0.113.7/a', auth=token)\n"
        )
        self.one(text, "http.credentials", "check", "sender.py")
        result = found({"sender.py": text, "app.py": "from sender import Sender\n"})
        self.assertEqual([entry[3] for entry in result], ["found"])

    def test_the_same_secret_in_several_compose_files(self):
        text = (
            "services:\n  api:\n    image: x\n    environment:\n      {}: '@RANDOM@'\n"
        )
        text = text.format("API_TOKEN")
        files = {name: text for name in ("compose.yml", "deploy/compose.prod.yml")}
        self.assertEqual(
            found(files),
            [("deploy/compose.prod.yml", 5, "settings.secret-in-settings", "found")],
        )
        # The value is too weak for the check of settings files.
        words = text.replace("@RANDOM@", "Correct" + "-horse-battery")
        result = found({name: words for name in ("a/compose.yml", "b/compose.yml")})
        self.assertLessEqual(len(result), 1)

    def test_a_browser_checks_certificates_itself(self):
        text = 'import io from "socket.io-client";\nio(url, { rejectUnauthorized: false });'
        self.silent(text, "src/Chat.jsx")
        self.one(text, "tls.certificate-check", path="src/chat.js")

    def test_an_address_that_shows_a_trick(self):
        self.silent("// as in http://localhost:8790@shop.org")

    def test_folders_of_a_course(self):
        text = "import jwt from 'jsonwebtoken';\njwt.sign(user, 'secret');"
        for folder in (
            "aula01", "aulas", "curso-js", "Assignment 1 Solution", "lesson-03/src",
            "chapter_18", "day13", "04_apis/02_login",
        ):  # fmt: skip
            self.silent(text, f"{folder}/app.js")
        self.one(text, "secret.signing-key", path="2024-site/daylight/app.js")
        self.one(text, "secret.signing-key", path="cursor/app.js")

    def test_the_same_question_about_many_files(self):
        run = "if __name__ == '__main__':\n    app.run(debug=True)"
        files = {f"shop{n}/app.py": run for n in range(9)}
        self.assertEqual(len(found(files)), 3)

    def test_a_key_that_signs_counts_whatever_it_says(self):
        for path, text in (
            ("a.ts", 'import jwt from "jsonwebtoken";\njwt.sign(x, "abc");'),
            (
                "a.ts",
                'const jwt = require("jsonwebtoken");\nconst c = { s: "abc" };\njwt.verify(t, c.s);',
            ),
            (
                "a.py",
                'from flask import Flask\napp = Flask(__name__)\napp.secret_key = "abc"',
            ),
            (
                "a.py",
                'import jwt\njwt.decode(t, key="secret", algorithms=["HS256"])',
            ),
            (
                "a.py",
                'import jwt\napp.config["K"] = "abc"\njwt.encode(x, app.config["K"])',
            ),
        ):
            with self.subTest(text=text):
                self.one(text, "secret.signing-key", path=path)

    def test_a_text_that_stands_in_for_a_setting_is_a_question(self):
        for path, text in (
            ("a.ts", 'const s = process.env.JWT_SECRET || "dev";'),
            ("a.ts", 'const { JWT_SECRET = "dev" } = process.env;\nsign(JWT_SECRET);'),
            ("a.py", 'app.secret_key = env.str("SECRET_KEY", default="abc")'),
            ("a.py", 'import os\ns = os.environ.get("SECRET_KEY", "dev")'),
        ):
            with self.subTest(text=text):
                result = found(text, path)
                self.assertEqual(result[0][2:], ("secret.fallback", "check"))

    def test_a_text_for_a_key_that_is_only_sent_is_silent(self):
        for path, text in (
            ("a.ts", 'f({ apiKey: process.env.OPENAI_API_KEY || "sk-proj-" });'),
            ("a.ts", 'f({ "X-API-Key": process.env.API_KEY || "NO-DEFINED" });'),
            ("a.ts", 'const password = process.env.DB_PASSWORD || "postgres";'),
            ("a.py", 'def connect(password="secret1"):\n    pass'),
        ):
            with self.subTest(text=text):
                self.silent(text, path)
        text = 'const p = process.env.ADMIN_PASSWORD || "admin";'
        self.one(text, "secret.fallback", "check")

    def test_the_key_comes_from_another_file(self):
        use = 'import jwt from "jsonwebtoken";\nimport { KEY } from "./config";\n\njwt.sign(x, KEY);'
        entries = scan(
            {"src/use.ts": use, "src/config.ts": '\nexport const KEY = "abc";'}
        )["entries"]
        (entry,) = entries
        self.assertEqual((entry["path"], entry["line"]), ("src/config.ts", 2))
        places = [(s["path"], s["line"]) for s in entry["steps"]]
        self.assertEqual(places, [("src/config.ts", 2), ("src/use.ts", 4)])
        self.silent({"src/use.ts": use, "src/config.ts": "export const KEY = load();"})
        for path, key in (("src/config.ts", "dev-key"), ("scripts/config.ts", "abc")):
            with self.subTest(path=path):
                files = {
                    "src/use.ts": use.replace("./config", "../" + path[:-3]),
                    path: f'export const KEY = "{key}";',
                }
                self.assertEqual(
                    found(files), [(path, 1, "secret.signing-key", "check")]
                )
        python = {
            "app/use.py": "import jwt\nfrom .config import KEY\njwt.encode(x, KEY)",
            "app/config.py": 'import os\nKEY = os.getenv("K", "abc")',
        }
        self.assertEqual(
            found(python), [("app/config.py", 2, "secret.fallback", "check")]
        )

    def test_variables_that_the_build_puts_into_the_browser(self):
        self.one(
            "'use client';\ncreateClient(u, process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY);",
            "secret.public-variable",
        )
        ask = "ask(import.meta.env.VITE_OPENAI_API_KEY);"
        self.one(ask, "secret.public-variable", path="src/Chat.tsx")
        self.one(ask, "secret.public-variable", "check", "src/chat.ts")
        self.silent("createClient(u, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY);")
        self.silent("load(import.meta.env.VITE_GOOGLE_MAPS_API_KEY);")
        self.silent("ask(process.env.OPENAI_API_KEY);")
        self.silent("show(import.meta.env.VITE_DISABLE_LOGIN_WITH_PASSWORD);")
        self.silent("show(process.env.NEXT_PUBLIC_PASSWORD_LOGIN_EMAILS);")

    def test_a_public_name_that_only_the_server_reads(self):
        text = "send(process.env.NEXT_PUBLIC_MAIL_SECRET);"
        api = "secret.public-variable"
        for path in ("app/api/clips/route.ts", "src/pages/api/a.js", "middleware.ts"):
            self.one(text, api, "check", path)
        self.one("'use server';\n" + text, api, "check", "app/actions.ts")
        self.one("import 'server-only';\n" + text, api, "check", "lib/mail.ts")
        for path in ("lib/mail.ts", "app/page.tsx", "components/route-list.tsx"):
            self.one(text, api, "check", path)
            self.one("'use client';\n" + text, api, path=path)
        both = {
            "app/api/route.ts": text,
            "components/mail.tsx": "'use client';\n" + text,
        }
        self.assertEqual(
            sorted(entry[::3] for entry in found(both)),
            [("app/api/route.ts", "check"), ("components/mail.tsx", "found")],
        )

    def test_a_setting_that_no_code_reads(self):
        env = {".env.production": "MAIL_PASSWORD=@RANDOM@"}
        read = "open(process.env.MAIL_PASSWORD);"
        for files, certainty in (
            ({}, "found"),
            ({"src/app.ts": "run();"}, "check"),
            ({"src/app.ts": read}, "found"),
            ({"src/app.test.ts": read, "src/app.ts": "run();"}, "check"),
            ({"src/app.ts": "run();", "compose.yml": "a: ${MAIL_PASSWORD}"}, "found"),
            (
                {"settings.py": "class A(BaseSettings):\n    mail_password: str"},
                "found",
            ),
            ({"src/app.ts": "run();", ".env": "URL=x:${MAIL_PASSWORD}@y"}, "found"),
        ):
            result = found(env | files)
            self.assertIn((".env.production", 1, "secret.value", certainty), result)
        # Every word that can make a name that of a secret is looked for.
        for words in (
            *weakness_secrets.LOGIN,
            *weakness_secrets.KEYS,
            *weakness_secrets.SIGNS,
        ):
            name = "_".join(("API", *words)).upper()
            result = found(
                {
                    ".env.production": f"{name}=@RANDOM@",
                    "a.ts": f"open(process.env.{name});",
                }
            )
            self.assertEqual([entry[3] for entry in result], ["found"], name)
        # A key with the format of a service counts whatever its name is.
        files = {".env.production": f"A={STRIPE}", "src/app.ts": "run();"}
        self.assertEqual([entry[3] for entry in found(files)], ["found"])

    def test_a_settings_file_that_git_leaves_out(self):
        def one(files, certainty):
            self.assertEqual([entry[3] for entry in found(files)], [certainty], files)

        files = {".env": "JWT_SECRET=@RANDOM@"}
        one(files, "found")
        one(files | {".gitignore": "node_modules\n.env*\n"}, "check")
        one(files | {".gitignore": ".env*\n!.env\n"}, "found")
        one(files | {".gitignore": "/.env\n"}, "check")
        inner = {"shop/.env": "JWT_SECRET=@RANDOM@"}
        one(inner | {".gitignore": "/.env\n"}, "found")
        for rule in (
            "**/.env",
            "shop/.env",
            "**/shop/.env",
            "shop/**/.env",
            "/**/.env",
        ):
            one(inner | {".gitignore": rule}, "check")
        one(inner | {"shop/.gitignore": "/.env\n"}, "check")
        many = {f"a{i}/.gitignore": "x\n" * 3000 for i in range(3)}
        one(files | many | {".gitignore": ".env\n"}, "check")
        both = {".gitignore": ".env\n", "shop/.gitignore": "!.env\n"}
        one(inner | both, "found")

    def test_nothing_of_a_secret_leaves_the_module(self):
        files = {
            "a.ts": 'import jwt from "jsonwebtoken";\nconst password = "@PASSWORD@";\nexport const KEY = "@RANDOM@";\njwt.sign(x, KEY);\nf("@AWS@");',
            "b.yml": "password: @PASSWORD@",
        }
        shown = json.dumps(scan(files))
        for path, text in files.items():
            language = weakness_code.language(path)
            facts = weakness_unsafe.read(File(path, fill(text).encode(), language))
            shown += repr(facts) + pickle.dumps(facts).decode("latin-1")
        for secret in (PASSWORD, RANDOM, AWS):
            self.assertNotIn(secret, shown)
            self.assertNotIn(secret[:8], shown)


class Settings(Case):
    def test_certificate_check(self):
        for path, text in (
            ("a.ts", "https.request({ rejectUnauthorized: false });"),
            ("a.ts", 'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";'),
            ("a.py", "import requests\nrequests.post(u, verify=False)"),
            ("a.py", "import requests\nrequests.get(u, auth=a, verify=False)"),
            ("a.py", "import ssl\nc.verify_mode = ssl.CERT_NONE"),
        ):
            with self.subTest(text=text):
                self.one(text, "tls.certificate-check", path=path)
        self.silent("https.request({ rejectUnauthorized: true });")
        self.silent("serve({ requestCert: false, rejectUnauthorized: false });")
        self.silent(
            "f(strict ? { rejectUnauthorized: true } : { rejectUnauthorized: false });"
        )
        self.one(
            "f(a ? { rejectUnauthorized: true } : { rejectUnauthorized: false });",
            "tls.certificate-check",
            "check",
        )
        self.silent("import jwt\njwt.decode(t, k, verify=False)", "a.py")
        self.one(
            'if (process.env.NODE_ENV !== "production") f({ rejectUnauthorized: false });',
            "tls.certificate-check",
            "check",
        )

    def test_a_choice_that_says_that_it_loosens_the_check(self):
        for path, text in (
            ("a.ts", "const insecureAgent = f({ rejectUnauthorized: false });"),
            (
                "a.py",
                "import requests\ndef get_unverified():\n    requests.get(u, verify=False)",
            ),
            (
                "a.py",
                "import ssl\nc.check_hostname = False\nc.verify_mode = ssl.CERT_REQUIRED",
            ),
            ("a.ts", "if (!isLocal) f({ rejectUnauthorized: false });"),
            ("a.py", "import requests\nrequests.get(u, verify=False)"),
            (
                "a.py",
                "import httpx\ndef f():\n    h = 'localhost' if x else y\n    httpx.post(h, verify=False)",
            ),
            (
                "a.py",
                "import httpx\ndef test_cipher():\n    httpx.post(h, verify=False)",
            ),
            (
                "a.py",
                "import ssl\nc.verify_mode = ssl.CERT_NONE\nc.check_hostname = False\ncheck(fingerprint)",
            ),
        ):
            with self.subTest(text=text):
                self.one(text, "tls.certificate-check", "check", path)
        for path, text in (
            ("a.ts", "f(o.allowSelfSigned ? { rejectUnauthorized: false } : {});"),
            ("a.ts", "if (o.insecure) f({ rejectUnauthorized: false });"),
            ("a.py", "import requests\nrequests.head(u, verify=False)"),
            ("codegen.ts", 'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";'),
        ):
            with self.subTest(text=text):
                self.silent(text, path)
        self.one(
            "f(o.tls ? { rejectUnauthorized: false } : {});", "tls.certificate-check"
        )
        both = "import ssl\nc.check_hostname = False\nc.verify_mode = ssl.CERT_NONE"
        self.one(both, "tls.certificate-check", path="a.py", line=2)

        self.silent("use(authenticationMiddleware({ rejectUnauthorized: false }));")

    def test_the_branch_of_the_live_server(self):
        off = "{ rejectUnauthorized: false }"
        for text, certainty in (
            (f'f(process.env.NODE_ENV === "production" ? {off} : false);', "found"),
            (f"f(env.isProduction && !o.off ? {off} : false);", "found"),
            (f'if (process.env.NODE_ENV === "production") f({off});', "found"),
            (f'f(process.env.NODE_ENV === "production" ? {{}} : {off});', "check"),
            (f'f(process.env.NODE_ENV !== "production" ? {off} : {{}});', "check"),
        ):
            with self.subTest(text=text):
                self.one(text, "tls.certificate-check", certainty)

    def test_a_password_over_plain_http(self):
        call = 'fetch("http://{}/login", {{ headers: {{ Authorization: t }} }});'
        self.one(call.format("203.0.113.7"), "http.credentials")
        self.silent(call.format("localhost:3000"))
        self.silent(call.replace("http:", "https:").format("203.0.113.7"))
        self.silent('fetch("http://203.0.113.7/news");')
        client = 'axios.create({ baseURL: "http://203.0.113.7", headers: { Authorization: t } });'
        self.one(client, "http.credentials")
        self.silent(client.replace("http:", "https:"))
        self.silent('axios.create({ baseURL: "http://203.0.113.7" });')
        self.silent('axios.create({ baseURL: "http://203.0.113.7/api/password" });')
        python = 'import httpx\nc = httpx.Client(base_url="http://203.0.113.7", auth=a)'
        self.one(python, "http.credentials", path="a.py")

    def test_a_setting_that_another_place_can_change(self):
        off = 'app.config["SESSION_COOKIE_SECURE"] = False\n'
        app = "from flask import Flask\napp = Flask(__name__)\n"
        run = '\nif __name__ == "__main__":\n    app.run(host="127.0.0.1")\n'
        django = "INSTALLED_APPS = []\nSESSION_COOKIE_SECURE = False\n"
        on = "class Live:\n    SESSION_COOKIE_SECURE = True\n"
        for files, certainty in (
            ({"web.py": app + off}, "found"),
            ({"dev.py": app + off}, "check"),
            ({"start.py": app + off + run}, "check"),
            ({"web.py": app + off + 'app.config.from_envvar("SHOP")'}, "check"),
            ({"web.py": app + 'app.config.from_envvar("SHOP")\n' + off}, "found"),
            (
                {"web.py": app + off + "if live:\n    " + off.replace("False", "True")},
                "check",
            ),
            ({"web.py": app + off, "live.py": on}, "check"),
            ({"web.py": app + off, "tests/live.py": on}, "found"),
            ({"web.py": app + off, "live.py": "SESSION_COOKIE_NAME = 'a'"}, "found"),
            ({"a/web.py": app + off, "conf/live.py": on}, "check"),
            ({"a/web.py": app + off, "b/web.py": app + on}, "found"),
            ({"shop/settings.py": django}, "found"),
            ({"shop/settings.py": django, "shop/live.py": on}, "check"),
            ({"shop/settings.py": django + "from .local import *"}, "check"),
        ):
            result = found(files)
            self.assertEqual(
                [e[2:] for e in result], [("cookie.secure", certainty)], files
            )
        key = app + 'app.config["SECRET_KEY"] = "@RANDOM@"\n'
        api = "secret.signing-key"
        self.one(key, api, path="web.py")
        self.one(key + 'app.config.from_pyfile("shop.cfg")', api, "check", "web.py")
        cors = "from flask_cors import CORS\nCORS(app, supports_credentials=True)\n"
        files = {"web.py": app + "read(request.cookies)\n" + cors}
        self.assertEqual([e[3] for e in found(files)], ["found"])
        files["live.py"] = "CORS_ORIGINS = ['https://shop.invalid']"
        self.assertEqual([e[3] for e in found(files)], ["check"])

    def test_debug_mode_that_another_place_switches_off(self):
        on = "INSTALLED_APPS = []\nDEBUG = True\n"
        off = "DEBUG = False\n"
        flask = "from flask import Flask\napp = Flask(__name__)\napp.debug = True\n"
        for files, certainty in (
            ({"shop/settings.py": on}, "found"),
            ({"shop/settings.py": on + "if live:\n    " + off}, "check"),
            ({"shop/settings.py": on + "from .live import *"}, "check"),
            ({"shop/settings.py": on, "shop/live.py": off}, "check"),
            ({"shop/settings.py": on, "tests/live.py": off}, "found"),
            ({"web.py": flask}, "found"),
            ({"web.py": flask + "if live:\n    app.debug = False\n"}, "check"),
        ):
            result = [e[3] for e in found(files)]
            self.assertEqual(result, [certainty], files)

    def test_an_option_that_a_later_line_switches_on(self):
        for text, option, api in (
            (
                "const o = { httpOnly: true };%s\nres.cookie('session_token', t, o);",
                "secure",
                "cookie.secure",
            ),
            (
                "const o = { rejectUnauthorized: false };%s\nnew Pool({ ssl: o });",
                "rejectUnauthorized",
                "tls.certificate-check",
            ),
        ):
            self.one(text % "", api)
            self.one(text % f"\nif (live) o.{option} = true;", api, "check")
            self.one(text % "\nif (live) o.path = '/a';", api)
            self.one(text % f"\nother.{option} = true;", api)
            self.one(
                text % f"\nconst p = o;\nif (live) p.{option} = true;", api, "check"
            )
        open_cookie = "res.cookie('session_token', t);\n"
        result = found(f"const other = {{}};\nother.secure = true;\n{open_cookie}")
        self.assertEqual([e[3] for e in result], ["found"])
        # Only one of two missing options is set later.
        text = "const o = { path: '/' };\no.secure = true;\n%s"
        text += "res.cookie('session_token', t, o);"
        self.assertEqual([e[3] for e in found(text % "")], ["found"])
        self.assertEqual(
            [e[3] for e in found(text % "o.httpOnly = true;\n")], ["check"]
        )
        session = "import session from 'express-session';\n"
        session += "const s = { secret: process.env.S, cookie: { secure: false } };\n"
        for more, certainty in (
            ("", "found"),
            ("if (live) s.cookie.secure = true;\n", "check"),
            ("if (live) other.cookie.secure = true;\n", "found"),
        ):
            text = session + more + "app.use(session(s));"
            self.assertEqual([e[3] for e in found(text)], [certainty], more)

    def test_a_certificate_check_that_is_switched_on_again(self):
        off = "import requests\ns = requests.Session()\ns.verify = False\n"
        api = "tls.certificate-check"
        self.one(off, api, path="a.py")
        self.one(off + "s.verify = bundle\n", api, "check", "a.py")
        self.one(off, api, "check", "dev.py")

    def test_mail_with_a_password(self):
        start = "import smtplib\none = smtplib.SMTP(h)\n"
        api = "http.credentials"
        # The settings can name a mail server on the same computer.
        self.one(start + "one.login(u, p)", api, "check", "a.py")
        far = start.replace("(h)", "('203.0.113.7', 25)")
        self.one(far + "one.login(u, p)", api, path="a.py")
        near = start.replace("(h)", "('localhost')")
        self.one(near + "one.login(u, p)", api, "check", "a.py")
        mail = "createTransport({ host: %s, ignoreTLS: true, auth: { user, pass } });"
        self.one(mail % "'203.0.113.7'", api)
        self.one(mail % "process.env.MAIL_HOST", api, "check")
        self.silent(start + "one.starttls()\none.login(u, p)", "a.py")
        self.silent(start + "one.starttls()\nif u:\n    one.login(u, p)", "a.py")
        for text in (
            start + "one.login(u, p)\none.starttls()",
            start + "if tls:\n    one.starttls()\none.login(u, p)",
            start + "tls and one.starttls()\none.login(u, p)",
            start + "two = smtplib.SMTP(h)\ntwo.starttls()\none.login(u, p)",
        ):
            with self.subTest(text=text):
                self.one(text, "http.credentials", "check", "a.py")

    def test_an_address_with_http_for_a_system_that_gets_a_password(self):
        send = (
            "fetch(`${shop.baseUrl}/orders`, { headers: { Authorization: shop.t } });"
        )
        for check in (
            "if (!/^https?:\\/\\//.test(baseUrl)) fail();",
            'if (!baseUrl.startsWith("http://") && !baseUrl.startsWith("https://")) fail();',
            'if (!["http:", "https:"].includes(new URL(baseUrl).protocol)) fail();',
        ):
            with self.subTest(check=check):
                files = {"src/form.ts": check, "src/shop.ts": send}
                self.assertEqual(
                    found(files), [("src/form.ts", 1, "http.accepted-address", "check")]
                )
                self.silent({"src/form.ts": check})
        python = (
            "from urllib.parse import urlparse\nimport requests\n"
            'def save(base_url):\n    if urlparse(base_url).scheme not in ("http", "https"):\n'
            "        fail()\n    requests.get(base_url, auth=(user, password))"
        )
        self.one(python, "http.accepted-address", "check", "a.py", 4)
        self.silent(python.replace('("http", "https")', '("https",)'), "a.py")
        self.silent('if (baseUrl.startsWith("http://")) fail();\n' + send)
        self.silent(
            'const u = baseUrl.startsWith("http") ? baseUrl : `https://${baseUrl}`;\n'
            + send
        )
        self.silent({"src/form.ts": "/^https?:/.test(link);", "src/shop.ts": send})

    def test_a_stored_address_that_may_start_with_http(self):
        check = (
            "export function checked(value: string) {\n  const url = new URL(value);\n"
            '  if (url.protocol !== "http:" && url.protocol !== "https:") throw new Error();\n'
            "  return url.href;\n}"
        )
        save = (
            'import { checked } from "./check";\nexport const save = (input) =>\n'
            "  db.shops.insert({ url: checked(input.url), user: input.user, password: input.password });"
        )
        call = (
            "export function orders(shop) {\n"
            "  const headers = { Authorization: basic(shop.user, shop.password) };\n"
            "  return fetch(`${shop.url}/orders`, { headers });\n}"
        )
        form = (
            "export async function open(page, shop) {\n  await page.goto(shop.url);\n"
            '  await page.fill("#code", shop.password);\n}'
        )
        files = {"src/check.ts": check, "src/save.ts": save, "src/call.ts": call}
        expected = [("src/check.ts", 3, "http.accepted-address", "check")]
        self.assertEqual(found(files), expected)
        self.assertEqual(found(files | {"src/call.ts": form}), expected)
        apart = save.replace("url: checked(input.url)", "url: input.url")
        apart = apart.replace("  db", "  checked(input.url) && db")
        self.assertEqual(found(files | {"src/save.ts": apart}), expected)
        for name, text in (
            ("src/check.ts", check.replace('url.protocol !== "http:" && ', "")),
            (
                "src/check.ts",
                check.replace(
                    '"http:" &&', '"http:" && url.hostname !== "localhost" &&'
                ),
            ),
            ("src/save.ts", save.replace(", password: input.password", "")),
            ("src/call.ts", "export const f = (shop) => fetch(shop.url);"),
        ):
            with self.subTest(name=name, text=text):
                self.silent(files | {name: text})

    def test_session_cookies(self):
        safe = "httpOnly: true, secure: true, sameSite: 'lax'"
        self.one('res.cookie("session", t);', "cookie.httpOnly")
        self.one('res.cookie("session", t, { httpOnly: true });', "cookie.secure")
        self.one(
            '(await cookies()).set({ name: "auth_token", value: t });',
            "cookie.httpOnly",
        )
        self.one('document.cookie = "token=" + t;', "cookie.httpOnly")
        session = 'import session from "express-session";\nuse(session({ secret }));'
        self.one(session, "express-session.cookie.secure")
        self.one('r.set_cookie("session", t)', "cookie.httpOnly", path="a.py")
        self.silent(f'res.cookie("session", t, {{ {safe} }});')
        self.silent('res.cookie("session", t, { httpOnly: true, ...rest });')
        self.silent('res.cookie("session", t, options);')
        self.silent('res.cookie("theme", "dark");')
        self.silent('res.cookie("token_state", "active");')
        self.silent('res.cookie("login_method", t);')
        self.silent("document.cookie = `cf_turnstile_token=${t}; path=/`;")
        self.silent('res.cookie("session_public_key", t);')
        script = 'import Cookies from "js-cookie";\nCookies.set("{}", t);'
        self.one(script.format("session_id"), "cookie.httpOnly", "check")
        self.one(script.format("auth_token"), "cookie.httpOnly")
        self.silent('ctx.cookies.set("session", t, { sameSite: "lax" });')
        self.one(
            'ctx.cookies.set("session", t, { sameSite: "lax", httpOnly: false });',
            "cookie.httpOnly",
        )
        self.silent("r.set_cookie(token, value)", "a.py")
        self.silent('res.cookie("session", "", { maxAge: 0 });')
        self.silent('r.set_cookie("session", t, **options)', "a.py")
        self.silent(f'setCookie("session", t, {{ {safe} }});')
        self.silent(f'setCookie(c, "session", t, {{ {safe} }});')
        self.one('setCookie("session", t, { secure: true });', "cookie.httpOnly")
        self.one('setCookie(c, "session", t);', "cookie.httpOnly")

    def test_a_program_that_chooses_which_requests_it_checks(self):
        off = 'app.config["WTF_CSRF_CHECK_DEFAULT"] = False\n'
        self.one(off, "csrf", path="a.py")
        self.silent(off + "def check():\n    csrf.protect()", "a.py")

    def test_a_view_without_protection(self):
        view = "@csrf_exempt\ndef save(request):\n    {}"
        self.one(view.format("change(request.user)"), "csrf", "check", "a.py")
        self.silent(view.format("change(request.body)"), "a.py")

    def test_a_probe_that_works_through_a_promise(self):
        text = "function probe(url) {\n  return new Promise((done) => {\n    request(url, { rejectUnauthorized: false }, done);\n  });\n}"
        self.one(text, "tls.certificate-check", "check")

    def test_a_server_on_the_same_computer(self):
        call = "function tell() {{\n  request(`https://{}:${{port}}/in`, {{ rejectUnauthorized: false }});\n}}\n"
        self.one(call.format("127.0.0.1"), "tls.certificate-check", "check")
        self.one(call.format("127.0.0.1") * 3, "tls.certificate-check", "check")
        self.one(call.format("pay.shop.example"), "tls.certificate-check")

    def test_a_bare_random_number_in_a_sample(self):
        text = "const a = {{ accessToken: `token-${{Math.random(){}}}` }};"
        self.one(text.format(""), "random", "check")
        self.one(text.format(".toString(36)"), "random")

    def test_cookies_that_open_no_account(self):
        for value in ("null", "undefined", '""'):
            self.silent(f'res.cookie("token", {value}, {{ httpOnly: true }});')
        self.one('res.cookie("auth-preview", choice);', "cookie.httpOnly", "check")
        self.one('document.cookie = "auth=" + choice;', "cookie.httpOnly", "check")
        self.one('document.cookie = "auth=" + user.token;', "cookie.httpOnly")
        self.one(
            "r.set_cookie(s.login_session_cookie_name, login_session.token)",
            "cookie.httpOnly",
            "check",
            "a.py",
        )
        drawn = 'cookies().set("fb_session_id", Math.random().toString(36), {});'
        self.one(drawn, "cookie.httpOnly", "check")

    def test_a_cookie_of_another_program(self):
        app = "app.add_middleware(C, allow_origins=['*'], allow_credentials=True)"
        login = "def show(request):\n    return request.cookies['sid']"
        for path, certainty in (
            ("web/views.py", "found"),
            ("views.py", "found"),
            ("engine/views.py", "check"),
        ):
            self.assertEqual(
                [e[3] for e in found({"web/main.py": app, path: login})],
                [certainty],
                path,
            )
        ours = "async def f(s):\n    return await s.context.cookies()"
        files = {"web/main.py": app, "web/client.py": ours}
        self.assertEqual([e[3] for e in found(files)], ["check"])
        # Two programs in one folder for programs are still two.
        files = {"apps/a/main.py": app, "apps/b/views.py": login}
        self.assertEqual([e[3] for e in found(files)], ["check"])

    def test_any_origin_with_cookies(self):
        self.one(
            "cors({ origin: true, credentials: true });", "cors.any-origin", "check"
        )
        read = "read(req.cookies);\n"
        self.one(read + "cors({ origin: true, credentials: true });", "cors.any-origin")
        self.one(
            read + "cors({ origin: a || true, credentials: true });",
            "cors.any-origin",
            "check",
        )
        self.silent(read + "cors({ origin: isDev ? true : a, credentials: true });")
        self.one(
            read
            + "cors({ origin: (o, done) => done(null, true), credentials: true });",
            "cors.any-origin",
        )
        self.one(
            read + "const c = on ? { origin: true, credentials: true } : null;",
            "cors.any-origin",
            "check",
        )
        self.one('cors({ origin: "*", credentials: true });', "cors.star", "check")
        self.one(
            'read(request.cookies)\napp.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)',
            "cors.any-origin",
            path="a.py",
        )
        chosen = "app.add_middleware(C, allow_credentials=True, allow_origins=['*'] if {} else [a])\nread(request.cookies)"
        self.silent(chosen.format("debug"), "a.py")
        self.one(chosen.format("many"), "cors.any-origin", "check", "a.py")
        echo = (
            read
            + 'res.setHeader("Access-Control-Allow-Credentials", "true");\nres.setHeader("Access-Control-Allow-Origin", req.headers.origin);'
        )
        self.one(echo, "cors.any-origin", "check", line=3)
        self.one(echo + "\nshow(req.session.user);", "cors.any-origin", line=3)
        self.silent("if (allowed.includes(req.headers.origin)) {\n" + echo + "\n}")
        self.silent('cors({ origin: "https://shop.example", credentials: true });')
        self.silent('cors({ origin: "*" });')
        self.silent(
            "cors({ origin: (o, done) => done(null, allowed.has(o)), credentials: true });"
        )

    def test_a_random_number_that_only_marks_the_newest_request(self):
        draw = "const loadToken = Math.random().toString(36);\n"
        keep = "this.newest = loadToken;\n"
        self.silent(draw + keep + "if (this.newest === loadToken) show();")
        self.silent(draw + "this.newToken = loadToken;\nif (x === loadToken) show();")
        self.one(draw + keep + "send(loadToken);", "random", "check")
        self.one(draw + "user.reset = loadToken;", "random", "check")

    def test_weak_random(self):
        for path, text in (
            ("a.ts", "const resetToken = Math.random().toString(36);"),
            ("a.ts", "const n = Math.random();\nconst sessionToken = n.toString(36);"),
            ("a.ts", "function generateOtp() { return Math.random() * 1e6; }"),
            ("a.py", "import random\npassword = ''.join(random.choices(A, k=9))"),
            (
                "a.py",
                "from random import randint\ndef make_reset_code():\n    return randint(0, 9)",
            ),
        ):
            with self.subTest(text=text):
                self.one(text, "random", path=path)
        for path, text in (
            ("a.ts", "const sessionToken = () => Math.random().toString(36);"),
            ("a.ts", "function resetToken() { return `${Math.random()}`; }"),
            (
                "a.js",
                'function apiKey() {\n  let key = "";\n  for (;;) key += "abc"[Math.floor(Math.random() * 3)];\n  return key;\n}',
            ),
            (
                "a.py",
                "import random\ndef invite_token():\n    return str(random.random())",
            ),
            (
                "a.py",
                "import random\ndef session_token():\n    n = random.random()\n    return str(n)",
            ),
            (
                "a.py",
                "import random\ncode = str(random.randint(1, 9))\nuser.verification_code = code",
            ),
        ):
            with self.subTest(text=text):
                self.one(text, "random", path=path)
        self.silent("function resetToken() { return wait(Math.random()); }")
        self.silent("function resetToken() { return { delay: Math.random() }; }")
        self.one("const token = `t-${Math.random()}`;", "random", "check")
        code = "function send(user) {{\n  const code = Math.floor(1e5 + Math.random() * 9e5);\n  {};\n}}"
        self.one(code.format("user.password = hash(code)"), "random")
        self.silent(code.format("user.colour = code"))
        self.one(code.format("save({ activationCode: code })"), "random")
        self.silent("const token = `${Date.now()}-${Math.random()}`;")
        self.silent("const nonce = Math.random();")
        self.one("const nonce = Math.random();", "random", "check", "src/oauth/a.ts")
        self.one(
            "function makePassword() {\n  crypto.getRandomValues(b);\n  const at = Math.random();\n}",
            "random",
            "check",
        )
        self.silent("import random\napi_key = random.choice(api_keys)", "a.py")
        self.silent(
            "import random\nname = random.choice(A)\nt = submit_password(a, b, name)",
            "a.py",
        )
        parts = "import random\npassword = (random.choice(A)\n + random.choice(B)\n + random.choice(C))"
        self.one(parts, "random", path="a.py", line=2)
        self.silent("const colour = Math.random();")
        self.silent("function makeIdForToken() { return Math.random(); }")
        self.silent("const token = crypto.randomUUID();")
        self.silent("const tokenCount = Math.floor(Math.random() * 9);")
        self.silent(
            "import random\nr = random.SystemRandom()\ntoken = r.choice(A)", "a.py"
        )
        self.silent("import secrets\ntoken = secrets.choice(A)", "a.py")

    def test_debug(self):
        flask = "from flask import Flask\napp = Flask(__name__)\n"
        self.one(flask + "app.run(debug=True)", "debug", "check", "a.py")
        fast = "from fastapi import FastAPI\nif in_debug_mode():\n    app = FastAPI(debug=True)"
        self.silent(fast, "a.py")
        main = 'if __name__ == "__main__":\n    app.run({})'
        self.one(flask + main.format("debug=True"), "debug", "check", "a.py")
        host = 'debug=True, host="0.0.0.0"'
        self.one(flask + main.format(host), "debug", "check", "a.py")
        for path, text in (
            ("Dockerfile", 'FROM x\nCMD ["python", "-u", "shop/a.py"]'),
            ("Procfile", "web: python3 shop/a.py"),
        ):
            files = {"shop/a.py": flask + main.format(host), path: text}
            result = [e for e in found(files) if e[0] == "shop/a.py"]
            self.assertEqual(result, [("shop/a.py", 4, "debug", "found")])
        self.silent(flask + 'app.run(debug=True, host="127.0.0.1")', "a.py")
        made = "from shop import create_app\napp = create_app()\n"
        self.one(made + f"app.run({host})", "debug", "check", "a.py")
        self.silent(f"import tasks\ntasks.run({host})", "a.py")
        self.silent(flask + 'app.run(debug=os.getenv("DEBUG") == "1")', "a.py")

    def test_django(self):
        base = "INSTALLED_APPS = []\n"
        self.one(base + "DEBUG = True", "debug", path="shop/settings.py", line=2)
        self.silent(base + "DEBUG = True", "shop/settings/local.py")
        self.one(base + "DEBUG = True", "debug", "check", "shop/defaults.py")
        self.silent(base + "DEBUG = False", "shop/settings.py")
        middle = (
            'MIDDLEWARE = ["django.contrib.sessions.middleware.SessionMiddleware"{}]'
        )
        self.one(base + middle.format(""), "csrf", "check", "settings.py")
        both = ', "django.middleware.csrf.CsrfViewMiddleware"'
        self.silent(base + middle.format(both), "settings.py")

    def test_a_file_for_debugging_is_a_question(self):
        text = "res.status(500).json({ stack: err.stack });"
        self.one(text, "error.stack", "check", "routes/debug.ts")

    def test_stack_traces(self):
        self.one("res.status(500).json({ stack: err.stack });", "error.stack")
        self.silent("console.error(err.stack);")
        self.silent("def f(error):\n    return str(error.stack)", "a.py")
        self.silent("process.send({ stack: err.stack });")
        self.silent(
            'res.json({ stack: process.env.NODE_ENV === "production" ? null : err.stack });'
        )

    def test_tests_and_samples(self):
        text = 'res.cookie("session", t);\nf({ rejectUnauthorized: false });'
        self.silent(text, "src/app.test.ts")
        self.silent(text, "src/_smoke_tests/app.ts")
        self.silent('const password = "@PASSWORD@";', "examples/a.ts")
        self.silent(text, "examples/a.ts")


class Limits(unittest.TestCase):
    def test_repeated_text_takes_time_in_proportion(self):
        for unit in ("a: b ", "a://b:c@", "eyJ", "password=", '"a"', "A_"):
            for path in ("a.yml", ".env", "a.go"):
                with self.subTest(unit=unit, path=path):
                    content = (unit * (200_000 // len(unit))).encode()
                    start = time.process_time()
                    weakness_unsafe.read(File(path, content))
                    self.assertLess(time.process_time() - start, 5)

    def test_an_address_that_grows_in_a_loop_ends(self):
        text = "let u = u + 1;\nfetch(u, { headers: { Authorization: t } });"
        weakness_unsafe.read(File("a.ts", text.encode(), "typescript"))

    def test_names_that_lead_in_circles(self):
        text = "a = b\nb = a\nrequests.get(u, verify=a)\n" + "".join(
            f"c{i} = c{i + 1} or c{i + 1}\n" for i in range(40)
        )
        file = File("a.py", (text + "secret = c0\n").encode(), "python")
        start = time.process_time()
        weakness_unsafe.read(file)
        self.assertLess(time.process_time() - start, 5)

    def test_rules_of_git(self):
        kept = weakness_secrets.kept_out
        self.assertTrue(kept("a/.env.local", "*.local"))
        self.assertTrue(kept(".env", "# x\n/.env"))
        self.assertFalse(kept(".env", "#.env\nnode_modules/"))


if __name__ == "__main__":
    unittest.main()
