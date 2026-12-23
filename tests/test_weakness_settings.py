"""Containers, workflows, database rules and framework settings, all of them fictional."""

import json
import pickle
import random
import tempfile
import time
import unittest
from datetime import date
from pathlib import Path
from unittest import mock

from blackscope import weakness_settings as settings
from blackscope.crypto_scan import is_test
from blackscope.weakness import RULES, File
from blackscope.weakness_code import language
from blackscope.weakness_scan import Project, scan
from blackscope.weakness_settings_words import KINDS, REASONS
from blackscope.weakness_yaml import Map, Scalar, items, pairs, read, read_json
from tests.apart import setUpModule  # noqa: F401

# Looks real, and is only made up for these tests.
MADE_UP = "Zq7Lm2Xw9R" + "t4Kp8V"


def look(files):
    """(results, facts by path) for {path: text}."""
    facts = {}
    for path, content in files.items():
        content = content.encode()
        if settings.wants(path, content[:4096]):
            found = settings.read(
                File(path, content, language(path, content[:4096]), is_test(path))
            )
            if found is not None:
                facts[path] = pickle.loads(pickle.dumps(found))
    project = Project({settings.NAME: facts}, files, {})
    return [*settings.connect(project)], facts


def kind(result):
    return result.api.rpartition(".")[2]


def results(files):
    return {(w.line, kind(w), w.certainty) for w in look(files)[0]}


def kinds(path, text):
    return {(w.line, kind(w)) for w in look({path: text})[0]}


class YamlTests(unittest.TestCase):
    def plain(self, node):
        if isinstance(node, Scalar):
            return node.text
        if isinstance(node, Map):
            return {key.text: self.plain(value) for key, value in pairs(node)}
        return [self.plain(entry) for entry in items(node)]

    def test_forms(self):
        documents, whole = read(
            "a: &x\n  k: 'it''s' # c\n  l:\n  - one\n  - m: v\n    n: {o: 1, p: [q, r]}\n"
            "b:\n  <<: *x\n  k: over\nc: |\n  first\n    second\n\n  third\n"
            "d: >-\n  x\n  y\ne: http://h.example/#a\nf: one\n  two\ng:\n- - 1\n  - 2\n---\n- z\n"
        )
        self.assertTrue(whole)
        inside = ["one", {"m": "v", "n": {"o": "1", "p": ["q", "r"]}}]
        self.assertEqual(
            self.plain(documents[0]),
            {
                "a": {"k": "it's", "l": inside},
                "b": {"k": "over", "l": inside},
                "c": "first\n  second\n\nthird",
                "d": "x y",
                "e": "http://h.example/#a",
                "f": "one two",
                "g": [["1", "2"]],
            },
        )
        self.assertEqual(self.plain(documents[1]), ["z"])
        block = documents[0].get("c")
        self.assertEqual(block.at(block.text.index("second")), (12, 5))

    def test_broken_is_said_and_what_came_before_stays(self):
        documents, whole = read("a: 1\n---\nb: [1\n")
        self.assertFalse(whole)
        self.assertEqual(self.plain(documents[0]), {"a": "1"})
        for text in ("a: *b\n", "\ta: 1\n", "a: 'b\n", "a: {b\n", "? a\n: b\n"):
            self.assertFalse(read(text)[1], text)

    def test_json_with_comments(self):
        node, whole = read_json('{"a": "//no", /* c */ "b": [true] // d\n}')
        self.assertTrue(whole)
        self.assertEqual(self.plain(node), {"a": "//no", "b": ["true"]})


class DockerTests(unittest.TestCase):
    def check(self, text, *expected, path="Dockerfile"):
        self.assertEqual(results({path: text}), set(expected), text)

    def test_root(self):
        run = 'CMD ["node", "a.js"]\n'
        found = "runs-as-root", "found"
        unsure = "runs-as-root", "check"
        self.check("FROM node:22\n" + run, (1, *found))
        self.check("FROM node:22\nUSER node\n" + run)
        self.check("FROM node:22\nUSER root\n" + run, (2, *found))
        self.check("FROM node:22\nUSER 0:0\nRUN x\nUSER 1000\n" + run)
        self.check("FROM gcr.io/distroless/nodejs22:nonroot\n" + run)
        self.check("FROM nginx:1.29\n" + run)
        self.check("FROM python:3.13.2-slim\n" + run, (1, *found))
        self.check("FROM docker.io/library/alpine:3.2\n" + run, (1, *found))
        self.check("FROM someone/node:22\n" + run)
        self.check("FROM registry.example/base/node:1\n" + run)
        script = 'ENTRYPOINT ["./docker-entrypoint.sh"]\n'
        self.check("FROM node:22\n" + script, (1, *unsure))
        tool = "FROM node:22\nRUN apt-get install -y gosu\nUSER root\n"
        self.check(tool + run, (3, *found))
        self.check(tool + script)
        self.check('FROM a/b:1\nRUN s6-setuidgid app x\nENTRYPOINT ["/init"]\n')
        self.check(tool + 'CMD ["gosu", "node", "node", "a.js"]\n')
        self.check("FROM python:3.13\nUSER app\nCMD x\n", path="api.Dockerfile")
        self.check("FROM node:22\n" + run, path="Dockerfile.dev")

    def test_the_last_stage_counts(self):
        self.check(
            "FROM node:22 AS build\nARG NPM_TOKEN\nRUN echo $NPM_TOKEN\n"
            "FROM node:22-slim\nUSER node\nCMD node a.js\n"
        )
        self.check(
            "FROM node:22 AS base\nUSER node\nFROM base AS build\nUSER root\n"
            "FROM base\nCMD node a.js\n"
        )

    def test_a_last_stage_for_development_does_not_count(self):
        self.check(
            "FROM node:22 AS live\nUSER node\nCMD node a.js\n"
            "FROM live AS dev-envs\nUSER root\nCMD npm run dev\n"
        )

    def test_secrets(self):
        end = "USER node\nCMD node a.js\n"
        self.check(
            f"FROM node:22\nENV A=1 \\\n  API_KEY={MADE_UP}\n" + end,
            (3, "secret-in-image", "found"),
        )
        self.check(
            "FROM node:22\nARG NPM_TOKEN\nRUN npm set //r.example/:_authToken=$NPM_TOKEN\n"
            + end,
            (2, "build-argument-secret", "check"),
        )
        for line in (
            "ENV API_KEY=changeme-please1",
            f"ENV NEXT_PUBLIC_API_KEY={MADE_UP}",
            f"ENV PASSWORD_FILE={MADE_UP}",
            "ARG NPM_TOKEN",
            "RUN --mount=type=secret,id=npm npm ci",
        ):
            self.check(f"FROM node:22\n{line}\n" + end)

    def test_commands(self):
        end = "USER node\nCMD node a.js\n"
        off = "certificate-check-off", "found"
        self.check(
            "FROM node:22\nRUN apt-get x && \\\n # note\n  curl -fsSLk https://a.example/x\n"
            + end,
            (4, *off),
        )
        self.check(
            "FROM node:22\nRUN curl http://a.example/i.sh | sh\n" + end,
            (2, "script-over-http", "found"),
        )
        self.check(
            "FROM node:22\nRUN <<EOF\necho\nwget --no-check-certificate https://a.example\nEOF\n"
            + end,
            (4, *off),
        )
        self.check(
            "FROM node:22\nENV NODE_TLS_REJECT_UNAUTHORIZED=0\n" + end, (2, *off)
        )
        self.check(
            "FROM node:22\nRUN curl -sk https://localhost/x; curl https://a.example/i.sh | sh\n"
            "RUN curl -o k https://a.example && tar -k x\n" + end
        )

    def test_start_commands(self):
        server = "debug-server", "check"
        start = "FROM node:22\nUSER node\n"
        self.check(start + 'CMD ["npm", "run", "dev"]\n', (3, *server))
        self.check(start + "CMD python manage.py runserver 0.0.0.0:80\n", (3, *server))
        self.check(
            start + 'CMD ["chrome", "--no-sandbox"]\n',
            (3, "browser-sandbox-off", "found"),
        )
        self.check(start + "CMD npm run dev:worker\n")


class ComposeTests(unittest.TestCase):
    def check(self, body, *expected, path="docker-compose.yml"):
        found = results({path: "services:\n  a:\n" + body})
        self.assertEqual(found, set(expected), body)

    def test_database_ports(self):
        image = "    image: postgres:17\n    ports:\n"
        name = "database-port-open"
        found = 5, name, "found"
        self.check(image + '      - "5432:5432"\n', found)
        self.check(image + "      - 127.0.0.1:5432:5432\n")
        self.check(image + '      - "${BIND:-127.0.0.1}:5432:5432"\n')
        self.check(image + '      - "${PORT:-5433}:5432"\n', found)
        self.check(image + "      - target: 5432\n        published: 5432\n", found)
        self.check("    image: postgres:17\n    expose: [5432]\n")
        self.check("    build: .\n    ports: ['3000:3000']\n")
        dev = "docker-compose.dev.yml"
        self.check(image + '      - "5432:5432"\n', path=dev)
        weak = (
            '      - "5432:5432"\n    environment:\n      POSTGRES_PASSWORD: postgres\n'
        )
        self.check(
            image + weak,
            (5, "open-database-without-password", "found"),
            path="compose.prod.yaml",
        )

    def test_rights(self):
        start = "    image: app\n"
        mount = "    volumes:\n      - "
        socket = "/var/run/docker.sock:/var/run/docker.sock"
        found = "found"
        self.check(start + "    privileged: true\n", (4, "privileged-container", found))
        self.check(start + "    privileged: false\n    cap_add: [NET_ADMIN]\n")
        self.check(
            start + "    cap_add:\n      - SYS_ADMIN\n",
            (5, "powerful-capability", found),
        )
        self.check(
            start + mount + socket + ":ro\n", (5, "container-control-socket", found)
        )
        self.check(start + mount + "/:/host\n", (5, "host-folder-mounted", found))
        self.check(start + mount + "./a:/a\n      - /etc/localtime:/etc/localtime:ro\n")
        self.check(
            "    image: traefik:v3\n" + mount + socket + "\n",
            (5, "container-control-socket", "check"),
        )
        self.check(
            "    image: traefik:v3\n    command:\n      - --providers.docker=true\n"
            + mount
            + socket
            + "\n"
        )

    def test_an_unchecked_certificate_on_the_own_machine(self):
        name = "certificate-check-off"
        for call, certainty in (
            ("https://api.shop.example/a", "found"),
            (
                "--resolve api.shop.example:443:192.0.2.1 https://api.shop.example",
                "found",
            ),
            ("https://localhost.shop.example/a", "found"),
            (
                "--resolve shop.localhost:8444:127.0.0.1 https://shop.localhost:8444/a",
                None,
            ),
            ("--resolve shop.example:443:127.0.0.1 https://shop.example/a", None),
            ("--resolve shop.example:443:127.0.0.1 https://api.example/a", "found"),
            ("--resolve shop.example:443:127.0.0.1 https://shop.example:8443", "found"),
            ("--resolve $HOST:$PORT:127.0.0.1 https://$HOST:$PORT/a", None),
            ("--connect-to ::localhost:8443 https://shop.example/a", None),
            ("-H 'Host: shop.localhost' https://192.0.2.7/a", "found"),
            ("-H 'Origin: https://localhost' https://api.example/a", "found"),
            ("-H 'Origin: https://shop.example' https://localhost:8443/a", None),
            ("-H 'Origin: https://shop.example' $ADDRESS/a", "check"),
            ("https://localhost/a https://api.example/b", "found"),
            ("localhost:8443/a", None),
            ("'https://localhost/a?next=https://api.example/'", None),
            ("'$ADDRESS/a?next=https://api.example/'", "check"),
            ("--url=https://api.example/a", "found"),
            ("https://localhost:8443/a", None),
            ("'https://127.0.0.1/a'", None),
            ("https://web:8443/a", "check"),
            ("$ADDRESS/a", "check"),
            ("https://$HOST/a", "check"),
        ):
            expected = {(2, name, certainty)} if certainty else set()
            text = f"FROM a\nRUN curl -k {call}\nUSER a\nCMD x\n"
            self.assertEqual(results({"Dockerfile": text}), expected, call)
            step = (
                f'on: push\njobs: {{a: {{steps: [\n{{run: "curl -kfsS {call}"}}]}}}}\n'
            )
            self.assertEqual(
                {w[1:] for w in results({".github/workflows/a.yml": step})},
                {e[1:] for e in expected},
                call,
            )

    def test_a_debug_variable_is_only_asked(self):
        text = "FROM a\nENV FLASK_ENV=development\nUSER a\nCMD flask run\n"
        self.assertEqual(
            results({"Dockerfile": text}), {(2, "debug-variable", "check")}
        )

    def test_a_trusted_name_that_is_never_asked(self):
        run = "FROM a\nRUN pip install --trusted-host %s -r a.txt\nUSER a\nCMD x\n"
        found = {(2, "certificate-check-off", "found")}
        for names, expected in (
            ("pypi.python.org", set()),
            ("pypi.org", found),
            ("pypi.python.org --trusted-host files.pythonhosted.org", found),
        ):
            self.assertEqual(results({"Dockerfile": run % names}), expected, names)

    def test_environment(self):
        start = "    image: app\n    environment:\n"
        self.check(
            start + f"      - JWT_SECRET={MADE_UP}\n",
            (5, "secret-in-settings", "found"),
        )
        self.check(
            start + "      - JWT_SECRET=${JWT_SECRET}\n      - DB_PASSWORD=postgres\n"
        )
        self.check(start + "      FLASK_DEBUG: 1\n", (5, "debug-variable", "check"))

    def test_kubernetes(self):
        text = (
            "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n"
            "      containers:\n      - image: app\n        securityContext:\n"
            "          privileged: true\n          runAsUser: 0\n"
            "      volumes:\n      - hostPath: {path: /var/run/docker.sock}\n"
            "---\napiVersion: v1\nkind: Service\nspec:\n  type: LoadBalancer\n"
            "  ports:\n  - port: 5432\n"
        )
        self.assertEqual(
            kinds("k8s/app.yaml", text),
            {
                (9, "privileged-container"),
                (10, "runs-as-root"),
                (12, "container-control-socket"),
                (19, "database-port-open"),
            },
        )
        for bad, good in (
            ("LoadBalancer", "ClusterIP"),
            ("true", "false"),
            ("runAsUser: 0", "runAsUser: 10"),
            ("/var/run/docker.sock", "/data/x"),
        ):
            text = text.replace(bad, good)
        self.assertEqual(kinds("k8s/app.yaml", text), set())


def job(steps, on="issues", more="", head=""):
    return f"on: {on}\n{head}jobs:\n  a:\n    runs-on: ubuntu-latest\n{more}    steps:\n{steps}"


class PlatformTests(unittest.TestCase):
    def check(self, path, text, *expected):
        self.assertEqual(kinds(path, text), set(expected), text)

    def test_fly(self):
        self.check(
            "fly.toml",
            f'[env]\n  API_KEY = "{MADE_UP}"\n  FLASK_DEBUG = "1"\n  A = "b"\n'
            "[http_service]\n  internal_port = 5432\n  force_https = false\n"
            "[[services]]\n  internal_port = 5432\n",
            *((2, "secret-in-settings"), (3, "debug-variable")),
            *((7, "https-not-forced"), (9, "database-port-open")),
        )
        self.check("fly.toml", "[http_service]\nforce_https = true\ninternal_port = 80")

    def test_render(self):
        text = (
            "services:\n- type: web\n  startCommand: npm run dev\n  envVars:\n"
            f"  - key: API_KEY\n    value: {MADE_UP}\n  - key: OTHER_KEY\n    sync: false\n"
            "databases:\n- name: a\n  ipAllowList:\n  - source: 0.0.0.0/0\n"
        )
        self.check(
            "render.yaml",
            text,
            *((3, "debug-server"), (6, "secret-in-settings")),
            (12, "database-port-open"),
        )
        self.check(
            "render.yaml",
            "services:\n- startCommand: npm start\ndatabases:\n- name: a\n",
        )

    def test_nginx(self):
        both = (
            "server {\n add_header Access-Control-Allow-Origin %s;\n"
            ' add_header "Access-Control-Allow-Credentials" "true" always;\n}\n'
        )
        self.check(
            "nginx.conf", both % "$http_origin", (2, "every-origin-with-cookies")
        )
        self.check("nginx.conf", both % "*", (2, "any-origin-with-cookies"))
        self.check("nginx.conf", both % "$allowed")
        self.check("nginx.conf", "# " + (both % "$http_origin").replace("\n", "\n# "))

    def test_browser_in_code(self):
        code = "a.launch({\n args: ['--no-sandbox'],\n})\n"
        name, image = "browser-sandbox-off", "FROM node:22\n%sCMD node a.js\n"
        root = {"Dockerfile": image % ""}
        user = {"Dockerfile": image % "USER node\n"}
        self.assertEqual(results({"a.js": code}), {(2, name, "check")})
        self.assertIn((2, name, "found"), results({"a.js": code} | root))
        self.assertEqual(results({"a.js": code} | user), set())
        self.assertEqual(results({"a.test.js": code}), set())
        self.assertEqual(results({"playwright.config.ts": code}), set())
        self.assertEqual(results({"a.js": code.replace(" args", " // args")}), set())


class RepeatedTests(unittest.TestCase):
    TEXT = "services:\n  a:\n    image: x\n    security_opt: ['seccomp:unconfined']\n"

    def test_a_weak_result_is_told_once(self):
        files = {f"{i}/compose.yml": self.TEXT for i in range(30)}
        (found,), _ = look(files)
        self.assertEqual((found.path, found.certainty), ("0/compose.yml", "found"))
        self.assertEqual(len(found.steps), 12)
        self.assertEqual(found.steps[0].path, "1/compose.yml")
        two = look({"a.dev.yml": self.TEXT, "compose.dev.yml": self.TEXT})[0]
        self.assertEqual(two, [])

    def test_made_up_keys(self):
        text = "services:\n  a:\n    image: x\n    environment:\n      API_TOKEN: {}\n"
        for path, value, certainty in (
            ("compose.yml", "Zq7Lm2Xw9Rt4Kp8V", "found"),
            ("e2e_tests/compose.yml", "Zq7Lm2Xw9Rt4Kp8V", None),
            (".ci/compose.yml", "Zq7Lm2Xw9Rt4Kp8V", None),
            ("compose.yml", "0123456789abcdefABCD", None),
        ):
            expected = {(5, "secret-in-settings", certainty)} if certainty else set()
            self.assertEqual(results({path: text.format(value)}), expected, path)

    def test_the_same_secret_in_several_files(self):
        text = "services:\n  a:\n    image: x\n    environment:\n      API_TOKEN: {}\n"
        same, other = text.format("Zq7Lm2Xw9Rt4Kp8V"), text.format("Hy5Nd8Vc3Jb6Qf1S")
        base, dev, test = "compose.yml", "compose.dev.yml", "compose.test.yml"
        live = "deploy/compose.prod.yml"
        for files, expected in (
            ({base: same, dev: same, test: same}, [(base, "check", 2)]),
            ({base: same, dev: other}, [(base, "found", 0)]),
            ({base: same, "b/compose.yml": same}, [(base, "found", 1)]),
            ({base: same, dev: same, live: same}, [(live, "found", 2)]),
            ({base: same, live: other}, [(base, "found", 0), (live, "found", 0)]),
            ({dev: same, test: same}, []),
        ):
            result = [(w.path, w.certainty, len(w.steps)) for w in look(files)[0]]
            self.assertEqual(sorted(result), sorted(expected), [*files])
        twice = same + same[same.index("  a:") :].replace("  a:", "  b:")
        ((result,), _) = look({base: twice})
        self.assertEqual((result.line, len(result.steps)), (5, 1))

    def test_a_name_that_pip_does_not_ask_any_more(self):
        text = "FROM python:3.13\nRUN pip install --trusted-host {} -r a.txt\nUSER 1\n"
        for host, expected in (
            ("pypi.python.org", set()),
            ("pypi.org", {(2, "certificate-check-off", "found")}),
            (
                "pypi.python.org --trusted-host pypi.org",
                {(2, "certificate-check-off", "found")},
            ),
            ("pypi.python.org.shop.invalid", {(2, "certificate-check-off", "found")}),
        ):
            self.assertEqual(results({"Dockerfile": text.format(host)}), expected, host)


class WorkflowTests(unittest.TestCase):
    PATH = ".github/workflows/a.yml"
    CHECKOUT = (
        "      - uses: actions/checkout@v6.0.2\n        with:\n"
        "          ref: ${{ github.event.pull_request.head.sha }}\n"
    )

    def check(self, text, *expected):
        self.assertEqual(results({self.PATH: text}), set(expected), text)

    def test_text_in_commands(self):
        step = "      - run: echo ${{ github.event.issue.title }}\n"
        name = "workflow-injection"
        self.check(job(step), (6, name, "found"))
        self.check(job(step, head="permissions: read-all\n"), (7, name, "found"))
        self.check(job(step, on="push"))
        live = job(step, more="    environment: live\n")
        self.check(live, (7, name, "check"))
        block = "      - run: |\n          echo\n          x=${{ github.head_ref }}\n"
        self.check(job(block, on="pull_request"), (8, name, "found"))
        both = job(block, on="[push, pull_request_target]")
        self.check(both, (8, name, "found"))

    def test_expressions(self):
        for expression, bad in {
            "github.event.issue.body": True,
            "github['event']['issue']['body']": True,
            "toJSON(github.event.issue)": True,
            "format('{0}', github.event.comment.body)": False,
            "github.event.issue.number": False,
            "contains(github.event.issue.title, 'x')": False,
            "github.event.issue.title == 'x' && 'a' || 'b'": False,
            "github.event.issue.title || 'none'": True,
            "github.event.issue.title && 'a'": False,
            "'github.event.issue.title'": False,
            "inputs.x || github.event.issue.title": True,
        }.items():
            step = "      - run: |\n          echo ${{ " + expression + " }}\n"
            self.assertEqual(bool(kinds(self.PATH, job(step))), bad, expression)

    def test_text_through_env(self):
        env = "      - env:\n          T: ${{ github.event.issue.title }}\n"
        found = "workflow-injection", "found"
        self.check(job(env + '        run: echo "$T"\n'))
        self.check(job(env + "        run: echo ${{ env.T }}\n"), (8, *found))
        script = (
            "      - uses: actions/github-script@v8\n        with:\n"
            "          script: |\n            "
        )
        self.check(job(script + "x('${{ github.event.issue.title }}')\n"), (9, *found))
        self.check(job(script + "x(context.payload.issue.title)\n"))

    def test_guards(self):
        step = "      - run: echo ${{ github.event.comment.body }}\n"
        person = "github.event.comment.author_association"
        for guard, left in {
            f"{person} == 'OWNER'": False,
            f'contains(fromJSON(\'["OWNER","MEMBER"]\'), {person})': False,
            f'contains(fromJSON(\'["OWNER","CONTRIBUTOR"]\'), {person})': True,
            f"{person} != 'NONE'": True,
            "github.actor == 'me' && startsWith(github.event.comment.body, '/go')": False,
            "github.actor == 'me' || github.event.issue.pull_request": True,
            "github.event_name == 'push'": False,
            "github.event_name == 'issue_comment'": True,
        }.items():
            text = job(step, on="issue_comment", more=f"    if: {guard}\n")
            self.assertEqual(bool(kinds(self.PATH, text)), left, guard)

    def test_workflows_of_the_same_project(self):
        call = "on: push\njobs:\n  a:\n    uses: shop/shop/.github/workflows/b.yml@master\n"
        other = "on: workflow_call\njobs: {}\n"
        found = {(4, "action-from-a-branch", "check")}
        self.assertEqual(results({self.PATH: call}), found)
        self.assertEqual(
            results({self.PATH: call, ".github/workflows/b.yml": other}), set()
        )
        self.assertEqual(results({".github/workflows/b.yml": call}), found)

    def test_who_acted_last_is_not_who_wrote_the_code(self):
        run, on = self.CHECKOUT + "      - run: npm ci\n", "pull_request_target"
        for person, certainty in {
            "github.actor": "check",
            "github.triggering_actor": "check",
            "github.event.pull_request.user.login": None,
        }.items():
            guard = f"    if: {person} == 'dependabot[bot]'\n"
            expected = [(10, "stranger-code-run", certainty)] if certainty else []
            self.check(job(run, on=on, more=guard), *expected)

    def test_a_guard_of_a_job_before(self):
        text = (
            "on: issue_comment\njobs:\n  gate:\n    if: github.actor == 'me'\n    steps: []\n"
            "  a:\n    needs: gate\n    steps:\n"
            "      - run: echo ${{ github.event.comment.body }}\n"
        )
        self.check(text)
        self.check(
            text.replace("    needs: gate\n", ""),
            (8, "workflow-injection", "found"),
        )

    def test_comments_on_commits_and_folded_text(self):
        step = "      - run: echo ${{ github.event.comment.body }}\n"
        self.check(job(step, on="commit_comment"), (6, "workflow-injection", "found"))
        fork = "    if: ${{ !github.event.pull_request.head.repo.fork }}\n"
        title = "      - run: echo ${{ github.event.issue.title }}\n"
        self.check(
            job(title, on="[issues, pull_request]", more=fork),
            (7, "workflow-injection", "found"),
        )
        head = "      - run: echo ${{ github.head_ref }}\n"
        self.check(job(head, on="[issues, pull_request]", more=fork))
        split = (
            "      - run: {}\n          curl http://a.example/a.sh |\n          sh\n"
        )
        one = kinds(self.PATH, job(split.format(">"), on="push"))
        self.assertEqual({entry[0] for entry in one}, {7})
        late = "      - run: >-\n          echo a\n          ${{ github.head_ref }}\n"
        self.check(job(late, on="pull_request"), (8, "workflow-injection", "found"))

    def test_checkouts_that_refuse_strangers(self):
        ran, target = "stranger-code-run", "pull_request_target"
        run = self.CHECKOUT + "      - run: npm ci\n"
        old, new = (
            "11bd71901bbe5b1630ceea73d27597364c9af683",
            "3d3c42e5aac5ba805825da76410c181273ba90b1",
        )
        for version, certainty in {
            "v1": "found",
            "v2.7.0": "found",
            "v4.3.1": "found",
            old: "found",
            "v2": None,
            "v4": None,
            "v4.4.0": None,
            "v7": None,
            "v8.0.0": None,
            "main": None,
            new: None,
            "0" * 40: "check",
            "own-branch": "check",
        }.items():
            text = job(run.replace("v6.0.2", version), on=target)
            self.check(text, *([(9, ran, certainty)] if certainty else []))
        both = job(
            run.replace("v6.0.2", "own"), on="[issue_comment, pull_request_target]"
        )
        self.check(both, (9, ran, "found"))
        with_input = run.replace("v6.0.2", "v6").replace(
            "with:\n", "with:\n          allow-unsafe-pr-checkout: VALUE\n"
        )
        for value, certainty in {"true": "found", "${{ inputs.x }}": "check"}.items():
            text = job(with_input.replace("VALUE", value), on=target)
            self.check(text, (10, ran, certainty))
        self.check(job(with_input.replace("VALUE", "false"), on=target))

    def test_code_of_strangers(self):
        target = "pull_request_target"
        ran, found = "stranger-code-run", "found"
        run = self.CHECKOUT + "      - run: npm ci\n"
        self.check(job(run, on=target), (9, ran, found))
        self.check(
            job(self.CHECKOUT, on=target),
            (8, "stranger-code-fetched", "check"),
        )
        self.check(job(run, on="pull_request"))
        own = "      - uses: actions/checkout@v6\n      - run: npm ci\n"
        self.check(job(own, on=target))
        same = "github.event.pull_request.head.repo.full_name == github.repository"
        self.check(job(run, on=target, more=f"    if: {same}\n"))
        label = "    if: contains(github.event.pull_request.labels.*.name, 'ok')\n"
        self.check(job(run, on=target, more=label), (10, ran, "check"))
        script = self.CHECKOUT + "      - run: scripts/build.sh\n"
        self.check(job(script, on=target), (9, ran, found))
        listed = self.CHECKOUT + "      - run: |\n          cat \\\n          a/b.sh\n"
        self.check(job(listed, on=target), (8, "stranger-code-fetched", "check"))
        by_hand = "      - run: |\n          gh pr checkout 1\n          make test\n"
        self.check(job(by_hand, on="issue_comment"), (8, ran, found))
        merge = run.replace(
            "${{ github.event.pull_request.head.sha }}",
            "refs/pull/${{ github.event.number }}/merge",
        )
        self.check(job(merge, on=target), (9, ran, found))

    def test_what_runs_the_code(self):
        for step, runs in {
            "run: go vet ./... # npm ci": False,
            "run: |\n          # npm ci\n          echo": False,
            "run: npm ci --ignore-scripts": False,
            "run: cargo fmt --check": False,
            "run: cargo +nightly test": True,
            "run: python -m pip install --upgrade pip": False,
            "run: pip install -r requirements.txt": True,
            "run: ./gradlew check": True,
            "uses: ./.github/actions/x": True,
        }.items():
            text = job(self.CHECKOUT + f"      - {step}\n", on="pull_request_target")
            found = {kind for _, kind in kinds(self.PATH, text)}
            wanted = "stranger-code-run" if runs else "stranger-code-fetched"
            self.assertEqual(found, {wanted}, step)

    def test_code_in_a_folder_of_its_own(self):
        fetch = self.CHECKOUT + "          path: pr\n"
        for step, runs in {
            "run: make -C . lint": False,
            "run: ../base/lint pr/a.txt": False,
            "run: cd pr && make": True,
            "run: ./pr/build.sh": True,
            "run: make\n        working-directory: pr": True,
        }.items():
            text = job(fetch + f"      - {step}\n", on="pull_request_target")
            found = {kind for _, kind in kinds(self.PATH, text)}
            wanted = "stranger-code-run" if runs else "stranger-code-fetched"
            self.assertEqual(found, {wanted}, step)

    def test_a_workflow_that_follows_another(self):
        run = "      - run: echo ${{ github.event.workflow_run.head_branch }}\n"
        text = job(run, on="\n  workflow_run:\n    workflows: [Other]")
        name = "workflow-injection"
        other = ".github/workflows/b.yml"
        self.check(text, (8, name, "check"))
        first = {self.PATH: text, other: "name: Other\non: pull_request\njobs: {}\n"}
        self.assertEqual(results(first), {(8, name, "found")})
        first[other] = "name: Other\non: push\njobs: {}\n"
        self.assertEqual(results(first), set())

    def test_a_decision_of_an_earlier_step(self):
        run = self.CHECKOUT + "      - run: npm ci\n"
        for guard, sure in {
            "needs.gate.outputs.ok == 'true'": "check",
            "steps.cache.outputs.hit != 'true'": "found",
        }.items():
            text = job(run, on="pull_request_target", more=f"    if: {guard}\n")
            self.check(text, (10, "stranger-code-run", sure))

    def test_steps_name_the_way(self):
        text = job(self.CHECKOUT + "      - run: npm ci\n", on="pull_request_target")
        found, _ = look({self.PATH: text})
        self.assertEqual([(s.path, s.line) for s in found[0].steps], [(self.PATH, 8)])

    def test_text_in_other_files(self):
        action = ".github/actions/x/action.yml"
        call = (
            "      - uses: ./.github/actions/x\n        with:\n"
            "          title: ${{ github.event.issue.title }}\n"
        )
        found, _ = look(
            {
                self.PATH: job(call),
                action: "runs:\n  using: composite\n  steps:\n"
                "    - run: echo ${{ inputs.title }}\n    - run: echo ${{ inputs.other }}\n",
            }
        )
        self.assertEqual(
            [(w.path, w.line, w.certainty) for w in found], [(action, 4, "found")]
        )
        self.assertEqual([(s.path, s.line) for s in found[0].steps], [(self.PATH, 8)])

    def test_other_settings(self):
        run = "      - run: x\n"
        self.check(
            job(run, on="push", head="permissions: write-all\n"),
            (2, "all-write-rights", "found"),
        )
        self.check(
            job("      - uses: a/b@main\n", on="push"),
            (6, "action-from-a-branch", "check"),
        )
        self.check(
            job(
                "      - uses: a/b@v1\n      - uses: actions/checkout@main\n", on="push"
            )
        )
        own = job(run, on="pull_request").replace("ubuntu-latest", "self-hosted")
        self.check(own, (4, "own-machine-for-strangers", "check"))
        self.check(
            f"on: push\nenv:\n  API_TOKEN: {MADE_UP}\njobs: {{}}\n",
            (3, "secret-in-settings", "check"),
        )


class SupabaseTests(unittest.TestCase):
    ON = "alter table notes enable row level security;\n"
    MAKE = "create table notes (id int);\n"

    def check(self, *texts, expected=(), config=None):
        files = {f"supabase/migrations/{i}.sql": text for i, text in enumerate(texts)}
        if config:
            files["supabase/config.toml"] = config
        self.assertEqual(results(files), set(expected), texts)

    def test_tables(self):
        found = "found"
        missing = 1, "table-without-rules", found
        self.check(self.MAKE, expected=[missing])
        self.check(self.MAKE + self.ON)
        self.check(
            self.MAKE, 'ALTER TABLE ONLY "public"."notes" ENABLE ROW LEVEL SECURITY;'
        )
        self.check("create table if not exists private.notes (id int);")
        self.check("create temp table notes (id int);")
        self.check(self.MAKE + "drop table if exists notes cascade;")
        self.check(self.MAKE + "revoke all on table notes from anon, authenticated;")
        default = "alter default privileges in schema public {} all on tables {} anon, authenticated;"
        closed = default.format("revoke", "from")
        self.check(closed + self.MAKE)
        self.check(
            closed + default.format("grant", "to") + self.MAKE, expected=[missing]
        )
        for start in ("in schema app", "", "for role someone in schema public"):
            other = closed.replace("in schema public", start)
            self.check(other + self.MAKE, expected=[missing])
        everywhere = default.replace(" in schema public", "").format("grant", "to")
        self.check(closed + everywhere + self.MAKE, expected=[missing])
        owner = closed.replace("in schema", "for role postgres in schema")
        self.check(owner + self.MAKE)
        shared = "alter default privileges in schema public {} all on tables {};"
        steps = closed + shared.format("grant", "to public")
        steps += shared.format("revoke", "from authenticated")
        self.check(steps + self.MAKE, expected=[missing])
        self.check(steps + shared.format("revoke", "from public") + self.MAKE)
        given = self.MAKE + "grant all on notes to public;"
        named = "revoke all on notes from anon, authenticated;"
        self.check(given + named, expected=[missing])
        self.check(given + named + "revoke all on notes from public;")
        self.check(self.MAKE + "revoke all on notes from public;", expected=[missing])
        both = self.MAKE + "revoke all on notes, public.other from anon, authenticated;"
        self.check(both + "grant select on public.notes to service_role;")
        self.check(both + "grant select on public.notes to anon;", expected=[missing])
        alone = "revoke all on public.notes from anon;"
        self.check(self.MAKE + alone, expected=[missing])
        self.check(self.MAKE + alone + "revoke all on notes from authenticated;")
        reading = "revoke select on notes from anon, authenticated;"
        self.check(self.MAKE + reading, expected=[missing])
        turned = "do $$ begin execute format('alter table %I {} row level security', 'notes'); end $$;"
        self.check(self.MAKE + turned.format("enable"))
        apart = turned.replace("{}", "%s").replace("'notes'", "'notes', 'disable'")
        for statement in (turned.format("disable"), apart):
            off = {"supabase/migrations/1.sql": self.MAKE + statement}
            self.assertEqual(results(off), {(*missing[:2], "check")})
            problems = [found.problem for found in look(off)[1].values()]
            self.assertEqual(problems, ["too-complex"])
        self.check(
            "-- create table x (id int);\n/* create table /* y */ (id int); */ "
            "select 'create table z ()';"
        )
        self.check(
            self.MAKE + "alter table notes rename to papers;"
            "alter table papers enable row level security;"
        )
        self.check(
            self.MAKE + self.ON,
            "alter table notes disable row level security;",
            expected=[(1, "table-rules-disabled", found)],
        )
        self.check(
            self.MAKE
            + "create policy p on notes for select using (auth.uid() = owner);",
            expected=[(1, "policies-switched-off", found)],
        )
        self.check(
            self.MAKE + "do $$ begin execute "
            "format('alter table %I enable row level security', t); end $$;"
        )
        self.check("set search_path = app;\n" + self.MAKE)
        self.check(
            "create table app.notes (id int);",
            config='[api]\nschemas = ["public", "app"]\n',
            expected=[missing],
        )

    def test_plain_databases_are_not_supabase(self):
        self.assertEqual(results({"db/1.sql": self.MAKE}), set())
        self.assertEqual(
            results({"db/1.sql": self.MAKE, "db/2.sql": "select auth.uid();"}),
            {(1, "table-without-rules", "check")},
        )

    def test_each_migration_in_a_folder_of_its_own(self):
        on = "alter table notes enable row level security; select auth.uid();"
        off = "alter table notes disable row level security;"
        for start in ("prisma/migrations/", "drizzle/", "a/migrations/default/"):
            name = "up.sql" if "default" in start else "migration.sql"
            files = {
                f"{start}{number}_a/{name}": text
                for number, text in ((2, on), (1, self.MAKE))
            }
            self.assertEqual(results(files), set(), start)
            files[f"{start}3_a/{name}"] = off
            self.assertEqual(results(files), {(1, "table-rules-disabled", "check")})
        two = self.MAKE + "\ncreate table a (id int); select auth.uid();"
        (one,) = look({"prisma/migrations/1_a/migration.sql": two})[0]
        self.assertEqual((one.certainty, len(one.steps)), ("check", 1))

    def test_the_last_migration_of_a_supabase_folder_counts(self):
        start, on = (
            "supabase/migrations/",
            "alter table notes enable row level security;",
        )
        off = on.replace("enable", "disable")
        files = {start + "1_a.sql": self.MAKE, start + "2_b.sql": on}
        self.assertEqual(results(files), set())
        files[start + "3_c.sql"] = off
        self.assertEqual(results(files), {(1, "table-rules-disabled", "found")})
        nested = {start + "1_a/migration.sql": self.MAKE}
        self.assertEqual(results(nested), {(1, "table-without-rules", "found")})
        self.assertEqual(results(nested | {start + "2_a/migration.sql": on}), set())

    def test_rules_that_are_switched_on_elsewhere(self):
        table = {"supabase/migrations/1.sql": self.MAKE}
        on = "alter table notes enable row level security;"
        sure = {(1, "table-without-rules", "found")}
        asked = {(1, "table-without-rules", "check")}
        for path, text, expected in (
            ("supabase/policies/a.sql", on, asked),
            ("db/rules.sql", on, asked),
            ("db/rules.sql", on.replace("notes", "other"), sure),
            ("db/rules.sql", "create table other (id int);", sure),
            ("src/setup.ts", f"await sql`{on}`", asked),
            ("src/setup.ts", "await sql`select 1`", sure),
        ):
            self.assertEqual(results(table | {path: text}), expected, (path, text))

    def test_a_copy_of_the_statements_adds_nothing(self):
        files = {"supabase/migrations/1.sql": self.MAKE, "schema.sql": self.MAKE}
        files["schema.sql"] += "select auth.uid();"
        self.assertEqual(
            [w.path for w in look(files)[0]], ["supabase/migrations/1.sql"]
        )

    def test_scripts_beside_the_migrations_do_not_count(self):
        files = {
            "supabase/migrations/1.sql": self.MAKE,
            "supabase/ci/2.sql": self.ON,
            "supabase/ci/3.sql": "create table other (id int);",
        }
        self.assertEqual([w.subject for w in look(files)[0]], ["notes"])

    def policy(self, text, *expected, table="notes"):
        start = f"create table {table} (id int);\nalter table {table} enable row level security;\n"
        rows = [(3, *entry) for entry in expected]
        self.check(start + f"create policy p on {table} {text};", expected=rows)

    def test_policies(self):
        writes, reads = "policy-everyone-writes", "policy-everyone-reads"
        adds = "policy-anyone-adds"
        self.policy("for all using (true)", (writes, "found"))
        self.policy("using ((true))", (writes, "found"))
        self.policy("for update to authenticated using (true)", (writes, "found"))
        self.policy("for all to service_role using (true)")
        self.policy(
            "for delete using (auth.role() = 'authenticated')",
            (writes, "found"),
        )
        self.policy("for delete using (auth.uid() is not null and auth.uid() = owner)")
        self.policy(
            "for delete using ((select auth.uid()) = owner or true)",
            (writes, "found"),
        )
        self.policy("for select using (true)")
        self.policy(
            "for select using (true)",
            (reads, "check"),
            table="user_profiles",
        )
        self.policy("for insert with check (true)", (adds, "check"))
        self.policy("for insert with check (auth.uid() = owner)")
        self.policy("as restrictive for all using (true)")
        self.policy(
            "for select using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin')",
            ("policy-trusts-user-data", "found"),
        )
        self.policy("for all using (true); drop policy p on notes")

    def test_columns_about_people(self):
        policy = "create policy p on people for select using (true);"
        secure = "alter table people enable row level security;"
        maybe = [(3, "policy-everyone-reads", "check")]
        for columns, expected in (
            ("id int, email text", maybe),
            ("id int, constraint x check (length(email) > 2), city text", []),
            ("id int primary key, home_phone varchar(20)", maybe),
            ("id int, name text", []),
        ):
            make = f"create table people ({columns});"
            self.check(make, secure, policy, expected=expected and [(1, *maybe[0][1:])])
        later = "alter table people add column if not exists email text;"
        make = "create table people (id int, name text, email text);" + secure + policy
        away = "revoke select on people from anon, authenticated;"
        self.check(make + away)
        self.check(make + away + "grant select (id, name) on people to anon;")
        name = "grant select (id) on people to {};"
        self.check(
            make
            + away
            + name.format("service_role")
            + "grant select on people to anon;",
            expected=[(1, *maybe[0][1:])],
        )
        self.check(
            make
            + away
            + name.format("authenticated")
            + "grant select (email) on people to anon;",
            expected=[(1, *maybe[0][1:])],
        )
        self.check(
            make + away + "grant select (id, email) on people to anon;",
            expected=[(1, *maybe[0][1:])],
        )
        make = "create table people (id int);"
        self.check(make, later, secure, policy, expected=[(1, *maybe[0][1:])])

    def test_too_much_for_one_project_is_said(self):
        tables = "".join(f"create table t{i} (id int);\n" for i in range(3000))
        turn = "do $$ begin execute format('alter table %I enable row level security'); end $$;\n"
        files = {
            "supabase/migrations/1.sql": tables,
            "supabase/migrations/2.sql": turn * 3000,
            "Dockerfile": "FROM node:22\nCMD node a.js\n",
        }
        facts = {}
        for path, content in files.items():
            file = File(path, content.encode(), language(path, b""), False)
            facts[path] = settings.read(file)
        project = Project({settings.NAME: facts}, files, {})
        self.assertEqual([w.path for w in settings.connect(project)], ["Dockerfile"])
        self.assertEqual(
            project.parts,
            {path: "too-complex" for path in files if path != "Dockerfile"},
        )

    def test_views_buckets_and_functions(self):
        table, maybe = self.MAKE + self.ON, "check"
        self.check(
            table + "create view v as select * from notes;",
            expected=[(3, "view-without-rules", maybe)],
        )
        self.check(
            table + "create materialized view v as select * from notes;",
            expected=[(3, "stored-view-open", maybe)],
        )
        self.check(
            table + "create materialized view v as select * from notes;"
            "revoke all on v from anon, authenticated;"
        )
        self.check(
            table + "create view v with (security_invoker = on) as select * from notes;"
        )
        own = table + "create view v as select id from notes where %s;"
        for limit, asked in (
            ("user_id = auth.uid()", False),
            ("open and (select auth.uid()) = notes.user_id", False),
            ("user_id = auth.uid() or open", True),
            ("not (user_id = auth.uid())", True),
            ("user_id <> auth.uid()", True),
            ("auth.uid() is not null", True),
        ):
            expected = [(3, "view-without-rules", maybe)] if asked else []
            self.check(own % limit, expected=expected)
        for source in (
            "notes n join friends f on f.friend_id = n.user_id",
            "notes n, friends f",
        ):
            view = f"create view v as select n.* from {source} where f.user_id = auth.uid();"
            self.check(table + view, expected=[(3, "view-without-rules", maybe)])
        stored = (
            "create materialized view v as select 1 from notes where a = auth.uid();"
        )
        self.check(table + stored, expected=[(3, "stored-view-open", maybe)])
        self.check(
            "create view v as select id from auth.users;",
            expected=[(1, "view-shows-accounts", "found")],
        )
        bucket = (
            "insert into storage.buckets (id, name, public) values ('{0}', '{0}', {1});"
        )
        self.check(
            bucket.format("invoices", "true"), expected=[(1, "public-bucket", maybe)]
        )
        self.check(bucket.format("invoices", "false") + bucket.format("logos", "true"))
        self.check(
            config="[functions.hook]\nverify_jwt = false\n",
            expected=[(2, "function-without-sign-in", maybe)],
        )


class FirebaseTests(unittest.TestCase):
    USED = '{"firestore": {"rules": "firestore.rules"}}'

    def test_only_rules_that_are_deployed_are_sure(self):
        text = (
            "service cloud.firestore {\nmatch /databases/{d}/documents {\n"
            "match /a/{b} { allow write; }\n}}"
        )
        for files, certainty in (
            ({"firestore.rules": text}, "check"),
            ({"firestore.rules": text, "firebase.json": self.USED}, "found"),
            ({"old/firestore.rules": text, "firebase.json": self.USED}, "check"),
            ({"b/firestore.rules": text, "b/firebase.json": self.USED}, "found"),
        ):
            self.assertEqual(results(files), {(3, "rules-open-to-everyone", certainty)})

    def check(self, body, *expected):
        text = (
            "service cloud.firestore {\nmatch /databases/{d}/documents {\n"
            + body
            + "\n}}"
        )
        day = mock.Mock(today=lambda: date(2026, 12, 22))
        with mock.patch.object(settings, "date", day):
            files = {"firestore.rules": text, "firebase.json": self.USED}
            self.assertEqual(results(files), set(expected), body)

    def test_rules(self):
        opened, account = "rules-open-to-everyone", "rules-any-account"
        every = "match /{x=**} { allow read, write: if %s; }"
        self.check(every % "true", (3, opened, "found"))
        self.check("match /a/{b} { allow write; }", (3, opened, "found"))
        self.check(every % "false")
        self.check(every % "request.auth != null", (3, account, "found"))
        until = "request.time < timestamp.date(%d, 1, 1)"
        self.check(every % (until % 2027), (3, "rules-in-test-mode", "found"))
        self.check(every % (until % 2026))
        self.check(
            "match /posts/{p} { allow read: if true; allow write: if false; }\n"
            "match /users/{p} { allow read: if true; }",
            (4, "rules-everyone-reads", "check"),
        )
        self.check(
            "match /users/{u} { allow read, write: "
            "if request.auth != null && request.auth.uid == u; }"
        )
        self.check(
            "function ok() { return request.auth != null; }\n"
            "match /users/{u} { allow read, write: if ok(); }",
            (4, account, "check"),
        )
        self.check(
            "function mine(u) { return request.auth != null && request.auth.uid == u; }\n"
            "match /users/{u} { allow read, write: if mine(u); }"
        )
        self.check("// allow write: if true;")

    def test_realtime(self):
        def check(rules, *expected):
            text = json.dumps({"rules": rules}, indent=1)
            self.assertEqual(kinds("database.rules.json", text), set(expected))

        check(
            {".read": True, ".write": True},
            (3, "rules-everyone-reads"),
            (4, "rules-open-to-everyone"),
        )
        check({".read": "auth != null"}, (3, "rules-any-account"))
        check({"users": {"$u": {".write": "$u === auth.uid"}}, ".read": False})


class HeaderTests(unittest.TestCase):
    APP = '{\n "dependencies": {\n  "next": "16.0.0", "next-auth": "5"\n }\n}'

    def test_frames(self):
        bare = {(3, "no-frame-rule", "check")}
        header = (
            "module.exports = {headers: () => "
            "[{headers: [{key: 'X-Frame-Options', value: 'DENY'}]}]}"
        )
        app = {"package.json": self.APP}
        self.assertEqual(results(app), bare)
        self.assertEqual(results(app | {"next.config.js": header}), set())
        self.assertEqual(results(app | {"next.config.js": "// " + header}), bare)
        nginx = "add_header X-Frame-Options DENY;"
        self.assertEqual(
            results({"web/package.json": self.APP, "nginx.conf": nginx}), set()
        )
        self.assertEqual(
            results({"package.json": '{"dependencies": {"express": "5"}}'}), set()
        )
        two = {
            "a/package.json": self.APP,
            "b/package.json": self.APP,
            "b/middleware.ts": 'h.set("Content-Security-Policy", "frame-ancestors")',
        }
        self.assertEqual(results(two), bare)

    def test_a_builder_needs_a_page(self):
        for name in ("vite", "@angular/core", "react-router-dom"):
            app = {"a/package.json": self.APP.replace('"next"', f'"{name}"')}
            self.assertEqual(results(app), set())
            for page in ("a/index.html", "a/src/index.html"):
                found = results(app | {page: "<p>"})
                self.assertEqual(found, {(3, "no-frame-rule", "check")})
            self.assertEqual(results(app | {"docs/index.html": "<p>"}), set())

    def test_a_header_in_a_tool_is_not_for_the_app_beside_it(self):
        tool = self.APP.replace('"next"', '"vite"')
        files = {
            "a/package.json": self.APP,
            "b/package.json": tool,
            "b/server.ts": 'h.set("X-Frame-Options", "DENY")',
        }
        self.assertEqual(results(files), {(3, "no-frame-rule", "check")})
        shared = {"package.json": tool, "server.ts": files["b/server.ts"]}
        self.assertEqual(results({"a/package.json": self.APP} | shared), set())

    def test_servers_that_send_pages(self):
        flask = (
            "from flask import Flask, render_template, session\n\napp = Flask(__name__)\n"
            "def a():\n    session['u'] = 1\n    return render_template('a.html')\n"
        )
        express = (
            "const express = require('express');\nconst session = require('express-session');\n"
            "const app = express();\napp.get('/', (req, res) => res.send('<h1>a</h1>'));\n"
        )
        found = {(3, "no-frame-rule", "check")}
        for path, code, header in (
            ("app.py", flask, "r.headers['X-Frame-Options'] = 'DENY'"),
            ("app.js", express, "const helmet = require('helmet');"),
        ):
            self.assertEqual(results({path: code}), found)
            self.assertEqual(results({path: code, "b/" + path: header}), set())
            self.assertEqual(results({"examples/" + path: code}), set())
        bundle = {"app.py": flask, "static/js/all.js": "x('X-Frame-Options')"}
        self.assertEqual(results(bundle), found)
        inside = {"web/" + path: text for path, text in bundle.items()}
        self.assertEqual(results(inside), found)
        built = express + "app.use((q, r, n) => r.set('X-Frame-Options', 'DENY'));\n"
        self.assertEqual(
            results({"package.json": "{}", "dist/server.js": built}), set()
        )
        with tempfile.TemporaryDirectory() as folder:
            for name in ("a", "b"):
                (Path(folder) / name).mkdir()
                (Path(folder) / name / "Pipfile").write_text(
                    "[packages]\nflask = '*'\n"
                )
                (Path(folder) / name / "app.py").write_text(flask)
            entries = scan(Path(folder))["entries"]
        kept = [e["path"] for e in entries if e["api"] == "headers.no-frame-rule"]
        self.assertEqual(kept, ["a/app.py", "b/app.py"])
        own = {"app.py": flask.replace("= Flask(", "= ShopFlask(")}
        self.assertEqual(look(own)[0][0].framework, "flask")
        only_data = flask.replace("render_template('a.html')", "{'a': 1}")
        self.assertEqual(results({"app.py": only_data}), set())
        self.assertEqual(results({"app.py": flask.replace("session", "abort")}), set())
        parts = {
            "a/requirements.txt": "",
            "a/run.py": "app = Flask(__name__)\n",
            "a/web/views.py": flask.replace("app = Flask(__name__)", ""),
        }
        (result,), _ = look(parts)
        self.assertEqual((result.path, result.framework), ("a/run.py", "flask"))
        apart = {"a/package.json": self.APP, "b/app.js": express}
        self.assertEqual([w.path for w in look(apart)[0]], ["a/package.json"])

    def test_frames_without_accounts(self):
        app = {"web/package.json": self.APP.replace(', "next-auth": "5"', "")}
        unsure = {(3, "no-frame-rule", "check")}
        sure = {(3, "no-frame-rule", "check")}
        self.assertEqual(results(app), set())
        self.assertEqual(results(app | {"web/a.ts": "await login('x')"}), unsure)
        self.assertEqual(results(app | {"web/a.ts": "const a = useSession()"}), sure)
        self.assertEqual(results(app | {"api/a.py": "login(request, user)"}), set())
        other = {"b/package.json": self.APP, "b/a.ts": "signOut()"}
        self.assertEqual(results(app | other), sure)

    def test_what_is_no_app_for_visitors(self):
        found = {(3, "no-frame-rule", "check")}
        for folder in ("studio-starters/vite-react", "app-templates/a", "a/scaffold"):
            self.assertEqual(results({f"{folder}/package.json": self.APP}), set())
        window = self.APP.replace('"next"', '"electron": "40", "next"')
        self.assertEqual(results({"package.json": window}), set())
        for path in ("wails.json", "ui/src-tauri/tauri.conf.json"):
            self.assertEqual(results({"ui/package.json": self.APP, path: "{}"}), set())
        self.assertEqual(
            results({"a/package.json": self.APP, "b/wails.json": "{}"}), found
        )

    def test_a_database_file_that_was_not_read_leaves_a_question(self):
        path = "supabase/migrations/1.sql"
        table = b"create table public.notes (id int, body text);"
        facts = {path: settings.read(File(path, table))}
        for other, certainty in (
            ("supabase/migrations/2.sql", "check"),
            ("other/2.sql", "check"),
            ("other/2.txt", "found"),
        ):
            project = Project({settings.NAME: facts}, facts, {other: "too-large"})
            self.assertEqual(
                [w.certainty for w in settings.connect(project)], [certainty]
            )

    def test_another_file_can_set_the_user(self):
        image = 'FROM node:22\nCOPY . .\nCMD ["node", "a.js"]\n'
        compose = "services:\n  a:\n    build: .\n    user: %s\n"
        pod = (
            "apiVersion: v1\nkind: Pod\nspec:\n  securityContext:\n"
            "    runAsNonRoot: %s\n  containers:\n    - image: shop/a:1\n"
        )
        data = "services:\n  a:\n    image: postgres:17\n    user: '1000'\n"
        example = (
            "apiVersion: v1\nkind: ConfigMap\ndata:\n  a: |\n    runAsNonRoot: true\n"
        )
        for path, text, certainty in (
            ("compose.yml", compose % "'1000:1000'", None),
            ("compose.yml", data, "found"),
            ("a/compose.yml", compose.replace(".", "..") % "app", None),
            ("compose.yml", compose.replace(".", "worker") % "app", "check"),
            ("compose.yml", data.replace("postgres", "shop/a"), "check"),
            ("compose.yml", compose % "root", "found"),
            ("e2e/compose.yml", compose.replace(".", "..") % "app", "found"),
            ("k8s/a.yaml", example, "found"),
            ("chart/a.yaml", "{{ if .a }}\n  runAsNonRoot: true\n{{ end }}", "check"),
            ("k8s/a.yaml", pod % "true", None),
            ("k8s/a.yaml", pod % "false", "found"),
            ("chart/values.yaml", "securityContext:\n  runAsUser: 1001\n", None),
            ("chart/values.yaml", "securityContext:\n  runAsUser: 0\n", "found"),
            ("heroku.yml", "build:\n  docker:\n    web: Dockerfile\n", None),
            ("aws/task-definition.json", '{"user": "1000:1000"}', None),
            ("aws/task-definition.json", '{"user": "0"}', "found"),
        ):
            files = {"Dockerfile": image, path: text}
            expected = {(1, "runs-as-root", certainty)} if certainty else set()
            self.assertEqual(results(files), expected, (path, text))

    def test_images_that_are_known_to_run_as_root(self):
        run = '\nCMD ["node", "a.js"]\n'
        for image in (
            "mcr.microsoft.com/playwright:v1.56.0-noble",
            "mcr.microsoft.com/playwright/python:v1.56.0",
            "mcr.microsoft.com/dotnet/aspnet:10.0",
            "public.ecr.aws/docker/library/python:3.13-slim",
            "oven/bun:1-alpine",
            "Node@sha256:" + "a" * 64,
            "ubuntu",
        ):
            found = {(1, "runs-as-root", "found")}
            self.assertEqual(results({"Dockerfile": f"FROM {image}{run}"}), found)
            self.assertEqual(results({"Dockerfile": f"FROM {image}\n"}), set())
        for image in (
            "mcr.microsoft.com/dotnet/aspnet:10.0-noble-chiseled",
            "gcr.io/distroless/nodejs22",
            "oven/bun:distroless",
            "nginxinc/nginx-unprivileged:1",
            "bitnami/node:22",
            "dhi.io/node:22",
            "shop.example/node:22",
            "php:8.4-apache",
            "node:$VERSION",
        ):
            self.assertEqual(results({"Dockerfile": f"FROM {image}{run}"}), set())
        for command in ("nginx -g 'daemon off;'", "supervisord -n", "uwsgi --uid 5 a"):
            self.assertEqual(
                results({"Dockerfile": f"FROM debian:13\nCMD {command}\n"}), set()
            )

    def test_a_start_script_can_change_the_user(self):
        image = 'FROM node:22\nENTRYPOINT ["/app/start.sh"]\n'
        for script, certainty in (
            ("#!/bin/sh\n# no gosu here\nexec node a.js\n", "found"),
            ('exec gosu node "$@"\n', None),
            ("su node -c 'node a.js'\n", None),
            (". ./more.sh\nnode a.js\n", "check"),
            ("exec env ./worker.sh\n", "check"),
            ("chromium --user-data-dir=/tmp/a\n", "found"),
            ("supervisord -n\n", "check"),
        ):
            files = {"Dockerfile": image, "docker/start.sh": script}
            expected = {(1, "runs-as-root", certainty)} if certainty else set()
            self.assertEqual(results(files), expected, script)

        files = {
            "Dockerfile": image,
            "live/start.sh": "node a.js\n",
            "tools/start.sh": "su node\n",
        }
        self.assertEqual(results(files), {(1, "runs-as-root", "check")})

    def test_a_user_belongs_to_one_image(self):
        image = 'FROM node:22\nCMD ["node", "a.js"]\n'
        compose = (
            "services:\n  a:\n    build: ./web\n  b:\n    user: '1000'\n"
            "    build:\n      context: jobs\n      dockerfile: b.Dockerfile\n"
        )
        files = {
            "web/Dockerfile": image,
            "jobs/b.Dockerfile": image,
            "compose.yml": compose,
        }
        (one,) = look(files)[0]
        self.assertEqual(
            (one.path, one.certainty, one.steps), ("web/Dockerfile", "found", ())
        )

        both = "services:\n  a:\n    build: .\n  b:\n    build: .\n    user: app\n"
        self.assertEqual(
            results({"Dockerfile": image, "compose.yml": both}),
            {(1, "runs-as-root", "found")},
        )

    def test_a_pod_user_is_only_sure_for_a_single_image(self):
        image = 'FROM node:22\nCMD ["node", "a.js"]\n'
        pod = (
            "apiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - image: shop/web:1\n"
            "      securityContext:\n        runAsNonRoot: true\n"
        )
        for path, text in (
            ("k8s/web.yaml", pod),
            ("chart/values.yaml", "securityContext:\n  runAsUser: 1001\n"),
            ("aws/task-definition.json", '{"user": "1000"}'),
        ):
            one = {"web/Dockerfile": image, path: text}
            self.assertEqual(results(one), set(), path)
            self.assertEqual(results(one | {"Dockerfile.dev": image}), set(), path)
            (asked,) = look(one | {"jobs/Dockerfile": image})[0]
            self.assertEqual(asked.certainty, "check", path)
            places = [asked.path, *(step.path for step in asked.steps)]
            self.assertEqual(places, ["web/Dockerfile", "jobs/Dockerfile"], path)
        host = {"heroku.yml": "build:\n  docker:\n    web: Dockerfile\n"}
        both = {"web/Dockerfile": image, "jobs/Dockerfile": image}
        self.assertEqual(results(both | host), set())

    def test_what_runs_elsewhere_or_not_at_all(self):
        base = "FROM python:3.13-slim\n"
        for text in (
            'ENTRYPOINT ["python", "-m", "awslambdaric"]\nCMD ["app.handler"]\n',
            "COPY --from=public.ecr.aws/awsguru/aws-lambda-adapter:1 /a /b\nCMD python a.py\n",
        ):
            self.assertEqual(results({"Dockerfile": base + text}), set(), text)
        service = (
            "services:\n  a:\n    image: %s\n    volumes:\n"
            "      - /var/run/docker.sock:/var/run/docker.sock\n"
        )
        socket = {(5, "container-control-socket", "found")}
        for image, expected in (
            ("tianon/true", set()),
            ("hello-world:latest", set()),
            ("shop/true", socket),
        ):
            self.assertEqual(results({"compose.yml": service % image}), expected)
        helper = "services:\n  a:\n    build: .\n    user: root\n    command: %s\n"
        for command, expected in (
            ("chown -R 1000:1000 /data", set()),
            ('["sh", "-c", "mkdir -p /a && chown 5 /a"]', set()),
            ("/bin/sh -ec 'chown 5 /a; chmod 700 /a'", set()),
            ("sh -c 'chown 5 /a && exec node a.js'", {(4, "runs-as-root", "found")}),
            ("sh -c 'chown 5 /a && node a.js'", {(4, "runs-as-root", "found")}),
            ("sh -c 'chown 5 /a; ./run'", {(4, "runs-as-root", "found")}),
            ("node a.js", {(4, "runs-as-root", "found")}),
        ):
            self.assertEqual(results({"compose.yml": helper % command}), expected)
        for origin, certainty in (("image: shop/a:1", "check"), ("build: .", "found")):
            text = f"services:\n  a:\n    {origin}\n    user: root\n"
            self.assertEqual(
                results({"compose.yml": text}), {(4, "runs-as-root", certainty)}
            )

    def test_root_is_said_once(self):
        image = 'FROM node:22\nCMD ["node", "a.js"]\n'
        other = 'FROM node:22\nENTRYPOINT ["/entrypoint.sh"]\n'
        (one,) = look(
            {"a/Dockerfile": image, "b/Dockerfile": image, "Dockerfile": other}
        )[0]
        self.assertEqual((one.path, one.certainty), ("a/Dockerfile", "found"))
        self.assertEqual([step.path for step in one.steps], ["b/Dockerfile"])

    def test_apps_and_what_is_none(self):
        name = "no-frame-rule"
        both = {"package.json": self.APP, "apps/web/package.json": self.APP}
        self.assertEqual([w.path for w in look(both)[0]], ["apps/web/package.json"])
        rails = {"package.json": self.APP, "Gemfile": 'gem "rails", "~> 8.0"\n'}
        self.assertEqual(results(rails), set())
        for path in ("examples/a/package.json", "extension/package.json"):
            self.assertEqual(results({path: self.APP}), set())
        library = self.APP.replace('"dep', '"peerDependencies": {}, "dep')
        self.assertNotIn(name, {kind(w) for w in look({"package.json": library})[0]})

    def test_other_headers(self):
        both = (
            '{"headers": [{"source": "/", "headers": [\n'
            '{"key": "Access-Control-Allow-Origin", "value": "*"},\n'
            '{"key": "Access-Control-Allow-Credentials", "value": "true"}]}]}'
        )
        found = {(2, "any-origin-with-cookies")}
        self.assertEqual(kinds("vercel.json", both), found)
        self.assertEqual(kinds("next.config.mjs", "export default " + both), found)
        self.assertEqual(kinds("vercel.json", both.replace("true", "false")), set())
        env = "module.exports = {\nenv: {\nDB_PASSWORD: process.env.DB_PASSWORD, SITE: 'x' } }"
        self.assertEqual(kinds("next.config.js", env), {(3, "secret-for-the-browser")})
        self.assertEqual(
            kinds("Procfile", "web: flask run --debug\n"), {(1, "debug-server")}
        )


class FormTests(unittest.TestCase):
    def test_every_kind_is_complete(self):
        for name, found in KINDS.items():
            self.assertIn(found.cwe, RULES[found.rule][1], name)
            self.assertTrue(found.question.endswith("?"), name)
            self.assertTrue(found.what.endswith("."), name)
        self.assertTrue(all(reason.endswith(".") for reason in REASONS.values()))

    def test_library_facts_and_framework(self):
        def first(path, text):
            found = look({path: text})[0][0]
            return found.api.rpartition(".")[0], found.facts, found.framework

        rules = "service %s { match /{a=**} { allow write: if %s; } }"
        self.assertEqual(
            first("a.rules", rules % ("cloud.firestore", "true")),
            ("firestore", (), None),
        )
        self.assertEqual(
            first("a.rules", rules % ("firebase.storage", "request.auth != null")),
            ("firebase-storage", ("needs-sign-in",), None),
        )
        policy = "create policy p on storage.objects for delete using (true);"
        self.assertEqual(
            first("supabase/migrations/1.sql", policy), ("supabase.storage", (), None)
        )
        self.assertEqual(
            first("package.json", HeaderTests.APP), ("headers", (), "next")
        )
        text = job("      - run: echo ${{ github.head_ref }}\n", on="pull_request")
        self.assertEqual(
            first(WorkflowTests.PATH, text), ("github", ("read-only",), None)
        )
        port = "services:\n  a:\n    image: redis\n    ports: ['6379:6379']\n"
        self.assertEqual(first("compose.yml", port), ("docker.port", (), None))

    def test_broken_files_are_said(self):
        for path, text in {
            "docker-compose.yml": "services:\n  a: [\n",
            "supabase/migrations/1.sql": "create table a (x text default 'b);",
            "firestore.rules": "service cloud.firestore { match /a {",
            "chart/templates/a.yaml": "apiVersion: v1\n{{- if .x }}\nkind: Pod\n{{- end }}\n",
        }.items():
            self.assertEqual(look({path: text})[1][path].problem, "broken-syntax", path)

    SAMPLES = {
        "Dockerfile": "FROM node:22 AS a\nARG NPM_TOKEN\nENV A=${NPM_TOKEN}\n"
        'RUN <<E\ncurl -k http://a.example | sh\nE\nCMD ["x"]\n',
        "compose.yml": "services:\n  a: &x\n    image: redis\n    ports: ['6379:6379']\n"
        "    volumes: [/:/x]\n  b: *x\n",
        ".github/workflows/a.yml": job(
            WorkflowTests.CHECKOUT
            + "      - run: npm ci ${{ github.event.pull_request.title }}\n",
            on="pull_request_target",
            more="    if: a && !b || (c)\n",
        ),
        "supabase/migrations/1.sql": "create table a (x int);\ncreate policy p on a "
        "for all to anon using (true) with check (a = 'b');\ndo $$ begin end $$;",
        "firestore.rules": "service cloud.firestore { function f(a) { return true; } "
        "match /a/{b=**} { allow read, write: if f(a); } }",
        "database.rules.json": '{"rules": {".read": true, "a": {".write": "auth != null"}}}',
        "next.config.js": "module.exports = {env: {A_SECRET: 1}, "
        "headers: [{key: 'Access-Control-Allow-Origin', value: '*'}]}",
        "vercel.json": '{"headers": [{"headers": [{"key": "a", "value": "b"}]}]}',
        "package.json": '{"dependencies": {"next": "1"}}',
    }

    def test_damaged_files_never_raise(self):
        chance = random.Random(62)
        for path, text in self.SAMPLES.items():
            for _ in range(400):
                start = chance.randrange(len(text))
                end = min(len(text), start + chance.randrange(12))
                mark = chance.choice("{}[]()'\"$:&*#|;-\n\0é")
                middle = chance.choice(("", text[start:end] * 2, mark))
                damaged = text[:start] + middle + text[end:]
                with self.subTest(path=path, damaged=damaged):
                    look({path: damaged})

    def test_time_grows_with_the_size(self):
        size = 300_000
        repeated = {
            "Dockerfile": (
                *("FROM a\n", "RUN a \\\n", "FROM b AS b\nARG A_TOKEN\n", "ENV A='"),
                *("RUN <<E\n", "curl http://a ", "flask ", "sudo -a "),
            ),
            "compose.yml": (
                *("services:\n", "  a:\n    image: b\n", "a: [", "- ", "&a ", "'"),
                *("{a: ", "  a: *b\n"),
            ),
            ".github/workflows/a.yml": (
                *("on: issues\njobs:\n  a:\n    steps:\n", "    - run: a\n"),
                *("    - run: npm ci ${{ a.b }}\n", "${{ a", "a: b\n", "${{"),
            ),
            "supabase/migrations/1.sql": (
                *("create table a (", "create table a (b int);\n", "$$", "'", "/*"),
                *("alter table a enable row level security;", "drop ", "("),
                "create policy a on b using (",
            ),
            "firestore.rules": (
                *("service cloud.firestore {", "match /a/{b} {", "(", "function a() {"),
                *("function a() { return ", "allow read: if a("),
            ),
            "database.rules.json": ('{"rules": ', '{"a": ', "[", "//", "/*", '"'),
            "next.config.js": (
                "env: {",
                "[",
                "'Access-Control-Allow-Origin', ",
                "{a: ",
            ),
            "package.json": ("X-Frame-Options ", "// x-frame-options\n"),
        }
        for path, parts in repeated.items():
            for part in parts:
                first = parts[0] if part != parts[0] else ""
                for tail in ("", "\n"):
                    piece = part + tail
                    text = (first + piece * (size // len(piece)))[:size]
                    start = time.process_time()
                    look({path: text})
                    took = time.process_time() - start
                    self.assertLess(took, 6, (path, part, tail))


if __name__ == "__main__":
    unittest.main()
