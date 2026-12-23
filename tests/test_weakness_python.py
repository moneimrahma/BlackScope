"""Python projects in which every dangerous call says whether it is a problem."""

import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from blackscope import weakness_flow, weakness_scan
from blackscope.weakness import FOUND, Weakness
from tests.apart import setUpModule  # noqa: F401

SHOP = r"""import os
import re
import sqlite3
import subprocess
from urllib.parse import urljoin, urlparse, urlsplit

import requests
from flask import Flask, abort, redirect, request, send_from_directory

app = Flask(__name__)
db = sqlite3.connect("x.db")
FOLDER = "/srv/data"
SITE = "https://shop.example"
SORTS = {"new": "created", "old": "created DESC"}
PARTNERS = {"api.partner.example"}


@app.get("/a/<int:number>")
def number(number):
    return str(db.execute(f"SELECT a FROM t WHERE id = {number}").fetchall())  # fine


@app.get("/sort")
def sort():
    sort = SORTS.get(request.args.get("sort"), "created")
    return str(db.execute(f"SELECT a FROM t ORDER BY {sort}").fetchall())  # fine


@app.get("/file")
def file():
    full = os.path.realpath(os.path.join(FOLDER, request.args["name"]))
    if not full.startswith(FOLDER + os.sep):
        abort(404)
    return {"text": open(full).read()}  # fine


@app.get("/partner")
def partner():
    url = request.args["url"]
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.netloc.lower() not in PARTNERS:
        abort(400)
    return requests.get(url, timeout=5).json()  # fine


@app.get("/scheme")
def scheme():
    url = request.args["url"]
    if urlparse(url).scheme != "https":
        abort(400)
    return requests.get(url, timeout=5).json()  # problem


def own(target):
    address = urljoin(SITE + "/", target or "/")
    parts = urlsplit(address)
    same = f"{parts.scheme}://{parts.netloc}" == SITE and "\\" not in address
    return address if same else SITE + "/"


@app.get("/own")
def to_own():
    return redirect(own(request.args.get("next")))  # fine


def inside(url):
    url = url.strip().replace("\\", "/")
    for item in (url, url.lower()):
        try:
            parts = urlparse(item)
        except ValueError:
            return False
        if parts.scheme or parts.netloc:
            return False
    return True


@app.get("/inside")
def to_inside():
    if request.args.get("next") and inside(request.args.get("next")):
        return redirect(request.args.get("next"))  # fine
    if inside(request.args.get("other")):
        return redirect(request.args.get("next"))  # problem
    return "no"


@app.get("/slash")
def slash():
    target = request.args["next"]
    if not target.startswith("/"):
        target = "/"
    return redirect(target)  # problem


def known(name):
    if name.upper() not in names():
        raise ValueError("No")

    def ask(host):
        return requests.get(f"https://{host}/" + name.lower())  # fine

    return [ask(f"{name}.shop.example")]


def names():
    return [one for one in os.environ if one.startswith("SHOP")]


@app.get("/known")
def of_known():
    return known(request.args["name"])


@app.get("/pattern")
def pattern():
    target = request.args["next"]
    if re.fullmatch(r"/[a-z0-9-]+", target) or re.match(r"/[^/\\]", target):
        return redirect(target)  # fine
    if re.match(r"/(?!/)", target):
        return redirect(target)  # problem
    return "no"


@app.get("/kind")
def kind():
    from tools import checked as _checked

    def checked(text):
        return _checked(text)

    name = request.args["name"]
    if not checked(name):
        return "no"
    subprocess.run(f"id {name}", shell=True)  # fine
    subprocess.run(["git", "log", request.args["file"]])  # fine
    subprocess.run(["sh", "-c", "wc -l " + request.args["file"]])  # problem
    return "ok"


@app.post("/keep")
def keep():
    sent = request.files["f"]
    sent.save(os.path.join(FOLDER, sent.filename))  # problem
    return "ok"


@app.get("/static/<group>/<name>")
def static(group, name):
    group = re.sub(r"[^\w.-]+", "", group)
    return send_from_directory(f"static/{group}", name)  # problem
"""
TOOLS = r"""import re


def checked(text):
    return re.fullmatch(r"[a-z0-9-]{1,40}", text)
"""
WEB = r"""import json
import os
import subprocess
from pathlib import Path
from typing import Literal, Optional

import markdown
import sqlite3
from fastapi import APIRouter, UploadFile
from fastapi.responses import HTMLResponse
from flask import Blueprint, Response, make_response, request, send_file
from markupsafe import Markup
from pydantic import BaseModel

from tools import render, service

bp = Blueprint("x", __name__)
api = APIRouter()
db = sqlite3.connect("x.db")
ROOT = Path("/srv")


class Inner(BaseModel):
    size: Optional[int] = None


class Page(Inner):
    order: Literal["a", "b"]
    ids: list[int] = []
    word: str


@bp.route("/a/<name>")
def a(name):
    return send_file(ROOT / f"{name}.pdf")  # fine


@bp.route("/a2/<path:name>")
def a2(name):
    return send_file(ROOT / name)  # problem


@bp.route("/b")
def b():
    size = request.args.get("size", type=int)
    db.execute(f"SELECT a FROM t LIMIT {size}")  # fine
    return render(request.args["name"])  # fine


@bp.route("/c")
def c():
    return service.page(request.args["name"])  # fine


@bp.route("/d")
def d():
    return Response("<p>" + request.args["name"], mimetype="text/html")  # problem


@bp.route("/e")
def e():
    return Response(f"data: {request.args['name']}", mimetype="text/event-stream")  # fine


@bp.route("/f")
def f():
    return f"<h1>No {request.args['name']}</h1>", 404  # problem


@bp.route("/g")
def g():
    return {"name": request.args["name"]}  # fine


@bp.route("/h")
def h():
    return make_response(str(request.args["name"]))  # problem


@bp.route("/i")
def i():
    return Markup(markdown.markdown(request.args["text"]))  # problem


@api.post("/j")
def j(page: Page):
    db.execute(f"SELECT {page.order} FROM t LIMIT {page.size}")  # fine
    db.execute("SELECT a FROM t WHERE i IN (" + ",".join(str(i) for i in page.ids) + ")")  # fine
    page.word = page.word.strip()
    db.execute(f"SELECT a FROM t WHERE b = '{page.word}'")  # problem
    return page.word  # fine


@api.get("/k", response_class=HTMLResponse)
def k(name: str):
    return f"<p>{name}</p>"  # problem


@api.get("/l", response_class=HTMLResponse)
def l(kind: Literal["a", "b"], ids: list[int]):
    return f"<p>{kind} {ids}</p>"  # fine


@api.post("/m")
def m(file: UploadFile):
    with open(os.path.join("/srv", file.filename), "wb") as out:  # problem
        out.write(file.file.read())


@api.get("/n/{name}")
def n(name: str):
    text = json.dumps({"a": name})
    subprocess.run(["bash", "-c", f"echo {text}"])  # problem
    (ROOT / name / "x").open()  # fine
    return {}
"""
CHECKS = r"""import hashlib
import os
import re

HEX = re.compile(r"^[0-9a-f]{32}$")


def is_md5(text):
    found = HEX.match(text)
    if not found:
        print("no")
    return found


def is_safe(root, check, raw):
    if ".." in raw:
        return False
    root = os.path.realpath(os.path.normpath(root))
    check = os.path.realpath(os.path.normpath(check))
    return check.startswith(root + os.sep) or check == root


def digest(content):
    made = hashlib.md5()
    for chunk in content.chunks():
        made.update(chunk)
    return made.hexdigest()
"""
DJANGO = r"""import os
import re
import shutil
from pathlib import Path

from django.conf import settings
from django.http import HttpResponse

from util import HEX, digest, is_md5, is_safe


def bad(request, api):
    return HttpResponse("no")


def one(request, api=False):
    try:
        sum = request.POST["hash"]
        if not is_md5(sum):
            return bad(request, api)
        folder = os.path.join(settings.UP, sum + "/")
        os.makedirs(folder)  # fine
    except Exception:
        print("x")


def two(request, api=False):
    try:
        kind = request.POST["kind"]
        sum = request.POST["hash"]
        valid = is_md5(sum)
        good = re.match(r"^[\w]+(\.[\w]+)*$", kind)
        if not good or not valid:
            return bad(request, api)
        folder = os.path.join(settings.UP, sum + "/")
        shutil.rmtree(folder)  # fine
    except Exception:
        print("x")


def three(request):
    if request.method == "POST":
        sum = request.POST["hash"]
        if not re.match(HEX, sum):
            return bad(request, False)
        folder = os.path.join(settings.UP, sum)
        shutil.rmtree(folder)  # fine


def four(request):
    name = request.POST["file"]
    root = Path(settings.UP) / "x"
    file = root / name
    root = root.as_posix()
    if not is_safe(root, file.as_posix(), name):
        return bad(request, False)
    return HttpResponse(file.read_text(), content_type="text/plain")  # fine


def five(request):
    name = digest(request.FILES["file"])
    os.makedirs(os.path.join(settings.UP, name))  # fine


def six(request):
    os.makedirs(os.path.join(settings.UP, request.POST["name"]))  # problem
"""
CIRCLE = """def slug(text):
    return text.replace(" ", "_")


def key(name):
    return "k-" + slug(slug(name))


def other():
    return slug(str(int("7")))
"""


def scan(files):
    with tempfile.TemporaryDirectory() as folder:
        for name, text in files.items():
            Path(folder, name).parent.mkdir(exist_ok=True)
            Path(folder, name).write_text(text)
        result = weakness_scan.scan(folder)
    # These small apps have no sign-in and no frame rule, which have their own tests.
    checks = "missing-sign-in-check", "missing-owner-check", "missing-role-check"
    checks += ("missing-frame-or-content-rule",)
    result["entries"] = [e for e in result["entries"] if e["class"] not in checks]
    return result


class Marked(unittest.TestCase):
    def check(self, files):
        result = scan(files)
        self.assertEqual(result["failed"], [])
        self.assertTrue(result["complete"], result["skipped"])
        places = {(e["path"], e["line"]) for e in result["entries"]}
        for name, text in files.items():
            for number, line in enumerate(text.split("\n"), 1):
                with self.subTest(file=name, line=number, text=line.strip()):
                    if mark := re.search(r"# (fine|problem)$", line):
                        self.assertEqual((name, number) in places, mark[1] == "problem")
                    else:
                        self.assertNotIn((name, number), places)

    def test_flask(self):
        self.check({"app.py": SHOP, "tools.py": TOOLS})

    def test_answers_and_models(self):
        self.check({"web.py": WEB})

    def test_what_a_dependency_gives(self):
        self.check({"api.py": DEPENDS, "pages.py": PAGE})

    def test_static_methods_and_further_arguments(self):
        self.check({"app.py": DISK})

    def test_what_a_generator_gives(self):
        self.check({"app.py": ROWS})

    def test_a_helper_among_the_tests(self):
        app = (
            "from flask import Flask, request\nfrom shop.tests.run import run\n"
            "app = Flask(__name__)\n@app.get('/')\ndef a():\n    run(request.args['x'])\n"
        )
        run = "import os\ndef run(x):\n    os.system(x)  # problem\n"
        self.check({"shop/web.py": app, "shop/tests/run.py": run})

    def test_helpers_that_fill_and_checks_that_prove_too_little(self):
        self.check({"app.py": ROUND})

    def test_code_that_is_safe_in_another_way(self):
        self.check({"app.py": SAFE, "shop/addresses.py": ADDRESSES})

    def test_a_method_of_the_request_is_not_what_a_field_holds(self):
        text = """from django.shortcuts import redirect


def again(request):
    if "more" in request.POST:
        return redirect(request.get_full_path())  # fine
    return redirect(request.POST["next"])  # problem
"""
        self.check({"app.py": text})

    def test_a_part_of_the_path_says_nothing_about_the_next_parameter(self):
        text = """from fastapi import FastAPI

app = FastAPI()


@app.get("/{group}")
def read(group: str, name: str):
    open("/srv/" + group)  # fine
    open("/srv/" + name)  # problem
"""
        self.check({"app.py": text})

    def test_django_with_checks_in_another_file(self):
        self.check({"shop.py": DJANGO, "util.py": CHECKS})


SAFE = """import hashlib
import subprocess
import sys
from collections import namedtuple
from urllib.parse import urlparse

from fastapi import FastAPI
from flask import Flask, Response, current_app, redirect, request, url_for
from pydantic import BaseModel, field_validator

import places
from shop import addresses

app = Flask(__name__)
api = FastAPI()
Meta = namedtuple("Meta", "path, title")


def known(name):
    return name in {"en", "de"}


class Signup(BaseModel):
    name: str
    language: str = "en"

    @field_validator("language")
    @classmethod
    def valid_language(cls, value):
        if not known(value):
            raise ValueError("no")
        return value


@api.post("/signup")
def signup(data: Signup):
    open("/srv/shop/" + data.language)  # fine
    open("/srv/shop/" + data.name)  # problem


@app.post("/upload")
def upload():
    name = request.files["file"].filename
    place = "/tmp/" + hashlib.md5(name.encode()).hexdigest()
    meta = Meta(path=place, title=name)
    meta = meta._replace(title=name.strip())
    open(meta.path)  # fine
    open(meta.title)  # problem


@app.get("/run")
def run():
    command = [sys.executable]
    command.extend(["-I", "shop.py"])
    command.append(request.args["name"])
    subprocess.run(command)  # fine
    command = ["sh"]
    command.append("-c")
    command.append(request.args["name"])
    subprocess.run(command)  # problem


@app.get("/text")
def text():
    return Response(request.args["name"], content_type="text")  # fine


@app.get("/back")
def back():
    targets = [request.args.get("next")]
    targets += [request.referrer]
    return redirect(addresses.first(*targets, fallback=url_for("text")))  # fine


@app.get("/on")
def on():
    return redirect(places.safe_redirect_target(request.args.get("next")))  # fine


@app.get("/same")
def same():
    target = request.args.get("next") or url_for("text")
    adapter = current_app.url_map.bind(urlparse(request.host_url).netloc)
    if not len(adapter.allowed_methods(target)):
        target = url_for("text")
    return redirect(target)  # fine
"""
ADDRESSES = """from urllib.parse import urlparse


def _clean(url):
    url = url.strip()
    for c in ("\\t", "\\r"):
        url = url.replace(c, "")
    return url


def _allowed(url, hosts):
    url = _clean(url)
    if not url:
        return False
    if url.startswith("///"):
        return False
    info = urlparse(url)
    if not info.netloc and info.scheme:
        return False
    scheme = info.scheme
    return (not info.netloc or info.netloc in hosts) and (
        not scheme or scheme in ["http", "https"]
    )


def one(url, hosts, fallback=None):
    if url is not None:
        url = url.strip()
    if not url:
        return fallback
    normal = _clean(url)
    turned = _clean(url.replace("\\\\", "/"))
    if _allowed(normal, hosts) and _allowed(turned, hosts):
        return normal
    return fallback


def first(*candidates, fallback, hosts=()):
    for candidate in candidates:
        if not candidate:
            continue
        result = one(candidate, hosts)
        if result is not None:
            return result
    return fallback
"""


UNSEEN = """import subprocess
import sqlite3
from markupsafe import Markup

db = sqlite3.connect("x.db")


def serve(model):
    subprocess.run(["bash", "-c", f"serve start {model}"])


def names(keys):
    db.execute("SELECT a FROM t WHERE id IN ('" + "','".join(keys) + "')")


def tree(plans):
    text = ""
    for plan in plans:
        text += f"<li>{plan.name}</li>"
    return Markup(text)


def quiet(count: int, table):
    db.execute(f"SELECT a FROM t LIMIT {count}")
    subprocess.run(["serve", "start", table])


def one(table):
    db.execute(f"SELECT a FROM {table}")


def both():
    one("a")
    one("b")
"""


ROUND = """import os
import re
from urllib.parse import urlparse, urlsplit, urlunsplit

import requests
from flask import Flask, redirect, request
from werkzeug.utils import safe_join

app = Flask(__name__)


def fill(box, value):
    box["cmd"] = value


def sent(text, box):
    if box["name"] not in ("red", "blue"):
        return False
    return True


@app.get("/r")
def referred():
    os.system(request.referrer)  # problem
    return redirect(request.referrer or "/")  # fine


@app.get("/length")
def length():
    parts = request.args.getlist("part")
    parts = len(parts)
    if not parts:
        return "none"
    n = m = "x"
    while n:
        n = len(m)
        m = len(n)
    return str(parts)


@app.get("/joined/<path:name>")
def joined(name):
    for place in (safe_join("/srv", one, name) for one in ("a", "b")):
        if place is not None:
            open(place)  # fine
    open(safe_join(request.args["root"], "x"))  # problem


@app.get("/files/<group>")
def opened(group, name=""):
    open("/srv/shop/" + group)  # fine


@app.get("/s")
def said():
    name = request.args["name"]
    if sent("x", box={"name": name}):
        os.system("ls " + name)  # fine
    os.system("ls " + name)  # problem


def every(*commands, check=False):
    os.system(" ".join(commands))  # problem


def quiet(*commands, check=False):
    os.system("ls" + str(check))  # fine


@app.get("/v")
def varied():
    every("ls", request.args["d"])
    every(*["ls", "a"], check=True)
    quiet("ls", request.args["d"])
    return ""


def more(parts, value):
    parts.append(value)


class Job:
    def __init__(self):
        self.cmd = "date"


def change(job, value):
    job.cmd = value


@app.get("/a")
def filled():
    box = {"cmd": "fixed", "dir": "/srv"}
    fill(box, request.args["cmd"])
    os.system(box["dir"])  # fine
    os.system(box["cmd"])  # problem


@app.get("/b")
def listed():
    parts = ["ls"]
    more(parts, request.args["cmd"])
    os.system(" ".join(parts))  # problem


@app.get("/c")
def changed():
    job = Job()
    change(job, request.args["cmd"])
    os.system(job.cmd)  # problem


@app.get("/d")
def both():
    url = request.args["url"]
    if urlparse(url).netloc == request.args["host"]:
        requests.get(url)  # problem
    if urlparse(url).netloc == request.args.get("host"):
        requests.get(url)  # problem
    if urlparse(url).netloc == request.host:
        requests.get(url)  # fine
    if urlparse(url).netloc == "files.shop.example":
        requests.get(url)  # fine


@app.get("/e")
def begins():
    url = request.args["url"]
    if url.startswith("https://files.shop.example"):
        requests.get(url)  # problem
    if url.startswith("https://files.shop.example/"):
        requests.get(url)  # fine
    if url.startswith("//"):
        return redirect(url)  # problem
    if url.startswith("//files.shop.example"):
        return redirect(url)  # problem
    if url.startswith("//files.shop.example/"):
        return redirect(url)  # fine
    parts = list(urlsplit(url))
    parts[0] = parts[1] = ""
    if url:
        requests.get(urlunsplit(parts))  # fine
    if url:
        requests.get(urlunsplit(("https", "", request.args["p"], "", "")))  # problem
        requests.get(urlunsplit(("https", "a.example", request.args["p"], "", "")))  # fine
    return redirect(urlunsplit(parts))  # problem


LAST = re.compile(r"[a-z]+$")


@app.get("/f")
def ends():
    q = request.args["q"]
    if re.search(r"[a-z]+$", q):
        os.system(q)  # problem
    if LAST.search(q):
        os.system(q)  # problem
    if re.search(r"^[a-z]+$", q):
        os.system(q)  # fine
    if re.match(r"[a-z]+|x$", q):
        os.system(q)  # problem
    if re.match(r"([a-z]+|x)$", q):
        os.system(q)  # fine
    if re.fullmatch(r"[a-z.]+", q):
        os.system(q)  # fine
        open("/srv/" + q + "/x")  # problem
    if re.match(r"^(?:[a-z.]+)$", q):
        open("/srv/" + q + "/x")  # problem
    if re.fullmatch(r"[a-z][a-z.]+", q):
        open("/srv/" + q + "/x")  # fine
"""


class Unseen(unittest.TestCase):
    def test_a_value_whose_origin_is_not_visible_is_a_question(self):
        self.assertEqual(scan({"app.py": UNSEEN})["entries"], [])  # it is switched off
        with mock.patch.object(weakness_flow, "ASKS_UNSEEN", True):
            entries = scan({"app.py": UNSEEN})["entries"]
        self.assertEqual({e["certainty"] for e in entries}, {"check"})
        self.assertEqual(
            sorted((e["class"], e["line"]) for e in entries),
            [("command-injection", 9), ("sql-injection", 13), ("xss", 20)],
        )


class Limits(unittest.TestCase):
    def test_a_long_chain_takes_no_longer_than_its_length(self):
        chain = "".join(f".add({n})" for n in range(150))
        text = "import os\nfrom flask import Flask, request\napp = Flask(__name__)\n"
        text += "@app.get('/')\ndef a():\n    os.system(request.args['x'])\n"
        result = scan({"app.py": f"{text}    b(){chain}\n"})
        self.assertTrue(result["complete"])
        self.assertEqual([e["line"] for e in result["entries"]], [6])

    def test_a_file_with_the_name_of_a_library_hides_nothing(self):
        app = (
            "import os\nfrom flask import Flask, request\napp = Flask(__name__)\n"
            "@app.get('/')\ndef a():\n    os.system(request.args['x'])\n"
        )
        for name in ("os.py", "flask.py", "src/os.py"):
            entries = scan({"app.py": app, name: ""})["entries"]
            self.assertEqual([e["line"] for e in entries], [6], name)

    def test_what_is_left_out_makes_the_file_partial(self):
        calls = " or ".join(f"a{n}()" for n in range(60))
        text = f"def a(x):\n    return {calls} or x\n"
        self.assertFalse(scan({"app.py": text})["complete"])

    def test_values_settle(self):
        result = scan({"store.py": CIRCLE})
        self.assertTrue(result["complete"], result["skipped"])

    def test_variables_in_a_circle(self):
        names = [f"v{n}" for n in range(40)]
        lines = ["from flask import request", *(f"{n} = 1" for n in names)]
        for number, name in enumerate(names):
            others = " or ".join(names[(number + k) % 40] for k in range(1, 9))
            lines += [
                f"def f{number}():",
                f"    global {name}",
                f"    {name} = {others}",
            ]
        lines += ["def last():", "    open(v0 or request.args['x'])"]
        result = scan({"app.py": "\n".join(lines) + "\n"})
        self.assertTrue(result["complete"], result["skipped"])
        self.assertEqual([e["class"] for e in result["entries"]], ["path-traversal"])

    def test_every_run_gives_the_same(self):
        code = (
            "import sys, json; from blackscope import weakness_scan as s;"
            "print(json.dumps(s.scan(sys.argv[1])['entries']))"
        )
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "shop.py").write_text(DJANGO)
            Path(folder, "util.py").write_text(CHECKS)
            Path(folder, "web.py").write_text(WEB)
            texts = {
                subprocess.run(
                    [sys.executable, "-c", code, folder],
                    env={**os.environ, "PYTHONHASHSEED": str(seed)},
                    cwd=Path(__file__).resolve().parents[1],
                    capture_output=True,
                    check=True,
                ).stdout
                for seed in (1, 2, 3)
            }
        self.assertEqual(len(texts), 1)

    def test_a_file_that_says_it_is_generated_is_read(self):
        text = "# Code generated by x. DO NOT EDIT.\n" + SHOP
        result = scan({"app.py": text, "tools.py": TOOLS})
        self.assertTrue(result["entries"])

    def test_one_file_does_not_push_out_the_others(self):
        class Project:
            parts = {}

            def partial(self, path, reason):
                self.parts[path] = reason

        many = [
            Weakness("xss", "a.py", n, FOUND, "Input is sent", "a.b", steps=())
            for n in range(1, 301)
        ]
        one = Weakness("xss", "b.py", 1, FOUND, "Input is sent", "a.b", steps=())
        project = Project()
        kept = weakness_scan.fewer(project, [*many, one])
        self.assertEqual(len(kept), 201)
        self.assertIn(one, kept)
        self.assertEqual(project.parts, {"a.py": "too-complex"})


DISK = """import os
import re
import subprocess
from flask import Flask, request

app = Flask(__name__)


class Disk:
    @staticmethod
    def put(content, name):
        with open("/srv/files/" + name, "w") as out:  # fine
            out.write(content)

    @staticmethod
    def drop(folder, name):
        os.unlink(folder + name)  # problem


def convert(*args):
    subprocess.run(["ffmpeg", "-nostdin", *args])  # fine


def start(*args):
    subprocess.run([*args])  # problem


def shell(name):
    flags = ["-x", "-y"]
    subprocess.run(["sh", *flags, "-c", name])  # problem
    subprocess.run(["sh", "-c", *flags, name])  # problem
    subprocess.run(["ffmpeg", *flags, name])  # fine
    subprocess.run([*["ls", "-l"], name])  # fine
    start = ["sh", "-x", "-c"] if len(name) > 9 else ["sh", "-c"]
    subprocess.run([*start, name])  # problem


@app.post("/a")
def a():
    name = request.form["name"]
    disk = Disk()
    disk.put(name, "a.txt")
    disk.drop("/srv/files/", name)
    convert("-i", name)
    start(name)
    shell(name)
    if re.fullmatch(r"[\\w.-]+\\.sql(\\.gz)?", name):
        os.unlink("/srv/backups/" + name)  # fine
    if re.fullmatch(r"[\\w.-]+", name):
        os.unlink("/srv/backups/" + name)  # problem
    return "yes"
"""

ROWS = """import os
from flask import Flask, request

app = Flask(__name__)


def one(text):
    yield text


def same(text):
    yield from one(text)


def rows(text):
    yield {"id": 1, "name": text}


def pairs(text):
    yield "ls", text


@app.get("/a")
def a():
    text = request.args["text"]
    for row in rows(text):
        os.system("ls " + str(row["id"]))  # fine
        os.system("ls " + row["name"])  # problem
    for first, second in pairs(text):
        os.system(first)  # fine
        os.system(second)  # problem
    os.system(next(one(text)))  # problem
    os.system(" ".join(same(text)))  # problem
    return "yes"
"""

PAGE = """import subprocess
from typing import ClassVar

from pydantic import BaseModel


class Page:
    def __init__(self, sort: str, size: int = 5):
        self.sort = sort
        self.size = size


class Search(BaseModel):
    _tool: str = "ls"
    folder: ClassVar[str] = "/srv"
    text: str = ""

    def run(self):
        subprocess.run(f"{self._tool} {self.folder}", shell=True)  # fine
        subprocess.run(f"grep {self.text}", shell=True)  # problem


class Shop:
    def __init__(self, name):
        self.name = name

    def ping(self, host):
        return "ping " + host
"""

DEPENDS = """import subprocess
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request

from pages import Page, Search, Shop

router = APIRouter()


def wanted(host: str):
    return "ping " + host


def fixed(host: str):
    return "ping localhost"


def sent(request: Request):
    return request.query_params["q"]


def deeper(q: str = Depends(sent)):
    return "ping " + q


def shop():
    return Shop("one")


Wanted = Annotated[str, Depends(wanted)]


@router.get("/a")
def a(one: str = Depends(wanted), two: str = Depends(fixed)):
    subprocess.run(one, shell=True)  # problem
    subprocess.run(two, shell=True)  # fine


@router.get("/b")
def b(one: Wanted, two: Annotated[str, Depends(deeper)]):
    subprocess.run(one, shell=True)  # problem
    subprocess.run(two, shell=True)  # problem


@router.get("/c")
def c(page: Page = Depends()):
    subprocess.run(f"ls {page.size}", shell=True)  # fine
    subprocess.run(f"ls {page.sort}", shell=True)  # problem


async def streamed(host: str):
    yield host


class Column:
    def __call__(self, name: str, size: int = 1):
        return {"name": name, "size": size}


@router.get("/f")
def f(host: str = Depends(streamed), column: dict = Depends(Column())):
    subprocess.run("ping " + host, shell=True)  # problem
    subprocess.run(f"ls {column['name']}", shell=True)  # problem
    subprocess.run(f"ls {column['size']}", shell=True)  # fine


@router.get("/e")
def e(search: Search = Depends()):
    search.run()


@router.get("/d")
def d(host: str, shop: Annotated[Shop, Depends(shop)]):
    subprocess.run(shop.name, shell=True)  # fine
    subprocess.run(shop.ping(host), shell=True)  # problem
"""

if __name__ == "__main__":
    unittest.main()
