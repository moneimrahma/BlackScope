"""Where values go in Python: spread arguments, fields of dictionaries, folder checks."""

import unittest

from tests.test_weakness_python import Marked as Base

SPREAD = """import asyncio
import subprocess
from flask import Flask, request

app = Flask(__name__)


def store(folder, name, text):
    with open(folder, "w") as out:  # fine
        out.write(name + text)


def load(folder, name, text):
    with open(name) as out:  # problem
        return out.read() + folder + text


def go(function, *rest):
    return function(*rest)


def show(first, *rest):
    open(first)  # fine
    open(rest[0])  # fine
    open(rest[1])  # problem


@app.route("/a")
def a():
    args = ("/srv/x", request.args["name"], "x")
    store(*args)
    load(*args)
    return ""


@app.route("/b")
def b():
    show("a", "b", request.args["name"])
    return ""


@app.route("/c")
def c():
    more = ("b", request.args["name"])
    show("a", *more)
    return ""


async def d():
    args = ("/srv/x", request.args["name"], "x")
    await asyncio.to_thread(store, *args)


def run(*parts):
    subprocess.run(" ".join(parts), shell=True)  # problem


@app.route("/e")
def e():
    run("ls", request.args["x"])
    return ""


async def relayed():
    args = ("/srv/x", request.args["name"], "x")
    await asyncio.get_running_loop().run_in_executor(None, store, *args)
"""
NAMED = """import os
import requests
import subprocess
from flask import Flask, request

app = Flask(__name__)


class Box(dict):
    def __init__(self, *arg, **kw):
        self.root = kw.get("root")
        self.update({"id": "fixed", "title": None})
        if kw.get("start"):
            self.update(kw["start"])

    def place(self):
        os.mkdir(os.path.join(self.root, self["id"]))  # fine
        open(self["title"])  # problem


@app.post("/box")
def box():
    new = Box(root="/srv", start={"title": request.form["title"]}, url=request.form["url"])
    new.place()
    return ""


def one(name, path):
    open(name)  # fine
    open(path)  # problem


def two(**kw):
    open(kw["name"])  # fine
    open(kw["path"])  # problem
    one(**kw)


@app.post("/two")
def go():
    two(name="a", path=request.form["p"])
    three(name="a", **{"path": request.form["p"]})
    return ""


def three(name, **more):
    open(name)  # fine
    open(more["path"])  # problem


@app.post("/four")
def four():
    options = {"timeout": 3}
    options["url"] = request.form["u"]
    requests.get(**options)  # problem
    requests.get("https://a.example/", **{"params": request.form["u"]})  # fine
    subprocess.run(request.form["u"], **{"shell": True})  # problem
    five(**request.get_json())
    return ""


def five(a, b):
    open(a)  # problem
"""
LISTS = """import ipaddress
import socket
from urllib.parse import urlparse

import requests
from flask import Flask, request

app = Flask(__name__)


def simple(addresses):
    for address in addresses:
        if not ipaddress.ip_address(address).is_global:
            raise ValueError("no")


def two(addresses):
    parsed = [ipaddress.ip_address(address) for address in addresses]
    for address in parsed:
        if not address.is_global:
            raise ValueError("no")


def three(addresses):
    parsed = [ipaddress.ip_address(address) for address in addresses]
    for address in [*parsed, *(a.ipv4_mapped for a in parsed if a.version == 6)]:
        if address and not address.is_global:
            raise ValueError("no")


def lookup(host):
    infos = socket.getaddrinfo(host, None)
    return [i[4][0] for i in infos if i[0] == socket.AF_INET], [i[4][0] for i in infos if i[0] == socket.AF_INET6]


def one_list(host):
    return [i[4][0] for i in socket.getaddrinfo(host, None)]


@app.get("/1")
def a1():
    url = request.args["url"]
    parsed = urlparse(url)
    four = one_list(parsed.hostname)
    simple(four)
    return requests.get(url).text  # fine


@app.get("/2")
def a2():
    url = request.args["url"]
    parsed = urlparse(url)
    four = one_list(parsed.hostname)
    two(four)
    return requests.get(url).text  # fine


@app.get("/3")
def a3():
    url = request.args["url"]
    parsed = urlparse(url)
    four = one_list(parsed.hostname)
    three(four)
    return requests.get(url).text  # fine


@app.get("/4")
def a4():
    url = request.args["url"]
    parsed = urlparse(url)
    four, six = lookup(parsed.hostname)
    simple(four + six)
    return requests.get(url).text  # fine


@app.get("/5")
def a5():
    url = request.args["url"]
    parsed = urlparse(url)
    four, six = lookup(parsed.hostname)
    two(four + six)
    return requests.get(url).text  # fine


@app.get("/6")
def a6():
    url = request.args["url"]
    parsed = urlparse(url)
    four, six = lookup(parsed.hostname)
    three(four + six)
    return requests.get(url).text  # fine
"""
CHECKS = """import ipaddress
import os
import socket
from pathlib import Path
from urllib.parse import urlparse

import requests
from flask import Flask, request

app = Flask(__name__)
FOLDER = "/srv/photos"
LOCAL = os.environ.get("LOCAL") == "yes"


def public(url):
    host = urlparse(url).hostname
    if not LOCAL:
        for info in socket.getaddrinfo(host, None):
            if ipaddress.ip_address(info[4][0]).is_private:
                raise ValueError("no")
    return True


def each(url):
    if isinstance(url, str):
        return public(url)
    elif isinstance(url, list):
        return all(each(one) for one in url)
    return False


def begins(path):
    if not path.startswith(FOLDER):
        raise ValueError("no")


@app.get("/a")
def a():
    url = request.args["url"]
    public(url)
    requests.get(url)  # fine
    return ""


@app.get("/b")
def b():
    url = request.args["url"]
    if each(url):
        requests.get(url)  # fine
    return ""


@app.get("/c")
def c():
    urls = request.get_json()
    if not isinstance(urls, list):
        return requests.get(urls).text  # problem
    if isinstance(urls, str):
        return ""
    for url in urls:
        requests.get(url)  # problem
    return ""


@app.get("/d")
def d():
    path = os.path.join(FOLDER, request.args["name"])
    begins(path)
    open(path)  # problem
    path = os.path.realpath(path)
    begins(path)
    open(path)  # fine


@app.get("/e")
def e():
    path = os.path.join(FOLDER, request.args["name"])
    if os.path.commonpath([FOLDER, path]) == FOLDER:
        open(path)  # problem
    if os.path.commonpath([FOLDER, os.path.abspath(path)]) == FOLDER:
        open(path)  # fine
    full = os.path.normpath(path)
    assert os.path.commonpath([FOLDER, full]) == FOLDER
    open(full)  # fine


@app.get("/f")
def f():
    path = Path(FOLDER) / request.args["name"]
    if Path(FOLDER) in path.parents:
        path.unlink()  # problem
    if path.is_relative_to(FOLDER):
        path.unlink()  # problem
    path = path.resolve()
    if Path(FOLDER) in path.parents:
        path.unlink()  # fine
    if path.is_relative_to(FOLDER):
        path.unlink()  # fine
    path.unlink()  # problem
"""

LITTLE = """import os
import re
import sqlite3
import subprocess

import readers
import requests
from flask import Flask, abort, request

app = Flask(__name__)
FOLDER = "/srv/photos"
LOCAL = os.environ.get("LOCAL")
KNOWN = {"a": "/srv/a"}


@app.get("/a")
def a():
    path = os.path.join(FOLDER, request.args["name"])
    if not path.startswith(FOLDER):
        abort(400)
    open(os.path.abspath(path))  # problem


def inner(path):
    open(os.path.abspath(path))  # problem


def outer(path):
    if path.startswith(FOLDER):
        inner(path)


@app.get("/b")
def b():
    outer(os.path.join(FOLDER, request.args["name"]))
    outer("/srv/photos/a")


@app.get("/c")
def c():
    name = request.args["name"]
    if request.args.get("careful"):
        if ".." in name or name.startswith("/"):
            abort(400)
    open(name)  # problem


@app.get("/d")
def d():
    name = request.args["name"]
    if False:
        if ".." in name:
            abort(400)
    open(name)  # problem


@app.get("/e")
def e():
    name = request.args["name"]
    if not LOCAL:
        if ".." in name or name.startswith("/"):
            abort(400)
    open(name)  # fine


@app.get("/f")
def f():
    card = readers.parse(request.args["card"])
    open(card.name)  # problem
    open(card["name"])  # problem


def every(*commands):
    subprocess.run(" ".join(commands), shell=True)  # problem


@app.get("/g")
def g():
    every(*("ls", "-l"), *(request.args["place"],))


@app.get("/h")
def h():
    urls = [request.args["url"]]
    if isinstance(urls, list):
        requests.get(urls[0])  # problem
    body = request.get_data()
    if isinstance(body, bytes):
        open(body)  # problem
    if not isinstance(body, str):
        open(body)  # problem


@app.get("/i")
def i():
    full = os.path.abspath(request.args["path"])
    if os.path.commonpath([FOLDER, full]) == "/":
        open(full)  # problem
    if os.path.commonpath([FOLDER, full]) == FOLDER:
        open(full)  # fine


@app.get("/j")
def j():
    name = request.args["name"]
    open(name.split(".", 1)[1])  # problem
    open(name.rsplit(".", 1)[1])  # problem
    open("/srv/photos/x." + name.rsplit(".", 1)[1])  # fine
    open("/srv/photos/x" + os.path.splitext(name)[1])  # fine


def read(table, key):
    if table.get(key):
        open(key)  # problem


@app.post("/k")
def k():
    read(request.get_json(), request.args["key"])
    key = request.args["key"]
    if KNOWN.get(key):
        open(key)  # fine


@app.get("/l")
def last():
    name = request.args["name"]
    db = sqlite3.connect("shop.db")
    same = re.sub(r"[']", "'", name)
    db.execute("SELECT * FROM t WHERE name = '" + same + "'")  # problem
    none = re.sub(r"[']", "", name)
    db.execute("SELECT * FROM t WHERE name = '" + none + "'")  # fine
    db.execute('SELECT * FROM t WHERE name = "' + none + '"')  # problem
    db.execute("SELECT * FROM t WHERE id = " + none)  # problem
"""
KINDS = """from pathlib import Path
from uuid import UUID

from flask import Flask, request, send_file

app = Flask(__name__)
SHELF = Path("/srv/shelf")


def there(path):
    path = path if isinstance(path, Path) else Path(path)
    return path.exists()


@app.get("/a")
def a():
    path = str(SHELF / request.args["name"])
    if not there(path):
        return ""
    return send_file(path)  # problem


@app.get("/b")
def b():
    path = SHELF / request.args["name"]
    if not isinstance(path, Path):
        return ""
    return send_file(path)  # problem


@app.get("/c")
def c():
    name = request.get_json()["name"]
    if not isinstance(name, (int, UUID)):
        return ""
    return send_file(SHELF / name)  # fine


@app.get("/d")
def d():
    path = (SHELF / request.args["name"]).resolve()
    if not path.is_relative_to(request.args["base"]):
        return ""
    return send_file(path)  # problem
"""
HOME = """import os
import re
import subprocess

from flask import Flask, request

from shop import config

app = Flask(__name__)
DEBUG = os.environ.get("DEBUG")
LOCAL = os.environ.get("LOCAL")
STAGE = os.environ.get("STAGE")
PRODUCTS_LISTED = os.environ.get("PRODUCTS_LISTED")


@app.post("/a")
def a():
    name = request.form["name"]
    if DEBUG:
        if not re.fullmatch("[a-z]+", name):
            return ""
    subprocess.run("ring " + name, shell=True)  # problem


@app.post("/b")
def b():
    name = request.form["name"]
    if not LOCAL:
        if not re.fullmatch("[a-z]+", name):
            return ""
    subprocess.run("ring " + name, shell=True)  # fine


@app.post("/c")
def c():
    name = request.form["name"]
    if STAGE != "production":
        if not re.fullmatch("[a-z]+", name):
            return ""
    subprocess.run("ring " + name, shell=True)  # problem


@app.post("/d")
def d():
    name = request.form["name"]
    if STAGE == "production":
        if not re.fullmatch("[a-z]+", name):
            return ""
    subprocess.run("ring " + name, shell=True)  # fine


@app.post("/e")
def e():
    name = request.form["name"]
    if STAGE not in ("production",):
        if not re.fullmatch("[a-z]+", name):
            return ""
    subprocess.run("ring " + name, shell=True)  # problem


@app.post("/f")
def f():
    name = request.form["name"]
    if not PRODUCTS_LISTED:
        if not re.fullmatch("[a-z]+", name):
            return ""
    subprocess.run("ring " + name, shell=True)  # fine


@app.post("/g")
def g():
    name = request.form["name"]
    if DEBUG == False:
        if not re.fullmatch("[a-z]+", name):
            return ""
    subprocess.run("ring " + name, shell=True)  # fine


@app.post("/h")
def h():
    name = request.form["name"]
    if DEBUG and not PRODUCTS_LISTED:
        if not re.fullmatch("[a-z]+", name):
            return ""
    subprocess.run("ring " + name, shell=True)  # problem


@app.post("/i")
def i():
    name = request.form["name"]
    if config.debugMode:
        if not re.fullmatch("[a-z]+", name):
            return ""
    subprocess.run("ring " + name, shell=True)  # problem


@app.post("/j")
def j():
    name = request.form["name"]
    if not config.isProduction:
        if not re.fullmatch("[a-z]+", name):
            return ""
    subprocess.run("ring " + name, shell=True)  # problem


@app.post("/k")
def k():
    name = request.form["name"]
    if config.isProduction:
        if not re.fullmatch("[a-z]+", name):
            return ""
    subprocess.run("ring " + name, shell=True)  # fine


@app.post("/l")
def l():
    name = request.form["name"]
    if STAGE == "dev-local":
        if not re.fullmatch("[a-z]+", name):
            return ""
    subprocess.run("ring " + name, shell=True)  # problem
"""
LONG = """import re
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.post("/a")
def a():
    found = re.match("(LONG|.*)", request.form["name"])
    subprocess.run("ring " + found.group(1), shell=True)  # problem


@app.post("/b")
def b():
    name = request.form["name"]
    if not re.fullmatch("(?:LONG|.*)", name):
        return ""
    subprocess.run("ring " + name, shell=True)  # problem
""".replace("LONG", "a" * 210)
CUT = """import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.post("/a")
def a():
    first = request.form["name"].split(".", 1)
    table = max(first) if len(first) == 1 else first[1]
    second = table.split("/", 1)
    subprocess.run("ring " + second[0], shell=True)  # problem
"""
COUNTED = """import re

from psycopg2 import connect
from flask import Flask, request

app = Flask(__name__)


db = connect()


def ask(text):
    return db.cursor().execute("SELECT * FROM birds WHERE name = '" + text + "'")


@app.get("/a")
def a():
    return ask(re.sub("[']", "", request.args["name"]))  # fine


@app.get("/b")
def b():
    name = re.sub("[']", "", request.args["name"], 1)
    return db.cursor().execute("SELECT * FROM birds WHERE name = '" + name + "'")  # problem


@app.get("/c")
def c():
    mark = "" if app.debug else request.args["mark"]
    name = re.sub("[']", mark, request.args["name"])
    return db.cursor().execute("SELECT * FROM birds WHERE name = '" + name + "'")  # problem


@app.get("/d")
def d():
    name = request.args["name"].replace("'", "''", 1)
    return db.cursor().execute("SELECT * FROM birds WHERE name = '" + name + "'")  # problem


@app.get("/e")
def e():
    name = request.args["name"].replace("'", "''")
    return db.cursor().execute("SELECT * FROM birds WHERE name = '" + name + "'")  # fine
"""


class Places(unittest.TestCase):
    check = Base.check

    def test_spread_arguments_keep_their_places(self):
        self.check({"app.py": SPREAD})

    def test_named_arguments_and_fields_of_a_dictionary(self):
        self.check({"app.py": NAMED})

    def test_addresses_in_lists_that_are_put_together(self):
        self.check({"app.py": LISTS})

    def test_folders_switches_and_types(self):
        self.check({"app.py": CHECKS})

    def test_checks_that_prove_too_little(self):
        self.check({"app.py": LITTLE})
        self.check({"app.py": COUNTED})
        self.check({"app.py": KINDS})
        self.check({"app.py": HOME})
        self.check({"app.py": CUT})
        self.check({"app.py": LONG})

    def test_models_that_hold_each_other(self):
        parts = ["from pydantic import BaseModel"]
        for number in range(40):
            others = "".join(f"    f{n}: 'M{n}'\n" for n in range(40))
            parts.append(f"class M{number}(BaseModel):\n{others}")
        app = """import subprocess
from fastapi import FastAPI

from models import M0

app = FastAPI()


@app.post("/a")
def a(sent: M0, name: str):
    subprocess.run("ring " + name, shell=True)  # problem
"""
        self.check({"models.py": "\n\n".join(parts), "app.py": app})


del Base

if __name__ == "__main__":
    unittest.main()
