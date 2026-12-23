"""Checks that a program makes itself, and templates, in small fictional programs.

A line that says found, check or fine has to come out like that. problem is either of the
first two.
"""

import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from blackscope import weakness_flow, weakness_scan
from blackscope.weakness_flow import ADMIN, Flow
from blackscope.weakness_python_rules import RULES
from tests.apart import setUpModule  # noqa: F401

SAID = re.compile(r"(?:#|\{#) (found|check|problem|fine)\b")
CHECKED = r"""import ipaddress
import socket
from urllib.parse import urlparse

import requests
from flask import Flask, request

app = Flask(__name__)


def _address_ok(address):
    return ipaddress.ip_address(address).is_global


def resolved(url, check):
    host = urlparse(url).hostname
    for entry in socket.getaddrinfo(host, None):
        if not check(entry[4][0]):
            return False
    return True


def every(url, check=_address_ok):
    host = urlparse(url).hostname
    return all(check(entry[4][0]) for entry in socket.getaddrinfo(host, None))


@app.post("/a")
def a():
    url = request.form["u"]
    if not resolved(url, check=_address_ok):
        return ""
    requests.get(url)  # fine


@app.post("/b")
def b():
    url = request.form["u"]
    if not every(url):
        return ""
    requests.get(url)  # fine


def plain(url):
    host = urlparse(url).hostname
    for entry in socket.getaddrinfo(host, None):
        if not _address_ok(entry[4][0]):
            return False
    return True


def listed(url):
    host = urlparse(url).hostname
    return all(_address_ok(entry[4][0]) for entry in socket.getaddrinfo(host, None))


@app.post("/e")
def e():
    url = request.form["u"]
    if not plain(url):
        return ""
    requests.get(url)  # fine


@app.post("/f")
def f():
    url = request.form["u"]
    if not listed(url):
        return ""
    requests.get(url)  # fine


@app.post("/g")
def g():
    url = request.form["u"]
    parts = url.split("/")
    if not _address_ok(parts[3]):
        return ""
    requests.get(url)  # problem
"""
HANDED = r"""import ipaddress
import socket
from urllib.parse import urlparse

import requests
from flask import Flask, request

app = Flask(__name__)


def _address_ok(address):
    return ipaddress.ip_address(address).is_global


def resolved(url, check):
    host = urlparse(url).hostname
    for entry in socket.getaddrinfo(host, None):
        if not check(entry[4][0]):
            return False
    return True


@app.post("/a")
def a():
    url = request.form["u"]
    if not resolved(url, _address_ok):
        return ""
    requests.get(url)  # fine


"""
NAMED_ADDRESS = r"""import ipaddress
import socket
from urllib.parse import urlparse

import requests
from flask import Flask, request

app = Flask(__name__)


def one(url):
    host = urlparse(url).hostname
    if not host:
        return False
    for entry in socket.getaddrinfo(host, None):
        address = ipaddress.ip_address(entry[4][0])
        if not address.is_global:
            return False
    return True


def two(url):
    host = urlparse(url).hostname
    for entry in socket.getaddrinfo(host, None):
        address = ipaddress.ip_address(entry[4][0])
        if not address.is_global:
            return False
    return True


def three(url):
    host = urlparse(url).hostname
    if not host:
        return False
    for entry in socket.getaddrinfo(host, None):
        if not ipaddress.ip_address(entry[4][0]).is_global:
            return False
    return True


def four(url):
    host = urlparse(url).hostname
    if not host:
        return False
    for entry in socket.getaddrinfo(host, None):
        address = ipaddress.ip_address(entry[4][0])
        if address.is_private or address.is_loopback:
            return False
    return True


@app.post("/a")
def a():
    url = request.form["u"]
    if one(url):
        requests.get(url)  # fine
    if two(url):
        requests.get(url)  # fine
    if three(url):
        requests.get(url)  # fine
    if four(url):
        requests.get(url)  # fine
    if not one(url):
        return ""
    requests.get(url)  # fine
"""
FOLDERS = r"""import uuid
from pathlib import Path
from fastapi import FastAPI
from fastapi.responses import FileResponse

CLIENT = Path(__file__).parent / "client"
app = FastAPI()


@app.get("/a/{file:path}")
def a(file: str):
    try:
        (CLIENT / file).resolve().relative_to(CLIENT.resolve())
    except ValueError:
        return FileResponse(CLIENT / "index.html")
    return FileResponse(CLIENT / file)  # fine


@app.get("/b/{file:path}")
def b(file: str):
    path = (CLIENT / file).resolve()
    try:
        path.relative_to(CLIENT.resolve())
    except ValueError:
        return FileResponse(CLIENT / "index.html")
    return FileResponse(path)  # fine


@app.get("/c/{file:path}")
def c(file: str):
    path = CLIENT / file
    try:
        path.resolve().relative_to(CLIENT.resolve())
    except ValueError:
        return FileResponse(CLIENT / "index.html")
    return FileResponse(path)  # fine


@app.get("/d/{file:path}")
def d(file: str):
    try:
        CLIENT.joinpath(file).resolve().relative_to(CLIENT.resolve())
    except ValueError:
        return FileResponse(CLIENT / "index.html")
    return FileResponse(CLIENT / file)  # fine


@app.get("/e/{file:path}")
def e(file: str):
    try:
        CLIENT.joinpath(file).relative_to(CLIENT)
    except ValueError:
        return FileResponse(CLIENT / "index.html")
    return FileResponse(CLIENT / file)  # problem


@app.get("/f/{file:path}")
def f(file: str):
    try:
        CLIENT.joinpath(file).resolve().relative_to(CLIENT.resolve())
    except ValueError:
        pass
    return FileResponse(CLIENT / file)  # problem


@app.get("/g/{file:path}")
def g(file: str):
    if not (CLIENT / file).resolve().is_relative_to(CLIENT.resolve()):
        return ""
    return FileResponse(CLIENT / file)  # fine


@app.get("/h/{file:path}")
def h(file: str):
    if not (CLIENT / file).is_relative_to(CLIENT):
        return ""
    return FileResponse(CLIENT / file)  # problem


@app.get("/i/{file:path}")
def i(file: str):
    try:
        uuid.UUID(file)
    except ValueError:
        return ""
    return FileResponse(CLIENT / file)  # fine


@app.get("/j/{file:path}")
def j(file: str):
    try:
        number = int(file)
    except ValueError:
        number = 0
    return FileResponse(CLIENT / file)  # problem


@app.get("/k/{file:path}")
def k(file: str):
    path = CLIENT / file
    shown = path.resolve().relative_to(CLIENT.resolve())
    log(shown)
    return FileResponse(path)  # fine


@app.get("/l/{file:path}")
def l(file: str):
    path = CLIENT / file
    isinstance(file, int)
    return FileResponse(path)  # problem


@app.get("/m/{file:path}")
def m(file: str, base: str):
    path = (CLIENT / file).resolve()
    path.relative_to(base)
    return FileResponse(path)  # problem
"""
KEYWORDS = r"""import sqlite3
from flask import Flask, request

app = Flask(__name__)
con = sqlite3.connect("shop.db")


def insert(con, **fields):
    fields["user_id"] = 1
    con.execute(f"INSERT INTO links ({', '.join(fields)}) VALUES ({', '.join('?' * len(fields))})", tuple(fields.values()))  # fine


def second(con, **fields):
    con.execute(f"INSERT INTO links ({', '.join(fields)})")  # problem


def third(con, **fields):
    con.execute(f"INSERT INTO links ({', '.join(fields)})")  # fine


@app.post("/new")
def new():
    title = request.form.get("title", "").strip()
    extra = {"color": request.form.get("color", ""), "note": request.form.get("note", "")}
    insert(con, title=title, url="a", **extra)
    second(con, **request.form)
    third(con, title=title)
    return ""


def loops(**fields):
    text, more, all, last = "", "", "", ""
    for name in fields:
        text += name
    for name, value in fields.items():
        more += name
        all += value
    con.execute("INSERT INTO links " + text)  # fine
    con.execute("INSERT INTO links " + all)  # problem
    con.execute("INSERT INTO links " + ",".join(fields.values()))  # problem
    con.execute("INSERT INTO links " + ",".join(fields.keys()))  # fine
    con.execute("INSERT INTO links " + ",".join(f"{k} = ?" for k in fields))  # fine
    con.execute("INSERT INTO links " + ",".join(k for k, v in fields.items()))  # fine
    con.execute("INSERT INTO links " + ",".join(sorted(fields)))  # fine
    con.execute("INSERT INTO links " + ",".join(list(fields.keys())))  # fine
    con.execute("INSERT INTO links " + more)  # fine


@app.post("/loops")
def go():
    loops(title=request.form["t"], url="b")
    names = [request.form["a"], "b"]
    con.execute("INSERT INTO links " + ",".join(names))  # problem
    for name in names:
        con.execute("INSERT INTO links " + name)  # problem
    for name in request.form:
        con.execute("INSERT INTO links " + name)  # problem
    con.execute("INSERT INTO links " + ",".join(request.get_json()))  # problem
    con.execute("INSERT INTO links " + ",".join(request.form.getlist("a")))  # problem
    con.execute("INSERT INTO links " + ",".join(x.strip() for x in names))  # problem
    return ""
"""
DOUBTS = r"""import subprocess

import requests
import yaml
from flask import Flask, request

from birdhouse import valid_host

app = Flask(__name__)


def check_url(url):
    return url.startswith("http")


def is_blocked(url):
    return "internal" in url


def clean_name(name):
    return name.strip()


@app.post("/a")
def a():
    url = request.form["u"]
    if not check_url(url):
        return ""
    requests.get(url)  # check


@app.post("/b")
def b():
    url = request.form["u"]
    if is_blocked(url):
        return ""
    requests.get(url)  # check


@app.post("/c")
def c():
    url = request.form["u"]
    if not valid_host(url):
        return ""
    requests.get(url)  # check


@app.post("/d")
def d():
    open(clean_name(request.form["u"]))  # check


@app.post("/e")
def e():
    pass
    data = yaml.safe_load(request.data)
    requests.get(data["url"])  # found


@app.post("/f")
def f():
    name = request.form["name"]
    other = request.form["other"]
    if not check_url(other):
        return ""
    subprocess.run("ls " + name, shell=True)  # found


@app.post("/g")
def g():
    checkout(request.form["u"])
    if not request.form.validate():
        return ""
    requests.get(request.form["u"])  # check
"""
LOADED = r"""import json
import requests
import yaml
from flask import Flask, request

app = Flask(__name__)


@app.post("/a")
def a():
    data = json.loads(request.data)
    requests.get(data["url"])  # found


@app.post("/b")
def b():
    data = yaml.safe_load(request.data)
    requests.get(data["url"])  # found


@app.post("/c")
def c():
    data = yaml.safe_load(request.form["x"])
    requests.get(data["url"])  # found


@app.post("/d")
def d():
    data = yaml.safe_load(request.form["x"])
    requests.get(data)  # found


@app.post("/e")
def e():
    data = yaml.load(request.form["x"], Loader=yaml.SafeLoader)
    requests.get(data["url"])  # found
"""
LENGTHS = r"""from flask import request, Flask
app = Flask(__name__)

@app.get("/a")
def a():
    found = request.args.getlist("a")
    if len(found) == 1:
        return ""
    text = ""
    for leaf in found:
        text += f"<li>{leaf}</li>"
    return text  # problem


@app.get("/b")
def b():
    found = request.args.getlist("a")
    text = ""
    for leaf in found:
        text += f"<li>{leaf}</li>"
    return text  # problem


@app.get("/c")
def c():
    found = request.args.getlist("a")
    if len(found) == 1:
        return ""
    return "<b>" + found[0]  # problem


@app.get("/d")
def d():
    found = request.args.get("a")
    if len(found) == 1:
        return ""
    return "<b>" + found  # problem
"""
PAGES = r"""from flask import Flask, render_template, request

app = Flask(__name__)


@app.get("/a")
def a():
    return render_template("shop/a.html", about=request.args.get("about"), rows=[request.args])


@app.get("/b")
def b():
    return render_template("shop/safe.html", about=request.args["about"])
"""
RECORDS = r"""from nodes.models import TreeNode
from django.utils.html import escape
from django.db import models
from django.shortcuts import render


class Plan(models.Model):
    name = models.TextField()

    def tree(self):
        text = ""
        for plan in Plan.objects.all():
            text += f"<li>{plan.name}</li>"
        return text  # problem

    def count(self):
        return f"<li>{self.pk}</li>"  # fine


def page(request):
    return render(request, "shop/c.html", {"q": request.GET["q"], "plan": Plan.objects.get(pk=1)})


class Leaf(TreeNode):
    title = models.CharField(max_length=9)

    def around(self):
        leaf = Leaf.objects.with_tree_fields().get(pk=self.pk)
        return leaf.ancestors(include_self=True).first().descendants(include_self=True)

    def menu(self):
        text = ""
        found = self.around()
        if len(found) == 1:
            return ""
        for leaf in found:
            text += f"<li>{leaf.title}</li>"
        return text  # problem

    def safe_menu(self):
        text = ""
        for leaf in self.around():
            title = escape(leaf.title)
            text += f"<li>{title}</li>"
        return text  # fine
"""
PAGE_A = r"""<html>
<div>{{ about }}</div> {# fine #}
<div>{{ about | safe }}</div> {# problem #}
{% include "shop/part.html" %}
{% for row in rows %}
  <p>{{ row.name|safe }}</p> {# problem #}
  <p>{{ row.name|e|safe }}</p> {# fine #}
{% endfor %}
{% raw %}{{ about|safe }}{% endraw %} {# fine #}
"""
PAGE_PART = r"""<b>{{ about|default("x")|safe }}</b> {# problem #}
"""
PAGE_SAFE = r"""<b>{{ about|escape }}</b> {# fine #}
"""
PAGE_C = r"""{% autoescape off %}
<b>{{ q }}</b> {# problem #}
{% endautoescape %}
<b>{{ q }}</b> {# fine #}
{{ plan.tree|safe }} {{ plan.count|safe }}
"""
PAGE_LEAF = r"""{{ leaf.menu|safe }}{{ leaf.safe_menu|safe }}
"""
ALLOW = r"""import pickle

from flask import Flask, abort, request

import requests
import settings

app = Flask(__name__)


@app.post("/a")
def a():
    enabled = settings.ALLOW_PICKLE_FILES.get()
    app.logger.info(enabled)
    return pickle.loads(request.data)  # found


@app.post("/b")
def b():
    if not settings.ALLOW_PICKLE_FILES.get():
        abort(403)
    return pickle.loads(request.data)  # check


@app.post("/c")
def c():
    if not settings.ALLOW_PICKLE_FILES.get():
        app.logger.info("not allowed")
    return pickle.loads(request.data)  # found


@app.post("/d")
def d():
    if settings.ALLOW_PICKLE_FILES:
        return pickle.loads(request.data)  # check
    return pickle.loads(request.data)  # found


@app.post("/e")
def e():
    enabled = settings.ALLOW_PICKLE_FILES.get()
    if not enabled and not settings.at_home():
        raise ValueError
    return pickle.loads(request.data)  # check


@app.post("/f")
def f():
    url = request.form["url"]
    if settings.allow_localhost:
        return requests.get(url, timeout=3).text  # check
    return requests.get(url, timeout=3).text  # found
"""
WHOLE = r"""import nh3
from django.forms import CharField
from django.shortcuts import render
from django.utils.safestring import mark_safe
from flask import Flask, render_template, request as asked

app = Flask(__name__)


@app.get("/a")
def a():
    return render_template("a.html", **asked.args)


@app.get("/b")
def b():
    given = {"title": asked.args["title"]}
    return render_template("b.html", **given)


@app.get("/c")
def c():
    return render_template("c.html", note=asked.args["note"])


def d(request):
    return render(request, "d.html", request.GET)


def shown(context):
    return render_template("e.html", **context)


@app.get("/e")
def e():
    return shown(asked.args)


@app.get("/f")
def f():
    return shown({"name": asked.args["name"], "part": 3})


def g(request):
    return mark_safe(CharField().clean(request.GET["q"]))  # check


def h(request):
    return mark_safe(nh3.clean(request.GET["q"]))  # fine
"""
TWICE = r"""from flask import Flask, abort, request

from shop import db

app = Flask(__name__)


@app.get("/a")
def a():
    try:
        room = int(request.args["room"])
    except ValueError:
        room = request.args["room"]
    return db.execute(f"SELECT * FROM rooms WHERE id = {room}").fetchall()  # found


@app.get("/b")
def b():
    try:
        room = int(request.args["room"])
    except ValueError:
        abort(400)
    return db.execute(f"SELECT * FROM rooms WHERE id = {room}").fetchall()  # fine


@app.get("/c")
def c():
    if request.args["room"].isdigit():
        app.logger.info("a number")
    room = request.args["room"]
    return db.execute(f"SELECT * FROM rooms WHERE id = {room}").fetchall()  # found


@app.get("/d")
def d():
    if not request.args["room"].isdigit():
        abort(400)
    room = request.args["room"]
    return db.execute(f"SELECT * FROM rooms WHERE id = {room}").fetchall()  # fine
"""
WHOLE_PAGES = {
    "a.html": "<b>{{ q|safe }}</b>{# found #}",
    "b.html": "<b>{{ name|safe }}</b>{# fine #}",
    "c.html": "<b>{{ name|safe }}</b>{# fine #}",
    "d.html": "<b>{{ q|safe }}</b>{# found #}",
    "e.html": "<b>{{ part|safe }}</b>{# found #}",
}
ADMIN_API = r"""from typing import Annotated

import httpx
from fastapi import APIRouter, Depends, FastAPI
from pydantic import BaseModel

from users import get_admin_user, get_current_user, User

app = FastAPI()
router = APIRouter()


class Server(BaseModel):
    url: str


@app.post("/try")
async def attempt(server: Server, user=Depends(get_admin_user)):
    async with httpx.AsyncClient() as client:
        return (await client.get(server.url)).text  # check


@app.post("/probe")
async def probe(server: Server, user: Annotated[User, Depends(get_admin_user)]):
    return await reach(server.url)


async def reach(url):
    async with httpx.AsyncClient() as client:
        return (await client.get(url)).text  # check


@app.post("/mine")
async def mine(server: Server, user=Depends(get_current_user)):
    async with httpx.AsyncClient() as client:
        return (await client.get(server.url)).text  # found


@router.post("/all", dependencies=[Depends(get_admin_user)])
async def everyone(server: Server):
    async with httpx.AsyncClient() as client:
        return (await client.get(server.url)).text  # check
"""
ADMIN_USERS = r"""class User:
    role = "member"


async def get_current_user() -> User: ...


async def get_admin_user() -> User: ...
"""
ADMIN_PAGES = r"""import os

from flask import Blueprint, Flask, request
from flask_login import login_required

from rights import admin_required, roles_required

app = Flask(__name__)


@app.get("/folders")
@login_required
@admin_required
def folders():
    return {"names": os.listdir(request.args["path"])}  # check


@app.get("/files")
@login_required
def files():
    return {"names": os.listdir(request.args["path"])}  # found


admin = Blueprint("admin", __name__, url_prefix="/admin")


@admin.route("/admin/logs")
@login_required
def logs(kind="admin"):
    return {"names": os.listdir(request.args["path"])}  # found


@admin.route("/logs")
@roles_required("admin")
def more():
    return {"names": os.listdir(request.args["path"])}  # check


@admin.route("/choose")
@admin_required
def choose():
    return chooser()


def chooser():
    return {"names": os.listdir(request.args["path"])}  # check


@admin.route("/pick")
@admin_required
def pick():
    return picker()


@admin.route("/pick/mine")
def pick_mine():
    return picker()


def picker():
    return {"names": os.listdir(request.args["path"])}  # found
"""
SEARCHED = r"""import os

from flask import Flask, abort, request

from shelf import shelf

app = Flask(__name__)


@app.get("/a")
def a():
    kind = request.args["kind"]
    if not shelf.get_format(kind.upper()):
        abort(404)
    return open(os.path.join("/srv", kind)).read()  # check


@app.get("/b")
def b():
    kind = request.args["kind"].lower()
    known = shelf.find_format(3, kind.upper())
    if known:
        return open(os.path.join("/srv", "a." + kind)).read()  # check
    return ""


@app.get("/c")
def c():
    kind = request.args["kind"].split(".")[0]
    known = shelf.lookup_kind(3, kind.upper())
    if known:
        return give(kind)
    return ""


def give(kind):
    return open(os.path.join("/srv", "a." + kind)).read()  # check
"""
THERE = r"""import os
from pathlib import Path

from flask import Flask, abort, request

from shelf import Book

app = Flask(__name__)


def _exists(path):
    return Path(path).exists()


def file_there(path):
    return os.path.isfile(path) and os.access(path, os.R_OK)


def exists_in_shelf(name):
    return Book.query.filter_by(name=name).first() is not None


@app.get("/a")
def a():
    path = os.path.join("/srv", request.args["name"])
    if not os.path.exists(path):
        abort(404)
    return open(path).read()  # found


@app.get("/b")
def b():
    path = os.path.join("/srv", request.args["name"])
    if not _exists(path):
        abort(404)
    return open(path).read()  # found


@app.get("/c")
def c():
    path = os.path.join("/srv", request.args["name"])
    if not Path(path).exists():
        abort(404)
    return open(path).read()  # found


@app.get("/d")
def d():
    path = os.path.join("/srv", request.args["name"])
    if not file_there(path):
        abort(404)
    return open(path).read()  # found


@app.get("/e")
def e():
    name = request.args["name"]
    if not exists_in_shelf(name):
        abort(404)
    return open(os.path.join("/srv", name)).read()  # check


@app.get("/f")
def f():
    path = Path("/srv") / request.args["name"]
    if path.is_file():
        return path.read_text()  # found
    abort(404)
"""
MODELS = r"""from fastapi import FastAPI, Request
from pydantic import BaseModel, field_validator, model_validator
from sqlalchemy import text

from base import engine

app = FastAPI()


class Order(BaseModel):
    by: str | None = None
    note: str | None = None

    @model_validator(mode="before")
    @classmethod
    def known(cls, values):
        if values.get("by") not in cls.model_fields:
            raise ValueError("no such field")
        return values

    def sql(self):
        return f"ORDER BY {self.by}"


class Plain(BaseModel):
    by: str | None = None

    def sql(self):
        return f"ORDER BY {self.by}"


class Trimmed(BaseModel):
    by: str
    place: str

    @field_validator("by")
    @classmethod
    def trim(cls, value):
        return value.strip()

    @field_validator("place")
    @classmethod
    def look(cls, value):
        if len(value.split("/")) > 1:
            raise ValueError("no")
        return value


@app.get("/a")
async def a(request: Request, by: str):
    order = Order(by=by)
    # fine: the same question is asked at /c
    return engine.execute(text(f"SELECT * FROM rooms {order.sql()}")).all()


@app.get("/b")
async def b(request: Request, by: str):
    order = Plain(by=by)
    return engine.execute(text(f"SELECT * FROM rooms {order.sql()}")).all()  # found


@app.post("/c")
async def c(order: Order):
    return engine.execute(text(f"SELECT * FROM rooms {order.sql()}")).all()  # check


@app.post("/d")
async def d(order: Plain):
    return engine.execute(text(f"SELECT * FROM rooms {order.sql()}")).all()  # found


@app.post("/e")
async def e(order: Trimmed):
    return engine.execute(text(f"SELECT * FROM rooms ORDER BY {order.by}")).all()  # found


@app.post("/f")
async def f(order: Trimmed):
    return engine.execute(text(f"SELECT * FROM {order.place}")).all()  # check
"""
INNER = r"""import os

from django.http import HttpResponse

from settings import config


class Holder:
    pass


def fill(holder, request):
    def store():
        holder.note = request.GET["note"]

    store()


def a(request):
    holder = Holder()
    fill(holder, request)
    os.system("note " + holder.note)  # problem


def b(request):
    if request.GET.get("x"):
        config.command = request.GET["command"]
    os.system("note " + config.command)  # problem
"""
NO_ADMINS = r"""import requests
from flask import Flask, request

from rights import Role, admin_or_member_required, deny_admin, log_to, roles_required

app = Flask(__name__)


@app.get("/a")
@deny_admin
def a():
    return requests.get(request.args["u"], timeout=3).text  # found


@app.get("/b")
@log_to("admin")
def b():
    return requests.get(request.args["u"], timeout=3).text  # found


@app.get("/c")
@roles_required("admin")
def c():
    return requests.get(request.args["u"], timeout=3).text  # check


@app.get("/d")
@roles_required("member", "admin")
def d():
    return requests.get(request.args["u"], timeout=3).text  # found


@app.get("/e")
@roles_required(["member", "admin"])
def e():
    return requests.get(request.args["u"], timeout=3).text  # found


@app.get("/f")
@roles_required(Role.MEMBER, Role.ADMIN)
def f():
    return requests.get(request.args["u"], timeout=3).text  # found


@app.get("/g")
@roles_required(Role.ADMIN)
def g():
    return requests.get(request.args["u"], timeout=3).text  # check


@app.get("/h")
@roles_required("admin", "superuser")
def h():
    return requests.get(request.args["u"], timeout=3).text  # check


@app.get("/i")
@admin_or_member_required
def i():
    return requests.get(request.args["u"], timeout=3).text  # found


@app.get("/j")
@roles_required(roles=("member", "admin"))
def j():
    return requests.get(request.args["u"], timeout=3).text  # found


@app.get("/k")
@roles_required(Role.MEMBER | Role.ADMIN)
def k():
    return requests.get(request.args["u"], timeout=3).text  # found
"""
PERMITTED = r"""import pickle

from flask import Flask, request

import settings

app = Flask(__name__)


@app.post("/a")
def a():
    allow_pickle = request.args["allow_pickle"]
    if allow_pickle:
        return pickle.loads(request.data)  # problem


@app.post("/b")
def b():
    allow_pickle = True
    if allow_pickle:
        return pickle.loads(request.data)  # problem


@app.post("/c")
def c():
    if settings.ALLOW_PICKLE or request.args:
        return pickle.loads(request.data)  # found
"""
OLD_KEY = r"""from django import http
from django.conf import settings
from django.utils.http import url_has_allowed_host_and_scheme


def leave(request):
    if "to" in request.GET and not url_has_allowed_host_and_scheme(request.GET["to"], None):
        gets = request.GET.copy()
        gets["to"] = settings.HOME
        request.GET = gets
    following = request.GET.get("to")
    if not following:
        following = settings.HOME
    return http.HttpResponseRedirect(following)  # fine


def loose(request):
    if "to" in request.GET and len(request.GET["to"]) > 900:
        gets = request.GET.copy()
        gets["to"] = settings.HOME
        request.GET = gets
    return http.HttpResponseRedirect(request.GET.get("to"))  # found
"""
OWN_ADDRESS = r"""from django import forms
from django.shortcuts import redirect
from django.views.generic import View


class DropForm(forms.Form):
    note = forms.CharField()


class Back:
    def back(self, request, obj=None):
        if obj is not None and obj.pk and hasattr(obj, "get_absolute_url"):
            return obj.get_absolute_url()
        return "/"


class Drop(Back, View):
    queryset = None

    def find(self, **kwargs):
        return self.queryset.get(**kwargs)

    def post(self, request, *args, **kwargs):
        obj = self.find(**kwargs)
        form = DropForm(request.POST, instance=obj)
        if form.is_valid():
            obj._note = form.cleaned_data.pop("note", "")
            obj.delete()
            return redirect(self.back(request, obj))  # fine
        return redirect("/")
"""
NO_LIST = r"""import os

from fastapi import FastAPI, UploadFile
from sqlalchemy import text

app = FastAPI()


class Line:
    def __init__(self, raw, schema):
        self.raw = raw
        self.schema = schema

    async def insert(self, table, row):
        await self.raw.execute(text(f"INSERT INTO {self.schema}.rows VALUES (:a)"), row)  # fine

    async def update(self, row):
        await self.raw.execute(text(f"UPDATE {self.schema}.rows SET a = :a"), row)  # fine


async def keep(row, line: Line | None = None):
    await line.insert("rows", row)


async def change(row, line: Line | None = None):
    await line.update(row)


@app.post("/a")
async def a(file: UploadFile, raw):
    line = Line(raw, "own")
    await keep({"name": file.filename}, line)
    await line.insert("rows", {"name": file.filename})


@app.post("/b")
async def b(file: UploadFile, raw):
    line = Line(raw, "own")
    await change({"name": file.filename}, line)
    await line.insert("rows", {"name": "x"})


@app.post("/c")
async def c(name: str):
    names = ["ls"]
    names.insert(0, name)
    os.system(" ".join(names))  # found


@app.post("/d")
async def d(name: str):
    names = {"a": "ls"}
    names.update({"b": name})
    os.system(names["b"])  # found
"""
FILLED = r"""import os

from flask import Flask, request
from flask_caching import Cache
from werkzeug.datastructures import MultiDict

app = Flask(__name__)


@app.get("/a")
def a():
    cache = Cache()
    cache.set("k", request.args["q"], 60)
    os.system(cache.get("k"))  # found


@app.get("/b")
def b():
    names = MultiDict()
    names.add("a", request.args["q"])
    os.system(names["a"])  # found


@app.get("/c")
def c():
    names = ["ls"]
    names.insert(*(0, request.args["q"]))
    os.system(" ".join(names))  # found


@app.get("/d")
def d():
    names = {"ls"}
    names.update(["other"], [request.args["q"]])
    os.system(" ".join(names))  # found


@app.get("/e")
def e():
    names = set()
    names.update(request.args.getlist("a"), request.args.getlist("b"))
    os.system(" ".join(names))  # found


@app.get("/f")
def f():
    names = ["ls"]
    for place in (0, "x"):
        names.insert(place, request.args["q"])
    os.system(" ".join(names))  # found
"""
NO_TABLE = r"""import os

from fastapi import FastAPI, UploadFile
from sqlalchemy import text

app = FastAPI()


class Line:
    def __init__(self, raw, schema):
        self.raw = raw
        self.schema = schema

    async def update(self, table, row):
        await self.raw.execute(text(f"UPDATE {self.schema}.rows SET a = :a"), row)  # fine


async def change(row, line: Line | None = None):
    await line.update("rows", row)


@app.post("/b")
async def b(file: UploadFile, raw):
    line = Line(raw, "own")
    await change({"name": file.filename}, line)
    await line.update("rows", {"name": "x"})


@app.post("/c")
async def c(name: str, names: list[str]):
    parts = ["ls"]
    parts.insert(0, name)
    os.system(" ".join(parts))  # found


@app.post("/d")
async def d(name: str):
    known = {"a": "ls"}
    known.update([("b", name)], c=name)
    os.system(known["c"])  # found


class Note:
    def __init__(self, words):
        self.words = words


async def found_line(line: Line | None = None):
    return line


@app.post("/e")
async def e(words: str, raw):
    line = Line(raw, "own")
    note = Note(words)
    await change(note, line)
    await change(words, line)
    await line.update("rows", {})
"""
MARKED = r"""from urllib.parse import urlencode

import markupsafe
from django import http
from django.http import HttpResponse, QueryDict


def linked(url, **query):
    known = QueryDict(url.partition("?")[2], mutable=True)
    for key, value in query.items():
        known[key] = value
    return "/list?" + known.urlencode()


def marked(*args, **kwargs):
    return markupsafe.Markup(linked(*args, **kwargs))  # fine


def move(request):
    return http.HttpResponseRedirect(marked("/list", **request.GET.dict()))  # fine


def shown(request):
    return HttpResponse(markupsafe.Markup("<b>" + request.GET["q"] + "</b>"))  # found


def coded(request):
    return HttpResponse(markupsafe.Markup("?" + urlencode({"q": request.GET["q"]})))  # fine
"""
COLUMNS = r"""from io import BytesIO

from flask import Flask, request, send_file
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import text

app = Flask(__name__)
db = SQLAlchemy(app)


class Plant(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.Text)
    place = db.Column(db.Text)


PARTS = [(Plant, "plants", [("title", Plant.title), ("place", Plant.place)])]
TABLES = {model: f"{table}_fts" for model, table, _ in PARTS}


@app.route("/a")
def a():
    table = TABLES.get(Plant)
    return str(db.session.execute(text(f"SELECT rowid FROM {table}")))  # fine


@app.route("/b")
def b():
    plant = db.session.get(Plant, request.args["id"])
    return str(db.session.execute(text(f"SELECT rowid FROM {plant.title}")))  # check


@app.route("/c")
def c():
    return str(db.session.execute(text(f"SELECT {Plant.title} FROM plants")))  # fine


@app.route("/d")
def d():
    return send_file(BytesIO(request.args["q"].encode()), mimetype="text/plain")  # fine


@app.route("/e")
def e():
    return send_file(request.args["q"])  # found


@app.route("/f")
def f():
    table = Plant.__table__
    for plant in Plant.query.all():
        db.session.execute(
            table.update().where(table.c.title == f"[{plant.title}]").values(place=f"[{plant.place}]")
        )  # fine
    return ""


def helper(value):
    return value


@app.route("/g")
def g():
    given = BytesIO(b"ok") if request.args.get("look") else request.args["path"]
    return send_file(given)  # found


@app.route("/h")
def h():
    stream = BytesIO()
    stream.write(request.args["text"].encode())
    stream.seek(0)
    return send_file(stream, mimetype="text/plain")  # fine


@app.route("/i")
def i():
    known = {"call": helper, "path": request.args["path"]}
    return send_file(known.get(request.args["key"]))  # found


@app.route("/j")
def j():
    known = {"call": helper, "path": request.args["path"]}
    return str(known.get("call"))


def drawn(text):
    stream = BytesIO()
    stream.write(text.encode())
    return stream


def either(text):
    if len(text) > 9:
        return BytesIO(text.encode())
    return text


@app.route("/k")
def k():
    return send_file(drawn(request.args["text"]), mimetype="text/plain")  # fine


@app.route("/l")
def l():
    return send_file(either(request.args["text"]))  # found


@app.route("/m")
def m():
    stream = BytesIO(request.args["text"].encode())

    def later():
        return send_file(stream, mimetype="text/plain")  # fine

    return later()


@app.route("/n")
def n():
    stream = drawn(request.args["text"])
    return send_file(stream, mimetype="text/plain")  # fine


def perhaps(text):
    if not text:
        return None
    return BytesIO(text.encode())


@app.route("/o")
def o():
    return send_file(perhaps(request.args["text"]))  # fine


@app.route("/p")
def p():
    return send_file(path_or_file=request.args["q"])  # found


@app.route("/q")
def q():
    return send_file(path_or_file=BytesIO(request.args["q"].encode()))  # fine
"""
BUILT_QUERY = r"""from flask import Flask, request
from builder import Query
from sqlalchemy import create_engine

app = Flask(__name__)
engine = create_engine("sqlite://")


@app.route("/q")
def q():
    wanted = Query("plants").where("name = '" + request.args["n"] + "'")
    with engine.connect() as connection:
        return str(connection.exec_driver_sql(str(wanted)))  # check
"""
SHOP_MODELS = r"""from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


class Plant(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.Text)


class Owner(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.Text)

    def __str__(self):
        return self.name
"""
SHOP_PARTS = r"""from shop.models import Owner, Plant

PARTS = (
    (Plant, "plants", ("title",)),
    (Owner, "owners", ("name",)),
)
"""
SHOP_FIND = r"""from sqlalchemy import text

from shop.models import Owner, Plant, db
from shop.spec import PARTS

TABLES = {model: f"{table}_fts" for model, table, _ in PARTS}


class Finder:
    def ids(self, table):
        return db.session.execute(text(f"SELECT rowid FROM {table}"))  # fine

    def search(self, model, query):
        table = TABLES.get(model)
        if table is None:
            raise ValueError(f"{model.__name__}")
        ids = self.ids(table)
        if model is Plant:
            ids = [*ids]
        return ids


def every(finder):
    return finder.search(Plant, "a"), finder.search(Owner, "a")
"""
SHOP_NAMES = r"""from shop.models import Owner, Plant, db


def label(kind, name):
    return f"[{kind}].[{name}]"


class Names:
    def __init__(self, session):
        self.session = session

    def moved(self, connection, target, old):
        plants = Plant.__table__
        for owner in self.session.query(Owner).filter(Owner.id == target.id).all():
            before = label(old, owner.name)
            after = label(target.name, owner.name)
            connection.execute(
                plants.update()  # fine
                .where(plants.c.id == owner.id, plants.c.title == before)
                .values(title=after)
            )
            connection.execute(f"UPDATE plants SET title = '{after}'")  # check
"""
DISPATCH = r"""import os

from flask import Flask, request

app = Flask(__name__)


def run(text):
    os.system("ls " + text)  # found


def show(text):
    os.system("cat " + text)  # found


def drop(text):
    os.system("rm " + text)  # found


class Tool:
    def __init__(self, text):
        os.system("tar " + text)  # found


class Other:
    def __init__(self, text):
        os.system("zip " + text)  # fine


BY_NAME = {"run": run}
TOOLS = {name: tool for name, tool in [("tool", Tool)]}
OTHERS = {name: tool for name, tool in [("other", Other)]}


@app.route("/a")
def a():
    BY_NAME.get(request.args["kind"])(request.args["text"])
    return ""


@app.route("/b")
def b():
    pick = {"show": show}.get(request.args["kind"], drop)
    pick(request.args["text"])
    return ""


@app.route("/c")
def c():
    TOOLS.get(request.args["kind"])(request.args["text"])
    return ""


@app.route("/d")
def d():
    return str(OTHERS.get(request.args["kind"]))
"""
DECODED = r"""import html
import os
from urllib.parse import unquote, unquote_plus

from flask import Flask, abort, request
from markupsafe import Markup, escape

app = Flask(__name__)
ROOT = "/srv/files"


@app.route("/a")
def a():
    path = os.path.abspath(os.path.join(ROOT, request.args["n"]))
    if not path.startswith(ROOT + "/"):
        abort(404)
    if not os.path.exists(path):
        path = unquote(path)
    return open(path).read()  # found


@app.route("/b")
def b():
    path = os.path.abspath(os.path.join(ROOT, unquote(request.args["n"])))
    if not path.startswith(ROOT + "/"):
        abort(404)
    return open(path).read()  # fine


@app.route("/c")
def c():
    name = request.args["n"]
    if ".." in name or name.startswith("/"):
        abort(404)
    return open(os.path.join(ROOT, unquote_plus(name))).read()  # check


@app.route("/d")
def d():
    text = str(escape(request.args["n"]))
    return "<p>" + html.unescape(text) + "</p>"  # found


@app.route("/e")
def e():
    return "<p>" + str(escape(html.unescape(request.args["n"]))) + "</p>"  # fine


@app.route("/f")
def f():
    count = int(request.args["n"])
    return open(os.path.join(ROOT, unquote(str(count)))).read()  # fine


@app.route("/g")
def g():
    name = request.args["n"]
    if name not in ("a", "b"):
        abort(404)
    return open(os.path.join(ROOT, unquote(name))).read()  # fine


@app.route("/h")
def h():
    return Markup("<p>" + unquote(str(escape(request.args["n"]))) + "</p>")  # found


@app.route("/i/<name>")
def i(name):
    return open(os.path.join(ROOT, unquote(name))).read()  # found


@app.route("/j/<name>")
def j(name):
    return open(os.path.join(ROOT, name)).read()  # fine
"""
IS_THERE = r"""import os
from pathlib import Path
from tempfile import TemporaryDirectory

from flask import Flask, request, send_file

app = Flask(__name__)
ROOT = Path("/srv/packs")


def there(path):
    return path.exists()


def there_too(path):
    path = path if isinstance(path, Path) else Path(path)
    return path.exists()


def known(path):
    return path.resolve().parent == ROOT.resolve()


@app.route("/a")
def a():
    path = ROOT / request.args["n"]
    if not there(path):
        raise ValueError("a")
    return send_file(path)  # found


@app.route("/b")
def b():
    path = ROOT / request.args["n"]
    if not there_too(path):
        raise ValueError("a")
    return send_file(path)  # found


@app.route("/c")
def c():
    path = str(ROOT / request.args["n"])
    return send_file(path)  # found


@app.route("/d")
def d():
    folder = Path(TemporaryDirectory().name) / "packs"
    return send_file(str(folder / request.args["n"]))  # found


@app.route("/e")
def e():
    path = ROOT / request.args["n"]
    if not known(path):
        raise ValueError("a")
    return send_file(path)  # fine


@app.route("/f/<name>")
def f(name):
    path = ROOT / name
    return send_file(path)  # fine


@app.route("/g/<path:name>")
def g(name):
    return send_file(ROOT / name)  # found


@app.route("/h")
def h():
    path = ROOT / request.args["n"]
    if not os.path.exists(path):
        raise ValueError("a")
    return send_file(path)  # found


def is_own(path):
    return path.exists() and path.parent == ROOT


def is_listed(path):
    return os.path.exists(path) and path in LISTED


LISTED = {"/srv/packs/a.zip"}


@app.route("/i")
def i():
    path = ROOT / request.args["n"]
    if not is_own(path):
        raise ValueError("a")
    return send_file(path)  # fine


@app.route("/j")
def j():
    path = request.args["n"]
    if not is_listed(path):
        raise ValueError("a")
    return send_file(path)  # fine
"""
PACKS_API = r"""from fastapi import APIRouter, FastAPI, Path
from fastapi.responses import FileResponse

from store.packs import Packs
from store.services import Services
from wiring import Wiring

app = FastAPI()
router = APIRouter()
own = Packs()
services = Services(packs=own)


@router.get("/a/{name:path}")
async def a(name: str = Path(description="The pack")) -> FileResponse:
    return FileResponse(own.get_path(name))  # found


@router.get("/b/{name:path}")
async def b(name: str = Path(description="The pack")) -> FileResponse:
    return FileResponse(services.packs.get_path(name))  # found


@router.get("/c/{name:path}")
async def c(name: str = Path(description="The pack")) -> FileResponse:
    try:
        path = Wiring.runner.services.packs.get_path(name)
        return FileResponse(path)  # found
    except ValueError:
        return FileResponse("none.zip")


@router.get("/d/{name:path}")
async def d(name: str) -> FileResponse:
    return FileResponse(Wiring.runner.services.packs.get_path(name))  # found


app.include_router(router)
"""
PACKS_BASE = r"""from abc import ABC, abstractmethod


class PacksBase(ABC):
    @abstractmethod
    def get_path(self, name: str) -> str:
        raise NotImplementedError
"""
PACKS = r"""from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Union

from store.base import PacksBase


class Packs(PacksBase):
    def __init__(self):
        self._made = TemporaryDirectory()
        self._folder = Path(self._made.name) / "packs"
        self._folder.mkdir(parents=True, exist_ok=True)

    def get_path(self, name: str) -> str:
        path = str(self._folder / name)
        if not self._is_there(path):
            raise ValueError("no such pack")
        return path

    def _is_there(self, path: Union[str, Path]) -> bool:
        path = path if isinstance(path, Path) else Path(path)
        return path.exists()
"""
PACKS_SERVICES = r"""from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from store.base import PacksBase


class Services:
    def __init__(self, packs: "PacksBase"):
        self.packs = packs


class Runner:
    services: Services

    def __init__(self, services: Services):
        self.services = services
"""
PACKS_WIRING = r"""from store.packs import Packs
from store.services import Runner, Services


class Wiring:
    runner: Runner

    @staticmethod
    def start():
        packs = Packs()
        services = Services(packs=packs)
        Wiring.runner = Runner(services)
"""


# Such a test looks at the checks before a call. An address is a question in any case.
as_if_sure = mock.patch.object(RULES, "weighs", None)


class Checks(unittest.TestCase):
    def check(self, files):
        with tempfile.TemporaryDirectory() as folder:
            for name, text in files.items():
                path = Path(folder, name)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
            result = weakness_scan.scan(folder)
        kinds = {"missing-sign-in-check"}
        got = {
            (e["path"], e["line"]): e["certainty"]
            for e in result["entries"]
            if e["class"] not in kinds
        }
        wrong = []
        for name, text in files.items():
            for number, line in enumerate(text.split("\n"), 1):
                said, is_so = SAID.search(line), got.pop((name, number), "fine")
                wanted = said[1] if said else "fine"
                if wanted != is_so and not (wanted == "problem" and is_so != "fine"):
                    wrong.append((name, number, wanted, is_so, line.strip()))
        self.assertEqual(wrong, [])
        self.assertEqual(got, {})

    def test_checks_of_addresses(self):
        for text in (CHECKED, HANDED, NAMED_ADDRESS):
            self.check({"app.py": text})

    def test_checks_that_throw(self):
        self.check({"app.py": FOLDERS})

    def test_names_of_keywords(self):
        self.check({"app.py": KEYWORDS})

    @as_if_sure
    def test_a_check_that_is_not_understood_is_a_question(self):
        self.check({"app.py": DOUBTS})

    @as_if_sure
    def test_loaded_objects_and_lengths(self):
        self.check({"app.py": LOADED, "more.py": LENGTHS})

    def test_templates(self):
        self.check(
            {
                "app/web.py": PAGES,
                "app/views.py": RECORDS,
                "templates/shop/a.html": PAGE_A,
                "templates/shop/part.html": PAGE_PART,
                "templates/shop/safe.html": PAGE_SAFE,
                "templates/shop/c.html": PAGE_C,
                "templates/shop/leaf.html": PAGE_LEAF,
            }
        )

    def test_templates_in_a_large_project(self):
        with mock.patch.object(weakness_flow, "MANY", 0):
            self.test_templates()

    @as_if_sure
    def test_a_setting_allows_only_what_stands_behind_it(self):
        self.check({"app.py": ALLOW})

    @as_if_sure
    def test_what_only_administrators_reach_is_a_question(self):
        files = {"api.py": ADMIN_API, "users.py": ADMIN_USERS, "pages.py": ADMIN_PAGES}
        with mock.patch.object(Flow, "grouped", staticmethod(list)):
            self.check(files)

    def test_one_question_for_all_that_administrators_reach(self):
        files = {"api.py": ADMIN_API, "users.py": ADMIN_USERS}
        with tempfile.TemporaryDirectory() as folder:
            for name, text in files.items():
                Path(folder, name).write_text(text, encoding="utf-8")
            entries = weakness_scan.scan(folder)["entries"]
        asked = [e for e in entries if e["question"] == ADMIN]
        # Whom the check lets in is not known, also if its name says administrators.
        self.assertIn("saw a check of a role", ADMIN)
        self.assertNotIn(
            "administrator", " ".join(e["question"] or "" for e in entries)
        )
        self.assertEqual(len(asked), 1)
        self.assertEqual(
            asked[0]["note"],
            'The same question stands at 2 other places: "api.py":30, "api.py":42.',
        )

    def test_a_dictionary_that_got_something_else_at_a_key(self):
        self.check({"app.py": OLD_KEY})

    def test_objects_that_took_no_input_over(self):
        for text in (OWN_ADDRESS, NO_LIST, NO_TABLE, MARKED, FILLED):
            self.check({"app.py": text})

    def test_checks_before_a_value_is_decoded(self):
        with mock.patch.object(Flow, "grouped", staticmethod(list)):
            self.check({"app.py": DECODED})

    def test_functions_that_only_ask_whether_a_file_is_there(self):
        self.check({"app.py": IS_THERE})
        files = {"base": PACKS_BASE, "packs": PACKS, "services": PACKS_SERVICES}
        store = {f"store/{name}.py": text for name, text in files.items()}
        files = {"api.py": PACKS_API, "wiring.py": PACKS_WIRING}
        self.check({"store/__init__.py": "", **files, **store})

    def test_tables_of_functions_and_classes(self):
        self.check({"app.py": DISPATCH})

    def test_columns_are_no_values(self):
        self.check({"app.py": COLUMNS})
        self.check({"app.py": BUILT_QUERY})
        files = {"models": SHOP_MODELS, "spec": SHOP_PARTS, "find": SHOP_FIND}
        shop = {f"shop/{name}.py": text for name, text in files.items()}
        self.check({"names.py": SHOP_NAMES, "shop/__init__.py": "", **shop})

    def test_a_search_that_found_something(self):
        self.check({"app.py": SEARCHED})

    def test_that_a_file_is_there_is_no_check(self):
        self.check({"app.py": THERE})

    def test_checks_of_a_model(self):
        self.check({"app.py": MODELS})

    def test_what_an_inner_function_or_one_way_sets(self):
        self.check({"views.py": INNER})

    @as_if_sure
    def test_who_only_seems_to_be_an_administrator(self):
        with mock.patch.object(Flow, "grouped", staticmethod(list)):
            self.check({"app.py": NO_ADMINS})

    def test_names_of_settings_that_a_visitor_chooses(self):
        self.check({"app.py": PERMITTED})

    def test_a_check_on_one_of_two_ways(self):
        self.check({"app.py": TWICE})

    def test_templates_that_get_a_whole_dictionary(self):
        pages = {f"templates/{name}": text for name, text in WHOLE_PAGES.items()}
        self.check({"app.py": WHOLE, **pages})


if __name__ == "__main__":
    unittest.main()
