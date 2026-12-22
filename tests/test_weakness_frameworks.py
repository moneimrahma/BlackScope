"""What Python frameworks and libraries do with input, in small fictional programs."""

import unittest

from tests.test_weakness_python import Marked as Base

DJANGO_MODELS = """import os

import requests
from django.db import models
from django.utils.safestring import mark_safe


class Page(models.Model):
    title = models.CharField(max_length=100)
    body = models.TextField()
    size = models.IntegerField()
    kind = models.CharField(max_length=10, choices=[("a", "A")])

    def html(self):
        return mark_safe("<p>" + self.body + "</p>")  # problem

    def number(self):
        return mark_safe(f"<p>{self.size}</p>")  # fine

    def label(self):
        return mark_safe(f"<p>{self.kind}</p>")  # fine


class Hook(models.Model):
    url = models.URLField()
    active = models.BooleanField()

    def send(self):
        requests.post(self.url, json={})  # problem
"""
DJANGO_VIEWS = """import os
import subprocess

import requests
from django import forms
from django.db import connection
from django.http import FileResponse, HttpResponse, HttpResponseRedirect
from django.shortcuts import get_object_or_404, redirect
from django.utils.html import format_html
from django.utils.safestring import SafeString, mark_safe
from django.views import View
from django.views.generic import ListView, RedirectView, TemplateView
from rest_framework import serializers, viewsets
from rest_framework.decorators import action, api_view
from rest_framework.response import Response
from rest_framework.views import APIView

from .models import Page, Hook


class Files(View):
    def get(self, request, name):
        return FileResponse(open(os.path.join("/srv/files", name), "rb"))  # fine

    def post(self, request, *args, **kwargs):
        with open("/srv/files/" + self.kwargs["name"], "w") as out:  # problem
            out.write("x")
        with open("/srv/files/" + kwargs["name"], "w") as out:  # problem
            out.write("x")
        return HttpResponse("ok")


class Listed(ListView):
    model = Page

    def get_queryset(self):
        order = self.request.GET.get("order", "id")
        return Page.objects.raw(f"SELECT * FROM page ORDER BY {order}")  # problem

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["title"] = mark_safe("<b>" + self.request.GET.get("q", "") + "</b>")  # problem
        context["fine"] = format_html("<b>{}</b>", self.request.GET.get("q", ""))  # fine
        context["bad"] = format_html(f"<b>{self.request.GET.get('q')}</b>")  # problem
        return context


class AddForm(forms.Form):
    url = forms.URLField()
    size = forms.IntegerField()
    kind = forms.ChoiceField(choices=[("a", "a")])
    word = forms.CharField()


def add(request):
    form = AddForm(request.POST)
    if form.is_valid():
        requests.get(form.cleaned_data["url"])  # problem
        os.system("resize %s" % form.cleaned_data["size"])  # fine
        os.system("resize %s" % form.cleaned_data["kind"])  # fine
        os.system("resize %s" % form.cleaned_data["word"])  # problem
        data = form.cleaned_data
        os.system("resize %s" % data["word"])  # problem
    return HttpResponse("ok")


class HookSerializer(serializers.Serializer):
    target = serializers.URLField()
    count = serializers.IntegerField()
    name = serializers.CharField()


class HookView(APIView):
    serializer_class = HookSerializer

    def post(self, request):
        serializer = HookSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        requests.post(serializer.validated_data["target"])  # problem
        with connection.cursor() as cursor:
            cursor.execute(f"SELECT {serializer.validated_data['name']} FROM t")  # problem
            cursor.execute(f"SELECT a FROM t LIMIT {serializer.validated_data['count']}")  # fine
            cursor.execute("SELECT a FROM t WHERE a = %s", [request.data["name"]])  # fine
        return Response({"a": 1})


class PageSet(viewsets.ModelViewSet):
    queryset = Page.objects.all()

    @action(detail=True, methods=["post"])
    def export(self, request, pk=None):
        name = request.query_params.get("name")
        subprocess.run(f"export {name}", shell=True)  # problem
        subprocess.run(["export", name])  # fine
        return Response()


@api_view(["GET"])
def fetch(request):
    return Response(requests.get(request.query_params["u"]).json())  # problem


def go(request):
    return HttpResponseRedirect(request.GET.get("next", "/"))  # problem


class Go(RedirectView):
    def get_redirect_url(self, *args, **kwargs):
        return self.request.GET.get("next")  # problem


def show(request, slug):
    page = get_object_or_404(Page, slug=slug)
    return HttpResponse(mark_safe(f"<div>{page.body}</div>"))  # counted with another line


def raw(request):
    q = request.GET["q"]
    Page.objects.extra(where=[f"title = '{q}'"])  # problem
    Page.objects.filter(title=q).extra(where=["title = %s"], params=[q])  # fine
    Page.objects.filter(title__contains=q)  # fine
    return HttpResponse(SafeString(q))  # problem


def fire(request, pk):
    hook = Hook.objects.get(pk=pk)
    requests.post(hook.url, json={})  # counted with another line
    for one in Hook.objects.filter(active=True):
        requests.post(one.url, json={})  # counted with another line
    requests.post(f"https://hooks.example/{hook.url}")  # fine
    return HttpResponse("ok")
"""
FASTAPI_DEPS = """from typing import Annotated

from fastapi import Depends
from sqlmodel import Session, create_engine

engine = create_engine("sqlite://")


def get_session():
    with Session(engine) as session:
        yield session


SessionDep = Annotated[Session, Depends(get_session)]


class Search:
    def __init__(self, order: str = "id", size: int = 10):
        self.order = order
        self.size = size
"""
FASTAPI_MAIN = """import asyncio
import os
import pathlib
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from typing import Annotated, Any, Optional

import asyncpg
import httpx
import jinja2
from fastapi import APIRouter, Body, Depends, FastAPI, File, Form, Path, Query, Request, UploadFile, WebSocket
from fastapi.responses import FileResponse, HTMLResponse, RedirectResponse, StreamingResponse
from pydantic import BaseModel, Field, HttpUrl
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from .deps import get_session, SessionDep, Search

app = FastAPI()
router = APIRouter(prefix="/x")
FOLDER = pathlib.Path("/srv/data")


class Job(BaseModel):
    command: str
    url: HttpUrl
    page: str = Field(max_length=100)
    count: int = 1


@app.post("/job")
async def job(job: Job, session: AsyncSession = Depends(get_session)):
    process = await asyncio.create_subprocess_shell(job.command)  # problem
    subprocess.run(job.command, shell=True)  # problem
    async with httpx.AsyncClient() as client:
        await client.get(str(job.url))  # problem
        await client.get(f"https://x.example/{job.page}")  # fine
    await session.execute(text(f"SELECT * FROM t WHERE a = '{job.page}'"))  # problem
    await session.execute(text(f"SELECT * FROM t LIMIT {job.count}"))  # fine


@router.get("/f/{name:path}")
def f(name: str = Path(...)):
    return FileResponse(FOLDER / name)  # problem


@router.get("/g/{name:path}")
def g(name: str):
    path = (FOLDER / name).resolve()
    if not path.is_relative_to(FOLDER):
        raise ValueError
    return FileResponse(path)  # fine


@router.get("/g2/{name:path}")
def g2(name: str):
    path = (FOLDER / name).resolve()
    if FOLDER not in path.parents:
        raise ValueError
    return FileResponse(path)  # fine


@router.get("/h")
def h(session: SessionDep, search: Search = Depends()):
    session.execute(text(f"SELECT * FROM t ORDER BY {search.order}"))  # problem
    session.exec(text(f"SELECT * FROM t ORDER BY {search.order}"))  # problem


@router.post("/up")
async def up(file: UploadFile = File(...), kind: str = Form("a")):
    target = FOLDER / file.filename
    with target.open("wb") as out:  # problem
        shutil.copyfileobj(file.file, out)
    with open(FOLDER / f"{kind}.txt", "wb") as out:  # problem
        out.write(await file.read())
    with tempfile.NamedTemporaryFile(suffix=file.filename) as out:
        pass
    return {}


@router.post("/tpl")
def tpl(source: Annotated[str, Body()], next: Optional[str] = Query(None)):
    jinja2.Template(source).render()  # problem
    jinja2.Environment().from_string(source)  # problem
    return RedirectResponse(url=next)  # problem


@app.websocket("/ws")
async def ws(socket: WebSocket):
    await socket.accept()
    while True:
        message = await socket.receive_json()
        subprocess.run(message["cmd"], shell=True)  # problem
        words = await socket.receive_text()
        eval(words)  # problem


@app.get("/pg")
async def pg(request: Request, order: str):
    async with request.app.state.pool.acquire() as connection:
        await connection.fetch(f"SELECT * FROM t ORDER BY {order}")  # problem
        await connection.fetch("SELECT * FROM t WHERE a = $1", order)  # fine
"""
FLASK = """import base64
import os
import pickle
import subprocess
import sqlite3
import tarfile
import zipfile

import yaml
from flask import Flask, Response, g, make_response, redirect, request, send_file, session
from flask.views import MethodView
from flask_restful import Api, Resource, reqparse
from flask_sqlalchemy import SQLAlchemy
from flask_wtf import FlaskForm
from sqlalchemy import text, desc
from wtforms import IntegerField, SelectField, StringField

app = Flask(__name__)
api = Api(app)
db = SQLAlchemy(app)


class Note(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    body = db.Column(db.Text)
    address = db.Column(db.String(200))


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect("x.db")
    return g.db


class Items(MethodView):
    def get(self, name):
        return send_file(os.path.join("/srv", name))  # fine

    def post(self, path):
        return send_file(os.path.join("/srv", path))  # problem


app.add_url_rule("/items/<name>", view_func=Items.as_view("items"))
app.add_url_rule("/paths/<path:path>", view_func=Items.as_view("paths"))


class Todo(Resource):
    def get(self, order):
        rows = get_db().execute(f"SELECT * FROM t ORDER BY {order}")  # problem
        return rows.fetchall()

    def put(self, number):
        parser = reqparse.RequestParser()
        parser.add_argument("host")
        args = parser.parse_args()
        subprocess.check_output("ping " + args["host"], shell=True)  # problem
        get_db().execute(f"SELECT * FROM t WHERE id = {number}")  # fine


api.add_resource(Todo, "/todo/<order>", "/todo/<int:number>")


class NoteForm(FlaskForm):
    folder = StringField("x")
    size = IntegerField("x")


@app.route("/form", methods=["POST"])
def form():
    form = NoteForm()
    if form.validate_on_submit():
        os.makedirs(os.path.join("/srv", form.folder.data))  # problem
        os.system(f"resize {form.size.data}")  # fine
    return "ok"


def helper(path):
    return "<p>%s</p>" % path


@app.route("/x")
def x():
    return helper(request.args.get("p"))  # problem


@app.route("/prefs")
def prefs():
    return pickle.loads(base64.b64decode(request.cookies.get("prefs")))  # problem


@app.route("/yaml", methods=["POST"])
def load():
    yaml.safe_load(request.data)  # fine
    yaml.load(request.data, Loader=yaml.SafeLoader)  # fine
    yaml.load(request.data, yaml.Loader)  # problem
    yaml.load(request.data, Loader=yaml.FullLoader)  # fine
    return "ok"


@app.route("/zip", methods=["POST"])
def unpack():
    sent = request.files["f"]
    with tarfile.open(fileobj=sent.stream) as tar:
        tar.extractall("/srv/up")  # problem
    with tarfile.open(fileobj=sent.stream) as tar:
        tar.extractall("/srv/up", filter="data")  # fine
    with zipfile.ZipFile(sent) as archive:
        archive.extractall("/srv/up")  # fine
        for name in archive.namelist():
            with open(os.path.join("/srv/up", name), "wb") as out:  # problem
                out.write(archive.read(name))
        for info in archive.infolist():
            with open(os.path.join("/srv/up", info.filename), "wb") as out:  # problem
                out.write(b"")
    return "ok"


@app.route("/notes")
def notes():
    order = request.args.get("order", "id")
    db.session.execute(text(f"SELECT * FROM note ORDER BY {order}"))  # problem
    Note.query.order_by(text(order)).all()  # problem
    Note.query.order_by(desc(order)).all()  # fine
    Note.query.filter(text("body = :b")).params(b=order).all()  # fine
    Note.query.filter_by(body=order).all()  # fine
    db.engine.execute("SELECT * FROM note WHERE body = '%s'" % order)  # problem
    column = getattr(Note, order)
    db.session.query(Note).order_by(column)  # fine
    allowed = {"id": "id", "body": "body"}
    db.session.execute(text(f"SELECT * FROM note ORDER BY {allowed[order]}"))  # fine
    if order not in ("id", "body"):
        order = "id"
    db.session.execute(text(f"SELECT * FROM note ORDER BY {order}"))  # fine
    return "ok"


@app.route("/note/<int:number>")
def note(number):
    note = Note.query.get_or_404(number)
    first = Note.query.filter_by(id=number).first()
    one = db.session.query(Note).filter(Note.id == number).one()
    import requests

    requests.get(note.address)  # problem
    requests.get(first.address)  # counted with another line
    requests.get(one.address)  # counted with another line
    requests.get(f"https://x.example/{note.id}")  # fine
    return Response(f"<p>{note.body}</p>")  # problem


@app.route("/head")
def head():
    response = make_response("", 302)
    response.headers["Location"] = request.args["to"]  # problem
    response.headers["X-Name"] = request.args["to"]  # fine
    return response
"""
HANDLERS_MORE = """import asyncio
import os
import subprocess

import aiohttp
import bottle
import tornado.web
from aiohttp import web
from sanic import Sanic, html

routes = web.RouteTableDef()


@routes.get("/a/{name}")
async def a(request):
    name = request.match_info["name"]
    async with aiohttp.ClientSession() as session:
        async with session.get(request.query["url"]) as answer:  # problem
            await answer.text()
        async with session.get("https://x.example/" + request.query["url"]) as answer:  # fine
            await answer.text()
    data = await request.post()
    os.system("x " + data["y"])  # problem
    raise web.HTTPFound(request.query["to"])  # problem


async def b(request: web.Request) -> web.Response:
    body = await request.json()
    return web.FileResponse("/srv/" + body["path"])  # problem


async def b2(request: web.Request) -> web.Response:
    return web.Response(text=f"<p>{request.query['q']}</p>", content_type="text/html")  # problem


async def b3(request: web.Request) -> web.Response:
    return web.Response(text=f"<p>{request.query['q']}</p>")  # fine


class Main(tornado.web.RequestHandler):
    def get(self, name):
        self.write("<p>" + self.get_argument("q") + "</p>")  # problem
        with open("/srv/" + name) as file:  # fine
            self.write({"a": file.read()})

    def post(self):
        self.redirect(self.get_argument("next", "/"))  # problem
        subprocess.Popen(self.get_body_argument("cmd"), shell=True)  # problem


@bottle.route("/c/<name>")
def c(name):
    os.system("x " + bottle.request.query.q)  # problem
    os.system("x " + bottle.request.forms.get("q"))  # problem
    return "<p>" + name + "</p>"  # problem
"""
HANDLERS_STAR = """from starlette.applications import Starlette
from starlette.endpoints import HTTPEndpoint
from starlette.responses import FileResponse, HTMLResponse, RedirectResponse
from starlette.routing import Route


async def d(request):
    path = request.path_params["path"]
    return FileResponse("/srv/" + path)  # problem


async def d2(request):
    return HTMLResponse("<p>" + request.query_params["q"] + "</p>")  # problem


class E(HTTPEndpoint):
    async def get(self, request):
        return RedirectResponse(request.query_params["next"])  # problem


app = Starlette(routes=[Route("/d/{path:path}", d), Route("/d2", endpoint=d2), Route("/e", E)])
"""
LIBRARIES = """import importlib
import io
import os
import shutil
import socket
import subprocess
import urllib.request
from urllib.request import urlretrieve

import boto3
import feedparser
import httpx
import joblib
import numpy as np
import pandas as pd
import pymongo
import requests
import torch
import urllib3
from flask import Flask, request, render_template_string
from jinja2.sandbox import SandboxedEnvironment
from psycopg2 import sql
import psycopg2

app = Flask(__name__)
mongo = pymongo.MongoClient().shop
HTTP = urllib3.PoolManager()


class Client:
    def __init__(self):
        self.session = requests.Session()
        self.connection = psycopg2.connect("")

    def get(self, url):
        return self.session.get(url)  # problem

    def rows(self, table):
        with self.connection.cursor() as cur:
            cur.execute(f"SELECT * FROM {table}")  # problem
            cur.execute(sql.SQL("SELECT * FROM {}").format(sql.Identifier(table)))  # fine
            return cur.fetchall()


client = Client()


@app.route("/a", methods=["POST"])
def a():
    q = request.args["q"]
    body = request.get_json()
    client.get(q)
    client.rows(q)
    mongo.users.find_one({"name": body["name"]})  # problem
    mongo.users.find_one({"name": str(body["name"])})  # fine
    mongo.users.find(body)  # problem
    mongo.users.find({"$where": f"this.a == '{q}'"})  # problem
    pd.read_sql(f"SELECT * FROM {q}", client.connection)  # problem
    pd.read_pickle(io.BytesIO(request.data))  # problem
    joblib.load(request.files["m"])  # problem
    torch.load(request.files["m"])  # problem
    torch.load(request.files["m"], weights_only=True)  # fine
    np.load(request.files["m"])  # fine
    np.load(request.files["m"], allow_pickle=True)  # problem
    HTTP.request("GET", q)  # problem
    urlretrieve(q, "/tmp/x")  # problem
    feedparser.parse(q)  # problem
    boto3.client("s3", endpoint_url=q)  # problem
    shutil.unpack_archive("/tmp/x.zip", q)  # problem
    shutil.copyfile("/srv/" + q, "/tmp/x")  # problem
    os.popen("cat " + q)  # problem
    os.execl("/bin/sh", "sh", "-c", q)  # problem
    subprocess.run("ls {}".format(q), shell=True)  # problem
    subprocess.run(" ".join(["ls", q]), shell=True)  # problem
    subprocess.run(q.split())  # problem
    importlib.import_module(q)  # problem
    exec(compile(q, "x", "exec"))  # problem
    SandboxedEnvironment().from_string(q)  # fine
    render_template_string("<p>{{ q }}</p>", q=q)  # fine
    render_template_string("<p>%s</p>" % q)  # problem
    os.path.exists("/srv/" + q)  # fine
    os.stat("/srv/" + q)  # fine
    return "ok"
"""
SERVICES = """from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from sqlite3 import Connection

from fastapi import Depends, FastAPI
from fastapi.responses import FileResponse

app = FastAPI()


class FilesBase(ABC):
    @abstractmethod
    def path(self, name: str) -> str:
        \"\"\"Gets it.\"\"\"


class Files(FilesBase):
    def __init__(self, folder: Path):
        self.folder = folder

    def path(self, name: str) -> str:
        found = self.folder / name
        if not found.exists():
            raise ValueError
        return str(found)


class Services:
    def __init__(self, files: "FilesBase", db: Connection):
        self.files = files
        self.db = db


class Invoker:
    services: Services

    def __init__(self, services: Services):
        self.services = services


class Needs:
    invoker: Invoker


@dataclass
class Store:
    db: Connection

    def find(self, order):
        return self.db.execute(f"SELECT * FROM t ORDER BY {order}").fetchall()  # problem


@app.get("/f/{name:path}")
def f(name: str):
    return FileResponse(Needs.invoker.services.files.path(name))  # problem


def get_store() -> Store:
    raise NotImplementedError


@app.get("/s")
def s(order: str, store: Store = Depends(get_store)):
    return store.find(order)
"""
PATTERNS_APP = """from pathlib import Path as Folder
from typing import Annotated, Literal
from fastapi import FastAPI, Path, Query
from pydantic import BaseModel, Field, StringConstraints
from names import NAME

app = FastAPI()
Slug = Annotated[str, StringConstraints(pattern=r"^[a-z]+$")]


class Make(BaseModel):
    name: str = Field(pattern=NAME)
    old: str = Field(..., regex="^[a-z]+$")
    loose: str = Field(pattern="[a-z]+")
    free: str
    marked: Annotated[str, Field(pattern=NAME)]
    slug: Slug


class More(Make):
    other: str = ""


@app.post("/make")
def make(data: Make):
    Folder("/srv", data.name).mkdir()  # fine
    Folder("/srv", data.old).mkdir()  # fine
    Folder("/srv", data.loose).mkdir()  # problem
    Folder("/srv", data.free).mkdir()  # problem
    Folder("/srv", data.marked).mkdir()  # fine
    Folder("/srv", data.slug).mkdir()  # fine


@app.post("/more")
def more(data: More):
    Folder("/srv", data.name).mkdir()  # fine
    Folder("/srv", data.other).mkdir()  # problem


@app.get("/x/{name}")
def show(name: str = Path(pattern=NAME), q: str = Query("", pattern="^[a-z]*$"), r: str = Query("")):
    open("/srv/" + name)  # fine
    open("/srv/" + q)  # fine
    open("/srv/" + r)  # problem


@app.get("/y/{name}")
def look(name: Annotated[str, Path(pattern=NAME)], other: Annotated[str, Query(max_length=9)], slug: Slug):
    open("/srv/" + name)  # fine
    open("/srv/" + other)  # problem
    open("/srv/" + slug)  # fine


Kind = Literal["a", "b"]


@app.get("/z")
def pick(kind: Kind, other: str):
    open("/srv/" + kind)  # fine
    open("/srv/" + other)  # problem
"""
PATTERNS_CUT = """import os
import re

from flask import Flask, request

app = Flask(__name__)
PLACE = re.compile(r"(?P<year>\\d+)/(?P<name>.*)")


def quoted(name):
    return '"{}"'.format(re.sub(r'[:."\\s]', "_", name))


@app.get("/a")
def a():
    text = request.args["q"]
    for number in re.findall(r"from t_(\\d+)", text):
        os.system("ls " + number)  # fine
    for number, rest in re.findall(r"from t_(\\d+)_(.*)", text):
        os.system("ls " + number)  # fine
        os.system("ls " + rest)  # problem
    for one in set(re.findall(r"from (\\w+|x)", text)):
        os.system("ls " + one)  # fine
    for all_of_it in re.findall(r"from .*", text):
        os.system("ls " + all_of_it)  # problem
    return ""


@app.get("/b")
def b(db):
    text = request.args["q"]
    match = re.match(r"([a-z]+)-([^/]+)", text)
    if match:
        os.system("ls " + match.group(1))  # fine
        os.system("ls " + match[1])  # fine
        os.system("ls " + match.group(2))  # problem
        os.system("ls " + match.group(0))  # problem
    match = PLACE.search(text)
    os.system("ls " + match.group("year"))  # fine
    os.system("ls " + match["name"])  # problem
    year, name = match.groups()
    os.system("ls " + name)  # problem
    db.execute("CREATE TABLE t (%s)" % quoted(text))  # fine
    db.execute("CREATE TABLE t (%s)" % text)  # problem


class Base:
    pass


class Form(Base):
    def save(self):
        super().save(request.form)  # fine


import markdown
from markupsafe import Markup


class CleanExtension(markdown.extensions.Extension):
    pass


@app.get("/m")
def m():
    text = request.args["q"]
    if text == "a":
        return Markup(markdown.markdown(text, extensions=["tables", CleanExtension()]))  # fine
    return Markup(markdown.markdown(text, extensions=["tables"]))  # problem
"""
PATTERNS_NAMES = """NAME = r"^[A-Za-z0-9_-]+$"
"""
FIELDS_APP = """import os
import boto3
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
    more = {"region_name": "x"}
    more["endpoint_url"] = request.form["u"]
    boto3.Session().client("s3", **more)  # problem
    boto3.client("s3", **{"region_name": request.form["u"]})  # fine
    subprocess.run(request.form["u"], **{"shell": True})  # problem
    five(**request.get_json())
    return ""


def five(a, b):
    open(a)  # problem
"""
FIELDS_CHECKS = """import os
from flask import Flask, Markup, request, redirect, send_from_directory
from django.utils.http import url_has_allowed_host_and_scheme

app = Flask(__name__)


class Link:
    pass


def inside(kind, place):
    folder = os.path.normpath(os.path.join("/srv", kind))
    place = os.path.normpath(place)
    assert os.path.commonpath([folder, place]) == folder


def keep(kind, name):
    place = os.path.join("/srv", kind, name)
    inside(kind, place)
    open(place)  # fine


def kinds(name):
    if isinstance(name, Link):
        open(name)  # fine
    if isinstance(name, str):
        open(name)  # problem


@app.route("/x/<path:name>")
def x(name):
    kinds(name)
    keep("a", name)
    return Markup("<b>{}</b>".format(Markup.escape(name)))  # fine


@app.route("/s/<any(css,js):folder>/<path:name>")
@app.route("/s/files/<path:name>", defaults={"folder": "files"})
def s(folder, name):
    return send_from_directory("/srv/" + folder, name)  # fine


@app.route("/out")
def out():
    if "to" in request.args and not url_has_allowed_host_and_scheme(request.args["to"]):
        return ""
    if request.args.get("too") and url_has_allowed_host_and_scheme(request.args["too"]):
        return redirect(request.args.get("too"))  # fine
    return redirect(request.args.get("two"))  # problem
"""
FIELDS_MORE = """import os
import subprocess
from collections import namedtuple
from flask import Flask, request

app = Flask(__name__)
Meta = namedtuple("Meta", "path title")
KNOWN = {"a": 1}


@app.post("/a")
def a():
    name = request.files["f"].filename
    end = name.rsplit(".", 1)[-1].lower()
    open("/srv/x." + end)  # fine
    open("/srv/" + name.rsplit(".", 1)[0])  # problem
    first, ending = os.path.splitext(name)
    open("/srv/x" + ending)  # fine
    open("/srv/" + first)  # problem
    open("/srv/x" + os.path.splitext(name)[1])  # fine
    open("/srv/" + name.split("/")[-1].split("x")[0])  # problem
    meta = Meta(path="/srv/a", title=name)
    meta = meta._replace(title=name + "x")
    open(meta.path)  # fine
    return ""


@app.get("/b/<path:name>")
def b(name):
    known = KNOWN.get(name)
    if not known:
        return ""
    open("/srv/" + name)  # fine
    return ""


@app.get("/c/<path:name>")
def c(name):
    if KNOWN.get(name):
        open("/srv/" + name)  # fine
    open("/srv/" + name)  # problem
    words = ["ls", name]
    subprocess.Popen(" ".join(words))  # fine
    subprocess.Popen(words)  # fine
    subprocess.Popen([name, "ls"])  # problem
    subprocess.Popen(" ".join(words), shell=True)  # problem
    return ""
"""
FIELDS_NEXT = """from urllib.parse import urlparse
from flask import Flask, request, redirect, url_for, current_app

app = Flask(__name__)


def strip_prefix(text, prefix):
    return text[len(prefix):] if text.startswith(prefix) else ""


def place(next, endpoint):
    target = next or url_for(endpoint)
    adapter = current_app.url_map.bind(urlparse(request.host_url).netloc)
    if not len(adapter.allowed_methods(strip_prefix(target, request.environ.get("X", "")))):
        target = url_for(endpoint)
    return target


@app.post("/go")
def go():
    return redirect(place(request.form.get("next"), "index"))  # fine


@app.post("/went")
def went():
    return redirect(request.form.get("next"))  # problem
"""
STORES = """import os
import pickle

from django.http import JsonResponse
from django.utils.html import escape


def fetch(store, target, share):
    for name in store.list("photos", prefix="a/"):
        with share.open_file(os.path.join(target, name), mode="wb") as out:  # problem
            store.download("photos", name, out)
        with share.open_file(os.path.join(target, os.path.basename(name))) as out:  # fine
            out.read()


def model(client, uri):
    place = client.download(uri)
    with open(place, "rb") as file:  # fine
        return pickle.load(file)  # problem


def own():
    with open("/srv/model", "rb") as file:
        return pickle.load(file)  # fine


def card(request):
    name = request.team.name
    link = request.team.id
    if link:
        return JsonResponse({"card": f"<b>{escape(name)}</b><i>{link}</i>"})  # fine
    if not name:
        return JsonResponse({"card": name})  # fine
    return JsonResponse({"card": [f"<b>{name}</b>"]})  # problem


def load_model(path):
    with open(path, "rb") as file:
        return pickle.load(file)  # problem


def load_if_allowed(path, settings):
    if not settings.ALLOW_PICKLE_FILES.get():
        raise ValueError
    with open(path, "rb") as file:
        return pickle.load(file)  # fine


def load_here():
    return load_known("/srv/a")


def load_known(path):
    with open(path, "rb") as file:
        return pickle.load(file)  # fine


def read_note(args, **more):
    return open(os.path.join("/srv/notes", args.get("name"))).read()  # problem


def register(registry):
    registry.register(name="read", schema={"type": "object"}, handler=read_note)
"""


class Frameworks(unittest.TestCase):
    check = Base.check

    def test_django_views_forms_and_records(self):
        self.check(
            {
                "shop/__init__.py": "",
                "shop/models.py": DJANGO_MODELS,
                "shop/views.py": DJANGO_VIEWS,
            }
        )

    def test_fastapi_models_and_dependencies(self):
        self.check(
            {
                "shop/__init__.py": "",
                "shop/deps.py": FASTAPI_DEPS,
                "shop/main.py": FASTAPI_MAIN,
            }
        )

    def test_flask_forms_and_records(self):
        self.check({"app.py": FLASK})

    def test_aiohttp_tornado_and_starlette(self):
        self.check({"more.py": HANDLERS_MORE, "star.py": HANDLERS_STAR})

    def test_calls_of_libraries(self):
        self.check({"app.py": LIBRARIES})

    def test_services_behind_an_abstract_class(self):
        self.check({"app.py": SERVICES})

    def test_patterns_and_their_groups(self):
        self.check(
            {"app.py": PATTERNS_APP, "cut.py": PATTERNS_CUT, "names.py": PATTERNS_NAMES}
        )

    def test_fields_and_parts_of_names(self):
        self.check(
            {
                "app.py": FIELDS_APP,
                "checks.py": FIELDS_CHECKS,
                "more.py": FIELDS_MORE,
                "next.py": FIELDS_NEXT,
            }
        )

    def test_buckets_downloads_loaders_and_tools(self):
        self.check({"app.py": STORES})


del Base

if __name__ == "__main__":
    unittest.main()
