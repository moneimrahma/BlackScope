"""Fixes for Python, by the names in weakness_advice.

The key of a fix is a library, a framework or "python" for everything else.
Values in capitals and hosts under example.com stand for those of the project.
"""

from .weakness_fix import fix

LIBRARY = "https://docs.python.org/3/library/"
DJANGO = "https://docs.djangoproject.com/en/6.1/"
FLASK = "https://flask.palletsprojects.com/en/stable/"
FASTAPI = "https://fastapi.tiangolo.com/"
DRF = "https://www.django-rest-framework.org/api-guide/"
SOURCES = {
    "python-sqlite3": ("Python, sqlite3", LIBRARY + "sqlite3.html"),
    "python-subprocess": ("Python, subprocess", LIBRARY + "subprocess.html"),
    "python-ast": ("Python, ast", LIBRARY + "ast.html"),
    "python-pathlib": ("Python, pathlib", LIBRARY + "pathlib.html"),
    "python-tarfile": ("Python, tarfile", LIBRARY + "tarfile.html"),
    "python-zipfile": ("Python, zipfile", LIBRARY + "zipfile.html"),
    "python-urllib-parse": ("Python, urllib.parse", LIBRARY + "urllib.parse.html"),
    "python-ipaddress": ("Python, ipaddress", LIBRARY + "ipaddress.html"),
    "python-http-client": ("Python, http.client", LIBRARY + "http.client.html"),
    "lxml": ("lxml, parsing", "https://lxml.de/parsing.html"),
    "python-xml": ("Python, XML security", LIBRARY + "xml.html"),
    "python-pickle": ("Python, pickle", LIBRARY + "pickle.html"),
    "python-hmac": ("Python, hmac", LIBRARY + "hmac.html"),
    "python-secrets": ("Python, secrets", LIBRARY + "secrets.html"),
    "python-ssl-module": ("Python, ssl", LIBRARY + "ssl.html"),
    "python-os": ("Python, os", LIBRARY + "os.html"),
    "python-html": ("Python, html", LIBRARY + "html.html"),
    "python-logging": ("Python, logging", LIBRARY + "logging.html"),
    "psycopg": (
        "Psycopg 3, parameters",
        "https://www.psycopg.org/psycopg3/docs/basic/params.html",
    ),
    "psycopg2": ("Psycopg 2, usage", "https://www.psycopg.org/docs/usage.html"),
    "asyncpg": (
        "asyncpg, usage",
        "https://magicstack.github.io/asyncpg/current/usage.html",
    ),
    "sqlalchemy": (
        "SQLAlchemy 2.1, text and parameters",
        "https://docs.sqlalchemy.org/en/21/tutorial/dbapi_transactions.html",
    ),
    "sqlalchemy-select": (
        "SQLAlchemy 2.1, select",
        "https://docs.sqlalchemy.org/en/21/tutorial/data_select.html",
    ),
    "django-sql": ("Django 6.1, raw SQL", DJANGO + "topics/db/sql/"),
    "django-security": ("Django 6.1, security", DJANGO + "topics/security/"),
    "django-auth": ("Django 6.1, authentication", DJANGO + "topics/auth/default/"),
    "django-settings": ("Django 6.1, settings", DJANGO + "ref/settings/"),
    "django-deploy": (
        "Django 6.1, deployment checklist",
        DJANGO + "howto/deployment/checklist/",
    ),
    "django-utils": ("Django 6.1, utilities", DJANGO + "ref/utils/"),
    "django-shortcuts": ("Django 6.1, shortcuts", DJANGO + "topics/http/shortcuts/"),
    "django-frames": ("Django 6.1, clickjacking", DJANGO + "ref/clickjacking/"),
    "django-csrf": ("Django 6.1, CSRF protection", DJANGO + "howto/csrf/"),
    "django-forms": (
        "Django 6.1, forms from models",
        DJANGO + "topics/forms/modelforms/",
    ),
    "django-uploads": (
        "Django 6.1, file uploads",
        DJANGO + "topics/http/file-uploads/",
    ),
    "django-validators": ("Django 6.1, validators", DJANGO + "ref/validators/"),
    "django-http-utils": (
        "Django 6.1, source of django.utils.http",
        "https://github.com/django/django/blob/stable/6.1.x/django/utils/http.py",
    ),
    "django-cors-headers": (
        "django-cors-headers",
        "https://github.com/adamchainz/django-cors-headers",
    ),
    "django-request": ("Django 6.1, requests", DJANGO + "ref/request-response/"),
    "django-ratelimit": (
        "Django Ratelimit, security",
        "https://django-ratelimit.readthedocs.io/en/stable/security.html",
    ),
    "drf-permissions": ("Django REST framework, permissions", DRF + "permissions/"),
    "drf-filtering": ("Django REST framework, filtering", DRF + "filtering/"),
    "drf-views": ("Django REST framework, generic views", DRF + "generic-views/"),
    "drf-serializers": ("Django REST framework, serializers", DRF + "serializers/"),
    "flask-api": ("Flask 3.1, API", FLASK + "api/"),
    "flask-templates": ("Flask 3.1, templates", FLASK + "templating/"),
    "flask-security": ("Flask 3.1, security", FLASK + "web-security/"),
    "flask-config": ("Flask 3.1, configuration", FLASK + "config/"),
    "flask-debug": ("Flask 3.1, debugging", FLASK + "debugging/"),
    "flask-errors": ("Flask 3.1, errors", FLASK + "errorhandling/"),
    "flask-uploads": ("Flask 3.1, uploads", FLASK + "patterns/fileuploads/"),
    "flask-proxy": ("Flask 3.1, behind a proxy", FLASK + "deploying/proxy_fix/"),
    "flask-login": ("Flask-Login", "https://flask-login.readthedocs.io/en/latest/"),
    "flask-wtf": (
        "Flask-WTF, CSRF protection",
        "https://flask-wtf.readthedocs.io/en/1.2.x/csrf/",
    ),
    "flask-cors": ("Flask-CORS", "https://flask-cors.readthedocs.io/en/latest/"),
    "jinja-sandbox": (
        "Jinja, sandbox",
        "https://jinja.palletsprojects.com/en/stable/sandbox/",
    ),
    "nh3": ("nh3", "https://nh3.readthedocs.io/en/latest/"),
    "fastapi-dependencies": (
        "FastAPI, dependencies in decorators",
        FASTAPI + "tutorial/dependencies/dependencies-in-path-operation-decorators/",
    ),
    "fastapi-user": (
        "FastAPI, current user",
        FASTAPI + "tutorial/security/get-current-user/",
    ),
    "fastapi-cors": ("FastAPI, CORS", FASTAPI + "tutorial/cors/"),
    "fastapi-proxy": (
        "FastAPI, behind a proxy",
        FASTAPI + "advanced/behind-a-proxy/",
    ),
    "fastapi-files": ("FastAPI, files", FASTAPI + "tutorial/request-files/"),
    "fastapi-response": (
        "FastAPI, response model",
        FASTAPI + "tutorial/response-model/",
    ),
    "fastapi-app": ("FastAPI, class FastAPI", FASTAPI + "reference/fastapi/"),
    "starlette-responses": (
        "Starlette, responses",
        "https://starlette.dev/responses/",
    ),
    "uvicorn": ("Uvicorn, settings", "https://uvicorn.dev/settings/"),
    "pydantic": (
        "Pydantic, configuration",
        "https://pydantic.dev/docs/validation/latest/api/pydantic/config/",
    ),
    "pyyaml": ("PyYAML", "https://pyyaml.org/wiki/PyYAMLDocumentation"),
    "torch": (
        "PyTorch, torch.load",
        "https://docs.pytorch.org/docs/2.12/generated/torch.load.html",
    ),
    "numpy": (
        "NumPy, numpy.load",
        "https://numpy.org/doc/stable/reference/generated/numpy.load.html",
    ),
    "requests": (
        "Requests, advanced use",
        "https://requests.readthedocs.io/en/latest/user/advanced/",
    ),
    "aiohttp": (
        "aiohttp, client",
        "https://docs.aiohttp.org/en/stable/client_reference.html",
    ),
    "httpx": ("HTTPX, SSL", "https://www.python-httpx.org/advanced/ssl/"),
    "pyjwt": ("PyJWT, usage", "https://pyjwt.readthedocs.io/en/stable/usage.html"),
}

LOCAL_TARGET = """\
from urllib.parse import urljoin, urlsplit

SITE = "https://www.example.com"

def local_target(target):
    try:
        address = urljoin(SITE + "/", target or "/")
        parts = urlsplit(address)
    except ValueError:
        return SITE + "/"
    own = f"{parts.scheme}://{parts.netloc}" == SITE and "\\\\" not in address
    return address if own else SITE + "/"
"""
TARGET = "Work out the full address against your own, compare scheme and host, and use the full address, not only its path."
FROM_OWN_PAGE = "Compare the header Origin with the address of your site before each change. Browsers send it with every such request."

FIXES = {
    "use-query-parameters": {
        "django": fix(
            "Use filter and the other functions of the model. In raw and cursor.execute, write %s without quotes and give the values as params. Do not use extra with input. For the order, take the name from a fixed list.",
            """\
notes = Note.objects.filter(title=title)
same = Note.objects.raw("SELECT * FROM notes_note WHERE lower(title) = lower(%s)", [title])

orders = {"newest": "-created_at", "title": "title"}
notes = notes.order_by(orders.get(sort, "-created_at"))
""",
            "django-sql",
            "django-security",
        ),
        "sqlalchemy": fix(
            "Use select with where, or write :name in text and give the values to execute as a dictionary.",
            """\
note = session.execute(select(Note).where(Note.title == title)).scalars().all()
same = session.execute(
    text("SELECT id, title FROM notes WHERE lower(title) = lower(:title)"), {"title": title}
).all()
""",
            "sqlalchemy",
            "sqlalchemy-select",
        ),
        "psycopg": fix(
            "Write %s without quotes and give the values as the second argument. Do not use the % operator, format or an f-string.",
            """\
rows = connection.execute(
    "SELECT id, title FROM notes WHERE owner_id = %s AND title = %s", (user_id, title)
).fetchall()
""",
            "psycopg",
        ),
        "psycopg2": fix(
            "Write %s without quotes and give the values as the second argument of execute. Do not use the % operator, format or an f-string.",
            """\
with connection.cursor() as cursor:
    cursor.execute(
        "SELECT id, title FROM notes WHERE owner_id = %s AND title = %s", (user_id, title)
    )
    rows = cursor.fetchall()
""",
            "psycopg2",
        ),
        "asyncpg": fix(
            "Write $1, $2 and so on, and give each value as a further argument, not as a list.",
            """\
rows = await connection.fetch(
    "SELECT id, title FROM notes WHERE owner_id = $1 AND title = $2", user_id, title
)
""",
            "asyncpg",
        ),
        "sqlite3": fix(
            "Write ? and give the values as the second argument. A single value needs a comma: (title,).",
            """\
rows = connection.execute("SELECT id, title FROM notes WHERE title = ?", (title,)).fetchall()
""",
            "python-sqlite3",
        ),
        "python": fix(
            "Use the placeholders of your database library, mostly %s or ?, in asyncpg $1, and give the values separately. For the order, take the name from a fixed list.",
            """\
ORDERS = {"newest": "created_at DESC", "title": "title ASC"}
order = ORDERS.get(sort, ORDERS["newest"])
""",
            "python-sqlite3",
            "psycopg",
            "asyncpg",
        ),
    },
    "allow-only-plain-values-in-filters": {
        "python": fix(
            "Check the type of each value from JSON and build the filter field by field.",
            """\
email = body.get("email")
if not isinstance(email, str):
    raise ValueError("email must be text")
user = users.find_one({"email": email})
""",
            "mongodb-operators",
        ),
    },
    "stop-running-input-as-command": {
        "python": fix(
            "Give subprocess.run a list and leave out shell=True. Replace os.system and os.popen with it. The time limit is an example. Set it longer than the work may take, because a backup, for example, can need hours.",
            """\
import subprocess

result = subprocess.run(
    ["git", "log", "--oneline", "--", file_name],
    capture_output=True, text=True, timeout=10, check=True,
)
""",
            "python-subprocess",
        ),
    },
    "stop-running-input-as-code": {
        "python": fix(
            "Read data with json.loads. Choose actions from a fixed table. ast.literal_eval reads plain Python values without running them, but a very long or nested text can still stop the program, so limit the length.",
            """\
import operator

ACTIONS = {"sum": operator.add, "difference": operator.sub}
if name not in ACTIONS:
    raise ValueError("Unknown action")
result = ACTIONS[name](float(first), float(second))
""",
            "python-ast",
        ),
    },
    "keep-input-out-of-templates": {
        "flask": fix(
            "Keep the template fixed and give the input as a named value. A file ending in .html is best, because Flask then escapes the value by itself.",
            """\
return render_template("hello.html", name=request.args.get("name", ""))
""",
            "flask-templates",
        ),
        "jinja2": fix(
            "Keep the template fixed and give the input as a named value. Jinja does not escape by itself, so switch autoescape on for pages. If customers must write templates, use SandboxedEnvironment, which limits what a template can reach, and also limit time and memory.",
            """\
environment = Environment(loader=FileSystemLoader("templates"), autoescape=True)
page = environment.get_template("hello.html").render(name=name)
""",
            "jinja-sandbox",
        ),
        "python": fix(
            "Keep the template fixed and give the input as a named value.",
            "",
            "jinja-sandbox",
        ),
    },
    "keep-paths-in-their-folder": {
        "flask": fix(
            "Use send_from_directory, which answers 404 for a path outside of the folder. A relative folder starts at the folder of the app, not where you start the program, so give a full path. The folder must be fixed: do not put input into the first argument. Before you store a file, make the name yourself.",
            """\
@app.get("/files/<path:name>")
def show_file(name):
    return send_from_directory(app.config["FILES"], name, as_attachment=True)
""",
            "flask-api",
        ),
        "tarfile": fix(
            "Give extractall the filter data. It refuses files outside of the folder, links that lead out and special files. It is the default from Python 3.14. The size is not limited, so add up the sizes first.",
            """\
with tarfile.open(archive) as files:
    if sum(entry.size for entry in files.getmembers()) > 100_000_000:
        raise ValueError("Too large")
    files.extractall(folder, filter="data")
""",
            "python-tarfile",
        ),
        "zipfile": fix(
            "Use extractall, which removes .. and full paths from the names. If you write the files yourself, check each path. Add up the sizes first.",
            """\
with zipfile.ZipFile(archive) as files:
    if sum(entry.file_size for entry in files.infolist()) > 100_000_000:
        raise ValueError("Too large")
    files.extractall(folder)
""",
            "python-zipfile",
        ),
        "python": fix(
            "Resolve the path, which also follows links, and check that it is still inside the folder.",
            """\
from pathlib import Path

FOLDER = Path("files").resolve()

def inside(name):
    file = (FOLDER / name).resolve()
    if file == FOLDER or not file.is_relative_to(FOLDER):
        raise ValueError("Not allowed")
    return file
""",
            "python-pathlib",
        ),
    },
    "limit-addresses-the-server-calls": {
        "python": fix(
            "Compare scheme and host with a fixed list, set a time limit, and do not follow redirects. Requests and aiohttp follow them by default, so give both allow_redirects=False. HTTPX does not. urlopen always does, so replace it.",
            """\
from urllib.parse import urlsplit

HOSTS = {"api.example.com", "images.example.com"}

parts = urlsplit(address)
if parts.scheme != "https" or parts.netloc not in HOSTS:
    raise ValueError("Not allowed")
response = requests.get(address, timeout=5, allow_redirects=False)
""",
            "python-urllib-parse",
            "requests",
            "aiohttp",
        ),
        "any-address": fix(
            "Only for places where visitors must be able to name any address, for example for webhooks. The connection looks the name up, checks every address and goes to exactly the one it checked. http.client follows no redirects. The example only sends. To read an answer, use GET, read one byte more than your limit with read(limit + 1) and refuse the answer if you get that many. Refuse a redirect, or give its full address to the same function, a few times at most. Block internal addresses for this program in the network as well.",
            """\
import http.client
import ipaddress
import json
import socket
import ssl
from urllib.parse import urlsplit

WORLD = ipaddress.ip_network("2000::/3")
CLOSED = [ipaddress.ip_network(n) for n in ("192.88.99.0/24", "2002::/16", "3fff::/20")]

def is_public(address):
    if address.version == 6 and address not in WORLD:
        return False
    if any(address in network for network in CLOSED):
        return False
    return address.is_global and not address.is_multicast

class PublicConnection(http.client.HTTPSConnection):
    def connect(self):
        found = socket.getaddrinfo(self.host, self.port, type=socket.SOCK_STREAM)
        addresses = [ipaddress.ip_address(one[4][0]) for one in found]
        if not addresses or not all(map(is_public, addresses)):
            raise ValueError("Not allowed")
        plain = socket.create_connection((str(addresses[0]), self.port), self.timeout)
        self.sock = ssl.create_default_context().wrap_socket(plain, server_hostname=self.host)

def call_hook(address, content):
    parts = urlsplit(address)
    if parts.scheme != "https" or not parts.hostname or parts.port not in (None, 443):
        raise ValueError("Not allowed")
    connection = PublicConnection(parts.hostname, 443, timeout=5)
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    try:
        connection.request("POST", path, json.dumps(content), {"Content-Type": "application/json"})
        return connection.getresponse().status
    finally:
        connection.close()
""",
            "python-ipaddress",
            "python-http-client",
            "python-ssl-module",
        ),
    },
    "show-input-as-text": {
        "flask": fix(
            "Render a template file that ends in .html, where Flask escapes each value. Take out |safe and Markup around input. In a text that you build yourself, use escape. If markup is allowed, clean it with nh3.",
            """\
from markupsafe import escape

return f"<p>Hello {escape(name)}</p>"
""",
            "flask-templates",
            "nh3",
        ),
        "django": fix(
            "Templates escape by default. Take out |safe, mark_safe and autoescape off. Use format_html for small pieces and json_script for data that a script reads. If markup is allowed, clean it with nh3.",
            """\
from django.utils.html import format_html

return format_html('<a href="/people/{}">{}</a>', person.pk, person.name)
""",
            "django-utils",
            "nh3",
        ),
        "fastapi": fix(
            "Use Jinja2Templates, which escapes in files that end in .html. In a text that you build yourself for HTMLResponse, use html.escape.",
            """\
from html import escape

return HTMLResponse(f"<p>Hello {escape(name)}</p>")
""",
            "python-html",
        ),
        "python": fix(
            "Escape the value with html.escape where it goes into the page. If markup is allowed, clean it with nh3.",
            """\
from html import escape

page = f"<p>Hello {escape(name)}</p>"
""",
            "python-html",
            "nh3",
        ),
    },
    "limit-redirect-targets": {
        "django": fix(
            "Ask url_has_allowed_host_and_scheme before you redirect.",
            """\
from django.utils.http import url_has_allowed_host_and_scheme

target = request.POST.get("next", "")
if not url_has_allowed_host_and_scheme(
    target, allowed_hosts={request.get_host()}, require_https=request.is_secure()
):
    target = "/"
return redirect(target)
""",
            "django-http-utils",
        ),
        "flask": fix(
            TARGET,
            LOCAL_TARGET
            + '\nreturn redirect(local_target(request.args.get("next")))\n',
            "python-urllib-parse",
            "flask-api",
        ),
        "fastapi": fix(
            TARGET + " Status 303 makes the browser use GET after a form.",
            LOCAL_TARGET
            + "\nreturn RedirectResponse(local_target(next), status_code=303)\n",
            "python-urllib-parse",
            "starlette-responses",
        ),
        "python": fix(TARGET, LOCAL_TARGET, "python-urllib-parse"),
    },
    "close-xml-parser": {
        "python": fix(
            "Read the text with xml.etree.ElementTree, which loads nothing from other places. In lxml, pass a parser that does not resolve entities.",
            """\
from lxml import etree

parser = etree.XMLParser(resolve_entities=False, no_network=True)
root = etree.fromstring(text, parser)
""",
            "python-xml",
            "lxml",
        ),
    },
    "replace-unsafe-loader": {
        "yaml": fix(
            "Replace load, full_load and unsafe_load with safe_load.",
            """\
settings = yaml.safe_load(text)
""",
            "pyyaml",
        ),
        "torch": fix(
            "Load with weights_only=True, which is the default from PyTorch 2.6. Load models only from people you trust.",
            """\
weights = torch.load(path, weights_only=True)
""",
            "torch",
        ),
        "numpy": fix(
            "Leave allow_pickle at False, which is the default. Store arrays of objects in another format, such as JSON.",
            """\
values = numpy.load(path, allow_pickle=False)
""",
            "numpy",
        ),
        "python": fix(
            "Replace pickle, marshal, shelve, dill and joblib with json for all data that somebody else could write. If you must keep pickle for data of your own program, sign it with hmac and check the signature before you load it.",
            """\
import json

data = json.loads(text)
if not isinstance(data, dict) or not isinstance(data.get("title"), str):
    raise ValueError("title must be text")
""",
            "python-pickle",
        ),
    },
    "check-sign-in": {
        "django": fix(
            "From Django 5.1, add LoginRequiredMiddleware behind AuthenticationMiddleware. Then every view needs a sign-in, and open ones get login_not_required, also your own sign-up and sign-in views. For single views use login_required, and LoginRequiredMixin as the first parent of a class.",
            """\
MIDDLEWARE = [
    # ...
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.auth.middleware.LoginRequiredMiddleware",
]

@login_not_required
def about(request): ...
""",
            "django-auth",
        ),
        "rest_framework": fix(
            "Set the default permission to IsAuthenticated. Without this setting everybody is let in. Open single views with AllowAny. Login functions of plain Django do not know the token sign-in of REST framework.",
            """\
REST_FRAMEWORK = {
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
}
""",
            "drf-permissions",
        ),
        "flask": fix(
            "With Flask-Login, write login_required directly above the function, below the route. Above the route it has no effect. For a whole blueprint, check in before_request.",
            """\
@app.get("/notes")
@login_required
def notes(): ...

@private.before_request
@login_required
def check_sign_in():
    return None
""",
            "flask-login",
            "flask-api",
        ),
        "fastapi": fix(
            "Give the dependency that checks the session to the whole router. Routes that need the user take it as a parameter as well.",
            """\
router = APIRouter(prefix="/notes", dependencies=[Depends(current_user)])

@router.get("/")
def notes(user: Annotated[User, Depends(current_user)]): ...
""",
            "fastapi-dependencies",
            "fastapi-user",
        ),
        "python": fix(
            "Check the session at the start of the function and answer 401 if there is none.",
            "",
            "flask-api",
        ),
    },
    "check-role": {
        "django": fix(
            "Use permission_required with raise_exception, or PermissionRequiredMixin as the first parent of a class. Being signed in is not enough. Give the right to a group in the admin pages.",
            """\
@login_required
@permission_required("shop.change_price", raise_exception=True)
def change_price(request, pk): ...
""",
            "django-auth",
        ),
        "rest_framework": fix(
            "Name the permission in the view. IsAdminUser lets in users with is_staff. For rights of your own, write a class with has_permission.",
            """\
class UserViewSet(viewsets.ModelViewSet):
    permission_classes = [permissions.IsAdminUser]
""",
            "drf-permissions",
        ),
        "flask": fix(
            "Check the role for the whole blueprint in before_request, or with a decorator of your own below login_required.",
            """\
@admin.before_request
@login_required
def only_admins():
    if current_user.role != "admin":
        abort(403)
""",
            "flask-login",
            "flask-api",
        ),
        "fastapi": fix(
            "Write a dependency that checks the role and give it to the whole router.",
            """\
def admin_user(user: Annotated[User, Depends(current_user)]) -> User:
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Not allowed")
    return user

router = APIRouter(prefix="/admin", dependencies=[Depends(admin_user)])
""",
            "fastapi-dependencies",
            "fastapi-user",
        ),
        "python": fix(
            "Read the role of the user from the database at the start of the function, and answer 403 if it does not fit.",
            "",
            "flask-api",
        ),
    },
    "tie-record-to-user": {
        "rest_framework": fix(
            "Limit get_queryset to the user. Then reading, changing and deleting all find only own records. Set the owner in perform_create.",
            """\
class NoteViewSet(viewsets.ModelViewSet):
    serializer_class = NoteSerializer

    def get_queryset(self):
        return Note.objects.filter(owner=self.request.user)

    def perform_create(self, serializer):
        serializer.save(owner=self.request.user)
""",
            "drf-filtering",
            "drf-views",
        ),
        "django": fix(
            "Add the owner to get_object_or_404 and filter. In class based views, limit get_queryset.",
            """\
note = get_object_or_404(Note, pk=pk, owner=request.user)
""",
            "django-shortcuts",
        ),
        "sqlalchemy": fix(
            "Use select with both conditions in place of session.get.",
            """\
note = session.scalar(select(Note).where(Note.id == note_id, Note.owner_id == user.id))
if note is None:
    abort(404)
""",
            "sqlalchemy-select",
        ),
        "python": fix(
            "Add the owner to the condition of the query, with the ID of the user from the session.",
            """\
row = connection.execute(
    "SELECT id, title FROM notes WHERE id = ? AND owner_id = ?", (note_id, user.id)
).fetchone()
if row is None:
    abort(404)
""",
            "python-sqlite3",
        ),
    },
    "verify-token": {
        "python": fix(
            "With PyJWT, take out verify_signature: False, name the algorithm and require an end date. A wrong token raises an error. Answer it with 401.",
            """\
import jwt

try:
    claims = jwt.decode(
        token,
        os.environ["JWT_KEY"],
        algorithms=["HS256"],
        audience="https://www.example.com",
        issuer="https://www.example.com",
        options={"require": ["exp"]},
    )
except jwt.InvalidTokenError:
    abort(401)
""",
            "pyjwt",
        ),
    },
    "verify-webhook": {
        "stripe": fix(
            "Give the raw body, the header and the signing secret to construct_event. The raw body is request.get_data() in Flask, request.body in Django and await request.body() in FastAPI. In Django the view also needs csrf_exempt.",
            """\
try:
    event = stripe.Webhook.construct_event(
        payload, signature, os.environ["STRIPE_WEBHOOK_SECRET"]
    )
except (ValueError, stripe.SignatureVerificationError):
    abort(400)
""",
            "stripe-webhooks",
            "stripe-signature",
        ),
        "python": fix(
            "Calculate the signature over the raw body with the shared secret, and compare bytes with hmac.compare_digest. This example is for GitHub. Other senders use another header and form, so read their page.",
            """\
import hashlib
import hmac

key = os.environ["WEBHOOK_SECRET"].encode()
if not key:
    raise RuntimeError("WEBHOOK_SECRET is not set")
own = "sha256=" + hmac.new(key, payload, hashlib.sha256).hexdigest()
if not hmac.compare_digest(own.encode(), signature.encode()):
    abort(401)
""",
            "github-webhooks",
            "python-hmac",
        ),
    },
    "remove-secret-from-code": {
        "django": fix(
            "Read SECRET_KEY from the environment and make a new one. A new key ends sessions and open links for a new password. To let them run out, put the old key into SECRET_KEY_FALLBACKS for a short time, but not if strangers could have seen it.",
            """\
SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]
""",
            "django-settings",
            "django-deploy",
        ),
        "python": fix(
            "Read the value from the environment. os.environ with brackets stops the program with the name if it is missing.",
            """\
import os

MAIL_KEY = os.environ["MAIL_API_KEY"]
""",
            "python-os",
        ),
    },
    "check-certificates": {
        "requests": fix(
            "Remove verify=False. For an authority of your own, give the path of its certificate.",
            """\
response = requests.get(address, verify="/etc/app/company-ca.pem", timeout=5)
""",
            "requests",
        ),
        "httpx": fix(
            "Remove verify=False. For an authority of your own, give a context that knows its certificate.",
            """\
context = ssl.create_default_context(cafile="/etc/app/company-ca.pem")
client = httpx.Client(verify=context)
""",
            "httpx",
        ),
        "python": fix(
            "Use ssl.create_default_context and leave check_hostname and verify_mode as they are. Do not use _create_unverified_context. In a client for a database, take out only the option that switches the check off, such as ssl_cert_reqs=None in redis-py, and keep ssl=True.",
            """\
context = ssl.create_default_context(cafile="/etc/app/company-ca.pem")
""",
            "python-ssl-module",
        ),
    },
    "use-encrypted-connection": {
        "django": fix(
            "Set these for the live app. Set SECURE_PROXY_SSL_HEADER only if your proxy always sets this header and removes it from visitors. Without it, SECURE_SSL_REDIRECT behind a proxy can send visitors in a circle.",
            """\
SECURE_SSL_REDIRECT = True
SECURE_HSTS_SECONDS = 3600  # raise it when everything works
""",
            "django-deploy",
            "django-settings",
        ),
        "python": fix(
            "Change the address to https and leave the check of the certificate on. For mail use SMTP_SSL, or starttls with a context before login.",
            """\
with smtplib.SMTP(host, 587) as mail:
    mail.starttls(context=ssl.create_default_context())
    mail.login(user, key)
""",
            "python-ssl-module",
        ),
    },
    "protect-session-cookie": {
        "django": fix(
            "HttpOnly and SameSite are already set by default for the session. Remove settings that switch them off, and add Secure for the live app.",
            """\
SESSION_COOKIE_SECURE = not DEBUG
CSRF_COOKIE_SECURE = not DEBUG
""",
            "django-settings",
            "django-deploy",
        ),
        "flask": fix(
            "For the session, set these values. For cookies of your own, give the marks to set_cookie.",
            """\
app.config.update(
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)
response.set_cookie("choice", value, secure=True, httponly=True, samesite="Lax")
""",
            "flask-security",
            "flask-config",
        ),
        "fastapi": fix(
            "Give the marks to set_cookie. secure and httponly are off by default. For SessionMiddleware, set https_only=True.",
            """\
response.set_cookie("session", value, secure=True, httponly=True, samesite="lax", max_age=604800)
""",
            "starlette-responses",
        ),
        "python": fix(
            "Let the server send the cookie with all three marks.",
            "Set-Cookie: session=VALUE; Path=/; HttpOnly; Secure; SameSite=Lax\n",
            "flask-security",
        ),
    },
    "close-cross-origin": {
        "flask": fix(
            "Name the addresses. Without origins, Flask-CORS lets every site in.",
            """\
CORS(app, origins=["https://app.example.com"], supports_credentials=True)
""",
            "flask-cors",
        ),
        "django": fix(
            "With django-cors-headers, remove CORS_ALLOW_ALL_ORIGINS and name the addresses.",
            """\
CORS_ALLOWED_ORIGINS = ["https://app.example.com"]
CORS_ALLOW_CREDENTIALS = True
""",
            "django-cors-headers",
        ),
        "fastapi": fix(
            "Name the addresses, methods and headers. A star does not go together with allow_credentials.",
            """\
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://app.example.com"],
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Content-Type"],
)
""",
            "fastapi-cors",
        ),
        "python": fix(
            "Send Access-Control-Allow-Origin only for addresses from a fixed list, together with Vary: Origin.",
            "",
            "fastapi-cors",
        ),
    },
    "require-same-site-requests": {
        "django": fix(
            "Keep CsrfViewMiddleware in MIDDLEWARE, remove csrf_exempt, and put the token into each form that uses POST. Scripts send it in the header X-CSRFToken.",
            """\
<form method="post">{% csrf_token %} ... </form>
""",
            "django-csrf",
        ),
        "flask": fix(
            "Use CSRFProtect of Flask-WTF for the whole app, and put the token into each form that uses POST. Scripts send it in the header X-CSRFToken.",
            """\
from flask_wtf.csrf import CSRFProtect

CSRFProtect(app)

# In each form:
# <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
""",
            "flask-wtf",
        ),
        "fastapi": fix(
            FROM_OWN_PAGE,
            """\
ORIGINS = {"https://www.example.com"}

@app.middleware("http")
async def only_own_pages(request, call_next):
    origin = request.headers.get("origin")
    site = request.headers.get("sec-fetch-site")
    own = origin in ORIGINS if origin else site in (None, "same-origin", "none")
    if request.method not in ("GET", "HEAD", "OPTIONS") and not own:
        return JSONResponse({"error": "Not allowed from another site"}, status_code=403)
    return await call_next(request)
""",
            "starlette-responses",
        ),
        "python": fix(FROM_OWN_PAGE, "", "flask-security"),
    },
    "forbid-foreign-frames": {
        "django": fix(
            "Keep XFrameOptionsMiddleware in MIDDLEWARE. It forbids every frame by default. Remove xframe_options_exempt where it is not needed.",
            """\
MIDDLEWARE = [
    # ...
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]
""",
            "django-frames",
        ),
        "flask": fix(
            "Add the headers to every answer.",
            """\
@app.after_request
def add_headers(response):
    response.headers["Content-Security-Policy"] = "frame-ancestors 'self'"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    return response
""",
            "flask-security",
        ),
        "fastapi": fix(
            "Add the headers to every answer. An app that only sends JSON does not need this.",
            """\
@app.middleware("http")
async def add_headers(request, call_next):
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = "frame-ancestors 'self'"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    return response
""",
            "starlette-responses",
        ),
        "python": fix(
            "Send both headers with every page.",
            """\
Content-Security-Policy: frame-ancestors 'self'
X-Frame-Options: SAMEORIGIN
""",
            "flask-security",
        ),
    },
    "limit-by-true-address": {
        "flask": fix(
            "Only if a proxy stands in front, use ProxyFix with the true number of proxies. Then request.remote_addr is right, and Flask-Limiter uses it. Do not read X-Forwarded-For yourself.",
            """\
from werkzeug.middleware.proxy_fix import ProxyFix

app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)  # one proxy in front
""",
            "flask-proxy",
        ),
        "django": fix(
            "Django does not read forwarded headers. REMOTE_ADDR is the address of the connection, so behind a proxy it is the same for everybody. Let the server in front of Django put the true address into REMOTE_ADDR, or read the header that your proxy overwrites, in one place only. Count by account as well, for example with the package django-ratelimit.",
            """\
@ratelimit(key="post:username", rate="10/h", block=True)
def sign_in(request): ...
""",
            "django-request",
            "django-ratelimit",
        ),
        "fastapi": fix(
            "Tell Uvicorn the address of your proxy, not a star. Then request.client.host is right.",
            "uvicorn main:app --forwarded-allow-ips 10.0.0.5\n",
            "uvicorn",
            "fastapi-proxy",
        ),
        "python": fix(
            "Use the address of the connection, or the header that your own proxy overwrites. Count by account as well.",
            "",
            "flask-proxy",
        ),
    },
    "use-strong-random": {
        "python": fix(
            "Replace random and uuid1 with secrets.",
            """\
import secrets

link = secrets.token_urlsafe(32)
code = f"{secrets.randbelow(1_000_000):06d}"
""",
            "python-secrets",
        ),
    },
    "switch-debug-off": {
        "flask": fix(
            "Take out debug=True. The debug page of Flask can run code. Start the live app with a server such as Gunicorn, not with app.run. While you develop, use flask run --debug.",
            """\
gunicorn --bind 127.0.0.1:8000 app:app
""",
            "flask-debug",
        ),
        "django": fix(
            "Make off the default. With DEBUG = False, Django needs ALLOWED_HOSTS and no longer serves static files by itself. Run python manage.py check --deploy with the live settings.",
            """\
DEBUG = os.environ.get("DJANGO_DEBUG") == "1"
ALLOWED_HOSTS = ["www.example.com"]
""",
            "django-deploy",
            "django-settings",
        ),
        "fastapi": fix(
            "Take out debug=True, and start the live app without --reload.",
            """\
app = FastAPI()
""",
            "fastapi-app",
            "uvicorn",
        ),
        "python": fix(
            "Read the switch from the environment, with off as the default.",
            """\
DEBUG = os.environ.get("APP_DEBUG") == "1"
""",
            "python-os",
        ),
    },
    "hide-error-details": {
        "flask": fix(
            "Write the error to the log and send a fixed text. Do not send str(error).",
            """\
@app.errorhandler(500)
def failed(error):
    return {"error": "Something went wrong"}, 500
""",
            "flask-errors",
        ),
        "python": fix(
            "Write the error to the log with logger.exception and send a fixed text. Do not send str(error) or traceback.format_exc().",
            """\
try:
    report = load_report()
except Exception:
    logger.exception("The report failed")
    return {"error": "Something went wrong"}, 500
""",
            "python-logging",
        ),
    },
    "set-price-on-server": {
        "python": fix(
            "Read the ID from the request and everything else from the database or the session.",
            """\
product = find_product(form["product_id"])
quantity = int(form["quantity"])
if product is None or not 1 <= quantity <= 100:
    abort(400)
create_order(user_id=user.id, product_id=product.id, amount=product.price * quantity)
""",
            "flask-api",
        ),
    },
    "name-allowed-fields": {
        "django": fix(
            "Name the fields of the form. Do not use __all__ or exclude.",
            """\
class ProfileForm(forms.ModelForm):
    class Meta:
        model = Profile
        fields = ["name", "city"]
""",
            "django-forms",
        ),
        "rest_framework": fix(
            "Name the fields of the serializer, and make protected ones read-only.",
            """\
class ProfileSerializer(serializers.ModelSerializer):
    class Meta:
        model = Profile
        fields = ["id", "name", "city", "role"]
        read_only_fields = ["id", "role"]
""",
            "drf-serializers",
        ),
        "fastapi": fix(
            "Use a model with only the fields that may be changed, and let it refuse all others. Do not use the model of the database for the input.",
            """\
class ProfileUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(max_length=100)
    city: str = Field(max_length=100)
""",
            "pydantic",
        ),
        "python": fix(
            "Name each field. Do not write **request.json and do not set fields in a loop over the input.",
            """\
profile.name = str(data["name"])[:100]
profile.city = str(data["city"])[:100]
""",
            "flask-api",
        ),
    },
    "limit-uploads": {
        "flask": fix(
            "Set MAX_CONTENT_LENGTH, check the ending and make the name yourself. Store the files outside of the folder static.",
            """\
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
ENDINGS = {".png", ".jpg", ".jpeg"}

file = request.files["avatar"]
ending = Path(file.filename or "").suffix.lower()
if ending not in ENDINGS:
    abort(400)
name = uuid.uuid4().hex + ending
file.save(Path(app.config["FILES"]) / name)
""",
            "flask-uploads",
            "flask-config",
        ),
        "django": fix(
            "Check size and ending with the form field, and make the name yourself with upload_to. DATA_UPLOAD_MAX_MEMORY_SIZE does not count files, so limit the whole request in the proxy too. Serve uploads from another address.",
            """\
def own_name(instance, filename):
    return f"avatars/{uuid.uuid4().hex}{Path(filename).suffix.lower()}"

def small_enough(file):
    if file.size > 5 * 1024 * 1024:
        raise ValidationError("The file is too large")

class Profile(models.Model):
    avatar = models.FileField(
        upload_to=own_name,
        validators=[small_enough, FileExtensionValidator(["png", "jpg", "jpeg"])],
    )
""",
            "django-uploads",
            "django-settings",
            "django-validators",
        ),
        "fastapi": fix(
            "Check the type, read at most one byte more than allowed, and make the name yourself. FastAPI has no limit of its own for files and stores the whole request before your function runs, so limit it in the proxy too.",
            """\
TYPES = {"image/png": ".png", "image/jpeg": ".jpg"}
LIMIT = 5 * 1024 * 1024

@app.post("/avatar", status_code=201)
async def avatar(file: UploadFile):
    if file.content_type not in TYPES:
        raise HTTPException(400, "Send a PNG or JPEG")
    content = await file.read(LIMIT + 1)
    if len(content) > LIMIT:
        raise HTTPException(413, "The file is too large")
    name = uuid.uuid4().hex + TYPES[file.content_type]
    (FOLDER / name).write_bytes(content)
    return {"id": name}
""",
            "fastapi-files",
        ),
        "python": fix(
            "Check size and ending, and store the file under a random name of your own.",
            """\
name = uuid.uuid4().hex + ".png"
""",
            "flask-uploads",
        ),
    },
    "return-only-public-fields": {
        "rest_framework": fix(
            "Name the fields of the serializer. Do not use __all__.",
            """\
class UserSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = ["id", "username"]
""",
            "drf-serializers",
        ),
        "django": fix(
            "Build the answer from named fields. Do not send model_to_dict, values() without names or a serialized object.",
            """\
return JsonResponse({"id": user.pk, "name": user.get_full_name()})
""",
            "django-request",
        ),
        "fastapi": fix(
            "Give the route a response model with only the public fields. FastAPI leaves out everything else.",
            """\
class UserOut(BaseModel):
    id: int
    name: str

@app.get("/users/{user_id}", response_model=UserOut)
def show_user(user_id: int): ...
""",
            "fastapi-response",
        ),
        "python": fix(
            "Build the answer from named fields. Do not send user.__dict__ or a whole row.",
            """\
return {"id": user.id, "name": user.name}
""",
            "flask-api",
        ),
    },
    "keep-private-data-out-of-logs": {
        "python": fix(
            "Log the ID, not the object, the request or its headers.",
            """\
logger.info("User %s signed in", user.id)
""",
            "python-logging",
        ),
    },
}
