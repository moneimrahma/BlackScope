import tempfile
import unittest
from pathlib import Path

from blackscope import weakness_scan


def found(files):
    with tempfile.TemporaryDirectory() as folder:
        for name, text in files.items():
            path = Path(folder, name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        result = weakness_scan.scan(folder)
    assert not result["failed"], result["failed"]
    assert result["complete"], result["skipped"]
    return result["entries"]


FLASK = "from flask import Flask, request, redirect\nimport os, sqlite3, requests, subprocess\napp = Flask(__name__)\n"


class Python(unittest.TestCase):
    def check(self, files, *expected):
        if isinstance(files, str):
            files = {"app.py": files}
        entries = found(files)
        self.assertEqual(
            sorted((e["class"], e["path"], e["line"]) for e in entries),
            sorted(expected),
            [e["steps"] for e in entries],
        )
        return entries

    def route(self, body, *expected):
        text = (
            FLASK
            + "@app.route('/x')\ndef x():\n"
            + "".join(f"    {line}\n" for line in body.split("\n"))
        )
        return self.check(
            text, *(("%s" % rule, "app.py", 5 + line) for rule, line in expected)
        )

    def test_inside_one_function(self):
        self.route(
            "q = request.args.get('q')\nc = sqlite3.connect('x').cursor()\nc.execute('select ' + q)",
            ("sql-injection", 3),
        )
        self.route(
            "q = request.args['q']\nc = sqlite3.connect('x').cursor()\nc.execute('select ?', (q,))"
        )
        self.route(
            "q = int(request.args['q'])\nsqlite3.connect('x').execute(f'select {q}')"
        )
        self.route("os.system('ping ' + request.form['h'])", ("command-injection", 1))
        self.route("subprocess.run(['ping', request.form['h']])")
        self.route(
            "subprocess.run('ping %s' % request.form['h'], shell=True)",
            ("command-injection", 1),
        )
        self.route(
            "return open(os.path.join('files', request.args['n'])).read()",
            ("path-traversal", 1),
        )
        self.route("return eval(request.get_json()['x'])", ("code-injection", 1))

    def test_host_part(self):
        self.route("requests.get(request.args['u'])", ("ssrf", 1))
        self.route("requests.get('https://api.example/' + request.args['u'])")
        self.route(
            "requests.get(f\"https://{request.args['u']}.example/\")", ("ssrf", 1)
        )
        self.route(
            "return redirect(request.args.get('next') or '/')", ("open-redirect", 1)
        )
        self.route("return redirect('/user/' + request.args['next'])")

    def test_tests_make_a_value_safe(self):
        self.route(
            "u = request.args['u']\nif u not in ('a', 'b'):\n    return 'no'\nrequests.get(u)"
        )
        self.route(
            "u = request.args['u']\nif u in ('a', 'b'):\n    print(u)\nrequests.get(u)",
            ("ssrf", 4),
        )
        self.route(
            "p = os.path.realpath(os.path.join('/f', request.args['n']))\nif not p.startswith('/f/'):\n    raise ValueError\nreturn open(p)"
        )
        self.route(
            "n = request.args['n']\nif not n.isalnum():\n    n = 'x'\nreturn open(n)"
        )

    def test_through_files(self):
        files = {
            "shop/__init__.py": "",
            "shop/db.py": "import sqlite3\nconn = sqlite3.connect('x')\ndef run(text, args=()):\n    return conn.execute(text, args)\n",
            "shop/store.py": "from . import db\nclass Store:\n    def __init__(self, name):\n        self.name = name\n    def load(self):\n        return db.run('select * from t where n = ' + self.name)\n",
            "shop/views.py": "from flask import Blueprint, request\nfrom shop.store import Store\nfrom shop import db\nbp = Blueprint('x', __name__)\n@bp.route('/')\ndef a():\n    return Store(request.args['n']).load()\n@bp.route('/b')\ndef b():\n    return Store('fixed').load()\n@bp.route('/c')\ndef c():\n    return db.run('select ?', (request.args['n'],))\n",
        }
        (entry,) = self.check(files, ("sql-injection", "shop/db.py", 4))
        steps = [(s["path"], s["line"]) for s in entry["steps"]]
        self.assertEqual(steps[0], ("shop/views.py", 7))
        self.assertIn(("shop/store.py", 6), steps)
        self.assertEqual(steps[-1], ("shop/db.py", 4))

    def test_two_callers_do_not_mix(self):
        self.route(
            "def same(v):\n    return v\na = same(request.args['a'])\nos.system(same('ls'))"
        )

    def test_helpers_that_check(self):
        helper = "ALLOWED = {'a'}\ndef ok(v):\n    return v in ALLOWED\ndef must(v):\n    if v not in ALLOWED:\n        raise ValueError\n"
        for lines, expected in (
            ("    if not ok(u):\n        return ''\n    requests.get(u)\n", 0),
            ("    must(u)\n    requests.get(u)\n", 0),
            ("    ok(u)\n    requests.get(u)\n", 1),
        ):
            with self.subTest(lines):
                text = (
                    FLASK
                    + "from helper import ok, must\n@app.route('/')\ndef x():\n    u = request.args['u']\n"
                    + lines
                )
                self.assertEqual(
                    len(found({"app.py": text, "helper.py": helper})), expected
                )

    def test_fastapi_and_django(self):
        self.check(
            {
                "main.py": "from fastapi import FastAPI, Depends\nfrom sqlalchemy import text\nfrom sqlalchemy.orm import Session\nfrom db import get_db\napp = FastAPI()\n@app.get('/{n}')\ndef a(n: str, k: int, db: Session = Depends(get_db)):\n    db.execute(text(f'select {k}'))\n    db.execute(text(f'select {n}'))\n",
                "db.py": "def get_db(): pass\n",
            },
            ("sql-injection", "main.py", 9),
        )
        self.check(
            {
                "views.py": "from django.shortcuts import redirect\nfrom .models import User\ndef go(request):\n    User.objects.raw('select ' + request.GET['x'])\n    return redirect(request.GET.get('next'))\n",
                "models.py": "from django.db import models\nclass User(models.Model): pass\n",
            },
            ("sql-injection", "views.py", 4),
            ("open-redirect", "views.py", 5),
        )


if __name__ == "__main__":
    unittest.main()
