"""Input flow through fictional JavaScript and TypeScript projects."""

import json
import unittest
from unittest.mock import patch

from blackscope import weakness_flow
from tests.apart import setUpModule  # noqa: F401
from tests.test_weakness_flow import found
from tests.test_weakness_python import scan

EXPRESS = "const express = require('express')\nconst app = express()\n"


class Flow(unittest.TestCase):
    def check(self, files, *expected):
        entries = found(files)
        self.assertEqual(
            sorted((e["class"], e["path"], e["line"]) for e in entries),
            sorted(expected),
            [(e["class"], e["line"], e["steps"]) for e in entries],
        )
        return entries

    def handler(self, body, *expected, head="", path="app.js"):
        """The body of one Express route. Lines count from its first line."""
        text = (
            f"{EXPRESS}{head}\napp.post('/x/:id', async (req, res) => {{\n{body}\n}})\n"
        )
        first = text[: text.index(body)].count("\n")
        self.check({path: text}, *((rule, path, first + n) for rule, n in expected))


class Express(Flow):
    def test_sql(self):
        head = "const { Pool } = require('pg')\nconst pool = new Pool()\n"
        self.handler(
            "const { name } = req.body\n"
            "await pool.query(`SELECT * FROM users WHERE name = '${name}'`)\n"
            "await pool.query('SELECT * FROM users WHERE name = $1', [name])\n"
            "await pool.query('SELECT * FROM users WHERE id = ' + Number(req.params.id))",
            ("sql-injection", 2),
            head=head,
        )

    @patch.object(weakness_flow, "ASKS_UNSEEN", True)
    def test_text_for_a_database_that_nobody_knows(self):
        self.handler(
            "db.sequelize.query(`SELECT * FROM a WHERE id = '${req.query.a}'`)\n"
            "search.query(`${req.query.a}`)\n"
            "search.query(`name: ${req.query.a}`)\n"
            "db.query('SELECT * FROM a WHERE id = ?', [req.query.a])",
            ("sql-injection", 1),
            head="const { db, search } = require('./elsewhere')",
        )
        self.check(
            {
                "tree.ts": (
                    "const tree = ({ db, ids }: { db: any; ids: string[] }) =>\n"
                    "  `SELECT id FROM t WHERE id IN ('${ids.join(\"','\")}')`\n"
                    "export const load = (db: any, ids: string[]) =>\n"
                    "  db.sequelize.query(tree({ db, ids }))\n"
                    "export const bound = (db: any, ids: string[]) =>\n"
                    "  db.sequelize.query('SELECT id FROM t WHERE id IN (:ids)', { replacements: { ids } })\n"
                )
            },
            ("sql-injection", "tree.ts", 4),
        )

    def test_operators(self):
        head = (
            "const mongoose = require('mongoose')\n"
            "const User = mongoose.model('User', new mongoose.Schema({}))\n"
        )
        self.handler(
            "await User.findOne({ email: req.body.email })\n"
            "await User.findOne({ email: String(req.body.email) })\n"
            "await User.findOne({ _id: req.params.id })\n"
            "if (typeof req.body.token !== 'string') return res.sendStatus(400)\n"
            "await User.findOne({ token: req.body.token })",
            ("sql-injection", 1),
            head=head,
        )

    def test_commands(self):
        head = "const { exec, execFile, spawn } = require('node:child_process')\n"
        self.handler(
            "exec('ping ' + req.query.host)\n"
            "execFile('ping', [req.query.host])\n"
            "spawn(req.body.program, [])\n"
            "spawn('sh', ['-c', `ping ${req.query.host}`])\n"
            "spawn('ping', [req.query.host], { shell: true })",
            *(("command-injection", line) for line in (1, 3, 4, 5)),
            head=head,
        )

    def test_words_with_spaces(self):
        self.handler(
            "const { a } = req.query\n"
            "if (a !== '' && !/^[\\w .-]{0,99}$/.test(a)) return\n"
            "exec(`grep '${a}' log`)\n"
            "db.query(`SELECT * FROM a WHERE ${a}`)",
            ("sql-injection", 4),
            head="const { exec } = require('child_process')\nconst { db } = require('./db')",
        )

    def test_files(self):
        head = "const path = require('path')\nconst fs = require('fs')\nconst ROOT = path.resolve('files')\n"
        self.handler(
            "fs.readFileSync(path.join(ROOT, req.query.name))\n"
            "fs.readFileSync(path.join(ROOT, path.basename(req.query.name)))\n"
            "res.sendFile(req.query.name, { root: ROOT })\n"
            "const full = path.resolve(ROOT, req.body.name)\n"
            "if (!full.startsWith(ROOT + path.sep)) return res.sendStatus(400)\n"
            "fs.unlinkSync(full)",
            ("path-traversal", 1),
            head=head,
        )

    def test_beginnings_of_paths(self):
        self.handler(
            "const a = ROOT + '/' + req.query.a, b = path.join(ROOT, req.query.a)\n"
            "if (!a.startsWith(ROOT) || !b.startsWith(ROOT + path.sep)) return\n"
            "fs.readFileSync(a)\nfs.readFileSync(b)",
            ("path-traversal", 3),
            head="const fs = require('fs'), path = require('path'), ROOT = '/srv/files'",
        )

    def test_addresses(self):
        self.handler(
            "await fetch(req.body.url)\n"
            "await fetch(`https://api.example/users/${req.params.id}`)\n"
            "await fetch(`https://${req.body.shop}/admin`)\n"
            "const url = new URL(req.query.url)\n"
            "if (!['a.example', 'b.example'].includes(url.hostname)) return res.sendStatus(400)\n"
            "await fetch(url)",
            ("ssrf", 1),
            ("ssrf", 3),
        )

    def test_pages_and_redirects(self):
        self.handler(
            "res.send(`<h1>${req.query.q}</h1>`)\n"
            "res.json({ q: req.query.q })\n"
            "res.send({ q: req.query.q })\n"
            "res.redirect('/users/' + req.params.id)\n"
            "res.redirect(302, req.query.next)\n"
            "res.send(escape(req.query.q))",
            ("xss", 1),
            ("open-redirect", 5),
            head="const escape = require('escape-html')\n",
        )

    def test_input_of_one_caller_is_not_that_of_another(self):
        self.check(
            {
                "app.js": (
                    "const Router = require('@koa/router')\n"
                    "const fs = require('fs')\n"
                    "const { fileOf } = require('./name')\n"
                    "const router = new Router()\n"
                    "const inner = (ctx) => fileOf(ctx.params.id)\n"
                    "router.get('/a/:id', (ctx) => { ctx.body = inner(ctx) })\n"
                    "router.get('/b', (ctx) => {\n"
                    "  ctx.body = fs.readFileSync(fileOf('fixed'))\n})\n"
                    "router.get('/c/:id', (ctx) => {\n"
                    "  ctx.body = fs.readFileSync(fileOf(ctx.params.id))\n})\n"
                ),
                "name.js": (
                    "exports.fileOf = (id) => {\n"
                    "  const parts = id.split('-')\n  parts.shift()\n"
                    "  return `/data/${parts.join('-')}`\n}\n"
                ),
            },
            ("path-traversal", "app.js", 11),
        )

    def test_a_field_named_with_a_star(self):
        result = scan({"app.js": "const a = {}\na.b['*'] = 1\na['*'].c = 2\n"})
        self.assertEqual(result["files"]["partly_examined"], 0)

    def routes(self, text, *expected, **more):
        """Routes of an app with a mongoose model. Expected: (certainty, line)"""
        head = EXPRESS + "const { User } = require('./user')\n"
        entries = found(
            {
                "user.js": (
                    "const mongoose = require('mongoose')\n"
                    "exports.User = mongoose.model('User', new mongoose.Schema({ a: String }))\n"
                ),
                "app.js": head + text,
                **more,
            }
        )
        self.assertEqual(
            sorted(
                (e["certainty"], e["path"], e["line"] - 3 * (e["path"] == "app.js"))
                for e in entries
            ),
            sorted(expected),
        )

    def test_a_check_before_the_handler(self):
        text = (
            "const { body } = require('express-validator')\n"
            "const { find } = require('./find')\n"
            "app.route('/a').post(body('a').isEmail().withMessage('No'), find)\n"
        )
        test = "if (!validationResult(req).isEmpty()) return res.sendStatus(400)"
        for asked, expected in ((test, []), ("", [("found", "find.js", 6)])):
            find = (
                "const { validationResult } = require('express-validator')\n"
                "const { User } = require('./user')\n"
                "const find = async (req, res) => {\n"
                f"  const {{ a }} = req.body\n  {asked}\n"
                "  res.json(await User.findOne({ token: a }))\n}\n"
                "module.exports = { find }\n"
            )
            with self.subTest(asked=asked):
                self.routes(text, *expected, **{"find.js": find})

    def test_what_middleware_writes_into_the_request(self):
        tools = {
            "tools.js": (
                "const jwt = require('jsonwebtoken')\n"
                "function text(value) {\n"
                "  if (typeof value !== 'string') throw new Error('No text')\n"
                "  return value.trim()\n}\n"
                "exports.texts = (req, _, next) => { req.body = { a: text(req.body.a) }; next() }\n"
                "exports.signedIn = (req, res, next) => {\n"
                "  req.body.id = jwt.verify(req.headers.token, process.env.KEY).id\n"
                "  next()\n}\n"
                "exports.same = (req, res, next) => { req.body.a = req.body.a; next() }\n"
            )
        }
        self.routes(
            "const { texts, signedIn, same } = require('./tools')\n"
            "app.post('/a', texts, async (req, res) => {\n"
            "  res.json(await User.findOne({ token: req.body.a }))\n})\n"
            "app.post('/b', signedIn, async (req, res) => {\n"
            "  await User.findOne({ token: req.body.id })\n"
            "  res.json(await User.findOne({ token: req.body.a }))\n})\n"
            "app.post('/c', same, async (req, res) => {\n"
            "  res.json(await User.findOne({ token: req.body.a }))\n})\n",
            ("found", "app.js", 7),
            ("found", "app.js", 10),
            **tools,
        )

    def test_a_check_that_is_not_understood_is_a_question(self):
        tools = {
            "tools.js": (
                "exports.validate = (schema) => (req, res, next) => {\n"
                "  const { error } = schema.validate(req.body)\n"
                "  if (error) return res.status(400).json({ error })\n"
                "  next()\n}\n"
                "exports.logged = (req, res, next) => { console.log(req.body); next() }\n"
                "exports.clean = (req, res, next) => { req.body.a = String(req.body.a); next() }\n"
            ),
            "more.js": (
                "const router = require('express').Router()\n"
                "const { User } = require('./user')\n"
                "router.post('/a', async (req, res) => {\n"
                "  await User.findOne({ token: req.body.a })\n"
                "  res.json(await User.findOne({ code: req.body.b }))\n})\n"
                "module.exports = router\n"
            ),
        }
        self.routes(
            "const { celebrate } = require('celebrate')\n"
            "const { validate, logged, clean } = require('./tools')\n"
            "app.post('/a', validate(schema), async (req, res) => {\n"
            "  res.json(await User.findOne({ token: req.body.a }))\n})\n"
            "app.post('/b', celebrate({ body: schema }), async (req, res) => {\n"
            "  res.json(await User.findOne({ token: req.body.a }))\n})\n"
            "app.post('/c', logged, async (req, res) => {\n"
            "  res.json(await User.findOne({ token: req.body.a }))\n})\n"
            "app.use('/more', clean, require('./more'))\n"
            "app.post('/d', async (req, res) => {\n"
            "  res.json(await User.findOne({ token: req.body.a }))\n})\n",
            ("check", "app.js", 4),
            ("check", "app.js", 7),
            ("found", "app.js", 10),
            ("found", "app.js", 14),
            ("found", "more.js", 5),
            **tools,
        )

    def test_errors_that_a_chain_only_notes(self):
        chain = "query('name').isAlphanumeric()"
        run = "exec('ls ' + req.query.name)"
        test = "if (!validationResult(req).isEmpty()) return res.sendStatus(400)"
        old = "req.checkQuery('name').isAlphanumeric(); const errors = req.validationErrors()"
        steps = (
            f"const answers = (req, res, next) => {{ {test}; next() }}\n"
            "const tells = (req, res, next) => {\n"
            "  if (!validationResult(req).isEmpty()) console.log('odd')\n  next()\n}\n"
            "const later = (req, res, next) => {\n"
            f"  {test}\n  setImmediate(() => next())\n}}\n"
            "const validate = (chains) => async (req, res, next) => {\n"
            "  await Promise.all(chains.map((one) => one.run(req)))\n"
            "  const errors = validationResult(req)\n"
            "  if (errors.isEmpty()) return next()\n"
            "  res.status(400).json(errors.array())\n}\n"
            "const refuse = (req, res) => {\n"
            "  if (validationResult(req).isEmpty()) return false\n"
            "  res.sendStatus(400)\n  return true\n}\n"
        )
        cases = (
            (chain, run, "found"),
            (f"{chain}, tells", run, "found"),
            (f"answers, {chain}", run, "found"),
            (f"{chain}, answers", run, None),
            (f"[{chain}, answers]", run, None),
            (f"validate([{chain}])", run, None),
            (f"{chain}, later", run, "check"),
            (chain, f"{test}; {run}", None),
            (chain, f"{run}; {test}", "found"),
            (chain, f"if (validationResult(req).isEmpty()) {run}", None),
            (chain, f"if (validationResult(req).isEmpty()) go(); {run}", "check"),
            (chain, f"if (refuse(req, res)) return; {run}", "check"),
            (
                chain,
                "const errors = validationResult(req).array(); "
                f"if (errors.length > 0) return res.end(); {run}",
                None,
            ),
            ("signedIn", f"await {chain}.run(req); {test}; {run}", None),
            ("signedIn", f"await {chain}.run(req); {run}", "found"),
            (
                "signedIn",
                f"await {chain}.run(req); const errors = validationResult(req); "
                f"res.json(errors.array()); {run}",
                "check",
            ),
            ("signedIn", f"await {chain}.run(req); {run}; {test}", "found"),
            (
                chain,
                f"if (validationResult(req).isEmpty()) return res.end(); {run}",
                "check",
            ),
            ("signedIn", f"{old}; if (errors) return res.end(); {run}", None),
            ("signedIn", f"{old}; if (errors) console.log(errors); {run}", "found"),
            ("signedIn", f"{old}; {run}; if (errors) return res.end()", "found"),
            (f"oneOf([{chain}, query('id').isInt()]), answers", run, "check"),
            ("query('name').not().isAlphanumeric(), answers", run, "check"),
            ("query('other').isAlphanumeric(), answers", run, "found"),
            ("query('name').notEmpty(), answers", run, "found"),
        )
        for before, body, expected in cases:
            text = (
                f"{EXPRESS}const {{ exec }} = require('child_process')\n"
                "const { query, oneOf, validationResult } = require('express-validator')\n"
                f"{steps}app.get('/a', {before}, async (req, res) => {{ {body} }})\n"
            )
            with self.subTest(before=before, body=body):
                entries = [
                    entry["certainty"]
                    for entry in found({"app.js": text})
                    if entry["class"] == "command-injection"
                ]
                self.assertEqual(entries, [expected] if expected else [])

    def test_a_check_of_the_project_before_the_handler(self):
        self.routes(
            "const { exec } = require('child_process')\n"
            "const stops = (req, res, next) => {\n"
            "  if (!/^[a-z0-9]{1,20}$/.test(req.query.a)) return res.sendStatus(400)\n"
            "  next()\n}\n"
            "const half = (req, res, next) => {\n"
            "  if (req.query.fast) return next()\n"
            "  if (!/^[a-z0-9]{1,20}$/.test(req.query.a)) return res.sendStatus(400)\n"
            "  next()\n}\n"
            "app.get('/a', stops, (req, res) => exec('ls ' + req.query.a))\n"
            "app.get('/b', stops, (req, res) => exec('ls ' + req.query.b))\n"
            "app.get('/c', half, (req, res) => exec('ls ' + req.query.a))\n"
            "app.use('/rooms', stops, require('./rooms'))\n",
            ("found", "app.js", 12),
            ("found", "app.js", 13),
            ("found", "rooms.js", 4),
            **{
                "rooms.js": (
                    "const { exec } = require('child_process')\n"
                    "const router = require('express').Router()\n"
                    "router.get('/a', (req, res) => exec('ls ' + req.query.a))\n"
                    "router.get('/b', (req, res) => exec('ls ' + req.query.b))\n"
                    "module.exports = router\n"
                )
            },
        )

    def test_routers_and_later_writes(self):
        answer = "async (req, res) => {\n  res.json(await User.findOne({ token: req.body.a }))\n}"
        self.routes(
            "const express = require('express')\n"
            "const texts = (req, res, next) => { req.body.a = String(req.body.a); next() }\n"
            "const back = (req, res, next) => { req.body.a = req.body.raw; next() }\n"
            "const four = express.Router()\nconst five = express.Router()\n"
            "four.use(texts)\n"
            f"four.post('/a', {answer})\n"
            f"five.post('/a', {answer})\n"
            f"app.post('/b', texts, back, {answer})\n"
            f"app.post('/c', back, texts, {answer})\n"
            "const six = express.Router()\n"
            f"six.post('/a', {answer})\n"
            "app.use('/six', texts, six)\n",
            ("found", "app.js", 11),
            ("found", "app.js", 14),
        )

    def test_middleware_that_lets_some_values_pass(self):
        test = "!/^[a-z]+$/.test(req.body.a)"
        for middleware, expected in (
            (f"if ({test}) return res.sendStatus(400); next()", []),
            (f"if ({test}) res.status(400); next()", ["found"]),
            (
                f"if ({test}) return res.sendStatus(400); "
                "req.body.a = req.body.b; next()",
                ["found"],
            ),
            ("if (req.query.x) req.body.a = String(req.body.a); next()", ["found"]),
            ("if (!req.body.a) req.body.a = 'x'; next()", ["found"]),
            ("if (req.body.a) req.body.a = String(req.body.a); next()", []),
            ("next(); req.body.a = 'x'", ["found"]),
            ("req.body.a.trim(); next()", []),
            ("req.body.a.trim?.(); next()", ["found"]),
            ("if (req.query.x) req.body.a = req.body.b; next()", ["found"]),
            ("req.body.a = String(req.body.a); next()", []),
        ):
            text = (
                f"{EXPRESS}const {{ User }} = require('./user')\n"
                f"const before = (req, res, next) => {{ {middleware} }}\n"
                "app.post('/a', before, async (req, res) => {\n"
                "  res.json(await User.findOne({ token: req.body.a }))\n})\n"
            )
            user = "exports.User = require('mongoose').model('User', {})\n"
            with self.subTest(middleware=middleware):
                entries = found({"app.js": text, "user.js": user})
                self.assertEqual([e["certainty"] for e in entries], expected)

    def test_a_parser_that_the_app_chooses(self):
        for line, expected in (("", []), ("app.set('query parser', 'extended')", [6])):
            files = {
                "package.json": json.dumps({"dependencies": {"express": "5.1.0"}}),
                "user.js": "exports.User = require('mongoose').model('User', {})\n",
                "app.js": (
                    f"{EXPRESS}const {{ User }} = require('./user')\n{line}\n"
                    "app.get('/a', async (req, res) => {\n"
                    "  res.json(await User.findOne({ token: req.query.a }))\n})\n"
                ),
            }
            with self.subTest(line=line):
                entries = scan(files)["entries"]
                lines = [e["line"] for e in entries if e["class"] == "sql-injection"]
                self.assertEqual(lines, expected)

    def test_a_version_that_is_not_written_down(self):
        settings = {"peerDependencies": {"express": "^4"}, "dependencies": {"pg": "8"}}
        entries = scan(
            {
                "package.json": json.dumps(settings),
                "user.js": "exports.User = require('mongoose').model('User', {})\n",
                "app.js": (
                    f"{EXPRESS}const {{ User }} = require('./user')\n"
                    "app.get('/a', async (req, res) => {\n"
                    "  res.json(await User.findOne({ token: req.query.a }))\n})\n"
                ),
            }
        )["entries"]
        lines = [e["line"] for e in entries if e["class"] == "sql-injection"]
        self.assertEqual(lines, [5])

    def test_a_check_of_the_role_does_not_say_who_gets_in(self):
        tools = (
            "const jwt = require('jsonwebtoken')\n"
            "exports.auth = (req, res, next) => {\n"
            "  req.user = jwt.verify(req.headers.a, process.env.KEY); next()\n}\n"
            "exports.isAdmin = (req, res, next) =>\n"
            "  (req.user.role === 'admin' ? next() : res.sendStatus(403))\n"
            "exports.roles = (...r) => (req, res, next) =>\n"
            "  (r.includes(req.user.role) ? next() : res.sendStatus(403))\n"
        )
        own = "if (req.user.role !== 'admin') return res.sendStatus(403); "
        either = (
            "const note = await db.note.findUnique({ where: { id: req.params.id } }); "
            "if (note.userId !== req.user.id && req.user.role !== 'admin') "
            "return res.sendStatus(403); "
        )
        for before, body, expected in (
            ("auth, isAdmin", "", "found"),
            ("auth, roles('admin')", "", "found"),
            ("auth, roles('admin', 'user')", "", "found"),
            ("auth", "", "found"),
            ("auth", own, "found"),
            ("auth", either, "found"),
            ("auth", "if (req.user.isAdmin) console.log('hello'); ", "found"),
        ):
            text = (
                f"{EXPRESS}const {{ auth, isAdmin, roles }} = require('./auth')\n"
                "const { exec } = require('child_process')\n"
                f"app.get('/a/:id', {before}, async (req, res) => {{\n"
                f"  {body}exec('ls ' + req.query.a)\n  res.end()\n}})\n"
            )
            with self.subTest(before=before, body=body):
                entries = [
                    entry["certainty"]
                    for entry in found({"app.js": text, "auth.js": tools})
                    if entry["class"] == "command-injection"
                ]
                self.assertEqual(entries, [expected])

    def test_a_gate_that_asks_for_the_role_only_if_told(self):
        text = (
            f"{EXPRESS}const {{ exec }} = require('child_process')\n"
            "function allow({ admin = false } = {}) {\n"
            "  return (req, res, next) => {\n"
            "    if (!req.session.user) return res.status(401).end()\n"
            "    if (admin && !req.session.user.isAdmin) return res.status(403).end()\n"
            "    next()\n  }\n}\n"
            "app.post('/admin', allow({ admin: true }), (req, res) => {\n"
            "  exec('mailer ' + req.body.name); res.end()\n})\n"
            "app.post('/member', allow(), (req, res) => {\n"
            "  exec('mailer ' + req.body.name); res.end()\n})\n"
            "app.post('/own', allow(), (req, res) => {\n"
            "  if (req.session.user.isAdmin) res.set('x-admin', '1')\n"
            "  exec('mailer ' + req.body.name); res.end()\n})\n"
        )
        entries = [
            (entry["certainty"], entry["question"])
            for entry in found({"server.js": text})
            if entry["class"] == "command-injection"
        ]
        self.assertEqual(entries, [("found", None)] * 3)

    def test_roles_beside_an_administrator_at_a_nest_route(self):
        roles = (
            "import { SetMetadata } from '@nestjs/common'\n"
            "export enum Role { Member = 'member', Admin = 'admin' }\n"
            "export const Roles = (...roles: Role[]) => SetMetadata('roles', roles)\n"
        )
        text = (
            "import { Body, Controller, Post } from '@nestjs/common'\n"
            "import { exec } from 'node:child_process'\n"
            "import { Role, Roles } from './roles'\n"
            "@Controller('mail')\nexport class MailController {\n"
            "  @Post('both')\n  @Roles(Role.Member, Role.Admin)\n"
            "  both(@Body() body: { name: string }) { exec('mailer ' + body.name) }\n}\n"
        )
        entries = [
            (entry["certainty"], entry["question"])
            for entry in found({"mail.controller.ts": text, "roles.ts": roles})
            if entry["class"] == "command-injection"
        ]
        self.assertEqual(entries, [("found", None)])

    def test_code_that_nothing_runs_is_a_question(self):
        handler = (
            "const { exec } = require('child_process')\n"
            "exports.old = (req, res) => { exec('ls ' + req.query.a); res.end() }\n"
        )
        app = f"{EXPRESS}app.get('/a', (req, res) => res.end())\n"
        used = f"{EXPRESS}app.get('/a', require('./old').old)\n"
        for main, expected in ((app, "check"), (used, "found")):
            entries = found({"app.js": main, "old.js": handler})
            self.assertEqual([entry["certainty"] for entry in entries], [expected])
        save = (
            "const fs = require('fs')\nconst multer = require('multer')\n"
            "const upload = multer({ storage: multer.diskStorage({}) })\n"
            "app.post('/a', upload.single('a'), (req, res) => {\n"
            "  const place = '/srv/' + req.body.name\n"
            "  if (req.file.path) fs.renameSync(req.file.path, place)\n"
            "  else fs.writeFileSync(place, req.file.buffer)\n  res.end()\n})\n"
        )
        entries = found({"app.js": EXPRESS + save})
        said = {e["line"]: e["certainty"] for e in entries}
        self.assertEqual((said[8], said[9]), ("found", "check"))

    def test_an_address_from_a_visitor_is_a_question(self):
        entries = found(
            {"app.js": f"{EXPRESS}app.get('/a', (req, res) => fetch(req.query.a))\n"}
        )
        self.assertEqual([e["certainty"] for e in entries], ["check"])
        page = "location.replace(document.referrer)\nlocation.replace(location.search.slice(1))\n"
        self.check({"a.js": page}, ("open-redirect", "a.js", 2))

    def test_a_host_and_a_table_that_prove_nothing(self):
        guard = "if (!new RegExp(`^https://${%s}/`).test(req.body.url)) return\n"
        for host, line in (("req.body.host", ("ssrf", 2)), ("process.env.HOST", None)):
            body = guard % host + "await fetch(req.body.url)"
            with self.subTest(host=host):
                self.handler(body, *([line] if line else []))
        for pattern, safe in (
            (r"/^https:\/\/a\.com\//", True),
            (r"/^https:\/\/a\.com\/|^https:\/\/b\.com\//", True),
            (r"/^https:\/\/a\.com\/|x/", False),
            (r"/^https:\/\/a\.com\//m", False),
            ("new RegExp(`^https://${process.env.HOST}/|x`)", False),
            ("new RegExp(`^https://${process.env.HOST}/`, 'm')", False),
        ):
            body = (
                f"if (!{pattern}.test(req.body.url)) return\nawait fetch(req.body.url)"
            )
            with self.subTest(pattern=pattern):
                self.handler(body, *([] if safe else [("ssrf", 2)]))
        for flag in ("", "m"):
            body = f"if (!/^[a-z]+$/{flag}.test(req.body.a)) return\nexec('ls ' + req.body.a)"
            with self.subTest(flag=flag):
                self.handler(
                    body,
                    *([("command-injection", 2)] if flag else []),
                    head="const { exec } = require('child_process')\n",
                )
        for signs, expected in (
            ("{ '<': '&lt;', '>': '&gt;' }", []),
            ("{ '<': '<', '>': '&gt;' }", ["found"]),
            ("require('far-away')", ["check"]),
        ):
            text = (
                f"{EXPRESS}const SIGNS = {signs}\n"
                "const safe = (t) => t.replace(/[&<>\"']/g, (c) => SIGNS[c])\n"
                "app.get('/a', (req, res) => { res.send(`<p>${safe(req.query.a)}`) })\n"
            )
            with self.subTest(signs=signs):
                entries = found({"app.js": text})
                self.assertEqual([e["certainty"] for e in entries], expected)

    def test_a_schema_before_the_handler(self):
        self.routes(
            "const { exec } = require('child_process')\n"
            "const { z } = require('zod')\n"
            "const { validate } = require('./validate')\n"
            "const schema = z.object({ a: z.string(), n: z.number() })\n"
            "app.post('/a', validate(schema), async (req, res) => {\n"
            "  await User.findOne({ token: req.body.a })\n"
            "  await User.findOne({ token: req.body.other })\n"
            "  exec('ls ' + req.body.n)\n"
            "  exec('ls ' + req.body.a)\n"
            "  res.json(1)\n})\n",
            ("check", "app.js", 7),
            ("found", "app.js", 9),
            **{
                "validate.js": (
                    "exports.validate = (schema) => async (req, res, next) => {\n"
                    "  try {\n    const parsed = schema.parse(req.body)\n"
                    "    req.body = parsed\n    next()\n"
                    "  } catch (error) { next(error) }\n}\n"
                )
            },
        )

    def test_what_an_operator_can_do(self):
        self.routes(
            "app.post('/a', async (req, res) => {\n"
            "  const { email, id, code, zipCode, name } = req.body\n"
            "  await User.findOne({ email })\n"
            "  await User.findOne({ _id: id })\n"
            "  await User.findOne({ 'reset.code': code })\n"
            "  await User.findOne({ $or: [{ zipCode }, { password: code }] })\n"
            "  await User.find({ owner_id: id })\n"
            "  await User.find({ zipCode })\n"
            "  await User.deleteMany({ post: id })\n"
            "  await User.deleteMany({ post: id, by: req.user.id })\n"
            "  await User.findOne(req.body)\n"
            "  if (!/^\\S+@\\S+$/.test(email)) return\n"
            "  await User.findOne({ email })\n"
            "  if (NAMES.includes(name.toLowerCase())) return\n"
            "  res.json(await User.findOne({ name, userName: name }))\n})\n",
            ("check", "app.js", 3),
            ("found", "app.js", 5),
            ("found", "app.js", 6),
            ("check", "app.js", 7),
            ("found", "app.js", 9),
            ("found", "app.js", 11),
        )

    def test_the_query_of_a_request_by_version(self):
        text = (
            "app.get('/a', async (req, res) => {\n"
            "  res.json(await User.findOne({ token: req.query.token }))\n})\n"
        )
        user = "exports.User = require('mongoose').model('User', {})\n"
        for version, expected in (
            ("^4.18.2", [5]),
            ("^5.1.0", []),
            ("latest", [5]),
            ("^5 || ^4", [5]),
        ):
            files = {
                "package.json": json.dumps({"dependencies": {"express": version}}),
                "user.js": user,
                "app.js": f"{EXPRESS}const {{ User }} = require('./user')\n{text}",
            }
            entries = scan(files)["entries"]
            lines = [e["line"] for e in entries if e["class"] == "sql-injection"]
            self.assertEqual(lines, expected, version)

    def test_calls_that_never_come_back(self):
        for name in ("a.js", "a.ts"):
            self.check(
                {
                    name: (
                        "import { notFound, redirect } from 'next/navigation'\n"
                        "import { exec } from 'child_process'\n"
                        "import express from 'express'\nconst app = express()\n"
                        "app.get('/a', (req, res) => {\n  const id = req.query.id\n"
                        "  if (!/^[a-z]+$/.test(id)) notFound()\n  exec(`a ${id}`)\n})\n"
                        "app.get('/b', (req, res) => {\n  const id = req.query.id\n"
                        "  if (!/^[a-z]+$/.test(id)) console.log('no')\n  exec(`a ${id}`)\n})\n"
                    )
                },
                ("command-injection", name, 13),
            )

    def test_values_that_are_known(self):
        self.routes(
            "const { exec } = require('child_process')\n"
            "app.post('/a', async (req, res) => {\n"
            "  const { name, id, other } = req.body\n"
            "  const known = (await stored()).find((one) => one.name === name)\n"
            "  if (!known) return\n"
            "  exec(`rm ${name}`)\n"
            "  const row = await prisma.user.findUnique({ where: { id } })\n"
            "  if (!row) return\n"
            "  exec(`rm ${id}`)\n"
            "  exec(`rm ${other}`)\n})\n",
            ("check", "app.js", 9),
            ("found", "app.js", 10),
        )

    def test_a_look_up_that_refuses(self):
        self.check(
            {
                "a.ts": (
                    "import fs from 'fs'\nimport { spawn, exec } from 'child_process'\n"
                    "import express from 'express'\nconst app = express()\n"
                    "const findKnown = async (id: string) => {\n"
                    "  const row = (await rows()).find((one) => one.id === id)\n"
                    "  if (!row) throw new Error('No')\n  return row\n}\n"
                    "async function loadRow(id: string) { return await findKnown(id) }\n"
                    "app.post('/a', async (req, res) => {\n"
                    "  const row = await loadRow(req.body.id)\n"
                    "  fs.rmSync('/a/' + req.body.id)\n"
                    "  fs.rmSync('/a/' + req.body.other)\n})\n"
                    "const running = globalThis.all ?? (globalThis.all = new Map())\n"
                    "app.post('/b', (req, res) => {\n"
                    "  const child = spawn('a', ['b', req.body.c])\n"
                    "  running.set(req.body.id, { child, pid: child.pid })\n"
                    "  exec(`kill ${running.get(req.body.id).pid}`)\n})\n"
                )
            },
            ("path-traversal", "a.ts", 14),
        )

    def test_a_raw_answer_without_a_type_is_a_question(self):
        text = (
            "const http = require('http')\nhttp.createServer((req, res) => {\n"
            "  const a = new URL(req.url, 'http://a.example').searchParams.get('a')\n"
            "  if (req.headers.raw) return res.end(a)\n"
            "  res.end(`<p>${a}`)\n})\n"
        )
        found_here = [(e["certainty"], e["line"]) for e in found({"a.js": text})]
        self.assertEqual(sorted(found_here), [("check", 4), ("found", 5)])

    def test_a_hash_stays_on_the_page(self):
        self.check(
            {
                "a.ts": (
                    "const hash = window.location.hash\n"
                    "if (hash.startsWith('#row-')) window.location.replace(hash)\n"
                    "window.location.replace(window.location.search)\n"
                    "window.location.replace(window.location.hash.slice(1))\n"
                )
            },
            ("open-redirect", "a.ts", 4),
        )

    def test_the_key_in_a_map_is_not_its_value(self):
        self.handler(
            "const { id, name } = req.body\n"
            "running.set(id, { pid: start().pid, name })\n"
            "exec(`kill ${running.get(id).pid}`)\n"
            "exec(`kill ${running.get(id).name}`)",
            ("command-injection", 4),
            head="const { exec } = require('child_process')\nconst running = new Map()",
        )

    def test_patterns_with_a_choice_or_a_length(self):
        self.handler(
            "const { host, disk, any } = req.body\n"
            "if (!/^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}$/.test(host)) return\n"
            "if (!/^\\/dev\\/(?:sd[a-z]+|nvme\\d+n\\d+)$/.test(disk)) return\n"
            "if (!/^[a-z]+$|b/.test(any)) return\n"
            "exec(`a ${host} ${disk}`)\n"
            "fs.readdirSync(`/sys/${disk}/${host}`)\n"
            "exec(`a ${any}`)",
            ("command-injection", 7),
            head="const { exec } = require('child_process')\nconst fs = require('fs')",
        )

    def test_checks_with_what_no_visitor_chooses(self):
        self.check(
            {
                "app.ts": (
                    "import fs from 'fs'\nimport path from 'path'\n"
                    "import express from 'express'\nconst app = express()\n"
                    "function serve(folder: string, name: string) {\n"
                    "  const root = path.resolve(folder)\n"
                    "  const full = path.resolve(root, name)\n"
                    "  if (!full.startsWith(root + path.sep) && full !== root) return\n"
                    "  return fs.readFileSync(full)\n}\n"
                    "app.get('/a', (req, res) => { serve('/a', req.query.a) })\n"
                    "function own(next: string) {\n"
                    "  return /^\\/(?!\\/|\\\\)/.test(next) ? next : '/'\n}\n"
                    "app.get('/b', (req, res) => res.redirect(own(req.query.a)))\n"
                    "const SIGNS = { '&': '&amp;', '<': '&lt;', '>': '&gt;' }; "
                    "const escaped = (t: string) => t.replace(/[&<>\"']/g, (c) => SIGNS[c])\n"
                    "app.get('/c', (req, res) => { res.send(`<p>${escaped(req.query.a)}`) })\n"
                    "app.get('/d', (req, res) => { res.send(`<p>${req.query.a}`) })\n"
                )
            },
            ("xss", "app.ts", 18),
        )

    def test_names_of_uploads_and_objects_as_answers(self):
        head = (
            "const fs = require('fs')\nconst path = require('path')\n"
            "const upload = require('multer')()\n"
        )
        body = (
            "fs.writeFileSync(path.join('/a', req.file.originalname), 'x')\n"
            "const page = { title: req.body.title }\n"
            "if (req.body.b) return res.send(page)\n"
            "res.send(req.body.html)"
        )
        self.handler(body, ("xss", 4), head=head)
        self.handler(
            body,
            ("path-traversal", 1),
            ("xss", 4),
            head=head.replace("()", "({ preservePath: true })"),
        )

    def test_text_of_a_model(self):
        entries = found(
            {
                "a.tsx": (
                    "import { marked } from 'marked'\n"
                    "import { useCompletion } from 'ai/react'\n"
                    "export function A() {\n"
                    "  const { completion } = useCompletion({ api: '/a' })\n"
                    "  return <p dangerouslySetInnerHTML={{ __html: marked(completion) }} />\n}\n"
                )
            }
        )
        self.assertEqual([(e["certainty"], e["line"]) for e in entries], [("check", 5)])

    def test_a_pattern_with_the_own_host_in_it(self):
        self.handler(
            "const url = String(req.query.url)\n"
            "if (new RegExp(`^https://(?:[a-z0-9-]+\\\\.)?${HOST}/`, 'i').test(url)) await fetch(url)\n"
            "if (new RegExp(`^https://${HOST}`).test(url)) await fetch(url)\n"
            "if (new RegExp(HOST).test(url)) await fetch(url)",
            ("ssrf", 3),
            ("ssrf", 4),
            head="const HOST = process.env.HOST",
        )

    def test_every_part_of_a_new_function(self):
        self.handler(
            "const rule = new Function('price', `return ${req.body.rule}`)\n"
            "const same = Function('a', 'b', req.body.rule)\n"
            "const fixed = new Function('price', 'return price * 2')\n"
            "const more = new Function(...['a', req.body.rule])\n"
            "res.json(fixed(req.body.price))",
            ("code-injection", 1),
            ("code-injection", 2),
            ("code-injection", 4),
        )

    def test_the_trace_of_an_error_is_no_question(self):
        self.check(
            {
                "app.js": EXPRESS
                + "app.use((err, req, res, next) => {\n"
                + "  res.send(`<pre>${err.stack}</pre>`)\n})\n"
            },
            ("debug-in-production", "app.js", 4),
        )

    def test_code_and_loaders(self):
        self.handler(
            "eval(req.body.sum)\n"
            "ejs.render(req.body.template, {})\n"
            "ejs.render('<%= x %>', { x: req.body.x })\n"
            "serialize.unserialize(req.cookies.profile)",
            ("code-injection", 1),
            ("code-injection", 2),
            ("unsafe-deserialization", 4),
            head="const ejs = require('ejs')\nconst serialize = require('node-serialize')\n",
        )


class Files(Flow):
    def test_common_modules(self):
        self.check(
            {
                "db.js": "const mysql = require('mysql2/promise')\nconst pool = mysql.createPool({})\nmodule.exports = { pool }\n",
                "models/user.js": (
                    "const { pool } = require('../db')\n"
                    "exports.byName = async function (name) {\n"
                    "  return pool.query('SELECT * FROM users WHERE name = \"' + name + '\"')\n}\n"
                    "exports.byId = (id) => pool.execute('SELECT * FROM users WHERE id = ?', [id])\n"
                ),
                "controllers/user.js": (
                    "const users = require('../models/user')\n"
                    "module.exports = {\n"
                    "  async show(req, res) {\n    res.json(await users.byName(req.query.name))\n  },\n"
                    "  get: async (req, res) => res.json(await users.byId(req.params.id)),\n}\n"
                ),
                "routes.js": "const c = require('./controllers/user')\nrouter.get('/', c.show)\n",
            },
            ("sql-injection", "models/user.js", 3),
        )

    def test_classes_and_aliases(self):
        entries = self.check(
            {
                "tsconfig.json": '{"compilerOptions": {"paths": {"@/*": ["./src/*"]}}}',
                "src/lib/prisma.ts": "import { PrismaClient } from '@prisma/client'\nexport const prisma = new PrismaClient()\n",
                "src/lib/index.ts": "export * from './prisma'\nexport { default as Search } from './search'\n",
                "src/lib/search.ts": (
                    "import { prisma } from '@/lib/prisma'\n"
                    "export default class Search {\n"
                    "  constructor(private readonly table: string) {}\n"
                    "  async run(term: string) {\n"
                    "    return prisma.$queryRawUnsafe(`SELECT * FROM t WHERE a LIKE '%${term}%'`)\n"
                    "  }\n  safe(term: string) {\n"
                    "    return prisma.$queryRaw`SELECT * FROM t WHERE a = ${term}`\n  }\n}\n"
                ),
                "src/app/api/search/route.ts": (
                    "import { NextRequest, NextResponse } from 'next/server'\n"
                    "import { Search } from '@/lib'\n"
                    "export async function GET(request: NextRequest) {\n"
                    "  const { searchParams } = new URL(request.url)\n"
                    "  const search = new Search('t')\n"
                    "  await search.safe(searchParams.get('q') ?? '')\n"
                    "  return NextResponse.json(await search.run(searchParams.get('q') ?? ''))\n}\n"
                ),
            },
            ("sql-injection", "src/lib/search.ts", 5),
        )
        self.assertEqual(entries[0]["steps"][0]["path"], "src/app/api/search/route.ts")


class Inside(Flow):
    """What functions inside other functions, and in other files, see."""

    def test_outer_parameters(self):
        self.handler(
            "run(() => exec('ls ' + req.query.a))\n"
            "const { b } = req.query\n"
            "if (!/^\\w+$/.test(b)) return\n"
            "run(() => exec('ls ' + b))\n"
            "let c = 'x'\n"
            "run(() => exec('ls ' + c))\n"
            "c = req.query.c\n"
            "let d = req.query.d\n"
            "d = Number(d)\n"
            "again()\n"
            "function again() { exec('ls ' + d) }",
            ("command-injection", 1),
            ("command-injection", 6),
            head="const { exec } = require('child_process')",
        )
        self.handler(
            "let n = req.query.n\n"
            "n = Number(n)\n"
            "const run = () => exec('ls ' + n)\n"
            "n = req.query.n\n"
            "run()",
            ("command-injection", 3),
            head="const { exec } = require('child_process')",
        )

    def test_large_projects(self):
        with patch.object(weakness_flow, "MANY", 0):
            self.check(
                {
                    "a.js": "const runCode = eval\nexport function trigger() { runCode(location.hash) }\n",
                    "b.js": (
                        "export function listen() {\n"
                        "  window.addEventListener('message', (e) => { document.body.innerHTML = e.data })\n}\n"
                    ),
                },
                ("code-injection", "a.js", 2),
                ("xss", "b.js", 2),
            )

    def test_what_input_can_get_to_comes_first(self):
        first, settle = [], weakness_flow.Flow.settle

        def watched(flow, units, **more):
            first.append([flow.units[key].name for key in units])
            return settle(flow, units, **more)

        with (
            patch.object(weakness_flow, "MANY", 0),
            patch.object(weakness_flow.Flow, "settle", watched),
        ):
            self.check(
                {
                    "app.js": EXPRESS
                    + "const { pages } = require('./pages')\n"
                    + "app.get('/a', (req, res) => pages.show(req, res))\n",
                    "pages.js": (
                        "const { exec } = require('child_process')\n"
                        "const show = (req, res) => list(req.query.a)\n"
                        "const list = (name) => exec('ls ' + name)\n"
                        "function nightly(name) { exec('rm ' + name + '.log') }\n"
                        "exports.pages = { show }\n"
                        "exports.nightly = () => nightly('a')\n"
                    ),
                },
                ("command-injection", "pages.js", 3),
            )
        self.assertLessEqual({"show", "list"}, set(first[0]))
        self.assertNotIn("nightly", first[0])
        self.assertIn("nightly", first[1])

    def test_a_method_that_many_classes_have(self):
        classes = "".join(
            f"class {name} {{ value(x) {{ return '{name}' }} }}\n" for name in "BCDEF"
        )
        with patch.object(weakness_flow, "MANY", 0):
            self.check(
                {
                    "app.js": EXPRESS
                    + "const fs = require('fs')\n"
                    + "class A { value(x) { return x } }\n"
                    + classes
                    + "const worker = new A()\n"
                    + "app.get('/a', (req, res) => {\n"
                    + "  fs.readFileSync(worker.value(req.query.file))\n})\n"
                },
                ("path-traversal", "app.js", 12),
            )

    def test_files_that_are_read_to_the_end(self):
        """found() fails where a file is read in part only."""
        names = [f"'n{n}': make('{n}')" for n in range(150)]
        self.check(
            {
                "icons.ts": (
                    "import { make } from 'icons'\n"
                    f"export const icons = {{ {', '.join(names)}, last: location.hash }}\n"
                    "document.body.innerHTML = icons.last\n"
                    "document.body.innerHTML = icons.n1\n"
                ),
                "merge.ts": (
                    "const texts = {}\n"
                    "function merge(old, given) {\n  const all = { ...old }\n"
                    "  for (const [key, one] of Object.entries(given)) {\n"
                    "    all[key] = old[key] ? merge(old[key], one) : one\n  }\n"
                    "  return all\n}\n"
                    "export async function load(name) {\n"
                    "  texts[name] = merge(texts, await (await fetch('/a')).json())\n}\n"
                ),
                "words.ts": (
                    "function text(node) {\n"
                    "  return node.word ? node.word : text(node.left) + ' ' + text(node.right)\n}\n"
                    "export function go() {\n"
                    "  document.body.innerHTML = '<p>' + text(JSON.parse(location.hash))\n}\n"
                ),
            },
            ("xss", "icons.ts", 3),
            ("xss", "words.ts", 5),
        )

    def test_bundled_libraries_come_last(self):
        """What is left out if the time ends is not the code of the project itself."""
        text = "function show() { document.body.innerHTML = location.hash }\n"
        late = lambda flow: flow.limit * 0.9  # noqa: E731
        with patch.object(weakness_flow.Flow, "elapsed", late):
            result = scan({"libs/a.js": text, "z.js": text})
        entries = [(e["class"], e["path"]) for e in result["entries"]]
        self.assertEqual(entries, [("xss", "z.js")])
        self.assertEqual(
            [(e["path"], e["reason"]) for e in result["skipped"]["entries"]],
            [("libs/a.js", "too-complex")],
        )

    def test_the_time_can_end_inside_a_function(self):
        """One very long function does not use up what the other detectors need."""
        calls, call = [], weakness_flow.Flow.call

        def count(flow, *given):
            calls.append(flow.limit)
            return call(flow, *given)

        text = "function show(a) {\n" + "  go(a)\n" * 500
        text += "  document.body.innerHTML = location.hash\n}\n"
        gap = [("a.js", "too-complex")]
        # In the second turn the results of the first one stay, as questions.
        for limit, entries, gaps in (
            (weakness_flow.FIRST, [], gap),
            (weakness_flow.SECONDS, [("xss", 502, "check")], []),
        ):
            calls.clear()
            late = lambda flow: flow.limit * (2 if calls.count(limit) > 20 else 0)  # noqa: B023, E731
            with (
                self.subTest(limit=limit),
                patch.object(weakness_flow.Flow, "call", count),
                patch.object(weakness_flow.Flow, "elapsed", late),
            ):
                result = scan({"a.js": text})
                self.assertLess(calls.count(limit), 40)
                self.assertEqual(
                    [
                        (e["class"], e["line"], e["certainty"])
                        for e in result["entries"]
                    ],
                    entries,
                )
                self.assertEqual(
                    [(e["path"], e["reason"]) for e in result["skipped"]["entries"]],
                    gaps,
                )

    def test_long_objects_leave_room_for_input(self):
        fields = ", ".join(f"n{n}: 'v{n}'" for n in range(60))
        self.check(
            {
                "a.js": (
                    f"function long() {{ return {{ {fields} }} }}\n"
                    "document.body.innerHTML = flag ? long() : location.hash\n"
                )
            },
            ("xss", "a.js", 2),
        )

    def test_state_and_messages(self):
        self.check(
            {
                "a.tsx": (
                    "import { useEffect, useState } from 'react'\n"
                    "import { useLocation } from 'react-router-dom'\n"
                    "export function State() {\n"
                    "  const [html, setHtml] = useState(''), [name, setName] = useState('')\n"
                    "  useEffect(() => {\n"
                    "    setHtml(new URLSearchParams(window.location.search).get('h') || '')\n"
                    "    setName('b')\n  }, [])\n"
                    "  return <p dangerouslySetInnerHTML={{ __html: html }}>\n"
                    "    <b dangerouslySetInnerHTML={{ __html: name }} /></p>\n}\n"
                    "export function Place() {\n"
                    "  const q = new URLSearchParams(useLocation().search)\n"
                    "  useEffect(() => { document.body.innerHTML = q.get('a')! }, [q])\n"
                    "  return null\n}\n"
                    "window.addEventListener('message', (e) => { document.body.innerHTML = e.data.html })\n"
                    "window.addEventListener('message', (e) => {\n"
                    "  if (e.origin !== window.location.origin) return\n"
                    "  document.body.innerHTML = e.data.html\n})\n"
                )
            },
            ("xss", "a.tsx", 9),
            ("xss", "a.tsx", 14),
            ("xss", "a.tsx", 17),
        )

    def test_last_value_in_a_component(self):
        self.check(
            {
                "login.tsx": (
                    "'use client'\nimport { useRouter, useSearchParams } from 'next/navigation'\n"
                    "function safe(next: string) {\n"
                    "  if (!next.startsWith('/') || next.startsWith('//') || next.startsWith('/\\\\')) return '/'\n"
                    "  return next\n}\n"
                    "export function Good() {\n"
                    "  const search = useSearchParams(), router = useRouter()\n"
                    "  let next = search.get('next') || ''\n  next = safe(next)\n"
                    "  const submit = async () => { router.push(next) }\n"
                    "  return <button onClick={submit}>a</button>\n}\n"
                    "export function Bad() {\n"
                    "  const search = useSearchParams(), router = useRouter()\n"
                    "  let next = search.get('next') || ''\n"
                    "  const submit = async () => { router.push(next) }\n"
                    "  return <button onClick={submit}>a</button>\n}\n"
                )
            },
            ("open-redirect", "login.tsx", 17),
        )

    def test_functions_that_call_what_they_get(self):
        self.check(
            {
                "a.js": (
                    f"{EXPRESS}const {{ db }} = require('./elsewhere')\nconst fs = require('fs')\n"
                    "async function retry(fn) { try { return await fn() } catch { return await fn() } }\n"
                    "class Store {\n"
                    "  async on(call) { const f = await call(await db.open()); return await f() }\n"
                    "  get(id) { return this.on((one) => () => one.load(id)) }\n"
                    "  put(row) { return this.on((one) => () => ({ row })) }\n}\n"
                    "const store = new Store()\n"
                    "app.get('/a', async (req) => fs.unlink('/a/' + await retry(() => req.query.a), end))\n"
                    "app.get('/b', async (req) => fs.unlink('/a/' + await retry(() => db.next()), end))\n"
                    "app.get('/c', async (req) => fs.unlink('/a/' + (await store.put(req.body)).row.a, end))\n"
                    "app.get('/d', async (req) => fs.unlink('/a/' + (await store.get('a')).row.a, end))\n"
                )
            },
            ("path-traversal", "a.js", 12),
            ("path-traversal", "a.js", 14),
        )

    def test_places_of_arguments(self):
        self.check(
            {
                "a.js": (
                    f"{EXPRESS}const {{ db }} = require('./elsewhere')\n"
                    "const find = (a, b) => db.query(`SELECT * FROM t WHERE a = '${a}'`, [b])\n"
                    "const run = async (...args) => first({ a: () => find(...args) })\n"
                    "const first = (ways) => ways.a()\n"
                    "const second = (a, ...rest) => db.query('SELECT ' + rest[1])\n"
                    "const joined = (...parts) => db.query('SELECT ' + parts.join(' '))\n"
                    "app.get('/a', (req) => run('x', req.query.a))\n"
                    "app.get('/b', (req) => second(req.query.a, req.query.b, 'x'))\n"
                    "app.get('/c', () => joined('x', 'y'))\n"
                )
            }
        )
        self.check(
            {
                "a.js": (
                    f"{EXPRESS}const {{ db }} = require('./elsewhere')\n"
                    "const find = (a, b) => db.query(`SELECT * FROM t WHERE a = '${a}'`, [b])\n"
                    "const run = async (...args) => first({ a: () => find(...args) })\n"
                    "const first = (ways) => ways.a()\n"
                    "const second = (a, ...rest) => db.query('SELECT ' + rest[1])\n"
                    "const joined = (...parts) => db.query('SELECT ' + parts.join(' '))\n"
                    "app.get('/a', (req) => run(req.query.a, 'x'))\n"
                    "app.get('/b', (req) => second('x', 'x', req.query.b))\n"
                    "app.get('/c', (req) => joined('x', req.query.b))\n"
                )
            },
            *(("sql-injection", "a.js", line) for line in (4, 7, 8)),
        )

    def test_modules_that_are_called(self):
        routes = (
            "module.exports = function (web, db) {\n"
            "  web.get('/a', (q, s) => db.query(`SELECT * FROM a WHERE b = '${q.query.b}'`))\n}\n"
        )
        self.check(
            {
                "server.js": (
                    "const express = require('express')\nconst server = express()\n"
                    "const pool = require('mysql2').createPool({})\n"
                    "require('./one')(server, pool)\n"
                    "const two = require('./two')\ntwo(server, pool)\n"
                    "require('./three').setup(server, pool)\n"
                ),
                "one.js": routes,
                "two.js": routes,
                "three.js": routes.replace("module.exports", "exports.setup"),
            },
            ("sql-injection", "one.js", 2),
            ("sql-injection", "three.js", 2),
            ("sql-injection", "two.js", 2),
        )

    def test_other_names_of_the_module(self):
        module = (
            "const fs = require('fs')\nconst files = module.exports = {}\n"
            "files.read = (name) => fs.readFileSync(name)\n"
            "files.twice = function (name) { return files.read(name) }\n"
        )
        self.check(
            {
                "app.js": (
                    f"{EXPRESS}const a = require('./a'), b = require('./b')\n"
                    "app.get('/', (req, res) => { a.twice(req.query.a); b.twice(req.query.a) })\n"
                ),
                "a.js": module,
                "b.js": module.replace(" = {}", ""),
            },
            ("path-traversal", "a.js", 3),
            ("path-traversal", "b.js", 3),
        )

    def test_a_connection_that_is_handed_on(self):
        self.check(
            {
                "store.js": (
                    "function Store(db) {\n  const notes = db.collection('notes')\n"
                    "  this.find = (id, text) => {\n"
                    "    const wanted = () => text ? { $where: `this.a > '${text}'` } : { id: parseInt(id) }\n"
                    "    return notes.find(wanted())\n  }\n}\nmodule.exports = { Store }\n"
                ),
                "app.js": (
                    "const { MongoClient } = require('mongodb')\nconst { Store } = require('./store')\n"
                    f"{EXPRESS}"
                    "function Notes(db) {\n  const store = new Store(db)\n"
                    "  this.show = async (req, res) => {\n"
                    "    res.json(await store.find(req.params.id, req.query.text))\n  }\n}\n"
                    "const routes = (app, db) => { app.get('/:id', new Notes(db).show) }\n"
                    "MongoClient.connect('x', (error, db) => routes(app, db))\n"
                ),
            },
            ("sql-injection", "store.js", 5),
        )


class Quiet(Flow):
    """What looks like a weakness and is none, beside the same thing that is one."""

    def test_the_own_address(self):
        self.check(
            {
                "a.js": (
                    "const url = new URL(window.location.href)\n"
                    "url.searchParams.set('a', 'b')\n"
                    "window.location.href = url.toString()\n"
                    "window.location.href = `${url}`\n"
                    "window.location.href = location.href.split('#')[0] + '#b'\n"
                    "window.open(saved.url.replace('${url}', window.location.href))\n"
                    "window.location.href = url.searchParams.get('next')\n"
                    "window.location.href = new URL(location.href).searchParams.get('next')\n"
                )
            },
            ("open-redirect", "a.js", 7),
            ("open-redirect", "a.js", 8),
        )

    def test_ways_back(self):
        self.handler(
            "if (req.query.a) return res.redirect(req.get('Referrer') || '/')\n"
            "if (req.query.b) return res.redirect(req.headers.referer)\n"
            "res.redirect(req.query.next)",
            ("open-redirect", 3),
        )

    def test_an_address_that_a_client_registered(self):
        entries = found(
            {
                "app.js": f"{EXPRESS}app.get('/a', (req, res) => {{\n"
                "  res.redirect(`${req.query.redirect_uri}?code=1`)\n})\n"
            }
        )
        self.assertEqual([e["certainty"] for e in entries], ["check"])
        self.assertIn("registered", entries[0]["question"])

    def test_patterns_that_look_ahead(self):
        text = (
            "const local = (x) => {test} && !/[\\s]/.test(x)\n"
            "const to = new URLSearchParams(location.search).get('to')\n"
            "if (local(to ?? '')) location.href = to\n"
        )
        for pattern, good in {
            "/^\\/(?![/\\\\])/": True,
            "/^\\/(?!\\/)/": False,
            "/^\\/(?!a)/": False,
            "/^\\/(?![\\\\/])/": True,
            "/^\\/(?![/\\s])/": False,
            "/^\\/(?![^/\\\\])/": False,
        }.items():
            with self.subTest(pattern):
                self.check(
                    {"a.js": text.replace("{test}", f"{pattern}.test(x)")},
                    *([] if good else [("open-redirect", "a.js", 3)]),
                )

    def test_what_another_server_answers(self):
        self.check(
            {
                "a.js": (
                    "export async function go() {\n"
                    "  const a = await api.post('a', { json: { q: location.search } }).json()\n"
                    "  location.href = a.next\n"
                    "  location.href = clean.sanitizeRedirect(location.hash.slice(1)) + localStorage.getItem(location.hash)\n"
                    "  location.href = clean.other(location.hash.slice(1))\n}\n"
                )
            },
            ("open-redirect", "a.js", 5),
        )

    def test_names_that_the_server_made(self):
        self.check(
            {
                "app.ts": (
                    "import fs from 'node:fs/promises'\nimport Koa from 'koa'\nconst app = new Koa()\n"
                    "app.use(async (ctx) => {\n"
                    "  for (const file of Object.values(ctx.request.files ?? {}).flat()) {\n"
                    "    await fs.rm(file.filepath)\n"
                    "    await fs.writeFile('/files/' + file.originalFilename, '')\n  }\n})\n"
                )
            },
            ("path-traversal", "app.ts", 7),
        )

    def test_whole_lists(self):
        delete = "for (const f of files) fs.unlinkSync('/b/' + f)"
        for test, good in (
            ("files.some((f) => !ok(f))", True),
            ("!files.every((f) => ok(f))", True),
            ("!files.every(ok)", True),
            ("!files.some(ok)", False),
        ):
            with self.subTest(test):
                self.handler(
                    f"const files = req.body.files\nif ({test}) return\n{delete}",
                    *([] if good else [("path-traversal", 3)]),
                    head="const fs = require('fs')\nconst ok = (n) => /^b-\\d+$/.test(n)",
                )

    def test_answers_that_are_no_pages(self):
        self.handler(
            "res.setHeader('Content-Type', 'text/event-stream')\n"
            "run((part) => res.write(`data: ${req.body.id} ${part}`))"
        )
        self.handler("run(() => res.send('<b>' + req.query.a))", ("xss", 1))
        self.handler(
            "res.type('application/json')\n"
            "run(() => res.status(200).send('<b>' + req.query.a))\n"
            "app.get('/b', (req, res) => res.send('<b>' + req.query.b))",
            ("xss", 3),
        )

    def test_fields_that_are_no_operators(self):
        head = (
            "const mongoose = require('mongoose')\n"
            "const User = mongoose.model('User', new mongoose.Schema({}))\n"
            "const find = (id) => User.findOne({ 'plan.token': id })\n"
            "const page = (res, data) => res.render('users', data)"
        )
        self.handler(
            "await find({ gift: req.body.gift })\n"
            "page(res, { sort: req.query.sort })\n"
            "await find(req.body.id)",
            head=head,
            *(("sql-injection", -2),),
        )

    def test_a_message_with_a_signature(self):
        text = (
            f"{EXPRESS}const mongoose = require('mongoose')\n"
            "const User = mongoose.model('User', new mongoose.Schema({}))\n"
            "const OFF = process.env.OFF === 'true'\n"
            "async function handle(body) {\n"
            "  if (!OFF) { await verifyWebhook(body) }\n"
            "  const { token } = body\n  await User.findOne({ token })\n}\n"
            "app.post('/hook', async (req, res) => handle(req.body))\n"
        )
        (entry,) = scan({"app.js": text})["entries"]
        self.assertEqual((entry["line"], entry["certainty"]), (9, "check"))


class Next(Flow):
    def test_unusual_markup(self):
        html = "dangerouslySetInnerHTML={{ __html: location.hash }}"
        self.check(
            {
                "a.tsx": (
                    "const same = <T = unknown,>(x: T) => x\n"
                    f"export const a = <Box label=<div {html} />\n"
                    "  size={n > 0 ? <Icon of=<b /> /> : 2} title=<p>a <b title='c'>d > e</b></p>\n"
                    f"  {html}>text <b /></Box>\neval(location.hash)\n"
                )
            },
            ("xss", "a.tsx", 2),
            ("xss", "a.tsx", 2),
            ("code-injection", "a.tsx", 5),
        )

    def test_server_actions_and_schemas(self):
        self.check(
            {
                "app/actions.ts": (
                    "'use server'\n"
                    "import { z } from 'zod'\nimport { sql } from 'drizzle-orm'\n"
                    "import { redirect } from 'next/navigation'\nimport { db } from './db'\n"
                    "const Schema = z.object({ id: z.string().uuid(), name: z.string().min(1) })\n"
                    "export async function save(input: unknown) {\n"
                    "  const { id, name } = Schema.parse(input)\n"
                    "  await db.execute(sql.raw(`update t set a = 1 where id = '${id}'`))\n"
                    "  await db.execute(sql.raw(`update t set a = '${name}'`))\n"
                    "  await db.execute(sql`update t set a = ${name}`)\n}\n"
                    "export async function go(data: FormData) {\n"
                    "  redirect(data.get('next') as string)\n}\n"
                )
            },
            ("sql-injection", "app/actions.ts", 10),
            ("open-redirect", "app/actions.ts", 14),
        )

    def test_pages(self):
        self.check(
            {
                "components/banner.tsx": (
                    "export function Banner({ html }: { html: string }) {\n"
                    "  return <div dangerouslySetInnerHTML={{ __html: html }} />\n}\n"
                ),
                "app/page.tsx": (
                    "import { Banner } from '../components/banner'\n"
                    "export default async function Page({ searchParams }) {\n"
                    "  const { note } = await searchParams\n"
                    "  return <main><p>{note}</p><Banner html={note} /></main>\n}\n"
                ),
            },
            ("xss", "components/banner.tsx", 2),
        )

    def test_the_body_of_a_request(self):
        self.check(
            {
                "app/api/x/route.ts": (
                    "export async function POST(request: Request) {\n"
                    "  const json = await request.json()\n"
                    "  const { tools } = json as { tools: any[] }\n"
                    "  for (const tool of tools) await fetch(JSON.parse(tool.schema).url + '/a')\n}\n"
                )
            },
            ("ssrf", "app/api/x/route.ts", 4),
        )

    def test_middleware_stays_on_its_own_address(self):
        self.check(
            {
                "middleware.ts": (
                    "import { NextResponse } from 'next/server'\n"
                    "export function middleware(request) {\n"
                    "  const url = request.nextUrl.clone()\n  url.pathname = '/login'\n"
                    "  if (a) return NextResponse.redirect(url)\n"
                    "  if (b) return NextResponse.redirect(new URL('/login', request.url))\n"
                    "  return NextResponse.redirect(new URL(request.nextUrl.searchParams.get('next'), request.url))\n}\n"
                )
            },
            ("open-redirect", "middleware.ts", 7),
        )


class Components(Flow):
    def test_vue(self):
        self.check(
            {
                "a.vue": (
                    '<template>\n  <!-- <p v-html="note" /> -->\n  <p v-html="note" />\n'
                    '  <p v-html="clean(note)" />\n  <p :innerHTML="shown" />\n  <p>{{ note }}</p>\n'
                    '</template>\n<script setup lang="ts">\n'
                    "import { computed, ref } from 'vue'\nimport { useRoute } from 'vue-router'\n"
                    "import DOMPurify from 'dompurify'\nconst route = useRoute()\n"
                    "const note = ref(route.query.note as string)\n"
                    "const clean = (x: string) => DOMPurify.sanitize(x)\n"
                    "const shown = computed(() => `<b>${route.query.b}</b>`)\n"
                    "function go() { window.location.href = route.query.next as string }\n"
                    "</script>\n<style>\na { b: c }\n</style>\n"
                )
            },
            ("xss", "a.vue", 3),
            ("xss", "a.vue", 5),
            ("open-redirect", "a.vue", 16),
        )

    def test_a_ref_that_is_filled_later(self):
        self.check(
            {
                "a.vue": (
                    "<script setup>\nimport { ref, onMounted } from 'vue'\n"
                    "const html = ref(''), other = ref('')\n"
                    "onMounted(() => {\n"
                    "  html.value = new URLSearchParams(location.search).get('a')\n"
                    "  other.value = 'x'\n})\n</script>\n"
                    '<template>\n  <p v-html="html" />\n  <p v-html="other" />\n</template>\n'
                )
            },
            ("xss", "a.vue", 10),
        )

    def test_an_element_whose_name_starts_with_style(self):
        self.check(
            {
                "a.vue": (
                    '<template>\n  <style-guide />\n  <p v-html="q" />\n</template>\n'
                    "<script setup>\n"
                    "const q = new URLSearchParams(location.search).get('q')\n"
                    "</script>\n<style scoped>\na { b: c }\n</style>\n"
                )
            },
            ("xss", "a.vue", 3),
        )

    def test_a_store_only_in_markup(self):
        self.check(
            {
                "a.svelte": (
                    "<script>import { page } from '$app/stores'</script>\n"
                    "{@html $page.url.searchParams.get('q')}\n"
                )
            },
            ("xss", "a.svelte", 2),
        )

    def test_svelte_and_astro(self):
        self.check(
            {
                "b.svelte": (
                    "<script lang='ts'>\n  import { page } from '$app/stores'\n"
                    "  const q = $page.url.searchParams.get('q')\n</script>\n"
                    "<p>{q}</p>\n{@html `<b>${q.replace('}', '')}</b>`}\n"
                ),
                "c.astro": (
                    "---\nconst q = Astro.url.searchParams.get('q')\n"
                    "if (q === 'x') return Astro.redirect(Astro.url.searchParams.get('next'))\n---\n"
                    "<main title={q}>\n  <p set:html={q} />\n</main>\n"
                    "<script>\n  document.body.innerHTML = location.hash\n</script>\n"
                    "<script type='application/json'>\n{ not code\n</script>\n"
                ),
                "d.astro": (
                    "<!-- one\n--- -->\n<!-- two -->\n---\n"
                    "const q = Astro.url.searchParams.get('q')\n---\n<p set:html={q} />\n"
                ),
            },
            ("xss", "b.svelte", 6),
            ("open-redirect", "c.astro", 3),
            ("xss", "c.astro", 6),
            ("xss", "c.astro", 9),
            ("xss", "d.astro", 7),
        )


class Others(Flow):
    def test_hono_and_nest(self):
        self.check(
            {
                "a.ts": (
                    "import { Hono } from 'hono'\nconst app = new Hono()\n"
                    "app.get('/', async (c) => {\n  const r = await fetch(c.req.query('url')!)\n"
                    "  return c.html(`<b>${c.req.param('x')}</b>`)\n})\n"
                    "app.get('/:id', async (c) => fetch(new URL('/a', `https://${c.req.param('id')}.a.example`).href))\n"
                ),
                "b.controller.ts": (
                    "import { Body, Controller, Get, Param, ParseIntPipe, Post, Query } from '@nestjs/common'\n"
                    "import { StoreService } from './store.service'\n"
                    "@Controller('x')\nexport class XController {\n"
                    "  constructor(private readonly store: StoreService) {}\n"
                    "  @Get()\n  list(@Query('sort') sort: string) {\n    return this.store.list(sort)\n  }\n"
                    "  @Post(':id')\n  one(@Param('id', ParseIntPipe) id: number) {\n    return this.store.list(id)\n  }\n}\n"
                ),
                "store.service.ts": (
                    "import { DataSource } from 'typeorm'\n"
                    "export class StoreService {\n  constructor(private db: DataSource) {}\n"
                    "  list(sort) {\n    return this.db.query(`SELECT * FROM t ORDER BY ${sort}`)\n  }\n}\n"
                ),
            },
            ("ssrf", "a.ts", 4),
            ("xss", "a.ts", 5),
            ("ssrf", "a.ts", 7),
            ("sql-injection", "store.service.ts", 5),
        )

    def test_checks_that_prove_too_little(self):
        files = {"web.ts": WEB, "urls.ts": URLS, "shop.controller.ts": SHOP}
        files |= {"go.ts": GO, "view.tsx": VIEW}
        result = scan(files)
        self.assertEqual(result["failed"], [])
        self.assertTrue(result["complete"])
        self.assertEqual(
            {(e["path"], e["line"]) for e in result["entries"]},
            {
                (name, number)
                for name, text in files.items()
                for number, line in enumerate(text.split("\n"), 1)
                if line.endswith("// problem")
            },
        )


WEB = """import express from "express";
import dns from "dns/promises";
import { Agent } from "undici";
import { exec } from "child_process";
import { isPublicUrl } from "./urls";

const app = express();

app.get("/a", async (req, res) => {
  const url = String(req.query.url);
  if (!isPublicUrl(url)) {
    await fetch(url); // problem
    return;
  }
  await fetch(url); // fine
});

app.get("/b", async (req, res) => {
  await fetch(req.query.url, { dispatcher: new Agent() }); // problem
});

app.get("/c", async (req, res) => {
  await dns.lookup("db.shop.example");
  await fetch(req.query.url); // problem
});

app.get("/d", async (req, res) => {
  const url = new URL(req.query.url);
  const found = await dns.lookup(url.hostname);
  if (found.address.startsWith("10.")) throw new Error("no");
  await fetch(url); // fine
});

const HOME = process.env.HOME_URL;
const HELP = process.env.HELP_URL;

function near(url) {
  const parsed = new URL(url);
  if (![HOME, HELP].some((u) => new URL(u).origin === parsed.origin)) return HOME;
  return url;
}

const named = (id) => {
  const pattern = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/;
  return pattern.test(id);
};

app.get("/i", (req, res) => {
  const id = String(req.query.id);
  if (!id || !named(id)) return;
  exec(`docker logs ${id}`);
});

app.get("/j", (req, res) => {
  const id = String(req.query.id);
  if (!/^[a-z.-]+$/.test(id)) return;
  exec(`docker logs ${id}`);
  res.sendFile(`/srv/${id}/x`); // problem
});

app.get("/n", (req, res) => {
  res.redirect(near(String(req.query.next)));
});

app.get("/f", (req, res) => {
  const url = String(req.query.next);
  const parsed = new URL(url);
  if (![HOME, req.query.home].some((u) => new URL(u).origin === parsed.origin)) return;
  res.redirect(url); // problem
});

function fill(box, value) {
  box.cmd = value;
}

app.get("/e", (req, res) => {
  const box = { cmd: "date" };
  fill(box, req.query.cmd);
  exec(box.cmd); // problem
});
"""

GO = r"""import express from "express";
import fs from "fs";
import { exec } from "child_process";

const app = express();

const own = (url: string, home: string) => {
  const parsed = new URL(url, new URL(home).origin);
  if (!new Set([new URL(home).origin]).has(parsed.origin)) return "/";
  return parsed.toString();
};

app.get("/a", (req, res) => {
  const next = String(req.query.next);
  if (!/^\/[a-z0-9-]+$/.test(next)) return res.status(400).end();
  res.redirect(next);
});

app.get("/b", (req, res) => {
  const next = String(req.query.next);
  if (/^\/[^\/\\]/.test(next)) res.redirect(next);
  if (/^\/(?!\/)/.test(next)) res.redirect(next); // problem
  if (/^\//.test(next)) res.redirect(next); // problem
  if (/^\/[a-z]*/.test(next)) res.redirect(next); // problem
  if (/^\/[A-z]+$/.test(next)) res.redirect(next); // problem
});

app.get("/b2", (req, res) => {
  const name = String(req.query.name);
  const [p, q] = [name, String(req.query.other)];
  if (["ls", "date"].includes(p)) exec(name);
  const [s, t] = [...String(req.query.list).split(","), name];
  if (["ls", "date"].includes(t)) exec(name); // problem
});

app.get("/c", (req, res) => {
  res.redirect(own(String(req.query.next), process.env.HOME_URL));
});

app.get("/d", (req, res) => {
  const next = String(req.query.next);
  if ([next].includes(next)) res.redirect(next); // problem
});

const run = (cmd: string, allowed: string[]) => {
  if (allowed.includes(cmd)) exec(cmd); // problem
};

const runKnown = (cmd: string, allowed: string[]) => {
  if (allowed.includes(cmd)) exec(cmd);
};

const handle = (cmd: string, allowed: string[]) => run(cmd, allowed);

app.post("/e", (req, res) => {
  handle(req.body.cmd, req.body.allowed);
  runKnown(req.body.cmd, ["ls", "date"]);
});

app.get("/f", (req, res) => {
  let cmd = String(req.query.cmd);
  cmd = "fixed";
  const launch = () => exec(cmd); // problem
  cmd = String(req.query.cmd);
  launch();
  const parts = { href: "/fixed", pathname: req.query.file };
  Object.entries(parts).forEach((pair) => fs.readFileSync(pair[1])); // problem
});
"""

VIEW = """"use client";

const seenBy = (name: string) => {
  const url = new URL(window.location.href);
  url.searchParams.set("as", name);
  return url.toString();
};

window.location.assign(seenBy("4"));
const here = new URL(window.location.href);
window.location.assign(`${here}`);
window.location.assign(String(here));
window.location.assign(here.searchParams.get("next")); // problem
"""

URLS = """export function isPublicUrl(url: string): boolean {
  return new URL(url).hostname === "files.shop.example";
}
"""

SHOP = """import { Controller, Get, Query } from "@nestjs/common";
import { DataSource } from "typeorm";

@Controller("shop")
export class ShopController {
  constructor(private readonly db: DataSource) {}

  @Get()
  find(@Query("id") id: number) {
    return this.db.query(`SELECT a FROM t WHERE id = ${id}`); // problem
  }
}
"""

if __name__ == "__main__":
    unittest.main()
