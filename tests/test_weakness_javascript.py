"""Input flow through fictional JavaScript and TypeScript projects."""

import unittest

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


class Next(Flow):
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


class Others(Flow):
    def test_hono_and_nest(self):
        self.check(
            {
                "a.ts": (
                    "import { Hono } from 'hono'\nconst app = new Hono()\n"
                    "app.get('/', async (c) => {\n  const r = await fetch(c.req.query('url')!)\n"
                    "  return c.html(`<b>${c.req.param('x')}</b>`)\n})\n"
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
});

app.get("/c", (req, res) => {
  res.redirect(own(String(req.query.next), process.env.HOME_URL));
});

app.get("/d", (req, res) => {
  const next = String(req.query.next);
  if ([next].includes(next)) res.redirect(next); // problem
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
