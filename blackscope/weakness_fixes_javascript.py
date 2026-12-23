"""Fixes for JavaScript and TypeScript, by the names in weakness_advice.

The key of a fix is a library, a framework or "javascript" for everything else.
Values in capitals and hosts under example.com stand for those of the project.
"""

from .weakness_fix import fix

NODE = "https://nodejs.org/api/"
NEXT = "https://nextjs.org/docs/app/"
FASTIFY = "https://github.com/fastify/"
FASTIFY_DOCS = "https://fastify.dev/docs/latest/Reference/"
HONO = "https://hono.dev/docs/"
NEST = "https://docs.nestjs.com/"
EXPRESS = "https://expressjs.com/en/"
MDN_API = "https://developer.mozilla.org/en-US/docs/Web/API/"
SOURCES = {
    "node-postgres": (
        "node-postgres, queries",
        "https://node-postgres.com/features/queries",
    ),
    "node-postgres-ssl": (
        "node-postgres, SSL",
        "https://node-postgres.com/features/ssl",
    ),
    "mysql2-ssl": (
        "MySQL2, SSL",
        "https://sidorares.github.io/node-mysql2/docs/documentation/ssl",
    ),
    "ioredis": ("ioredis", "https://github.com/redis/ioredis"),
    "mysql2": (
        "MySQL2, prepared statements",
        "https://sidorares.github.io/node-mysql2/docs/documentation/prepared-statements",
    ),
    "prisma-raw": (
        "Prisma 7, raw queries",
        "https://www.prisma.io/docs/orm/v7/prisma-client/using-raw-sql/raw-queries",
    ),
    "prisma-exclude": (
        "Prisma 7, excluding fields",
        "https://www.prisma.io/docs/orm/v7/prisma-client/queries/excluding-fields",
    ),
    "prisma-client": (
        "Prisma 7, client reference",
        "https://www.prisma.io/docs/orm/v7/reference/prisma-client-reference",
    ),
    "drizzle-sql": ("Drizzle, sql", "https://orm.drizzle.team/docs/sql"),
    "drizzle-select": ("Drizzle, select", "https://orm.drizzle.team/docs/select"),
    "drizzle-operators": (
        "Drizzle, operators",
        "https://orm.drizzle.team/docs/operators",
    ),
    "knex": ("Knex, raw queries", "https://knexjs.org/guide/raw.html"),
    "sequelize": (
        "Sequelize 6, raw queries",
        "https://sequelize.org/docs/v6/core-concepts/raw-queries/",
    ),
    "typeorm": (
        "TypeORM, select query builder",
        "https://typeorm.io/docs/query-builder/select-query-builder/",
    ),
    "better-sqlite3": (
        "better-sqlite3, API",
        "https://github.com/WiseLibs/better-sqlite3/blob/master/docs/api.md",
    ),
    "postgres-js": ("Postgres.js", "https://github.com/porsager/postgres"),
    "supabase-or": (
        "Supabase, filter with or",
        "https://supabase.com/docs/reference/javascript/or",
    ),
    "supabase-maybe-single": (
        "Supabase, maybeSingle",
        "https://supabase.com/docs/reference/javascript/maybesingle",
    ),
    "supabase-keys": (
        "Supabase, API keys",
        "https://supabase.com/docs/guides/getting-started/api-keys",
    ),
    "supabase-server": (
        "Supabase, sign-in on the server",
        "https://supabase.com/docs/guides/auth/server-side/creating-a-client",
    ),
    "mongoose": (
        "Mongoose 9, sanitizeFilter",
        "https://mongoosejs.com/docs/api/mongoose.html",
    ),
    "mongoose-schema": (
        "Mongoose 9, schema types",
        "https://mongoosejs.com/docs/api/schematype.html",
    ),
    "node-child-process": ("Node.js, child_process", NODE + "child_process.html"),
    "node-path": ("Node.js, path", NODE + "path.html"),
    "node-vm": ("Node.js, vm", NODE + "vm.html"),
    "node-crypto": ("Node.js, crypto", NODE + "crypto.html"),
    "node-tls": ("Node.js, tls", NODE + "tls.html"),
    "node-https": ("Node.js, https", NODE + "https.html"),
    "node-net": ("Node.js, net", NODE + "net.html"),
    "node-dns": ("Node.js, dns", NODE + "dns.html"),
    "node-cli": ("Node.js, command line and environment", NODE + "cli.html"),
    "mdn-fetch": ("MDN, options of fetch", MDN_API + "RequestInit"),
    "mdn-text-content": ("MDN, textContent", MDN_API + "Node/textContent"),
    "axios": ("axios", "https://github.com/axios/axios"),
    "got": (
        "Got, options",
        "https://github.com/sindresorhus/got/blob/main/documentation/2-options.md",
    ),
    "next-env-setting": (
        "Next.js, env in next.config.js",
        "https://nextjs.org/docs/app/api-reference/config/next-config-js/env",
    ),
    "next-response": (
        "Next.js, NextResponse",
        "https://nextjs.org/docs/app/api-reference/functions/next-response",
    ),
    "mdn-location": ("MDN, Location.origin", MDN_API + "Location/origin"),
    "mdn-json-parse": (
        "MDN, JSON.parse",
        "https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/JSON/parse",
    ),
    "mdn-can-parse": ("MDN, URL.canParse", MDN_API + "URL/canParse_static"),
    "mdn-random": ("MDN, getRandomValues", MDN_API + "Crypto/getRandomValues"),
    "react-html": (
        "React, dangerouslySetInnerHTML",
        "https://react.dev/reference/react-dom/components/common",
    ),
    "dompurify": ("DOMPurify", "https://github.com/cure53/DOMPurify"),
    "vue": (
        "Vue, security",
        "https://vuejs.org/guide/best-practices/security.html",
    ),
    "ejs": ("EJS", "https://github.com/mde/ejs"),
    "handlebars": (
        "Handlebars, compilation",
        "https://handlebarsjs.com/api-reference/compilation.html",
    ),
    "fast-xml-parser": (
        "fast-xml-parser",
        "https://github.com/NaturalIntelligence/fast-xml-parser",
    ),
    "js-yaml": (
        "js-yaml, move from version 4 to 5",
        "https://github.com/nodeca/js-yaml/blob/master/docs/migrate_v4_to_v5.md",
    ),
    "next-data": ("Next.js 16, data security", NEXT + "guides/data-security"),
    "next-auth-guide": ("Next.js 16, authentication", NEXT + "guides/authentication"),
    "next-proxy": (
        "Next.js 16, proxy",
        NEXT + "api-reference/file-conventions/proxy",
    ),
    "next-redirect": (
        "Next.js 16, redirect",
        NEXT + "api-reference/functions/redirect",
    ),
    "next-cookies": (
        "Next.js 16, cookies",
        NEXT + "api-reference/functions/cookies",
    ),
    "next-headers": (
        "Next.js 16, headers",
        NEXT + "api-reference/config/next-config-js/headers",
    ),
    "next-actions": (
        "Next.js 16, serverActions",
        NEXT + "api-reference/config/next-config-js/serverActions",
    ),
    "next-backend": (
        "Next.js 16, routes and uploads",
        NEXT + "guides/backend-for-frontend",
    ),
    "next-env": (
        "Next.js 16, environment variables",
        NEXT + "guides/environment-variables",
    ),
    "next-instrumentation": (
        "Next.js 16, instrumentation",
        NEXT + "api-reference/file-conventions/instrumentation",
    ),
    "vercel-headers": (
        "Vercel, request headers",
        "https://vercel.com/docs/headers/request-headers",
    ),
    "vite-env": (
        "Vite, environment variables",
        "https://vite.dev/guide/env-and-mode",
    ),
    "express-security": (
        "Express, security in production",
        EXPRESS + "advanced/best-practice-security/",
    ),
    "express-proxies": ("Express, behind proxies", EXPRESS + "guide/behind-proxies/"),
    "express-errors": ("Express, error handling", EXPRESS + "guide/error-handling/"),
    "express-api": ("Express 5, express", EXPRESS + "5x/api/express/"),
    "express-templates": (
        "Express, template engines",
        EXPRESS + "guide/using-template-engines/",
    ),
    "express-response": ("Express 5, response", EXPRESS + "5x/api/response/"),
    "express-session": (
        "express-session",
        "https://github.com/expressjs/session",
    ),
    "express-rate-limit": (
        "express-rate-limit, configuration",
        "https://express-rate-limit.mintlify.app/reference/configuration",
    ),
    "cors-package": ("cors for Express", "https://github.com/expressjs/cors"),
    "helmet": ("Helmet", "https://helmet.js.org/"),
    "multer": ("Multer", "https://github.com/expressjs/multer"),
    "fastify-hooks": ("Fastify 5, hooks", FASTIFY_DOCS + "Hooks/"),
    "fastify-reply": ("Fastify 5, reply", FASTIFY_DOCS + "Reply/"),
    "fastify-server": ("Fastify 5, server options", FASTIFY_DOCS + "Server/"),
    "fastify-validation": (
        "Fastify 5, validation",
        FASTIFY_DOCS + "Validation-and-Serialization/",
    ),
    "fastify-parser": (
        "Fastify 5, content type parser",
        FASTIFY_DOCS + "ContentTypeParser/",
    ),
    "fastify-static": ("@fastify/static", FASTIFY + "fastify-static"),
    "fastify-cookie": ("@fastify/cookie", FASTIFY + "fastify-cookie"),
    "fastify-cors": ("@fastify/cors", FASTIFY + "fastify-cors"),
    "fastify-csrf": ("@fastify/csrf-protection", FASTIFY + "csrf-protection"),
    "fastify-helmet": ("@fastify/helmet", FASTIFY + "fastify-helmet"),
    "fastify-multipart": ("@fastify/multipart", FASTIFY + "fastify-multipart"),
    "hono-app": ("Hono, routes and errors", HONO + "api/hono"),
    "hono-html": ("Hono, html", HONO + "helpers/html"),
    "hono-jwt": ("Hono, JWT", HONO + "middleware/builtin/jwt"),
    "hono-cookie": ("Hono, cookies", HONO + "helpers/cookie"),
    "hono-cors": ("Hono, CORS", HONO + "middleware/builtin/cors"),
    "hono-csrf": ("Hono, CSRF", HONO + "middleware/builtin/csrf"),
    "hono-headers": (
        "Hono, secure headers",
        HONO + "middleware/builtin/secure-headers",
    ),
    "hono-limit": ("Hono, body limit", HONO + "middleware/builtin/body-limit"),
    "hono-address": ("Hono, connection info", HONO + "helpers/conninfo"),
    "nest-guards": ("NestJS 12, guards", NEST + "guards"),
    "nest-validation": ("NestJS 12, validation", NEST + "application/validation"),
    "nest-headers": ("NestJS 12, security headers", NEST + "security/helmet"),
    "nest-csrf": ("NestJS 12, CSRF protection", NEST + "security/csrf"),
    "nest-cors": ("NestJS 12, CORS", NEST + "security/cors"),
    "nest-limit": ("NestJS 12, rate limiting", NEST + "security/rate-limiting"),
    "nest-raw-body": ("NestJS 12, raw body", NEST + "faq/raw-body"),
    "nest-upload": ("NestJS 12, file upload", NEST + "http/file-upload"),
    "jose": (
        "jose, jwtVerify",
        "https://github.com/panva/jose/blob/main/docs/jwt/verify/functions/jwtVerify.md",
    ),
    "jose-claims": (
        "jose, options of jwtVerify",
        "https://github.com/panva/jose/blob/main/docs/jwt/verify/interfaces/JWTVerifyOptions.md",
    ),
    "jsonwebtoken": (
        "jsonwebtoken",
        "https://github.com/auth0/node-jsonwebtoken",
    ),
    "next-auth": (
        "NextAuth.js 4, session on the server",
        "https://next-auth.js.org/configuration/nextjs",
    ),
    "clerk-auth": (
        "Clerk, auth",
        "https://clerk.com/docs/reference/nextjs/app-router/auth",
    ),
    "clerk-webhook": (
        "Clerk, verifyWebhook",
        "https://clerk.com/docs/reference/backend/verify-webhook",
    ),
    "stripe-checkout": (
        "Stripe, create a checkout session",
        "https://docs.stripe.com/api/checkout/sessions/create",
    ),
    "svix": (
        "Svix, verify webhooks",
        "https://docs.svix.com/receiving/verifying-payloads/how",
    ),
    "zod": ("Zod 4, objects", "https://zod.dev/api"),
    "pino": (
        "Pino, redaction",
        "https://github.com/pinojs/pino/blob/main/docs/redaction.md",
    ),
}

LOCAL_TARGET = """\
const site = 'https://www.example.com';
function localTarget(input) {
  const text = String(input ?? '/');
  const target = URL.canParse(text, site) ? new URL(text, site) : null;
  return target?.origin === site ? target.href : site + '/';
}"""
TARGET = "Work out the full address against your own, compare the origin, and use the full address, not only its path. A path such as //other.example would lead away again."

FIXES = {
    "use-query-parameters": {
        "pg": fix(
            "Put $1, $2 and so on into the text and the values into the second argument.",
            """\
const { rows } = await pool.query(
  'SELECT id, title FROM notes WHERE owner_id = $1 AND title = $2',
  [user.id, title],
);

// A name of a column cannot be a placeholder. Take it from a fixed list.
const orders = { newest: 'created_at DESC', title: 'title ASC' };
const order = Object.hasOwn(orders, sort) ? orders[sort] : orders.newest;""",
            "node-postgres",
        ),
        "postgres": fix(
            "Write the command directly behind sql, with the values in ${ }. The library makes placeholders of them. Do not use sql.unsafe with text that you put together.",
            "const notes = await sql`SELECT id, title FROM notes WHERE title = ${title}`;",
            "postgres-js",
        ),
        "mysql2": fix(
            "Use execute with ? in the text and the values as a list. query replaces the ? itself and turns an object into several fields, so execute is the safer choice.",
            """\
const [rows] = await pool.execute(
  'SELECT id, title FROM notes WHERE owner_id = ? AND title = ?',
  [user.id, title],
);""",
            "mysql2",
        ),
        "prisma": fix(
            "Use the normal functions of Prisma, such as findMany. If you need SQL, write it directly behind $queryRaw or $executeRaw as a template, without brackets. Do not use $queryRawUnsafe, $executeRawUnsafe or Prisma.raw with input.",
            'const notes = await prisma.$queryRaw`SELECT id, title FROM "Note" WHERE title = ${title}`;',
            "prisma-raw",
        ),
        "drizzle": fix(
            "Use the operators such as eq, or put the value into ${ } of sql, which makes a placeholder of it. sql.raw is only for fixed text. For the order, choose a column from a fixed list.",
            """\
import { asc, desc, eq, sql } from 'drizzle-orm';

const found = await db.select().from(notes).where(eq(notes.title, title));
const same = await db.select().from(notes).where(sql`lower(${notes.title}) = lower(${title})`);

const orders = { newest: desc(notes.createdAt), title: asc(notes.title) };
const order = Object.hasOwn(orders, sort) ? orders[sort] : orders.newest;""",
            "drizzle-sql",
            "drizzle-operators",
        ),
        "knex": fix(
            "Use where with a name and a value. In raw and whereRaw, write ? and give the values as a list.",
            """\
const notes = await knex('notes').where({ owner_id: user.id, title });
const same = await knex('notes').whereRaw('lower(title) = lower(?)', [title]);""",
            "knex",
        ),
        "sequelize": fix(
            "Use findAll with where, or give the values to query as bind.",
            """\
const notes = await sequelize.query('SELECT id, title FROM notes WHERE title = $title', {
  bind: { title },
  type: QueryTypes.SELECT,
});""",
            "sequelize",
        ),
        "typeorm": fix(
            "Write :name in the condition and give the value as the second argument. Use each name only once in a query.",
            """\
const found = await notes
  .createQueryBuilder('note')
  .where('note.title = :title', { title })
  .getMany();""",
            "typeorm",
        ),
        "sqlite": fix(
            "Write ? in prepare and give the values to all, get or run. This is the same in better-sqlite3 and node:sqlite.",
            "const notes = db.prepare('SELECT id, title FROM notes WHERE title = ?').all(title);",
            "better-sqlite3",
        ),
        "javascript": fix(
            "Use the placeholders of your database library, mostly ? or $1, and give the values as a separate list. If the visitor chooses the order, take it from a fixed list.",
            """\
const orders = { newest: 'created_at DESC', title: 'title ASC' };
const order = Object.hasOwn(orders, sort) ? orders[sort] : orders.newest;""",
            "node-postgres",
        ),
    },
    "allow-only-plain-values-in-filters": {
        "mongoose": fix(
            "Check the type of each value. As a second net, switch on sanitizeFilter, which turns operators from a filter into plain values. It is off by default. Wrap operators that you write yourself in mongoose.trusted().",
            """\
mongoose.set('sanitizeFilter', true);

const { email } = req.body;
if (typeof email !== 'string') return res.status(400).json({ error: 'email must be text' });
const user = await User.findOne({ email });""",
            "mongoose",
        ),
        "supabase": fix(
            "Functions such as eq and ilike take the value separately. The text of or() is a small language of its own, so do not put input into it. Make two queries, or a function in the database that you call with rpc.",
            """\
const { data, error } = await supabase
  .from('notes')
  .select('id, title')
  .eq('title', title);""",
            "supabase-or",
        ),
        "javascript": fix(
            "Check the type of each value and build the filter field by field.",
            """\
const { email } = body;
if (typeof email !== 'string') throw new TypeError('email must be text');
const user = await users.findOne({ email });""",
            "mongoose",
        ),
    },
    "stop-running-input-as-command": {
        "javascript": fix(
            "Use execFile or spawn with a list of arguments, and leave out the option shell. Do not start .bat or .cmd files with input on Windows, because they always go through a shell. The time limit is an example, so set it longer than the work may take. execFile also stops a program that writes more than 1 MB, unless you raise maxBuffer.",
            """\
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
const run = promisify(execFile);

const { stdout } = await run('git', ['log', '--oneline', '--', fileName], { timeout: 10_000 });""",
            "node-child-process",
        ),
    },
    "stop-running-input-as-code": {
        "javascript": fix(
            "Read data with JSON.parse. Choose actions from a fixed table. Do not use eval, new Function, setTimeout with text, or the vm module for input.",
            """\
const actions = {
  sum: (a, b) => a + b,
  difference: (a, b) => a - b,
};
if (!Object.hasOwn(actions, name)) throw new Error('Unknown action');
const result = actions[name](Number(a), Number(b));""",
            "node-vm",
        ),
    },
    "keep-input-out-of-templates": {
        "javascript": fix(
            "Render a template file of the project and name each value. Do not give input to compile or render as the template, and do not pass req.query or req.body as a whole.",
            """\
res.render('hello', { name: String(req.query.name ?? '') });""",
            "ejs",
            "handlebars",
        ),
    },
    "keep-paths-in-their-folder": {
        "express": fix(
            "Use sendFile with the option root. Express then refuses paths that lead out of this folder. For reading and writing by yourself, use the check for JavaScript: resolve the path and compare it with the folder and a separator at its end.",
            """\
app.get('/files/:name', (req, res, next) => {
  res.sendFile(req.params.name, { root: path.resolve('files') }, (error) => {
    if (error) next(error);
  });
});""",
            "express-response",
        ),
        "fastify": fix(
            "Use @fastify/static and reply.sendFile, which stay inside root. For reading and writing by yourself, resolve the path and compare it with the folder and a separator at its end.",
            """\
app.register(fastifyStatic, { root: path.resolve('files'), serve: false });
app.get('/files/:name', (request, reply) => reply.sendFile(request.params.name));""",
            "fastify-static",
        ),
        "javascript": fix(
            "Resolve the path and compare it with the folder and a separator at its end. Use the same check for every name in an archive before you write the file.",
            """\
import path from 'node:path';

const folder = path.resolve('files');
function inside(name) {
  const file = path.resolve(folder, String(name));
  if (!file.startsWith(folder + path.sep)) throw new Error('Not allowed');
  return file;
}""",
            "node-path",
        ),
    },
    "limit-addresses-the-server-calls": {
        "javascript": fix(
            "Read the address with URL, compare protocol and host with a fixed list, and do not follow redirects: in fetch with redirect: 'error', in axios with maxRedirects: 0, in Got with followRedirect: false. If the visitor only chooses a part of the path, keep the rest fixed and use encodeURIComponent for that part.",
            """\
const hosts = new Set(['api.example.com', 'images.example.com']);
const url = new URL(input);
if (url.protocol !== 'https:' || !hosts.has(url.host)) throw new Error('Not allowed');
const response = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(5000) });""",
            "mdn-fetch",
            "axios",
            "got",
        ),
        "any-address": fix(
            "Only for places where visitors must be able to name any address, for example for webhooks. The lookup checks what the name leads to, and the connection then goes to exactly that address. request follows no redirects. The example only sends. To read an answer, use GET, count the bytes that arrive and call destroy on the answer above your limit. Refuse a redirect, or give its full address to the same function, a few times at most. Block internal addresses for this program in the network as well.",
            """\
import { lookup } from 'node:dns';
import { request } from 'node:https';
import { BlockList, isIP } from 'node:net';

const closed = new BlockList();
for (const [start, bits] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16],
  ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 3],
]) closed.addSubnet(start, bits, 'ipv4');
for (const [start, bits] of [['2001::', 23], ['2001:db8::', 32], ['2002::', 16], ['3fff::', 20]])
  closed.addSubnet(start, bits, 'ipv6');
const open = new BlockList();
open.addSubnet('2000::', 3, 'ipv6');

function isPublic(address) {
  if (isIP(address) === 4) return !closed.check(address, 'ipv4');
  return isIP(address) === 6 && open.check(address, 'ipv6') && !closed.check(address, 'ipv6');
}

function publicLookup(host, options, done) {
  lookup(host, { ...options, all: true }, (error, found) => {
    if (error) return done(error);
    if (!found.length || !found.every((one) => isPublic(one.address))) return done(new Error('Not allowed'));
    if (options.all) return done(null, found);
    done(null, found[0].address, found[0].family);
  });
}

export async function callHook(input, content) {
  const url = new URL(input);
  const host = url.hostname.replace(/^\\[|\\]$/g, '');
  // An address in place of a name is never looked up, so check it here.
  if (url.protocol !== 'https:' || url.port || (isIP(host) && !isPublic(host))) throw new Error('Not allowed');
  return new Promise((done, failed) => {
    const call = request(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      lookup: publicLookup,
      agent: false,
      signal: AbortSignal.timeout(5000),
    }, (answer) => {
      answer.resume();
      done(answer.statusCode);
    });
    call.on('error', failed);
    call.end(JSON.stringify(content));
  });
}""",
            "node-https",
            "node-net",
            "node-dns",
        ),
    },
    "show-input-as-text": {
        "react": fix(
            "Remove dangerouslySetInnerHTML and put the value between the tags. React then shows it as text. If markup is really needed, clean it with DOMPurify right there. On the server, DOMPurify needs a DOM such as jsdom. The package isomorphic-dompurify brings one.",
            """\
<p>{comment.text}</p>

// Only if people may use markup:
<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(comment.html) }} />""",
            "react-html",
            "dompurify",
        ),
        "vue": fix(
            "Replace v-html with {{ }}. If markup is really needed, clean it with DOMPurify first.",
            "<p>{{ comment.text }}</p>",
            "vue",
            "dompurify",
        ),
        "express": fix(
            "Do not put input into a text that you give to send, because Express sends text as HTML. For a short answer, send plain text or JSON, which needs no new package. For a page, render a template that escapes. In EJS that is <%= %> and not <%- %>, in Handlebars {{ }} and not {{{ }}}. If the app has no templates yet, install EJS and name it once with app.set, or res.render fails.",
            """\
res.type('text/plain').send('Hello ' + String(req.query.name ?? ''));

// Or as a page. Once: npm install ejs
app.set('view engine', 'ejs');
// views/hello.ejs
// <p>Hello <%= name %></p>
res.render('hello', { name: String(req.query.name ?? '') });""",
            "ejs",
            "express-response",
            "express-templates",
        ),
        "hono": fix(
            "Use the html helper or JSX, which escape values. Do not use raw with input.",
            """\
import { html } from 'hono/html';

app.get('/hello', (c) => c.html(html`<p>Hello ${c.req.query('name') ?? ''}</p>`));""",
            "hono-html",
        ),
        "browser": fix(
            "Use textContent in place of innerHTML. If markup is really needed, clean it with DOMPurify first.",
            "element.textContent = comment.text;",
            "mdn-text-content",
            "dompurify",
        ),
        "javascript": fix(
            "Let the template engine escape the value, or send JSON and let the page show it with textContent. If markup is really needed, clean it with DOMPurify first.",
            "element.textContent = comment.text;",
            "mdn-text-content",
            "dompurify",
        ),
    },
    "limit-redirect-targets": {
        "next": fix(
            TARGET
            + " Call redirect outside of try, because it works by throwing. NextResponse.redirect takes the same full address.",
            LOCAL_TARGET + "\n\nredirect(localTarget(formData.get('next')));",
            "next-redirect",
            "next-response",
            "mdn-can-parse",
        ),
        "express": fix(
            TARGET,
            LOCAL_TARGET + "\n\nres.redirect(localTarget(req.query.next));",
            "express-security",
            "mdn-can-parse",
        ),
        "fastify": fix(
            TARGET,
            LOCAL_TARGET
            + "\n\nreturn reply.redirect(localTarget(request.query.next));",
            "fastify-reply",
            "mdn-can-parse",
        ),
        "hono": fix(
            TARGET,
            LOCAL_TARGET + "\n\nreturn c.redirect(localTarget(c.req.query('next')));",
            "mdn-can-parse",
        ),
        "browser": fix(
            "Compare the origin of the full address with the one of the page. This also refuses addresses that begin with javascript:.",
            """\
function localTarget(input) {
  const site = window.location.origin;
  const text = String(input ?? '/');
  const target = URL.canParse(text, site) ? new URL(text, site) : null;
  return target?.origin === site ? target.href : '/';
}

window.location.assign(localTarget(new URLSearchParams(window.location.search).get('next')));""",
            "mdn-can-parse",
            "mdn-location",
        ),
        "javascript": fix(TARGET, LOCAL_TARGET, "mdn-can-parse"),
    },
    "close-xml-parser": {
        "javascript": fix(
            "Read the text with a parser that loads nothing from other places, such as fast-xml-parser. In libxmljs, do not set noent, dtdload or dtdvalid to true.",
            """\
import { XMLParser } from 'fast-xml-parser';
const data = new XMLParser({ processEntities: false }).parse(text);""",
            "fast-xml-parser",
        ),
    },
    "replace-unsafe-loader": {
        "js-yaml": fix(
            "Use version 4 or later. From there on load no longer knows the types that can hold functions. In version 3 use safeLoad. Do not add the package js-yaml-js-types.",
            """\
import { load } from 'js-yaml';
const settings = load(text);""",
            "js-yaml",
        ),
        "javascript": fix(
            "Use JSON.parse and check the fields. Remove node-serialize and similar packages that can bring functions back to life.",
            """\
const data = JSON.parse(text);
if (typeof data?.title !== 'string') throw new TypeError('title must be text');""",
            "mdn-json-parse",
        ),
    },
    "check-sign-in": {
        "next": fix(
            "Check the session inside every route handler and every server action, and in the functions that read private data. A check in proxy.ts or middleware.ts, in a layout or on the page does not protect a server action. auth stands for the function of your sign-in library.",
            """\
export async function DELETE(request, { params }) {
  const session = await auth();
  if (!session?.user) return Response.json({ error: 'Sign in first' }, { status: 401 });
  const { id } = await params;
  await deleteNote(id, session.user.id);
  return new Response(null, { status: 204 });
}

export async function renameNote(formData) {
  'use server';
  const session = await auth();
  if (!session?.user) throw new Error('Sign in first');
  await saveTitle(String(formData.get('id')), String(formData.get('title')), session.user.id);
}""",
            "next-data",
            "next-auth-guide",
            "next-proxy",
        ),
        "next-auth": fix(
            "On the server, call getServerSession with the options of your app. Do it inside the route or action.",
            """\
const session = await getServerSession(authOptions);
if (!session?.user) return Response.json({ error: 'Sign in first' }, { status: 401 });""",
            "next-auth",
        ),
        "clerk": fix(
            "Call auth inside the route or action and stop if there is no user.",
            """\
const { userId } = await auth();
if (!userId) return Response.json({ error: 'Sign in first' }, { status: 401 });""",
            "clerk-auth",
        ),
        "supabase": fix(
            "On the server, use getClaims, which checks the signature of the token. getSession only reads the cookie, which a visitor can write. If you need the newest data of the user, use getUser.",
            """\
const { data } = await supabase.auth.getClaims();
if (!data?.claims) return Response.json({ error: 'Sign in first' }, { status: 401 });
const userId = data.claims.sub;""",
            "supabase-server",
        ),
        "express": fix(
            "Write one function that checks the session, and put it in front of all private routes. The order counts: app.use must stand before the routes it protects.",
            """\
function requireUser(req, res, next) {
  if (!req.session?.userId) return res.status(401).json({ error: 'Sign in first' });
  next();
}

app.use('/api/notes', requireUser, notesRouter);""",
            "express-security",
            "express-session",
        ),
        "fastify": fix(
            "Add an onRequest hook inside the plugin that holds the private routes. It works for all routes of this plugin.",
            """\
app.register(async (secured) => {
  secured.addHook('onRequest', async (request, reply) => {
    if (!request.session?.userId) return reply.code(401).send({ error: 'Sign in first' });
  });
  secured.get('/notes', listNotes);
});""",
            "fastify-hooks",
        ),
        "hono": fix(
            "Put the check in front of the routes with app.use. It must be registered before them.",
            """\
app.use('/api/notes/*', async (c, next) => {
  const user = await readUser(c);
  if (!user) return c.json({ error: 'Sign in first' }, 401);
  c.set('user', user);
  await next();
});""",
            "hono-app",
        ),
        "nestjs": fix(
            "Register the guard for the whole app and open single routes with a decorator of your own. Then a new route is closed by default. SessionGuard and IS_PUBLIC stand for your names.",
            """\
@Module({ providers: [{ provide: APP_GUARD, useClass: SessionGuard }] })
export class AppModule {}

export const Public = () => SetMetadata(IS_PUBLIC, true);
// In SessionGuard.canActivate, before the check of the session:
const open = this.reflector.getAllAndOverride(IS_PUBLIC, [context.getHandler(), context.getClass()]);
if (open) return true;""",
            "nest-guards",
        ),
        "javascript": fix(
            "Read the session on the server at the start of the function, and stop with status 401 if there is none.",
            "",
            "next-data",
        ),
    },
    "check-role": {
        "next": fix(
            "Check the role inside every route handler and every server action. A check on the page does not protect the action on it. A route handler answers with 403. An error thrown there would become 500. auth stands for the function of your sign-in library, and the role must come from your database or the checked session.",
            """\
export async function DELETE(request, { params }) {
  const session = await auth();
  if (session?.user?.role !== 'admin') return Response.json({ error: 'Not allowed' }, { status: 403 });
  const { id } = await params;
  await removeUser(id);
  return new Response(null, { status: 204 });
}

export async function deleteUser(formData) {
  'use server';
  const session = await auth();
  if (session?.user?.role !== 'admin') throw new Error('Not allowed');
  await removeUser(String(formData.get('id')));
}""",
            "next-data",
            "next-auth-guide",
        ),
        "express": fix(
            "Write one function that checks the role, and put it behind the check of the sign-in and in front of the routes.",
            """\
function requireAdmin(req, res, next) {
  findUser(req.session.userId).then((user) => {
    if (user?.role !== 'admin') return res.status(403).json({ error: 'Not allowed' });
    next();
  }, next);
}

app.use('/admin', requireUser, requireAdmin, adminRouter);""",
            "express-security",
        ),
        "fastify": fix(
            "Add a preHandler hook inside the plugin that holds these routes, behind the check of the sign-in.",
            """\
app.register(async (admin) => {
  admin.addHook('preHandler', async (request, reply) => {
    const user = await findUser(request.session.userId);
    if (user?.role !== 'admin') return reply.code(403).send({ error: 'Not allowed' });
  });
  admin.delete('/users/:id', deleteUser);
}, { prefix: '/admin' });""",
            "fastify-hooks",
        ),
        "hono": fix(
            "Put the check in front of the routes with app.use, behind the check of the sign-in.",
            """\
app.use('/admin/*', async (c, next) => {
  if (c.get('user')?.role !== 'admin') return c.json({ error: 'Not allowed' }, 403);
  await next();
});""",
            "hono-app",
        ),
        "nestjs": fix(
            "Name the role with a decorator and check it in a guard. The guard must run after the one that reads the session.",
            """\
export const Roles = Reflector.createDecorator<string[]>();

@Injectable()
export class RolesGuard implements CanActivate {
  constructor(private reflector: Reflector) {}
  canActivate(context: ExecutionContext): boolean {
    const roles = this.reflector.getAllAndOverride(Roles, [context.getHandler(), context.getClass()]);
    if (!roles) return true;
    return roles.includes(context.switchToHttp().getRequest().user?.role);
  }
}

@Roles(['admin'])
@Delete(':id')
remove(@Param('id') id: string) { return this.users.remove(id); }""",
            "nest-guards",
        ),
        "javascript": fix(
            "Read the role of the user from the database at the start of the function, and stop with status 403 if it does not fit.",
            """\
const user = await findUser(session.userId);
if (user?.role !== 'admin') return Response.json({ error: 'Not allowed' }, { status: 403 });""",
            "next-data",
        ),
    },
    "tie-record-to-user": {
        "prisma": fix(
            "Put the owner into where, next to the ID. This works for findUnique, update and delete as well. update and delete throw the error P2025 if nothing fits. Answer it with 404.",
            """\
const note = await prisma.note.findUnique({ where: { id, ownerId: user.id } });
if (!note) return Response.json({ error: 'Not found' }, { status: 404 });

const { count } = await prisma.note.deleteMany({ where: { id, ownerId: user.id } });
if (count === 0) return Response.json({ error: 'Not found' }, { status: 404 });""",
            "prisma-client",
            "next-data",
        ),
        "drizzle": fix(
            "Join both conditions with and.",
            """\
const [note] = await db
  .select()
  .from(notes)
  .where(and(eq(notes.id, id), eq(notes.ownerId, user.id)));""",
            "drizzle-operators",
        ),
        "mongoose": fix(
            "Use findOne, findOneAndUpdate and findOneAndDelete with the owner in place of findById.",
            "const note = await Note.findOne({ _id: String(id), owner: user.id });",
            "mongoose",
        ),
        "supabase": fix(
            "Add the owner to the filter, and make sure that row level security does the same in the database. With the secret key of the server these rules do not apply, so there the filter is the only protection.",
            """\
const { data: note } = await supabase
  .from('notes')
  .select('id, title')
  .eq('id', id)
  .eq('owner_id', userId)
  .maybeSingle();""",
            "supabase-keys",
            "supabase-maybe-single",
        ),
        "javascript": fix(
            "Add the owner to the condition of the query, with the ID of the user from the session.",
            """\
const { rows } = await pool.query(
  'SELECT id, title FROM notes WHERE id = $1 AND owner_id = $2',
  [id, user.id],
);
if (rows.length === 0) return Response.json({ error: 'Not found' }, { status: 404 });""",
            "node-postgres",
            "next-data",
        ),
    },
    "verify-token": {
        "jsonwebtoken": fix(
            "Replace decode with verify and name the algorithm. A wrong token throws an error. Answer it with 401. verify checks the end date only if the token has one, so refuse tokens without it.",
            """\
const claims = jwt.verify(token, process.env.JWT_KEY, {
  algorithms: ['HS256'],
  issuer: 'https://www.example.com',
  audience: 'https://www.example.com',
});
if (!claims.exp) throw new Error('The token has no end date');""",
            "jsonwebtoken",
        ),
        "jose": fix(
            "Replace decodeJwt with jwtVerify and name the algorithm. A wrong token throws an error. Answer it with 401. For tokens of a sign-in service, give it createRemoteJWKSet with the address of the public keys.",
            """\
const key = new TextEncoder().encode(process.env.JWT_KEY);
const { payload } = await jwtVerify(token, key, {
  algorithms: ['HS256'],
  issuer: 'https://www.example.com',
  audience: 'https://www.example.com',
  requiredClaims: ['exp'],
});""",
            "jose",
            "jose-claims",
        ),
        "hono": fix(
            "Use the jwt middleware or verify, not decode. The algorithm must be named. Older versions, such as 4.5.0, ignore the option verification without a message and let tokens of other issuers in. So the example checks issuer and audience itself, which works in every version. It also refuses tokens without an end date.",
            """\
import { jwt } from 'hono/jwt';

const site = 'https://www.example.com';
app.use('/api/*', (c, next) =>
  jwt({ secret: process.env.JWT_KEY, alg: 'HS256' })(c, next));
app.use('/api/*', async (c, next) => {
  const claims = c.get('jwtPayload');
  const forUs = [claims?.aud].flat().includes(site);
  if (!claims?.exp || claims.iss !== site || !forUs) return c.json({ error: 'Sign in first' }, 401);
  await next();
});""",
            "hono-jwt",
        ),
        "supabase": fix(
            "On the server, replace getSession with getClaims, which checks the signature.",
            """\
const { data } = await supabase.auth.getClaims();
const userId = data?.claims?.sub;""",
            "supabase-server",
        ),
        "javascript": fix(
            "Use a library that verifies, such as jose, and name the algorithm. Splitting the token and reading its middle part checks nothing. A wrong token throws an error. Answer it with 401.",
            """\
import { jwtVerify } from 'jose';

const key = new TextEncoder().encode(process.env.JWT_KEY);
const { payload } = await jwtVerify(token, key, {
  algorithms: ['HS256'],
  issuer: 'https://www.example.com',
  audience: 'https://www.example.com',
  requiredClaims: ['exp'],
});""",
            "jose",
            "jose-claims",
        ),
    },
    "verify-webhook": {
        "stripe": fix(
            "Read the raw body and give it to constructEvent with the header and the signing secret. In a Next.js route handler the raw body is await request.text(). In Express, put express.raw on this one route, before express.json.",
            """\
export async function POST(request) {
  const body = await request.text();
  const signature = request.headers.get('stripe-signature');
  let event;
  try {
    event = stripe.webhooks.constructEvent(body, signature, process.env.STRIPE_WEBHOOK_SECRET);
  } catch {
    return new Response('Bad signature', { status: 400 });
  }
  await handle(event);
  return new Response(null, { status: 200 });
}

// Express
app.post('/webhook', express.raw({ type: 'application/json' }), (req, res) => {
  let event;
  try {
    event = stripe.webhooks.constructEvent(
      req.body, req.get('stripe-signature'), process.env.STRIPE_WEBHOOK_SECRET);
  } catch {
    return res.status(400).send('Bad signature');
  }
  handle(event).then(() => res.sendStatus(200), () => res.sendStatus(500));
});""",
            "stripe-webhooks",
            "stripe-signature",
        ),
        "clerk": fix(
            "Use verifyWebhook. It reads the secret from CLERK_WEBHOOK_SIGNING_SECRET.",
            """\
import { verifyWebhook } from '@clerk/nextjs/webhooks';

const event = await verifyWebhook(request);""",
            "clerk-webhook",
        ),
        "svix": fix(
            "Use the class Webhook of the package svix with the raw body and the three headers. Resend and other services send their webhooks this way.",
            """\
import { Webhook } from 'svix';

const body = await request.text();
let event;
try {
  event = new Webhook(process.env.WEBHOOK_SECRET).verify(body, {
    'svix-id': request.headers.get('svix-id'),
    'svix-timestamp': request.headers.get('svix-timestamp'),
    'svix-signature': request.headers.get('svix-signature'),
  });
} catch {
  return new Response('Bad signature', { status: 400 });
}""",
            "svix",
        ),
        "javascript": fix(
            "Calculate the signature over the raw body with the shared secret, and compare it with timingSafeEqual. This example is for GitHub. Other senders use another header and form, so read their page.",
            """\
import { createHmac, timingSafeEqual } from 'node:crypto';

const secret = process.env.WEBHOOK_SECRET;
if (!secret) throw new Error('WEBHOOK_SECRET is not set');
const body = await request.text();
const sent = Buffer.from(request.headers.get('x-hub-signature-256') ?? '');
const own = Buffer.from(
  'sha256=' + createHmac('sha256', secret).update(body).digest('hex'));
if (sent.length !== own.length || !timingSafeEqual(sent, own)) {
  return new Response('Bad signature', { status: 401 });
}""",
            "github-webhooks",
            "node-crypto",
        ),
    },
    "remove-secret-from-code": {
        "next": fix(
            "Read the value inside a function and not at the top of a file. next build loads the files of all routes, often without the secrets, and a check at the top then stops the build. register in instrumentation.js runs when the server starts, not in the build. If the setting is missing, the server then answers nothing but errors, and its log names the setting.",
            """\
// lib/mail-key.js
import 'server-only';

export function mailKey() {
  const key = process.env.MAIL_API_KEY;
  if (!key) throw new Error('MAIL_API_KEY is not set');
  return key;
}

// instrumentation.js, next to the folder app
export async function register() {
  if (process.env.NEXT_RUNTIME !== 'nodejs') return;
  const { mailKey } = await import('./lib/mail-key');
  mailKey();
}""",
            "next-instrumentation",
            "next-env",
        ),
        "javascript": fix(
            "Read the value from the environment, and stop at the start if it is missing. In the browser there is no secret environment, so such code belongs on the server.",
            """\
const key = process.env.MAIL_API_KEY;
if (!key) throw new Error('MAIL_API_KEY is not set');""",
            "node-cli",
        ),
    },
    "keep-secret-on-server": {
        "next.secret-for-the-browser": fix(
            "Take the value out of env in next.config.js, because Next.js builds everything in there into the page. Code on the server reads process.env without it.",
            "",
            "next-env-setting",
        ),
        "next": fix(
            "Take NEXT_PUBLIC_ out of the name, because Next.js builds every such value into the page. Use the value only in files that begin with import 'server-only'. Then the build fails if a page for the browser imports them.",
            """\
import 'server-only';

export async function askService(text) {
  return fetch('https://api.example.com/ask', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + process.env.SERVICE_KEY },
    body: JSON.stringify({ text }),
  });
}""",
            "next-env",
            "next-data",
        ),
        "vite": fix(
            "Vite builds every value whose name begins with VITE_ into the page. Move the call to a server or a function of your hosting service, and take the prefix out of the name.",
            "",
            "vite-env",
        ),
        "supabase": fix(
            "In the browser use only the publishable key, or the older anon key. The secret key and the older service_role key pass by all rules of the database. They belong on the server only.",
            """\
// Browser
const supabase = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL, process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY);""",
            "supabase-keys",
        ),
        "javascript": fix(
            "Move the call that needs the secret to the server, and let the page call your own route.",
            "",
            "vite-env",
            "next-env",
        ),
    },
    "check-certificates": {
        "database": fix(
            "Keep ssl, or the connection is no longer encrypted. Put the certificate of the authority of your database in place of rejectUnauthorized: false. Then look at the connection address of the database: take out sslmode and every other ssl setting there, because in node-postgres they replace this object and cancel the repair. The provider of the database offers the certificate for download. If the provider uses a well-known authority, an empty ssl: {} is enough. The example is for node-postgres. MySQL2 takes the same ssl, and compares the name of the server only with verifyIdentity: true. In ioredis the object is called tls.",
            """\
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { ca: fs.readFileSync('certs/database-ca.pem', 'utf8') },
});""",
            "node-postgres-ssl",
            "mysql2-ssl",
            "ioredis",
        ),
        "javascript": fix(
            "Take out only rejectUnauthorized: false and NODE_TLS_REJECT_UNAUTHORIZED=0. Keep the object around it, such as ssl or tls, even if it is then empty. For an authority of your own, set NODE_EXTRA_CA_CERTS to its certificate file when you start Node.js. It is added to the normal ones.",
            "NODE_EXTRA_CA_CERTS=/etc/app/company-ca.pem node server.js",
            "node-cli",
            "node-tls",
        ),
    },
    "use-encrypted-connection": {
        "javascript": fix(
            "Change the address to https. For a PostgreSQL database outside of the machine, use ssl with the certificate of its authority.",
            "",
            "node-tls",
        ),
    },
    "protect-session-cookie": {
        "next": fix(
            "Set the marks when you set the cookie. cookies must be awaited.",
            """\
const store = await cookies();
store.set('session', value, {
  httpOnly: true,
  secure: process.env.NODE_ENV === 'production',
  sameSite: 'lax',
  path: '/',
  maxAge: 60 * 60 * 24 * 7,
});""",
            "next-cookies",
            "next-auth-guide",
        ),
        "express-session": fix(
            "Give the marks to session under cookie. secure and sameSite are not set by default. With secure, express-session sends no cookie at all over http, also not on localhost, so switch it by the environment. Behind a proxy that ends https, Express must trust exactly this proxy, or nobody can sign in. Without a proxy leave trust proxy out.",
            """\
app.set('trust proxy', 1); // one proxy in front of the app
app.use(session({
  secret: process.env.SESSION_KEY,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'lax' },
}));""",
            "express-session",
            "express-proxies",
        ),
        "express": fix(
            "For cookies of your own, give the marks to res.cookie. maxAge is in milliseconds.",
            """\
res.cookie('session', value, {
  httpOnly: true,
  secure: process.env.NODE_ENV === 'production',
  sameSite: 'lax',
  maxAge: 7 * 24 * 60 * 60 * 1000,
});""",
            "express-response",
        ),
        "fastify": fix(
            "Give the marks to setCookie. maxAge is in seconds.",
            """\
reply.setCookie('session', value, {
  httpOnly: true,
  secure: process.env.NODE_ENV === 'production',
  sameSite: 'lax',
  path: '/',
  maxAge: 60 * 60 * 24 * 7,
});""",
            "fastify-cookie",
        ),
        "hono": fix(
            "Give the marks to setCookie. maxAge is in seconds.",
            """\
import { setCookie } from 'hono/cookie';

setCookie(c, 'session', value, {
  httpOnly: true,
  secure: true,
  sameSite: 'Lax',
  path: '/',
  maxAge: 60 * 60 * 24 * 7,
});""",
            "hono-cookie",
        ),
        "javascript": fix(
            "Let the server set the cookie. A script in the page cannot set HttpOnly.",
            "Set-Cookie: session=VALUE; Path=/; HttpOnly; Secure; SameSite=Lax",
            "mdn-set-cookie",
        ),
    },
    "close-cross-origin": {
        "express": fix(
            "Name the addresses. origin: true sends back every origin, so it must not stand next to credentials.",
            "app.use(cors({ origin: ['https://app.example.com'], credentials: true }));",
            "cors-package",
        ),
        "fastify": fix(
            "Name the addresses.",
            "app.register(cors, { origin: ['https://app.example.com'], credentials: true });",
            "fastify-cors",
        ),
        "hono": fix(
            "Name the addresses.",
            "app.use('/api/*', cors({ origin: ['https://app.example.com'], credentials: true }));",
            "hono-cors",
        ),
        "nestjs": fix(
            "Name the addresses.",
            "app.enableCors({ origin: ['https://app.example.com'], credentials: true });",
            "nest-cors",
        ),
        "javascript": fix(
            "Compare the header Origin with a fixed list and send it back only if it is there, together with Vary: Origin.",
            """\
const origins = new Set(['https://app.example.com']);
const origin = request.headers.get('origin');
const headers = new Headers({ Vary: 'Origin' });
if (origins.has(origin)) {
  headers.set('Access-Control-Allow-Origin', origin);
  headers.set('Access-Control-Allow-Credentials', 'true');
}""",
            "next-headers",
        ),
    },
    "require-same-site-requests": {
        "next": fix(
            "Server actions compare the origin by themselves. Do not add foreign hosts to allowedOrigins. Route handlers do not compare it. Call such a check there before a change, and give the session cookie sameSite: 'lax'.",
            """\
const origins = new Set(['https://www.example.com']);
export function fromOwnPage(request) {
  const origin = request.headers.get('origin');
  if (origin) return origins.has(origin);
  const site = request.headers.get('sec-fetch-site');
  return !site || site === 'same-origin' || site === 'none';
}""",
            "next-data",
            "next-actions",
        ),
        "express": fix(
            "Express has no protection of its own. Compare the origin before all routes that change something. Browsers send it with every such request.",
            """\
const origins = new Set(['https://www.example.com']);
app.use((req, res, next) => {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  const origin = req.get('Origin');
  const site = req.get('Sec-Fetch-Site');
  const own = origin ? origins.has(origin) : !site || site === 'same-origin' || site === 'none';
  if (!own) return res.status(403).json({ error: 'Not allowed from another site' });
  next();
});""",
            "express-security",
        ),
        "fastify": fix(
            "Use @fastify/csrf-protection together with @fastify/cookie or your session plugin. The page asks for a token and sends it back in the header csrf-token.",
            """\
await app.register(fastifyCookie);
await app.register(csrfProtection, {
  cookieOpts: { httpOnly: true, sameSite: 'strict', path: '/', secure: true },
});

app.get('/csrf', async (request, reply) => ({ token: reply.generateCsrf() }));
app.post('/notes', { onRequest: app.csrfProtection }, createNote);""",
            "fastify-csrf",
        ),
        "hono": fix(
            "Use the csrf middleware. It looks only at requests that a form of another site can send, so do not accept a change with another content type unless it is JSON.",
            """\
import { csrf } from 'hono/csrf';

app.use(csrf({ origin: 'https://www.example.com' }));""",
            "hono-csrf",
        ),
        "nestjs": fix(
            "From NestJS 12.1, switch the built-in protection on right after the app is created. In older versions compare the header Origin in a guard for the whole app.",
            """\
const app = await NestFactory.create(AppModule);
app.enableCsrfProtection();""",
            "nest-csrf",
        ),
        "javascript": fix(
            "Compare the header Origin with the address of your site before each change, and give the session cookie SameSite=Lax.",
            """\
const origins = new Set(['https://www.example.com']);
function fromOwnPage(request) {
  const origin = request.headers.get('origin');
  if (origin) return origins.has(origin);
  const site = request.headers.get('sec-fetch-site');
  return !site || site === 'same-origin' || site === 'none';
}""",
            "next-data",
        ),
    },
    "forbid-foreign-frames": {
        "next": fix(
            "Add the headers in next.config.js for all pages.",
            """\
module.exports = {
  async headers() {
    return [{
      source: '/(.*)',
      headers: [
        { key: 'Content-Security-Policy', value: "frame-ancestors 'self'" },
        { key: 'X-Frame-Options', value: 'SAMEORIGIN' },
      ],
    }];
  },
};""",
            "next-headers",
        ),
        "express": fix(
            "Use Helmet with this one rule first. Its full default policy also blocks scripts from other addresses, so switch that on later and test it.",
            """\
app.use(helmet({
  contentSecurityPolicy: { useDefaults: false, directives: { defaultSrc: helmet.contentSecurityPolicy.dangerouslyDisableDefaultSrc, frameAncestors: ["'self'"] } },
}));""",
            "helmet",
        ),
        "fastify": fix(
            "Use @fastify/helmet with this one rule first. Its full default policy also blocks scripts from other addresses.",
            """\
app.register(helmet, {
  contentSecurityPolicy: { useDefaults: false, directives: { defaultSrc: helmet.contentSecurityPolicy.dangerouslyDisableDefaultSrc, frameAncestors: ["'self'"] } },
});""",
            "fastify-helmet",
            "helmet",
        ),
        "hono": fix(
            "Use secureHeaders. It sends X-Frame-Options by default. Add the newer rule.",
            """\
import { secureHeaders } from 'hono/secure-headers';

app.use(secureHeaders({ contentSecurityPolicy: { frameAncestors: ["'self'"] } }));""",
            "hono-headers",
        ),
        "nestjs": fix(
            "From NestJS 12.1, switch the built-in headers on right after the app is created. They bring a full content security policy, so test all pages. In older versions use Helmet.",
            """\
const app = await NestFactory.create(AppModule);
app.useSecurityHeaders();""",
            "nest-headers",
        ),
        "javascript": fix(
            "Send both headers with every page, in the server or in the settings of the hosting service.",
            """\
Content-Security-Policy: frame-ancestors 'self'
X-Frame-Options: SAMEORIGIN""",
            "helmet",
        ),
    },
    "limit-by-true-address": {
        "next": fix(
            "On Vercel, x-forwarded-for is written by Vercel and cannot be set by the visitor, unless another proxy stands in front. On your own server, use a header that your proxy overwrites, and make sure that nobody reaches the app around it. Count by account as well.",
            """\
const address = request.headers.get('x-forwarded-for') ?? 'unknown'; // only on Vercel
const allowed = await limiter.check(['login', address, email.toLowerCase()]);
if (!allowed) return Response.json({ error: 'Try again later' }, { status: 429 });""",
            "vercel-headers",
            "next-backend",
        ),
        "express": fix(
            "Set trust proxy to the address range of your proxy, or to the number of proxies in front, but not to true. Then req.ip is right, and express-rate-limit uses it. Without a proxy leave the setting out.",
            """\
app.set('trust proxy', 'loopback'); // a proxy on the same machine
app.use('/login', rateLimit({ windowMs: 15 * 60 * 1000, limit: 10 }));""",
            "express-proxies",
            "express-rate-limit",
        ),
        "fastify": fix(
            "Set trustProxy to the address of your proxy, not to true and not to a number. Then request.ip is right, and @fastify/rate-limit uses it.",
            "const app = Fastify({ trustProxy: '10.0.0.5' }); // the address of your proxy",
            "fastify-server",
        ),
        "hono": fix(
            "Without a proxy, take the address of the connection. Behind one, this is the address of the proxy, so read the header that your proxy overwrites, and only that one.",
            """\
import { getConnInfo } from '@hono/node-server/conninfo';

const address = getConnInfo(c).remote.address;""",
            "hono-address",
        ),
        "nestjs": fix(
            "Set trust proxy to the address of your proxy. The throttler then counts by the right address. With the Fastify adapter it is the option trustProxy, and there a number does not work.",
            """\
const app = await NestFactory.create<NestExpressApplication>(AppModule);
app.set('trust proxy', 'loopback'); // a proxy on the same machine""",
            "nest-limit",
        ),
        "javascript": fix(
            "Use the address of the connection, or the header that your own proxy overwrites. Count by account as well.",
            "",
            "express-proxies",
        ),
    },
    "use-strong-random": {
        "browser": fix(
            "Let the server make secret values. If it has to be in the browser, use crypto.getRandomValues.",
            """\
const bytes = crypto.getRandomValues(new Uint8Array(32));
const value = Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');""",
            "mdn-random",
        ),
        "javascript": fix(
            "Use randomBytes for tokens and randomInt for codes in place of Math.random and Date.now.",
            """\
import { randomBytes, randomInt } from 'node:crypto';

const link = randomBytes(32).toString('base64url');
const code = String(randomInt(0, 1_000_000)).padStart(6, '0');""",
            "node-crypto",
        ),
    },
    "switch-debug-off": {
        "express": fix(
            "Start the live app with NODE_ENV=production. Without it Express sends the stack of every error to the visitor. Use the package errorhandler only in development.",
            "NODE_ENV=production node server.js",
            "express-errors",
        ),
        "javascript": fix(
            "Start the live app with NODE_ENV=production, and do not open the inspector there. Remove --inspect from the start command.",
            "NODE_ENV=production node server.js",
            "node-cli",
            "express-errors",
        ),
    },
    "hide-error-details": {
        "express": fix(
            "Add an error handler with four arguments behind all routes.",
            """\
app.use((error, req, res, next) => {
  console.error(error);
  if (res.headersSent) return next(error);
  res.status(500).json({ error: 'Something went wrong' });
});""",
            "express-errors",
        ),
        "fastify": fix(
            "By default Fastify sends the message of the error. Set a handler that does it only for mistakes of the visitor.",
            """\
app.setErrorHandler((error, request, reply) => {
  const status = error.statusCode ?? 500;
  if (status < 500) return reply.code(status).send({ error: error.message });
  request.log.error(error);
  return reply.code(500).send({ error: 'Something went wrong' });
});""",
            "fastify-server",
        ),
        "hono": fix(
            "Set onError and send a fixed text.",
            """\
import { HTTPException } from 'hono/http-exception';

app.onError((error, c) => {
  if (error instanceof HTTPException) return error.getResponse();
  console.error(error);
  return c.json({ error: 'Something went wrong' }, 500);
});""",
            "hono-app",
        ),
        "javascript": fix(
            "Write the error to the log and send a fixed text.",
            """\
try {
  return Response.json(await loadReport());
} catch (error) {
  console.error(error);
  return Response.json({ error: 'Something went wrong' }, { status: 500 });
}""",
            "next-backend",
        ),
    },
    "set-price-on-server": {
        "stripe": fix(
            "Send only the ID of the product from the page. Use a price that is stored at Stripe or in your database, and check the number.",
            """\
const prices = { basic: process.env.PRICE_BASIC, team: process.env.PRICE_TEAM };
if (!Object.hasOwn(prices, body.plan)) return Response.json({ error: 'Unknown plan' }, { status: 400 });
const quantity = Number(body.quantity);
if (!Number.isInteger(quantity) || quantity < 1 || quantity > 100) {
  return Response.json({ error: 'Wrong number' }, { status: 400 });
}
const checkout = await stripe.checkout.sessions.create({
  mode: 'subscription',
  line_items: [{ price: prices[body.plan], quantity }],
  success_url: 'https://www.example.com/thanks',
});""",
            "stripe-checkout",
        ),
        "javascript": fix(
            "Read the ID from the request and everything else from the database or the session.",
            """\
const product = await findProduct(String(body.productId));
if (!product) return Response.json({ error: 'Unknown product' }, { status: 400 });
const quantity = Number(body.quantity);
if (!Number.isInteger(quantity) || quantity < 1 || quantity > 100) {
  return Response.json({ error: 'Wrong number' }, { status: 400 });
}
await createOrder({ userId: session.user.id, productId: product.id, amount: product.price * quantity });""",
            "next-data",
        ),
    },
    "name-allowed-fields": {
        "prisma": fix(
            "Name each field in data. Do not write data: body or ...body.",
            """\
await prisma.user.update({
  where: { id: session.user.id },
  data: { name: String(body.name), city: String(body.city) },
});""",
            "prisma-client",
            "next-data",
        ),
        "mongoose": fix(
            "Name each field. The schema only keeps out fields that it does not know, and it does know role.",
            "await User.updateOne({ _id: session.userId }, { $set: { name: String(body.name) } });",
            "mongoose",
        ),
        "fastify": fix(
            "Describe the body with additionalProperties: false. By default Fastify then takes unknown fields out before your function runs.",
            """\
app.patch('/me', {
  schema: {
    body: {
      type: 'object',
      additionalProperties: false,
      required: ['name'],
      properties: { name: { type: 'string', maxLength: 100 } },
    },
  },
}, updateMe);""",
            "fastify-validation",
        ),
        "nestjs": fix(
            "Switch on whitelist for the whole app and describe the body with a class. Fields without a decorator are then removed.",
            """\
app.useGlobalPipes(new ValidationPipe({ whitelist: true, forbidNonWhitelisted: true }));

export class UpdateMeDto {
  @IsString()
  @MaxLength(100)
  name: string;
}""",
            "nest-validation",
        ),
        "javascript": fix(
            "Check the body with a schema and store only its result. z.strictObject refuses unknown fields, and z.object leaves them out.",
            """\
import { z } from 'zod';

const Profile = z.strictObject({ name: z.string().max(100), city: z.string().max(100) });
const checked = Profile.safeParse(body);
if (!checked.success) return Response.json({ error: 'Wrong fields' }, { status: 400 });
await saveProfile(session.user.id, checked.data);""",
            "zod",
        ),
    },
    "limit-uploads": {
        "multer": fix(
            "Set limits, check the type in fileFilter and make the name yourself. Without limits Multer accepts files of any size. A file that is too large gives an error with the code LIMIT_FILE_SIZE. Answer it with 413.",
            """\
const types = { 'image/png': '.png', 'image/jpeg': '.jpg' };
const upload = multer({
  storage: multer.diskStorage({
    destination: 'data/uploads', // outside of the folder that is served
    filename: (req, file, done) => done(null, randomUUID() + types[file.mimetype]),
  }),
  limits: { fileSize: 5 * 1024 * 1024, files: 1 },
  fileFilter: (req, file, done) => done(null, Object.hasOwn(types, file.mimetype)),
});

app.post('/avatar', requireUser, upload.single('avatar'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'Send a PNG or JPEG' });
  res.status(201).json({ id: req.file.filename });
});""",
            "multer",
        ),
        "next": fix(
            "Check size and type before you store the file, and make the name yourself. Server actions accept 1 MB by default. For route handlers set a limit in the proxy or hosting service too, because formData reads everything first.",
            """\
const types = { 'image/png': '.png', 'image/jpeg': '.jpg' };
const file = (await request.formData()).get('avatar');
if (!(file instanceof File) || !Object.hasOwn(types, file.type) || file.size > 5 * 1024 * 1024) {
  return Response.json({ error: 'Send a PNG or JPEG up to 5 MB' }, { status: 400 });
}
const name = crypto.randomUUID() + types[file.type];
await store(name, Buffer.from(await file.arrayBuffer()));""",
            "next-backend",
            "next-actions",
        ),
        "fastify": fix(
            "Set the limits when you register the plugin, check the type and make the name yourself. toBuffer throws an error if the file is too large.",
            """\
app.register(multipart, { limits: { fileSize: 5 * 1024 * 1024, files: 1 } });

const types = { 'image/png': '.png', 'image/jpeg': '.jpg' };
app.post('/avatar', async (request, reply) => {
  const file = await request.file();
  if (!file || !Object.hasOwn(types, file.mimetype)) return reply.code(400).send({ error: 'Send a PNG or JPEG' });
  const name = randomUUID() + types[file.mimetype];
  await store(name, await file.toBuffer());
  return reply.code(201).send({ id: name });
});""",
            "fastify-multipart",
        ),
        "hono": fix(
            "Put bodyLimit in front of the route, check the type and make the name yourself.",
            """\
import { bodyLimit } from 'hono/body-limit';

const types = { 'image/png': '.png', 'image/jpeg': '.jpg' };
app.post('/avatar', bodyLimit({ maxSize: 5 * 1024 * 1024 }), async (c) => {
  const file = (await c.req.parseBody()).avatar;
  if (!(file instanceof File) || !Object.hasOwn(types, file.type)) return c.json({ error: 'Send a PNG or JPEG' }, 400);
  const name = crypto.randomUUID() + types[file.type];
  await store(name, await file.arrayBuffer());
  return c.json({ id: name }, 201);
});""",
            "hono-limit",
        ),
        "nestjs": fix(
            "Set limits in the interceptor and check the type with FileTypeValidator, which looks at the beginning of the content. Make the name yourself.",
            """\
@Post('avatar')
@UseInterceptors(FileInterceptor('avatar', { limits: { fileSize: 5 * 1024 * 1024, files: 1 } }))
async avatar(
  @UploadedFile(new ParseFilePipe({ validators: [new FileTypeValidator({ fileType: /^image\\/(png|jpeg)$/ })] }))
  file: Express.Multer.File,
) {
  const id = randomUUID();
  await this.files.store(id, file.buffer);
  return { id };
}""",
            "nest-upload",
        ),
        "javascript": fix(
            "Check size and type, and store the file under a random name of your own.",
            """\
const types = { 'image/png': '.png', 'image/jpeg': '.jpg' };
if (!Object.hasOwn(types, file.type) || file.size > 5 * 1024 * 1024) throw new Error('Not allowed');
const name = crypto.randomUUID() + types[file.type];""",
            "next-backend",
        ),
    },
    "return-only-public-fields": {
        "prisma": fix(
            "Name the fields with select. As a second net, leave private fields out for the whole client with omit.",
            """\
const prisma = new PrismaClient({ adapter, omit: { user: { passwordHash: true } } });

const user = await prisma.user.findUnique({ where: { id }, select: { id: true, name: true } });""",
            "prisma-exclude",
        ),
        "drizzle": fix(
            "Name the columns in select.",
            "const [user] = await db.select({ id: users.id, name: users.name }).from(users).where(eq(users.id, id));",
            "drizzle-select",
        ),
        "mongoose": fix(
            "Mark private fields with select: false in the schema, and name the fields in the query. Where you check the password, ask for the field with select('+passwordHash').",
            """\
const userSchema = new Schema({ name: String, passwordHash: { type: String, select: false } });

const user = await User.findById(id).select('name');""",
            "mongoose-schema",
        ),
        "next": fix(
            "Make a small object with the fields that the page needs. Everything that goes to a client component or comes back from a server action can be read by the visitor.",
            """\
const user = await findUser(id);
return <Profile user={{ name: user.name, city: user.city }} />;""",
            "next-data",
        ),
        "fastify": fix(
            "Name the fields, and describe the answer with a response schema. Fastify then leaves out every field that is not in it.",
            """\
app.get('/me', {
  schema: { response: { 200: { type: 'object', properties: { id: { type: 'string' }, name: { type: 'string' } } } } },
}, getMe);""",
            "fastify-validation",
        ),
        "javascript": fix(
            "Make a new object with the named fields.",
            "return Response.json({ id: user.id, name: user.name });",
            "next-data",
        ),
    },
    "keep-private-data-out-of-logs": {
        "javascript": fix(
            "Log the ID, not the object. With Pino, name private fields under redact as a second net.",
            """\
const logger = pino({ redact: ['password', 'token', '*.password', '*.token', 'req.headers.authorization', 'req.headers.cookie'] });

logger.info({ userId: user.id }, 'signed in');""",
            "pino",
        ),
    },
}
