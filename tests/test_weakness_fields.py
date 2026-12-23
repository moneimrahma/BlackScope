import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

from blackscope import weakness_fields, weakness_meaning, weakness_scan

DECIDES, EXPOSED, UPLOAD = "client-decides", "private-data-exposed", "unsafe-upload"

PRISMA = """
model User {
  id           String  @id @default(cuid())
  email        String  @unique
  name         String?
  passwordHash String
  role         Role    @default(USER)
  notes        Note[]
}
model Note {
  id      String @id
  title   String
  body    String
  ownerId String
  owner   User   @relation(fields: [ownerId], references: [id])
}
model Product {
  id    String @id
  name  String
  price Int
}
enum Role {
  USER
  ADMIN
}
"""
PRISMA_CLIENT = """
import { PrismaClient } from "@prisma/client";
export const db = new PrismaClient();
"""
AUTH = """
import { getServerSession } from "next-auth";
export async function currentUser() {
  const session = await getServerSession();
  if (!session?.user) throw new Error("no session");
  return session.user;
}
"""
# Without a page that calls it, what a server action returns is only a question.
CALLER = {
    "app/form.tsx": """
        "use client";
        import { mine } from "./actions";
        export function Form() { return <button onClick={() => mine("a")}>Load</button>; }
        """
}
NEXT = {"prisma/schema.prisma": PRISMA, "lib/db.ts": PRISMA_CLIENT, "lib/auth.ts": AUTH}

MONGOOSE_USER = """
const mongoose = require("mongoose");
const userSchema = new mongoose.Schema({
  name: String,
  email: { type: String, unique: true },
  password: { type: String, required: true },
  isAdmin: { type: Boolean, default: false },
});
module.exports = mongoose.model("User", userSchema);
"""

SQLALCHEMY = """
from sqlalchemy import Boolean, Column, Integer, String
from sqlalchemy.orm import declarative_base

Base = declarative_base()


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    email = Column(String, unique=True)
    name = Column(String)
    hashed_password = Column(String)
    is_admin = Column(Boolean, default=False)
"""

DJANGO = """
from django.contrib.auth.models import AbstractUser
from django.db import models


class Member(AbstractUser):
    nickname = models.CharField(max_length=40)
    api_token = models.CharField(max_length=64)
    is_editor = models.BooleanField(default=False)


class Note(models.Model):
    title = models.CharField(max_length=80)
    owner = models.ForeignKey(Member, on_delete=models.CASCADE)
"""


def scan(files):
    with tempfile.TemporaryDirectory() as folder:
        for path, text in files.items():
            target = Path(folder, path)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(textwrap.dedent(text).lstrip("\n"), encoding="utf-8")
        result = weakness_scan.scan(folder)
    mine = [e for e in result["entries"] if e["class"] in (DECIDES, EXPOSED, UPLOAD)]
    return {**result, "entries": mine}


class Case(unittest.TestCase):
    def found(self, base, path, text, *expected):
        """expected: (class, certainty, line) for each result, in any order."""
        result = scan({**base, path: text})
        self.assertEqual(result["failed"], [])
        mine = [
            (entry["class"], entry["certainty"], entry["line"])
            for entry in result["entries"]
        ]
        self.assertEqual(sorted(mine), sorted(expected), result["entries"])


class Next(Case):
    def test_whole_body_in_a_route_handler(self):
        self.found(
            NEXT,
            "app/api/me/route.ts",
            """
            import { NextResponse } from "next/server";
            import { db } from "@/lib/db";
            import { currentUser } from "../../../lib/auth";
            export async function PATCH(request: Request) {
              const user = await currentUser();
              const data = await request.json();
              await db.user.update({ where: { id: user.id }, data });
              return NextResponse.json({ ok: true });
            }
            """,
            (DECIDES, "check", 7),
        )

    def test_spread_body(self):
        self.found(
            NEXT,
            "app/api/notes/route.ts",
            """
            import { db } from "../../../lib/db";
            import { currentUser } from "../../../lib/auth";
            export async function POST(request: Request) {
              const user = await currentUser();
              const body = await request.json();
              const note = await db.note.create({ data: { ownerId: user.id, ...body } });
              return Response.json(note);
            }
            """,
            (DECIDES, "check", 6),
        )

    def test_owner_set_after_the_spread_is_silent(self):
        self.found(
            NEXT,
            "app/api/notes/route.ts",
            """
            import { db } from "../../../lib/db";
            import { currentUser } from "../../../lib/auth";
            export async function POST(request: Request) {
              const user = await currentUser();
              const body = await request.json();
              const note = await db.note.create({ data: { ...body, id: undefined, ownerId: user.id } });
              return Response.json(note);
            }
            """,
        )

    def test_schema_with_named_fields_is_silent(self):
        self.found(
            NEXT,
            "app/api/me/route.ts",
            """
            import { z } from "zod";
            import { db } from "../../../lib/db";
            import { currentUser } from "../../../lib/auth";
            const Profile = z.object({ name: z.string().max(80) });
            export async function PATCH(request: Request) {
              const user = await currentUser();
              const data = Profile.parse(await request.json());
              await db.user.update({ where: { id: user.id }, data });
              return Response.json({ ok: true });
            }
            """,
        )

    def test_schema_with_a_role(self):
        self.found(
            NEXT,
            "app/api/me/route.ts",
            """
            import { z } from "zod";
            import { db } from "../../../lib/db";
            import { currentUser } from "../../../lib/auth";
            const Profile = z.object({ name: z.string(), role: z.enum(["USER", "ADMIN"]) });
            export async function PATCH(request: Request) {
              const user = await currentUser();
              const result = Profile.safeParse(await request.json());
              if (!result.success) return Response.json({}, { status: 400 });
              await db.user.update({ where: { id: user.id }, data: result.data });
              return Response.json({ ok: true });
            }
            """,
            (DECIDES, "check", 9),
        )

    def test_role_from_a_server_action(self):
        self.found(
            NEXT,
            "app/profile/actions.ts",
            """
            "use server";
            import { db } from "../../lib/db";
            import { currentUser } from "../../lib/auth";
            export async function save(form: FormData) {
              const user = await currentUser();
              await db.user.update({
                where: { id: user.id },
                data: { name: String(form.get("name")), role: form.get("role") as any },
              });
            }
            """,
            (DECIDES, "check", 6),
        )

    def test_role_set_by_an_administrator_is_silent(self):
        self.found(
            NEXT,
            "app/admin/actions.ts",
            """
            "use server";
            import { db } from "../../lib/db";
            import { currentUser } from "../../lib/auth";
            export async function setRole(id: string, form: FormData) {
              const user = await currentUser();
              if (user.role !== "ADMIN") throw new Error("not allowed");
              await db.user.update({ where: { id }, data: { role: form.get("role") as any } });
            }
            """,
        )

    def test_whole_record_in_an_answer(self):
        self.found(
            NEXT,
            "app/api/users/route.ts",
            """
            import { db } from "../../../lib/db";
            export async function GET() {
              const users = await db.user.findMany();
              return Response.json(users);
            }
            """,
            (EXPOSED, "found", 4),
        )

    def test_included_record_in_an_answer(self):
        self.found(
            NEXT,
            "app/api/notes/route.ts",
            """
            import { db } from "../../../lib/db";
            export async function GET() {
              const notes = await db.note.findMany({ include: { owner: true } });
              return Response.json(notes);
            }
            """,
            (EXPOSED, "found", 4),
        )

    def test_selected_columns_are_silent(self):
        self.found(
            NEXT,
            "app/api/users/route.ts",
            """
            import { db } from "../../../lib/db";
            export async function GET() {
              const users = await db.user.findMany({ select: { id: true, name: true } });
              const one = await db.user.findFirst();
              const { passwordHash, ...rest } = one!;
              const left = await db.user.findFirst({ omit: { passwordHash: true } });
              return Response.json({ users, rest, left, count: users.length });
            }
            """,
        )

    def test_pages_api(self):
        self.found(
            NEXT,
            "pages/api/user.ts",
            """
            import type { NextApiRequest, NextApiResponse } from "next";
            import { db } from "../../lib/db";
            export default async function handler(req: NextApiRequest, res: NextApiResponse) {
              const user = await db.user.findUnique({ where: { id: String(req.query.id) } });
              res.status(200).json({ user });
            }
            """,
            (EXPOSED, "found", 5),
        )

    def test_record_given_to_the_page(self):
        self.found(
            NEXT,
            "pages/profile.tsx",
            """
            import { db } from "../lib/db";
            export async function getServerSideProps({ query }) {
              const user = await db.user.findUnique({ where: { id: query.id } });
              return { props: { user } };
            }
            export default function Page({ user }) { return <p>{user.name}</p>; }
            """,
            (EXPOSED, "found", 4),
        )

    def test_price_from_the_visitor(self):
        self.found(
            NEXT,
            "app/api/checkout/route.ts",
            """
            import Stripe from "stripe";
            const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
            export async function POST(request: Request) {
              const { items } = await request.json();
              const session = await stripe.checkout.sessions.create({
                mode: "payment",
                line_items: items.map((item) => ({
                  quantity: item.quantity,
                  price_data: {
                    currency: "eur",
                    unit_amount: item.price * 100,
                    product_data: { name: item.name },
                  },
                })),
                success_url: "https://shop.example/thanks",
              });
              return Response.json({ url: session.url });
            }
            """,
            (DECIDES, "check", 5),
        )

    def test_price_from_the_database_is_silent(self):
        self.found(
            NEXT,
            "app/api/checkout/route.ts",
            """
            import Stripe from "stripe";
            import { db } from "../../../lib/db";
            const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
            export async function POST(request: Request) {
              const { productId, quantity } = await request.json();
              const product = await db.product.findUnique({ where: { id: productId } });
              const intent = await stripe.paymentIntents.create({
                amount: product!.price * Math.max(1, quantity),
                currency: "eur",
              });
              return Response.json({ secret: intent.client_secret });
            }
            """,
        )


class Drizzle(Case):
    BASE = {
        "db/schema.ts": """
        import { boolean, integer, pgTable, serial, text } from "drizzle-orm/pg-core";
        export const users = pgTable("users", {
          id: serial("id").primaryKey(),
          email: text("email").notNull(),
          name: text("name"),
          passwordHash: text("password_hash").notNull(),
          isAdmin: boolean("is_admin").default(false),
        });
        """,
        "db/index.ts": """
        import { drizzle } from "drizzle-orm/node-postgres";
        import * as schema from "./schema";
        export const db = drizzle(process.env.DATABASE_URL!, { schema });
        """,
    }

    def test_write_and_read(self):
        self.found(
            self.BASE,
            "src/server.ts",
            """
            import { Hono } from "hono";
            import { eq } from "drizzle-orm";
            import { db } from "../db";
            import { users } from "../db/schema";
            const app = new Hono();
            app.post("/users", async (c) => {
              const body = await c.req.json();
              await db.insert(users).values(body);
              return c.json({ ok: true });
            });
            app.get("/users", async (c) => c.json(await db.select().from(users)));
            app.get("/users/:id", async (c) => {
              const user = await db.query.users.findFirst({ where: eq(users.id, Number(c.req.param("id"))) });
              return c.json(user);
            });
            export default app;
            """,
            (DECIDES, "check", 8),
            (EXPOSED, "found", 11),
            (EXPOSED, "found", 14),
        )

    def test_chosen_columns_are_silent(self):
        self.found(
            self.BASE,
            "src/server.ts",
            """
            import { Hono } from "hono";
            import { db } from "../db";
            import { users } from "../db/schema";
            const app = new Hono();
            app.post("/users", async (c) => {
              const { name, email } = await c.req.json();
              await db.insert(users).values({ name, email, passwordHash: "x" });
              return c.json({ ok: true });
            });
            app.get("/users", async (c) =>
              c.json(await db.select({ id: users.id, name: users.name }).from(users)));
            app.get("/first", async (c) =>
              c.json(await db.query.users.findFirst({ columns: { id: true, name: true } })));
            export default app;
            """,
        )


class Express(Case):
    BASE = {"models/user.js": MONGOOSE_USER}

    def test_update_and_answer(self):
        self.found(
            self.BASE,
            "app.js",
            """
            const express = require("express");
            const User = require("./models/user");
            const auth = require("./auth");
            const app = express();
            app.use(express.json());
            app.put("/me", auth, async (req, res) => {
              await User.findByIdAndUpdate(req.user.id, req.body);
              res.sendStatus(204);
            });
            app.get("/users/:id", async (req, res) => {
              const user = await User.findById(req.params.id);
              res.json(user);
            });
            """,
            (DECIDES, "check", 7),
            (EXPOSED, "found", 12),
        )

    def test_picked_fields_are_silent(self):
        self.found(
            self.BASE,
            "app.js",
            """
            const express = require("express");
            const _ = require("lodash");
            const User = require("./models/user");
            const auth = require("./auth");
            const app = express();
            app.put("/me", auth, async (req, res) => {
              await User.findByIdAndUpdate(req.user.id, _.pick(req.body, ["name", "email"]));
              res.sendStatus(204);
            });
            app.put("/name", auth, async (req, res) => {
              const { name } = req.body;
              await User.updateOne({ _id: req.user.id }, { $set: { name } });
              res.sendStatus(204);
            });
            app.get("/users/:id", async (req, res) => {
              const user = await User.findById(req.params.id).select("-password");
              res.json(user);
            });
            """,
        )

    def test_controller_service_and_router(self):
        files = {
            **self.BASE,
            "services/users.js": """
            const User = require("../models/user");
            exports.register = (fields) => User.create(fields);
            exports.byId = async (id) => User.findById(id);
            """,
            "controllers/users.js": """
            const service = require("../services/users");
            exports.register = async (req, res) => {
              const user = await service.register(req.body);
              res.status(201).json({ id: user.id });
            };
            exports.show = async (req, res, next) => {
              try {
                const user = await service.byId(req.params.id);
                res.json({ user });
              } catch (error) {
                next(error);
              }
            };
            """,
        }
        self.found(
            files,
            "routes/users.js",
            """
            const router = require("express").Router();
            const users = require("../controllers/users");
            router.post("/", users.register);
            router.get("/:id", users.show);
            module.exports = router;
            """,
            (DECIDES, "check", 2),
            (EXPOSED, "found", 9),
        )

    def test_password_in_the_log(self):
        self.found(
            self.BASE,
            "app.js",
            """
            const app = require("express")();
            app.post("/login", async (req, res) => {
              const { email, password } = req.body;
              console.log("login", email, password);
              res.sendStatus(204);
            });
            """,
            (EXPOSED, "check", 4),
        )

    def test_upload(self):
        self.found(
            self.BASE,
            "app.js",
            """
            const express = require("express");
            const multer = require("multer");
            const app = express();
            const storage = multer.diskStorage({
              destination: "public/uploads",
              filename: (req, file, done) => done(null, file.originalname),
            });
            const upload = multer({ storage, limits: { fileSize: 1000000 } });
            app.post("/files", upload.single("file"), (req, res) => res.sendStatus(204));
            """,
            (UPLOAD, "found", 6),
        )


class Middleware(Case):
    BASE = {"models/user.js": MONGOOSE_USER}

    def test_fields_that_middleware_sets(self):
        self.found(
            self.BASE,
            "app.js",
            """
            const app = require("express")();
            const User = require("./models/user");
            const defaults = (req, res, next) => { req.body.isAdmin = false; next(); };
            const maybe = (req, res, next) => {
              if (!req.body.isAdmin) req.body.isAdmin = false;
              next();
            };
            app.post("/open", async (req, res) => {
              await User.create(req.body);
              res.sendStatus(204);
            });
            app.post("/closed", defaults, async (req, res) => {
              await User.create(req.body);
              res.sendStatus(204);
            });
            app.post("/maybe", maybe, async (req, res) => {
              await User.create(req.body);
              res.sendStatus(204);
            });
            app.use("/later", defaults);
            app.post("/later", async (req, res) => {
              await User.create(req.body);
              res.sendStatus(204);
            });
            """,
            (DECIDES, "check", 9),
            (DECIDES, "check", 17),
        )

    def test_order_of_use(self):
        self.found(
            self.BASE,
            "app.js",
            """
            const router = require("express").Router();
            const User = require("./models/user");
            const { requireAdmin } = require("./access");
            router.post("/first", async (req, res) => {
              await User.create(req.body);
              res.sendStatus(204);
            });
            router.use(requireAdmin);
            router.post("/second", async (req, res) => {
              await User.create(req.body);
              res.sendStatus(204);
            });
            module.exports = router;
            """,
            (DECIDES, "check", 5),
        )

    def test_wrapped_handlers_of_administrators_are_silent(self):
        base = {
            **self.BASE,
            "users.js": """
            const wrap = require("express-async-handler");
            const User = require("./models/user");
            exports.change = wrap(async (req, res) => {
              await User.findByIdAndUpdate(req.params.id, { isAdmin: req.body.isAdmin });
              res.sendStatus(204);
            });
            """,
        }
        text = """
            const router = require("express").Router();
            const { change } = require("./users");
            const { signIn, allowRoles } = require("./access");
            router.route("/users/:id").delete(signIn, change).put(signIn, FRONT, change);
            module.exports = router;
            """
        self.found(
            base, "app.js", text.replace("FRONT", "signIn"), (DECIDES, "check", 4)
        )
        text = text.replace("delete(signIn,", "delete(signIn, allowRoles('admin'),")
        self.found(base, "app.js", text.replace("FRONT", "allowRoles('admin')"))

    def test_only_a_test_that_leaves_protects_what_follows(self):
        text = """
            const app = require("express")();
            const User = require("./models/user");
            app.patch("/users/:id", async (req, res) => {
              TEST
              await User.findByIdAndUpdate(req.params.id, req.body);
              res.sendStatus(204);
            });
            """
        for test in (
            'if (req.user.isAdmin) console.log("admin");',
            "if (req.user.isAdmin) return res.sendStatus(400);",
            'if (req.user.role === "customer") { audit(req.user.id); }',
            "if (req.user.isAdmin) requireAdmin(req);",
        ):
            with self.subTest(test):
                self.found(
                    self.BASE,
                    "app.js",
                    text.replace("TEST", test),
                    (DECIDES, "check", 5),
                )
        for test in (
            "if (!req.user.isAdmin) return res.sendStatus(403);",
            'if (req.user.role !== "admin") return res.sendStatus(403);',
            'if (!["admin", "owner"].includes(req.user.role)) return res.sendStatus(403);',
            "if (!req.user || !req.user.isAdmin) return res.sendStatus(403);",
            "requireAdmin(req);",
        ):
            with self.subTest(test):
                self.found(self.BASE, "app.js", text.replace("TEST", test))


class Shapes(Case):
    """Forms that a scan of public projects showed to be read wrongly."""

    MODEL = """
        const { Schema, model } = require("mongoose");
        const schema = new Schema({
          name: String,
          password: String,
          resetToken: String,
        }OPTIONS);
        MORE
        module.exports = model("User", schema);
        """
    APP = """
        const app = require("express")();
        const User = require("./user");
        app.get("/users/:id", async (req, res) => {
          const user = await User.findById(req.params.id);
          ANSWER
        });
        """

    def answer(self, answer, *subjects, options="", more=""):
        model = self.MODEL.replace("OPTIONS", options).replace("MORE", more)
        result = scan({"user.js": model, "app.js": self.APP.replace("ANSWER", answer)})
        self.assertEqual([e["subject"] for e in result["entries"]], [*subjects], result)

    def test_a_transform_hides_only_what_it_takes_out(self):
        one = ", { toJSON: { transform(doc, ret) { delete ret.password; } } }"
        self.answer("res.json(user);", "User: resetToken", options=one)
        both = one.replace(
            "delete ret.password;", "delete ret.password; delete ret.resetToken;"
        )
        self.answer("res.json(user);", options=both)
        self.answer(
            "res.json(user.toObject());", "User: password, resetToken", options=both
        )
        named = ", { toJSON: { transform: (doc, ret) => ({ id: ret.id, name: ret.name }) } }"
        self.answer("res.json(user);", options=named)
        seen = one.replace("delete ret.password;", "check(ret.password);")
        self.answer("res.json(user);", "User: password, resetToken", options=seen)

    def test_a_method_hides_only_what_it_takes_out(self):
        more = """schema.methods.toJSON = function () {
          const { password, ...rest } = this.toObject();
          return rest;
        };"""
        self.answer("res.json(user);", "User: resetToken", more=more)

    def test_what_is_made_from_a_secret_is_silent(self):
        self.answer("res.json({ ready: !!user, locked: !!user.password });")
        self.answer("res.json({ ...user.toObject(), password: 1, resetToken: 1 });")

    def test_chosen_names_with_one_left_out(self):
        self.found(
            {"user.js": self.MODEL.replace("OPTIONS", "").replace("MORE", "")},
            "app.js",
            """
            const app = require("express")();
            const User = require("./user");
            app.get("/names", async (req, res) => {
              res.json(await User.find().select("name -_id"));
            });
            app.get("/most", async (req, res) => {
              res.json(await User.find().select("-password"));
            });
            """,
            (EXPOSED, "check", 7),
        )

    def test_a_field_is_taken_out_and_another_is_set(self):
        for change, expected in (
            ("delete user.passwordHash; user.isAdmin = false;", ()),
            ("user.isAdmin = false;", ((EXPOSED, "found", 8),)),
            (
                "const { passwordHash, ...rest } = user; if (id) user = { ...rest };",
                ((EXPOSED, "found", 8),),
            ),
        ):
            with self.subTest(change):
                self.found(
                    {**NEXT, **CALLER},
                    "app/actions.ts",
                    f"""
                    "use server";
                    import {{ db }} from "../lib/db";
                    export async function mine(id: string) {{
                      let user = null;
                      if (id) user = await db.user.findUnique({{ where: {{ id }} }});
                      else user = await db.user.findFirst();
                      if (user) {{ {change} }}
                      return {{ user }};
                    }}
                    """,
                    *expected,
                )

    def test_a_secret_column_that_is_chosen_by_an_option(self):
        for option, expected in (
            ("", ()),
            (", { secret: false }", ()),
            (", { secret: true }", ((EXPOSED, "found", 9),)),
        ):
            with self.subTest(option):
                self.found(
                    {**NEXT, **CALLER},
                    "app/actions.ts",
                    f"""
                    "use server";
                    import {{ db }} from "../lib/db";
                    async function one(id: string, options: {{ secret?: boolean }} = {{}}) {{
                      const {{ secret = false }} = options;
                      const select = {{ id: true, name: true, passwordHash: secret }};
                      return db.user.findUnique({{ where: {{ id }}, select }});
                    }}
                    export async function mine(id: string) {{
                      return one(id{option});
                    }}
                    """,
                    *expected,
                )

    def test_options_of_a_schema_inside_the_call(self):
        text = """
            const app = require("express")();
            const mongoose = require("mongoose");
            const User = mongoose.model("User", new mongoose.Schema({
              email: String, password: String, resetToken: String,
            }, OPTIONS));
            app.get("/a", async (req, res) => {
              res.json(await User.findById(req.query.id));
            });
            """
        cleans = "toJSON: { transform(doc, ret) { delete ret.password; NEXT } }"
        both = cleans.replace("NEXT", "delete ret.resetToken;")
        for options, expected in (
            ("timestamps: true", ((EXPOSED, "found", 7),)),
            (cleans, ((EXPOSED, "check", 7),)),  # The password is taken out.
            (both, ()),
        ):
            with self.subTest(options):
                self.found(
                    {},
                    "app.js",
                    text.replace("OPTIONS", f"{{ {options} }}"),
                    *expected,
                )

    def test_allowed_names_through_entries(self):
        self.found(
            {},
            "app.js",
            """
            const app = require("express")();
            const mongoose = require("mongoose");
            const User = mongoose.model("User", new mongoose.Schema({ name: String, role: String }));
            const NAMES = ["name", "city"];
            const pick = (body) =>
              Object.fromEntries(NAMES.filter((n) => body[n] !== undefined).map((n) => [n, body[n]]));
            app.post("/closed", async (req, res) => {
              await User.create(pick(req.body));
              res.sendStatus(204);
            });
            app.post("/open", async (req, res) => {
              await User.create(req.body);
              res.sendStatus(204);
            });
            """,
            (DECIDES, "check", 12),
        )

    def test_replaced_relation_is_silent(self):
        self.found(
            NEXT,
            "app/api/notes/route.ts",
            """
            import { NextResponse } from "next/server";
            import { db } from "@/lib/db";
            import { short } from "short-user";
            export async function GET() {
              const notes = await db.note.findMany({ include: { owner: true } });
              return NextResponse.json(notes.map((n) => ({ ...n, owner: short(n.owner) })));
            }
            export async function POST() {
              const notes = await db.note.findMany({ include: { owner: true } });
              return NextResponse.json(notes.map((n) => ({ ...n, title: "" })));
            }
            """,
            (EXPOSED, "found", 10),
        )

    def test_amount_compared_with_the_open_sum(self):
        text = """
            import Stripe from "stripe";
            import { db } from "@/lib/db";
            const stripe = new Stripe("");
            export async function POST(request: Request) {
              const { id, amount } = await request.json();
              const bill = await db.product.findUnique({ where: { id } });
              if (LIMIT) return new Response(null, { status: 400 });
              await stripe.paymentIntents.create({ amount, currency: "eur" });
              return new Response(null);
            }
            """
        path = "app/api/pay/route.ts"
        self.found(NEXT, path, text.replace("LIMIT", "amount > bill.price"))
        self.found(
            NEXT, path, text.replace("LIMIT", "amount > 5000"), (DECIDES, "check", 8)
        )


NEW = "\n"


class Accuracy(Case):
    """Common forms in small apps that were once missed or read wrongly."""

    def test_names_taken_out_in_a_loop(self):
        page = """
            "use server";
            import {{ db }} from "../lib/db";
            const HIDDEN = [{names}] as const;
            export async function mine() {{
              const row = await db.user.findFirst();
              const safe: Record<string, unknown> = {{ ...row }};
              for (const name of HIDDEN) delete safe[name];
              return {{ ...safe }};
            }}
            """
        every, one = '"passwordHash", "resetToken"', '"resetToken"'
        self.found(NEXT, "app/actions.ts", page.format(names=every))
        for base, certainty in ((NEXT, "check"), ({**NEXT, **CALLER}, "found")):
            with self.subTest(certainty):
                self.found(
                    base,
                    "app/actions.ts",
                    page.format(names=one),
                    (EXPOSED, certainty, 8),
                )

    def test_many_server_actions_in_one_file(self):
        actions = "".join(
            f"""
            export async function change{i}(form: FormData) {{
              await db.user.update({{ where: {{ id: await me() }}, data: Object.fromEntries(form) }});
            }}"""
            for i in range(5)
        )
        text = """
            "use server";
            import { db } from "../lib/db";
            import { me } from "../lib/me";
            """
        text = textwrap.dedent(text) + textwrap.dedent(actions)
        lines = [
            i for i, row in enumerate(text.strip().split("\n"), 1) if "update(" in row
        ]
        self.assertEqual(len(lines), 5)
        self.found(
            NEXT, "app/actions.ts", text, *((DECIDES, "check", n) for n in lines)
        )

    def test_sqlmodel(self):
        self.found(
            {},
            "main.py",
            """
            from pathlib import Path
            from fastapi import Depends, FastAPI, UploadFile
            from fastapi.staticfiles import StaticFiles
            from sqlmodel import Field, Session, SQLModel, create_engine, select

            app = FastAPI()
            app.mount("/media", StaticFiles(directory="media"))
            engine = create_engine("sqlite://")

            class User(SQLModel, table=True):
                id: int | None = Field(default=None, primary_key=True)
                name: str
                hashed_password: str
                is_superuser: bool = False

            class Shown(SQLModel):
                id: int
                name: str

            class Change(SQLModel):
                name: str | None = None
                is_superuser: bool | None = None

            def session():
                with Session(engine) as opened:
                    yield opened

            def signed_in(db: Session = Depends(session)) -> User:
                return db.get(User, 1)

            @app.get("/closed")
            def closed(db: Session = Depends(session)) -> list[Shown]:
                return db.exec(select(User)).all()

            @app.get("/open")
            def everything(db: Session = Depends(session)) -> list[User]:
                return db.exec(select(User)).all()

            @app.get("/me")
            def whole(me: User = Depends(signed_in)):
                return me

            @app.patch("/me")
            def change(body: Change, me: User = Depends(signed_in)):
                me.sqlmodel_update(body.model_dump(exclude_unset=True))
                return {"ok": True}

            @app.post("/photo")
            async def photo(file: UploadFile, me: User = Depends(signed_in)):
                target = Path("media") / file.filename
                target.write_bytes(await file.read(1_000_000))
                return {"ok": True}
            """,
            (EXPOSED, "found", 37),
            (EXPOSED, "found", 41),
            (DECIDES, "check", 45),
            (UPLOAD, "found", 51),
        )

    def test_signed_in_user_of_flask(self):
        self.found(
            {"models.py": SQLALCHEMY},
            "app.py",
            """
            import logging
            from flask import Flask, jsonify, request
            from flask_login import current_user, login_required
            from models import User

            app = Flask(__name__)
            log = logging.getLogger(__name__)

            @app.get("/me")
            @login_required
            def me():
                return jsonify(email=current_user.email, hash=current_user.hashed_password)

            @app.get("/name")
            @login_required
            def name():
                return jsonify(email=current_user.email, locked=bool(current_user.name))

            @app.post("/login")
            def login():
                form = request.get_json()
                log.info("sign-in of %s", form["email"])
                log.info("sign-in with %s", form["password"])
                return jsonify(ok=True)
            """,
            (EXPOSED, "found", 12),
            (EXPOSED, "check", 23),
        )

    def test_body_in_the_log_of_a_sign_in(self):
        self.found(
            {},
            "app.js",
            """
            const app = require("express")();
            app.post("/enter", (req, res) => {
              console.log("enter", req.body);
              res.json({ ok: Boolean(req.body.password) });
            });
            app.post("/note", (req, res) => {
              console.log("note", req.body);
              res.json({ ok: Boolean(req.body.text) });
            });
            """,
            (EXPOSED, "check", 3),
        )

    def test_names_of_settings_in_the_log_are_silent(self):
        self.found(
            {},
            "check.ts",
            """
            const pairs = [["SESSION_SECRET", process.env.SESSION_SECRET]] as const;
            const weak = pairs.filter(([, value]) => !value).map(([name]) => name);
            console.warn(`Not set: ${weak.join(", ")}`);
            """,
        )

    def test_job_of_a_queue_is_no_request(self):
        base = {"models/user.js": MONGOOSE_USER}
        text = """
            const User = require("./models/user");
            async function work(req) {
              await User.create(req.data);
            }
            module.exports = { work };
            """
        self.found(base, "worker.js", text)
        text = text.replace("req.data", "req.body")
        self.found(base, "worker.js", text, (DECIDES, "check", 3))

    def test_order_that_is_written_as_paid(self):
        base = {
            **NEXT,
            "prisma/schema.prisma": """
            model Order {
              id     String @id
              userId String
              total  Int
              status String
            }
            """,
        }
        text = """
            import { db } from "@/lib/db";
            import { currentUser } from "@/lib/auth";
            export async function POST(request: Request) {
              const user = await currentUser();
              const { total } = await request.json();
              await db.order.create({ data: { userId: user.id, total, status: "STATUS" } });
              return Response.json({ ok: true });
            }
            """
        path = "app/api/orders/route.ts"
        self.found(base, path, text.replace("STATUS", "paid"), (DECIDES, "check", 6))
        self.found(base, path, text.replace("STATUS", "draft"))

    def test_record_whose_fields_are_changed_by_name(self):
        text = """
            import { NextResponse } from "next/server";
            import { db } from "@/lib/db";
            import { open } from "./open";
            async function load(id: string) {
              const user = await db.user.findUnique({ where: { id } });
              const copy: any = { ...user };
              for (const key of ["email", "name"]) copy[key] = open(copy[key]);
              return copy;
            }
            export async function GET(request: Request) {
              const { passwordHash, ...rest } = await load("a");
              console.log("name", (await load("a")).name);
              return NextResponse.json(REPLY);
            }
            """
        path = "app/api/me/route.ts"
        self.found(NEXT, path, text.replace("REPLY", "rest"))
        self.found(
            NEXT, path, text.replace("REPLY", "await load('a')"), (EXPOSED, "found", 13)
        )


class Limits(Case):
    ROUTE = """
        const app = require("express")();
        const User = require("../models/user");
        app.post("/a", async (req, res) => {
          BEFORE
          await User.create(req.body);
          res.sendStatus(204);
        });
        """

    def scanned(self, before="", **files):
        route = self.ROUTE.replace("BEFORE", before)
        result = scan({"models/user.js": MONGOOSE_USER, "zz/app.js": route, **files})
        mine = [e["path"] for e in result["entries"] if e["class"] == DECIDES]
        return mine, result["complete"], result["files"]["partly_examined"]

    def test_a_costly_file_leaves_the_others_alone(self):
        self.assertEqual(self.scanned(), (["zz/app.js"], True, 0))
        calls = "".join(
            f"function f{i}(x) {{ {NEW.join(f'f{i + 1}(x, {k});' for k in range(9))} }}\n"
            for i in range(40)
        )
        costly = 'const app = require("express")();\n' + calls
        costly += 'app.post("/b", (req, res) => { f0(req.body); });\n'
        found, complete, partly = self.scanned(**{"a.js": costly})
        self.assertEqual((found, complete, partly), (["zz/app.js"], False, 1))

    def test_a_file_that_does_too_much_is_not_complete(self):
        before = "\n".join(f"note{i}();" for i in range(4500))
        _, complete, partly = self.scanned(before)
        self.assertEqual((complete, partly), (False, 1))

    def test_only_a_known_name_makes_a_long_chain_incomplete(self):
        chain = "b()" + "".join(f".add({n})" for n in range(150)) + "\n"
        for before, complete in (
            ("", True),
            ("from c import b\n", False),
            ("a, b = make()\n", False),
        ):
            with self.subTest(before):
                self.assertEqual(self.scanned(**{"a.py": before + chain})[1], complete)

    def test_objects_made_from_each_other(self):
        branch = """
                if (meta.task === "NUMBER") {
                  form = { ...form, messages: [...form.messages, meta.first], kNUMBER: meta.kNUMBER };
                  form.meta = { ...form.meta, n: NUMBER };
                }"""
        branches = "".join(branch.replace("NUMBER", str(n)) for n in range(4))
        text = f"""
            const app = require("express")();
            async function answer(req, form) {{
              form.meta = {{ ...form.meta, ...req.meta }};
              let meta = form.meta;{branches}
              if (form.stream) return {{ ...(await answer(req, form)), model: form.model }};
              return {{ reply: form.messages, meta: form.meta }};
            }}
            app.post("/chat", async (req, res) => res.json(await answer(req, req.body)));
            """
        found, complete, _ = self.scanned(**{"a.js": textwrap.dedent(text)})
        self.assertEqual((found, complete), (["zz/app.js"], True))

    def test_nested_assignments(self):
        text = "x[0]"
        for _ in range(40):
            text = f"x[{text} += 1]"
        self.assertEqual(self.scanned(**{"a.js": text + ";\n"})[0], ["zz/app.js"])

    def test_many_tables(self):
        tables = "create table a (" * 20_000
        tables += ";\ncreate table people (id int, is_admin boolean);\n"
        result = scan({"a.sql": tables, "a.prisma": "model A {\n" * 40_000})
        self.assertEqual(result["files"]["skipped"], 0)
        result = scan({"a.prisma": "enum Role {\n  USER\n}\n"})
        self.assertTrue(result["complete"])


class Fastify(Case):
    def test_update_and_answer(self):
        self.found(
            {"models/user.js": MONGOOSE_USER},
            "server.js",
            """
            const fastify = require("fastify")();
            const User = require("./models/user");
            fastify.patch("/users/:id", async (request, reply) => {
              await User.updateOne({ _id: request.params.id }, request.body);
              return { ok: true };
            });
            fastify.get("/users/:id", async (request, reply) => {
              const user = await User.findById(request.params.id);
              return user;
            });
            fastify.get("/people", async (request, reply) => {
              const users = await User.find();
              reply.send(users);
            });
            """,
            (DECIDES, "check", 4),
            (EXPOSED, "found", 9),
            (EXPOSED, "found", 13),
        )

    def test_schema_is_silent(self):
        self.found(
            {"models/user.js": MONGOOSE_USER},
            "server.js",
            """
            const fastify = require("fastify")();
            const User = require("./models/user");
            const body = {
              type: "object",
              additionalProperties: false,
              properties: { name: { type: "string" } },
            };
            fastify.patch("/users/:id", { schema: { body } }, async (request, reply) => {
              await User.updateOne({ _id: request.params.id }, request.body);
              return { ok: true };
            });
            """,
        )


class Supabase(Case):
    BASE = {
        "supabase/migrations/1_start.sql": """
        create table profiles (
          id uuid primary key references auth.users,
          full_name text,
          role text not null default 'member',
          api_token text
        );
        """,
        "lib/supabase.ts": """
        import { createClient } from "@supabase/supabase-js";
        export const admin = createClient(process.env.URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
        """,
    }

    def test_write_and_read(self):
        self.found(
            self.BASE,
            "app/api/profile/route.ts",
            """
            import { admin } from "../../../lib/supabase";
            export async function PUT(request: Request) {
              const { data: { user } } = await admin.auth.getUser();
              const body = await request.json();
              await admin.from("profiles").update(body).eq("id", user!.id);
              return Response.json({ ok: true });
            }
            export async function GET() {
              const { data } = await admin.from("profiles").select("*");
              return Response.json(data);
            }
            """,
            (DECIDES, "check", 5),
            (EXPOSED, "check", 10),
        )

    def test_named_columns_are_silent(self):
        self.found(
            self.BASE,
            "app/api/profile/route.ts",
            """
            import { admin } from "../../../lib/supabase";
            export async function PUT(request: Request) {
              const { data: { user } } = await admin.auth.getUser();
              const { full_name } = await request.json();
              await admin.from("profiles").update({ full_name }).eq("id", user!.id);
              return Response.json({ ok: true });
            }
            export async function GET() {
              const { data } = await admin.from("profiles").select("id, full_name");
              return Response.json(data);
            }
            """,
        )


class Flask(Case):
    BASE = {"models.py": SQLALCHEMY}

    def test_write_and_read(self):
        self.found(
            self.BASE,
            "app.py",
            """
            from flask import Flask, jsonify, request
            from flask_login import current_user, login_required

            from models import User, session

            app = Flask(__name__)


            @app.post("/register")
            def register():
                user = User(**request.get_json())
                session.add(user)
                session.commit()
                return jsonify(id=user.id)


            @app.put("/me")
            @login_required
            def me():
                for key, value in request.json.items():
                    setattr(current_user, key, value)
                session.commit()
                return "", 204


            @app.get("/users/<int:key>")
            def show(key):
                user = User.query.get(key)
                return jsonify({"email": user.email, "hash": user.hashed_password})
            """,
            (DECIDES, "check", 11),
            (DECIDES, "check", 21),
            (EXPOSED, "found", 29),
        )

    def test_parts_of_a_returned_tuple(self):
        self.found(
            self.BASE,
            "app.py",
            """
            from flask import Flask, jsonify
            from models import User
            app = Flask(__name__)

            def both(key):
                return User.query.get(key), "ready"

            @app.get("/state/<int:key>")
            def state(key):
                user, text = both(key)
                return jsonify(text)

            @app.get("/users/<int:key>")
            def show(key):
                user, text = both(key)
                return jsonify(user.hashed_password)
            """,
            (EXPOSED, "found", 16),
        )

    def test_method_that_leaves_fields_out(self):
        every = "{c.name: getattr(self, c.name) for c in self.__table__.columns}"
        loop = """
        left = self._left_out | (exclude or set())
        result = {}
        for c in self.__table__.columns:
            if c.name in left:
                continue
            result[c.name] = getattr(self, c.name)
        return result
"""
        loop = loop.replace("_left_out", "_serialize_exclude")
        named = '_serialize_exclude = {"hashed_password"}'
        other = '_serialize_exclude = {"email"}'
        whole = f"\n        return {every}\n"
        for body, field, call, expected in (
            (loop, named, "to_dict()", ()),
            (loop, other, "to_dict()", ((EXPOSED, "found", 6),)),
            (loop, "", "to_dict()", ((EXPOSED, "check", 6),)),
            (loop, "", 'to_dict(exclude={"hashed_password"})', ()),
            (whole, "", "to_dict()", ((EXPOSED, "found", 6),)),
            (None, "", "to_dict()", ((EXPOSED, "check", 6),)),
            (None, 'serialize_rules = ("-hashed_password",)', "to_dict()", ()),
        ):
            with self.subTest(body=body, field=field, call=call):
                mixin = "from sqlalchemy_serializer import SerializerMixin as Shown\n"
                if body:
                    mixin = "class Shown:\n    def to_dict(self, exclude=None):" + body
                model = SQLALCHEMY.replace(
                    "class User(Base):", "class User(Base, Shown):"
                )
                self.assertNotEqual(model, SQLALCHEMY)
                self.found(
                    {
                        "shown.py": mixin,
                        "models.py": f"from shown import Shown\n{model}\n    {field}\n",
                    },
                    "app.py",
                    f"""
                    from flask import Flask, jsonify
                    from models import User
                    app = Flask(__name__)
                    @app.get("/users/<int:key>")
                    def show(key):
                        return jsonify(User.query.get(key).{call})
                    """,
                    *expected,
                )

    def test_own_methods_of_a_model(self):
        for body, expected in (
            ('return {"id": self.id, "email": self.email}', ()),
            (
                'return {"id": self.id, "hash": self.hashed_password}',
                ((EXPOSED, "found", 8),),
            ),
            (
                "return {c.name: getattr(self, c.name) for c in self.__table__.columns}",
                ((EXPOSED, "found", 8),),
            ),
            (
                "return {c.name: getattr(self, c.name) for c in self.__table__.columns"
                ' if c.name != "hashed_password"}',
                (),
            ),
            (
                "return {c.name: getattr(self, c.name) for c in self.__table__.columns"
                " if c.name not in SECRET}",
                ((EXPOSED, "check", 8),),
            ),
        ):
            with self.subTest(body):
                method = f"\n    def to_dict(self):\n        {body}\n"
                self.found(
                    {"models.py": SQLALCHEMY + method},
                    "app.py",
                    """
                    from flask import Flask, jsonify
                    from models import User
                    app = Flask(__name__)
                    @app.get("/users/<int:key>")
                    def show(key):
                        user = User.query.get(key)
                        print(user)
                        return jsonify(user.to_dict())
                    """,
                    *expected,
                )

    def test_named_fields_are_silent(self):
        self.found(
            self.BASE,
            "app.py",
            """
            from flask import Flask, jsonify, request
            from flask_login import current_user, login_required

            from models import User, session

            app = Flask(__name__)
            ALLOWED = {"name", "email"}


            @app.post("/register")
            def register():
                data = request.get_json()
                user = User(email=data["email"], name=data.get("name"))
                session.add(user)
                session.commit()
                return jsonify(id=user.id)


            @app.put("/me")
            @login_required
            def me():
                for key, value in request.json.items():
                    if key in ALLOWED:
                        setattr(current_user, key, value)
                session.commit()
                return "", 204
            """,
        )

    def test_upload(self):
        self.found(
            {},
            "app.py",
            """
            import os
            import uuid

            from flask import Flask, request
            from werkzeug.utils import secure_filename

            app = Flask(__name__)
            app.config["MAX_CONTENT_LENGTH"] = 5_000_000
            ALLOWED = {"png", "jpg"}


            @app.post("/bad")
            def bad():
                file = request.files["file"]
                file.save(os.path.join("static/uploads", secure_filename(file.filename)))
                return "", 204


            @app.post("/good")
            def good():
                file = request.files["file"]
                ending = file.filename.rsplit(".", 1)[-1].lower()
                if ending not in ALLOWED:
                    return "", 400
                file.save(os.path.join("static/uploads", f"{uuid.uuid4()}.{ending}"))
                return "", 204
            """,
            (UPLOAD, "found", 15),
        )


class FastApi(Case):
    BASE = {"models.py": SQLALCHEMY}

    def test_body_model_with_a_role(self):
        self.found(
            self.BASE,
            "main.py",
            """
            from fastapi import Depends, FastAPI
            from pydantic import BaseModel
            from sqlalchemy.orm import Session

            from models import User
            from database import get_db

            app = FastAPI()


            class UserIn(BaseModel):
                email: str
                name: str
                is_admin: bool = False


            class UserOut(BaseModel):
                id: int
                email: str


            @app.post("/users", response_model=UserOut)
            def create(data: UserIn, db: Session = Depends(get_db)):
                user = User(**data.model_dump())
                db.add(user)
                db.commit()
                return user


            @app.get("/users")
            def everybody(db: Session = Depends(get_db)):
                return db.query(User).all()


            @app.get("/safe", response_model=list[UserOut])
            def safe(db: Session = Depends(get_db)):
                return db.query(User).all()
            """,
            (DECIDES, "check", 24),
            (EXPOSED, "found", 32),
        )

    def test_annotated_users_and_aliases(self):
        self.found(
            {
                **self.BASE,
                "deps.py": """
                from typing import Annotated
                from fastapi import Depends
                from models import User

                def current_user() -> User: ...
                def current_superuser() -> User: ...

                CurrentUser = Annotated[User, Depends(current_user)]
                Superuser = Annotated[User, Depends(current_superuser)]
                """,
            },
            "main.py",
            """
            from typing import Annotated
            from fastapi import Depends, FastAPI
            from sqlalchemy import insert, update
            from deps import CurrentUser, Superuser, current_user
            from models import User

            app = FastAPI()

            @app.post("/one")
            def one(user: Annotated[User, Depends(current_user)], db=Depends()) -> dict:
                db.execute(insert(User).values(is_admin=user.is_admin, name=user.name))
                return {}

            @app.post("/two")
            def two(user: CurrentUser, fields: dict, db=Depends()) -> dict:
                db.execute(update(User).where(User.id == user.id).values(**fields))
                return {}

            @app.post("/three")
            def three(user: Superuser, fields: dict, db=Depends()) -> dict:
                db.execute(update(User).where(User.id == 1).values(**fields))
                return {}
            """,
            (DECIDES, "check", 16),
        )

    def test_body_model_without_protected_fields_is_silent(self):
        self.found(
            self.BASE,
            "main.py",
            """
            from fastapi import Depends, FastAPI
            from pydantic import BaseModel

            from models import User
            from database import get_db

            app = FastAPI()


            class UserIn(BaseModel):
                email: str
                name: str


            @app.post("/users")
            def create(data: UserIn, db=Depends(get_db)) -> dict:
                user = User(**data.dict())
                db.add(user)
                db.commit()
                return {"id": user.id, "email": user.email}
            """,
        )


class Django(Case):
    BASE = {"shop/__init__.py": "", "shop/models.py": DJANGO}

    def test_views(self):
        self.found(
            {
                **self.BASE,
                "shop/urls.py": """
                from django.urls import path
                from . import views
                urlpatterns = [
                    path("me", views.me),
                    path("notes", views.add_note),
                    path("members", views.members),
                ]
                """,
            },
            "shop/views.py",
            """
            import json

            from django.contrib.auth.decorators import login_required
            from django.http import JsonResponse

            from .models import Member, Note


            @login_required
            def me(request):
                data = json.loads(request.body)
                Member.objects.filter(pk=request.user.pk).update(**data)
                return JsonResponse({})


            @login_required
            def add_note(request):
                Note.objects.create(title=request.POST["title"], owner_id=request.POST["owner"])
                return JsonResponse({})


            def members(request):
                return JsonResponse({"all": list(Member.objects.values())})
            """,
            (DECIDES, "check", 12),
            (DECIDES, "check", 18),
            (EXPOSED, "found", 23),
        )

    def test_all_fields_of_a_serializer(self):
        self.found(
            self.BASE,
            "shop/serializers.py",
            """
            from rest_framework import serializers

            from .models import Member


            class Open(serializers.ModelSerializer):
                class Meta:
                    model = Member
                    fields = "__all__"


            class Closed(serializers.ModelSerializer):
                class Meta:
                    model = Member
                    fields = ["id", "nickname"]
            """,
            (EXPOSED, "check", 9),
        )

    def test_generic_views(self):
        base = {
            **self.BASE,
            "shop/serializers.py": """
            from rest_framework import serializers
            from .models import Member, Note

            class Everything(serializers.ModelSerializer):
                class Meta:
                    model = Member
                    fields = "__all__"
                    extra_kwargs = {"password": {"write_only": True}}

            class Narrow(serializers.ModelSerializer):
                password = serializers.CharField(write_only=True)
                class Meta:
                    model = Member
                    fields = ("id", "nickname", "password", "is_staff")
                    read_only_fields = ("is_staff",)

            class Shown(serializers.ModelSerializer):
                class Meta:
                    model = Member
                    fields = ["id", "password"]

            class NoteFields(serializers.ModelSerializer):
                class Meta:
                    model = Note
                    fields = ["id", "title", "owner"]
            """,
        }
        self.found(
            base,
            "shop/views.py",
            """
            from rest_framework import generics, permissions, viewsets
            from .models import Member, Note
            from . import serializers
            from .serializers import Everything, Narrow, NoteFields, Shown

            class Me(generics.UpdateAPIView):
                queryset = Member.objects.all()
                serializer_class = Everything
                permission_classes = [permissions.IsAuthenticated]

            class Other(generics.RetrieveUpdateAPIView):
                queryset = Member.objects.all()
                serializer_class = Narrow

            class List(generics.ListAPIView):
                queryset = Member.objects.all()
                serializer_class = Shown

            class Notes(viewsets.ModelViewSet):
                queryset = Note.objects.all()
                serializer_class = NoteFields
            """,
            (DECIDES, "check", 7),
            (EXPOSED, "check", 20),
            (DECIDES, "check", 25),
        )

    def test_forms_show_nothing(self):
        self.found(
            self.BASE,
            "shop/forms.py",
            """
            from django.contrib.auth.forms import UserChangeForm
            from .models import Member

            class ChangeMember(UserChangeForm):
                class Meta(UserChangeForm.Meta):
                    model = Member
                    fields = ("nickname", "password", "is_staff")
            """,
        )

    def test_views_of_administrators_are_silent(self):
        base = {
            **self.BASE,
            "shop/serializers.py": """
            from rest_framework import serializers
            from .models import Member

            class Everything(serializers.ModelSerializer):
                class Meta:
                    model = Member
                    exclude = ["password", "api_token"]
            """,
        }
        self.found(
            base,
            "shop/views.py",
            """
            from rest_framework import permissions, viewsets
            from .models import Member
            from .serializers import Everything

            class Members(viewsets.ModelViewSet):
                queryset = Member.objects.all()
                serializer_class = Everything
                permission_classes = [permissions.IsAdminUser]
            """,
        )

    def test_named_fields_are_silent(self):
        self.found(
            {
                **self.BASE,
                "shop/urls.py": """
                from django.urls import path
                from . import views
                urlpatterns = [path("notes", views.add_note), path("members", views.members)]
                """,
            },
            "shop/views.py",
            """
            from django.contrib.auth.decorators import login_required
            from django.http import JsonResponse

            from .models import Member, Note


            @login_required
            def add_note(request):
                Note.objects.create(title=request.POST["title"], owner=request.user)
                return JsonResponse({})


            def members(request):
                return JsonResponse({"all": list(Member.objects.values("id", "nickname"))})
            """,
        )


class Keys(Case):
    """The visitor chooses the names of the fields as well."""

    BASE = {"models/user.js": MONGOOSE_USER}
    START = """
            const app = require("express")();
            const User = require("./models/user");
            const auth = require("./auth");
            app.patch("/me", auth, async (req, res) => {
              const user = await User.findById(req.user.id);
"""
    END = """
              await user.save();
              res.sendStatus(204);
            });
"""

    def test_loops_over_the_body(self):
        for loop in (
            "Object.keys(req.body).forEach((key) => { user[key] = req.body[key]; });",
            "for (const key in req.body) user[key] = req.body[key];",
            "for (const [key, value] of Object.entries(req.body)) user[key] = value;",
            "Object.assign(user, req.body);",
            "user.set(req.body);",
        ):
            with self.subTest(loop):
                text = f"{self.START}              {loop}{self.END}"
                self.found(self.BASE, "app.js", text, (DECIDES, "check", 6))

    def test_loops_over_allowed_names_are_silent(self):
        for loop in (
            """const allowed = ["name", "email"];
              const names = Object.keys(req.body);
              if (!names.every((name) => allowed.includes(name))) return res.sendStatus(400);
              names.forEach((name) => (user[name] = req.body[name]));""",
            """for (const name of ["name", "email"]) user[name] = req.body[name];""",
            """const allowed = ["name", "email"];
              for (const key of Object.keys(req.body)) {
                if (allowed.includes(key)) user[key] = req.body[key];
              }""",
            """const allowed = new Set(["name", "email"]);
              Object.keys(req.body).filter((key) => allowed.has(key))
                .forEach((key) => { user[key] = req.body[key]; });""",
            """delete req.body.isAdmin;
              delete req.body.password;
              Object.assign(user, req.body);""",
            """const { isAdmin, password, ...rest } = req.body;
              Object.assign(user, rest);""",
        ):
            with self.subTest(loop):
                self.found(
                    self.BASE, "app.js", f"{self.START}              {loop}{self.END}"
                )


class Sql(Case):
    JS = {
        "db.js": """
        const { Pool } = require("pg");
        const pool = new Pool();
        pool.query("CREATE TABLE people (id serial, name text, password_hash text, role text)");
        module.exports = pool;
        """
    }
    PY = {
        "store.py": """
        import os
        import sqlite3

        def connect():
            return sqlite3.connect(os.environ["DATABASE"])
        """
    }

    def test_script(self):
        self.found(
            self.JS,
            "app.js",
            """
            const app = require("express")();
            const pool = require("./db");
            app.patch("/people/:id", async (req, res) => {
              for (const name of Object.keys(req.body)) {
                await pool.query(`UPDATE people SET ${name} = $1 WHERE id = $2`, [req.body[name], req.params.id]);
              }
              res.sendStatus(204);
            });
            app.post("/people", async (req, res) => {
              const { name, role } = req.body;
              await pool.query("INSERT INTO people (name, role) VALUES ($1, $2)", [name, role]);
              res.sendStatus(204);
            });
            app.get("/people", async (req, res) => {
              const { rows } = await pool.query("SELECT * FROM people");
              res.json(rows);
            });
            app.get("/names", async (req, res) => {
              const { rows } = await pool.query("SELECT id, name FROM people");
              res.json(rows);
            });
            app.post("/names", async (req, res) => {
              await pool.query("INSERT INTO people (name, role) VALUES ($1, 'user')", [req.body.name]);
              res.sendStatus(204);
            });
            """,
            (DECIDES, "check", 5),
            (DECIDES, "check", 11),
            (EXPOSED, "found", 16),
        )

    def test_python_where_only_queries_name_the_columns(self):
        self.found(
            self.PY,
            "app.py",
            """
            from flask import Flask, abort, request
            from store import connect

            app = Flask(__name__)
            app.secret_key = "only for tests"

            @app.post("/login")
            def login():
                query = "SELECT id, password_hash FROM people WHERE email = ?"
                row = connect().execute(query, (request.form["email"],)).fetchone()
                return {"id": row["id"]}

            @app.get("/people/<int:key>")
            def person(key):
                row = connect().execute("SELECT * FROM people WHERE id = ?", (key,)).fetchone()
                if row is None:
                    abort(404)
                return dict(row)
            """,
            (EXPOSED, "found", 18),
        )


class Nest(Case):
    BASE = {
        "src/user.entity.ts": """
        import { Column, Entity, PrimaryGeneratedColumn } from "typeorm";
        @Entity()
        export class User {
          @PrimaryGeneratedColumn() id: number;
          @Column() email: string;
          @Column() passwordHash: string;
          @Column({ default: "user" }) role: string;
        }
        """,
        "src/users.service.ts": """
        import { Injectable } from "@nestjs/common";
        import { InjectRepository } from "@nestjs/typeorm";
        import { Repository } from "typeorm";
        import { User } from "./user.entity";
        @Injectable()
        export class UsersService {
          constructor(@InjectRepository(User) private readonly userRepository: Repository<User>) {}
          findAll() { return this.userRepository.find(); }
          change(id: number, fields: any) { return this.userRepository.update(id, fields); }
        }
        """,
    }

    def controller(self, kind):
        return f"""
            import {{ Body, Controller, Get, Param, Patch, UseGuards }} from "@nestjs/common";
            import {{ UsersService }} from "./users.service";
            import {{ AuthGuard }} from "./auth.guard";
            class Open {{ email: string; role: string; }}
            class Closed {{ email: string; }}
            @Controller("users")
            export class UsersController {{
              constructor(private readonly usersService: UsersService) {{}}
              @UseGuards(AuthGuard) @Patch(":id")
              async change(@Param("id") id: string, @Body() body: {kind}) {{
                await this.usersService.change(+id, body);
              }}
            }}
            """

    def test_body_with_a_role(self):
        for kind in ("any", "Open"):
            with self.subTest(kind):
                result = scan(
                    {**self.BASE, "src/users.controller.ts": self.controller(kind)}
                )
                mine = [(e["class"], e["path"], e["line"]) for e in result["entries"]]
                self.assertEqual(mine, [(DECIDES, "src/users.service.ts", 9)])

    def test_type_without_a_role_stops_nothing_at_run_time(self):
        for pipe in (
            "",
            "new ValidationPipe()",
            "new ValidationPipe({ transform: true })",
        ):
            with self.subTest(pipe):
                result = scan(
                    {
                        **self.BASE,
                        "src/main.ts": self.main(pipe),
                        "src/users.controller.ts": self.controller("Closed"),
                    }
                )
                mine = [(e["class"], e["certainty"]) for e in result["entries"]]
                self.assertEqual(mine, [(DECIDES, "check")])

    def test_body_without_a_role_is_silent(self):
        pipe = "new ValidationPipe({ whitelist: true })"
        base = {**self.BASE, "src/main.ts": self.main(pipe)}
        self.found(base, "src/users.controller.ts", self.controller("Closed"))

    @staticmethod
    def main(pipe):
        return f"""
            import {{ ValidationPipe }} from "@nestjs/common";
            import {{ NestFactory }} from "@nestjs/core";
            import {{ AppModule }} from "./app.module";
            async function start() {{
              const app = await NestFactory.create(AppModule);
              app.useGlobalPipes({pipe});
              await app.listen(3000);
            }}
            start();
            """

    def test_controller_for_administrators_is_silent(self):
        text = self.controller("Open").replace(
            '@Controller("users")', '@Controller("users")\n            @AdminOnly()'
        )
        self.assertIn("@AdminOnly()", text)
        self.found(self.BASE, "src/users.controller.ts", text)

    def test_interceptor_for_the_whole_app(self):
        interceptor = """
            import { CallHandler, ExecutionContext, NestInterceptor } from "@nestjs/common";
            import { map, tap } from "rxjs/operators";
            const hidden = new Set(["passwordHash"]);
            export class Clean implements NestInterceptor {
              intercept(context: ExecutionContext, next: CallHandler) {
                return next.handle().pipe(CHANGE((body) => {
                  for (const key of Object.keys(body)) if (hidden.has(key)) delete body[key];
                  return body;
                }));
              }
            }
            """
        main = """
            import { NestFactory } from "@nestjs/core";
            import { Clean } from "./clean";
            import { UsersController } from "./users.controller";
            async function start() {
              const app = await NestFactory.create({ controllers: [UsersController] });
              app.useGlobalInterceptors(new Clean());
            }
            start();
            """
        controller = """
            import { Controller, Get } from "@nestjs/common";
            import { UsersService } from "./users.service";
            @Controller("users")
            export class UsersController {
              constructor(private readonly usersService: UsersService) {}
              @Get() all() { return this.usersService.findAll(); }
            }
            """
        seen = ((EXPOSED, "found", 6),)
        logs = interceptor.replace("delete body[key]", "console.log(key)")
        helper = interceptor.replace(
            "export class",
            """function strip(body) {
              for (const key of Object.keys(body)) {
                if (hidden.has(key)) delete body[key]; else strip(body[key]);
              }
              return body;
            }
            export class""",
        ).replace(
            "for (const key of Object.keys(body)) if (hidden.has(key)) delete body[key];\n                  return body;",
            "return strip(body);",
        )
        self.assertIn("return strip(body)", helper)
        copies = helper.replace(
            "return strip(body);",
            """return Object.keys(body).reduce((left, key) => {
                    if (!hidden.has(key)) left[key] = body[key];
                    return left;
                  }, {});""",
        )
        copies = (
            copies[: copies.index("function strip")]
            + copies[copies.index("export class") :]
        )
        self.assertNotIn("delete", copies)
        whole = copies.replace("if (!hidden.has(key)) left", "left")
        self.assertNotEqual(whole, copies)
        for change, text, expected in (
            ("map", interceptor, ()),
            ("map", helper, ()),
            ("map", copies, ()),
            ("map", copies.replace("!hidden.has(key)", 'key !== "passwordHash"'), ()),
            ("map", whole, seen),
            ("map", copies.replace("!hidden.has(key)", "body[key] != null"), seen),
            ("tap", interceptor, seen),
            ("map", logs, seen),
        ):
            with self.subTest(change, expected=len(expected)):
                base = {
                    **self.BASE,
                    "src/main.ts": main,
                    "src/clean.ts": text.replace("CHANGE", change),
                }
                self.found(base, "src/users.controller.ts", controller, *expected)

    def test_excluded_fields_are_silent(self):
        entity = self.BASE["src/user.entity.ts"].replace(
            "@Column() passwordHash", "@Column() @Exclude() passwordHash"
        )
        service = self.BASE["src/users.service.ts"].replace(
            "findAll()",
            "add() { return this.userRepository.save(this.userRepository.create({})); }\n findAll()",
        )
        self.assertIn("@Exclude()", entity)
        self.found(
            {"src/user.entity.ts": entity, "src/users.service.ts": service},
            "src/users.controller.ts",
            """
            import { Controller, Get, Post } from "@nestjs/common";
            import { UsersService } from "./users.service";
            @Controller("users")
            export class UsersController {
              constructor(private readonly usersService: UsersService) {}
              @Get() all() { return this.usersService.findAll(); }
              @Post() add() { return this.usersService.add(); }
            }
            """,
        )

    def test_the_type_of_a_repository_counts_and_not_its_name(self):
        service = self.BASE["src/users.service.ts"].replace("userRepository", "store")
        self.assertIn("private readonly store: Repository<User>", service)
        base = {**self.BASE, "src/users.service.ts": service}
        result = scan({**base, "src/users.controller.ts": self.controller("Open")})
        mine = [(e["class"], e["path"], e["line"]) for e in result["entries"]]
        self.assertEqual(mine, [(DECIDES, "src/users.service.ts", 9)])

    def test_answer(self):
        self.found(
            self.BASE,
            "src/users.controller.ts",
            """
            import { Controller, Get } from "@nestjs/common";
            import { UsersService } from "./users.service";
            @Controller("users")
            export class UsersController {
              constructor(private readonly usersService: UsersService) {}
              @Get()
              async all() { return this.usersService.findAll(); }
            }
            """,
            (EXPOSED, "found", 7),
        )


class Others(Case):
    def test_trpc(self):
        self.found(
            NEXT,
            "server/users.ts",
            """
            import { z } from "zod";
            import { db } from "../lib/db";
            import { protectedProcedure, adminProcedure, router } from "./trpc";
            export const users = router({
              change: protectedProcedure
                .input(z.object({ name: z.string(), role: z.enum(["USER", "ADMIN"]) }))
                .mutation(({ ctx, input }) =>
                  db.user.update({ where: { id: ctx.session.user.id }, data: input })),
              rename: protectedProcedure
                .input(z.object({ name: z.string() }))
                .mutation(({ ctx, input }) =>
                  db.user.update({ where: { id: ctx.session.user.id }, data: input })),
              setRole: adminProcedure
                .input(z.object({ id: z.string(), role: z.enum(["USER", "ADMIN"]) }))
                .mutation(({ input }) =>
                  db.user.update({ where: { id: input.id }, data: { role: input.role } })),
            });
            """,
            (DECIDES, "check", 8),
            (EXPOSED, "found", 8),
            (EXPOSED, "found", 12),
            (EXPOSED, "check", 16),
        )

    def test_remix(self):
        self.found(
            NEXT,
            "app/routes/profile.tsx",
            """
            import { db } from "../../lib/db";
            import { json } from "@remix-run/node";
            export async function action({ request }) {
              const form = await request.formData();
              await db.user.create({ data: Object.fromEntries(form) });
              return json({ ok: true });
            }
            export async function loader({ params }) {
              const user = await db.user.findUnique({ where: { id: params.id } });
              return json({ user });
            }
            """,
            (DECIDES, "check", 5),
            (EXPOSED, "found", 10),
        )

    def test_sequelize(self):
        base = {
            "models/account.js": """
            const { DataTypes } = require("sequelize");
            const sequelize = require("../db");
            const Account = sequelize.define("Account", {
              email: DataTypes.STRING,
              password: DataTypes.STRING,
              isAdmin: { type: DataTypes.BOOLEAN, defaultValue: false },
            });
            module.exports = Account;
            """
        }
        self.found(
            base,
            "app.js",
            """
            const app = require("express")();
            const Account = require("./models/account");
            app.post("/accounts", async (req, res) => {
              const account = await Account.create(req.body);
              res.json({ id: account.id });
            });
            app.post("/safe", async (req, res) => {
              await Account.create(req.body, { fields: ["email", "password"] });
              res.sendStatus(204);
            });
            app.get("/accounts", async (req, res) => {
              res.json(await Account.findAll({ attributes: { exclude: ["password"] } }));
            });
            app.get("/all", async (req, res) => {
              res.json(await Account.findAll());
            });
            """,
            (DECIDES, "check", 4),
            (EXPOSED, "found", 15),
        )


class Related(Case):
    """What is chosen, taken out or replaced, and how often one record is asked about."""

    BASE = {
        "lib/db.ts": PRISMA_CLIENT,
        "lib/auth.ts": AUTH,
        "prisma/schema.prisma": """
        model Person {
          id       String  @id
          email    String  @unique
          name     String
          password String
          boats    Boat[]
          club     Club?   @relation(fields: [clubId], references: [id])
          clubId   String?
        }
        model Club {
          id       String  @id
          title    String
          payer    Person  @relation(fields: [payerId], references: [id])
          payerId  String
        }
        model Boat {
          id       String  @id
          label    String
          keepers  Person[]
        }
        model Harbour {
          id             String   @id
          title          String
          emailProtected Boolean  @default(true)
          password       String?
        }
        """,
    }
    HEAD = """import { db } from "../lib/db";
import { currentUser } from "../lib/auth";
export async function GET(request, { params }) {
  const me = await currentUser();
"""

    def route(self, body, *expected, more=None):
        text = (
            self.HEAD + textwrap.indent(textwrap.dedent(body).strip(), "  ") + "\n}\n"
        )
        self.found({**self.BASE, **(more or {})}, "app/route.ts", text, *expected)

    def test_related_record_that_is_taken_out(self):
        self.route(
            """
            const person = await db.person.findUnique({
              where: { id: me.id }, include: { club: { include: { payer: true } } },
            });
            const { password, club, ...rest } = person;
            return Response.json({ ...rest, club: { payer: { name: club.payer.name } } });
            """
        )

    def test_related_record_that_stays(self):
        self.route(
            """
            const person = await db.person.findUnique({
              where: { id: me.id }, include: { club: { include: { payer: true } } },
            });
            const { password, ...rest } = person;
            return Response.json(rest);
            """,
            (EXPOSED, "found", 9),
        )

    def test_select_inside_a_choice(self):
        for chosen, expected in (
            ("{ where: { id: me.id }, select: { id: true } }", ()),
            ("true", ((EXPOSED, "found", 8),)),
        ):
            with self.subTest(chosen):
                self.route(
                    f"""
                    const boats = await db.boat.findMany({{
                      include: {{ keepers: me ? {chosen} : undefined }},
                    }});
                    return Response.json(boats);
                    """,
                    *expected,
                )

    def test_field_that_is_set_after_a_spread(self):
        self.route(
            """
            const person = await db.person.findUnique({ where: { id: params.id } });
            return Response.json({ ...person, password: person.password ? "set" : null });
            """
        )

    def test_field_that_only_one_choice_sets(self):
        self.route(
            """
            const person = await db.person.findUnique({ where: { id: params.id } });
            const open = { ...person, name: "x" };
            const shut = { ...person, password: null };
            return Response.json(params.open ? open : shut);
            """,
            (EXPOSED, "check", 8),
        )

    def test_record_of_the_same_kind_that_is_set_after_a_spread(self):
        people = self.BASE["prisma/schema.prisma"].replace(
            "boats    Boat[]", 'chief    Person?  @relation("c")\n  boats    Boat[]', 1
        )
        self.route(
            """
            const person = await db.person.findUnique({
              where: { id: params.id }, include: { chief: true },
            });
            return Response.json({ ...person, chief: null });
            """,
            (EXPOSED, "found", 8),
            more={"prisma/schema.prisma": people},
        )

    def test_columns_of_a_table(self):
        base = {
            "db/schema.ts": """
            import { pgTable, text } from "drizzle-orm/pg-core";
            export const users = pgTable("users", {
              id: text("id"), email: text("email"), passwordHash: text("password_hash"),
            });
            """,
            "db/index.ts": """
            import { drizzle } from "drizzle-orm/node-postgres";
            export const db = drizzle(process.env.DATABASE_URL);
            """,
        }
        for chosen, expected in (
            ("getTableColumns(users)", ((EXPOSED, "found", 7),)),
            ("unknown(users)", ((EXPOSED, "found", 7),)),
            ("rest", ()),
        ):
            with self.subTest(chosen):
                self.found(
                    base,
                    "app/route.ts",
                    f"""
                    import {{ getTableColumns }} from "drizzle-orm";
                    import {{ unknown }} from "somewhere";
                    import {{ db }} from "../db";
                    import {{ users }} from "../db/schema";
                    const {{ passwordHash, ...rest }} = getTableColumns(users);
                    export async function GET() {{
                      return Response.json(await db.select({chosen}).from(users));
                    }}
                    """,
                    *expected,
                )

    def test_secret_of_a_thing_is_asked_once(self):
        body = """
        const all = await db.harbour.findMany();
        return Response.json(all);
        """
        other = (
            self.HEAD + textwrap.indent(textwrap.dedent(body).strip(), "  ") + "\n}\n"
        )
        files = {**self.BASE, "app/a/route.ts": other.replace("../lib", "../../lib")}
        files["app/route.ts"] = other
        entries = scan(files)["entries"]
        self.assertEqual(
            [(e["class"], e["certainty"]) for e in entries], [(EXPOSED, "check")]
        )
        places = {(s["path"], s["line"]) for s in entries[0]["steps"]}
        self.assertLessEqual({("app/route.ts", 6), ("app/a/route.ts", 6)}, places)

    def test_trpc_that_only_counts_who_is_signed_in(self):
        for before, expected in (
            ("if (ctx.user) count(ctx.user);", ((EXPOSED, "check", 11),)),
            ("if (!ctx.user) throw new Error();", ()),
            ("if (!ctx.session || !ctx.user) throw new Error();", ()),
            ("if (ctx.user === null) throw new Error();", ()),
            ('if (ctx.user?.role !== "member") throw new Error();', ()),
            (
                'if (ctx.user?.role === "guest") throw new Error();',
                ((EXPOSED, "check", 11),),
            ),
            ('if (ctx.mode !== "auth") throw new Error();', ((EXPOSED, "check", 11),)),
        ):
            with self.subTest(before):
                self.found(
                    self.BASE,
                    "server/harbours.ts",
                    f"""
                    import {{ initTRPC }} from "@trpc/server";
                    import {{ db }} from "../lib/db";
                    const t = initTRPC.context().create();
                    const some = t.procedure.use(({{ ctx, next }}) => {{
                      {before}
                      return next();
                    }});
                    export const harbours = t.router({{
                      all: some.query(async () => {{
                        const rows = await db.harbour.findMany();
                        return {{ password: rows[0].password }};
                      }}),
                    }});
                    """,
                    *expected,
                )

    def test_trpc_that_asks_for_a_sign_in(self):
        self.found(
            self.BASE,
            "server/harbours.ts",
            """
            import { initTRPC, TRPCError } from "@trpc/server";
            import { db } from "../lib/db";
            const t = initTRPC.context().create();
            const signedIn = t.procedure.use(({ ctx, next }) => {
              if (!ctx.user) throw new TRPCError({ code: "UNAUTHORIZED" });
              return next({ ctx: { user: ctx.user } });
            });
            export const harbours = t.router({
              shown: signedIn.query(async ({ input }) => {
                const row = await db.harbour.findUnique({ where: { id: input.id } });
                return { ...row, password: input.edit ? row.password : null };
              }),
              whole: signedIn.query(async ({ input }) => {
                const row = await db.harbour.findUnique({ where: { id: input.id } });
                return row;
              }),
            });
            """,
            (EXPOSED, "check", 15),
        )


class Logs(Case):
    HELPER = """
    export async function quietly(what: string, id: string, work: () => Promise<void>) {
      try {
        await work();
      } catch (e) {
        console.error("Not sent", what, id, e instanceof Error ? e.message : "unknown");
      }
    }
    """

    def test_helper_that_logs_an_id_and_the_text_of_an_error(self):
        text = """
        "use server";
        import { hash } from "bcryptjs";
        import { db } from "../lib/db";
        import { quietly } from "../lib/quietly";
        export async function change(personId: string, form: FormData) {
          const passwordHash = await hash(form.get("password"), 12);
          const person = await db.user.update({ where: { id: personId }, data: { passwordHash } });
          await quietly("mail", personId, async () => {
            await fetch("https://mail.example", { body: JSON.stringify(person.email) });
          });
        }
        """
        self.found({**NEXT, "lib/quietly.ts": self.HELPER}, "app/actions.ts", text)

    def test_what_is_logged(self):
        text = """
        import { db } from "../lib/db";
        import { note } from "../lib/note";
        export async function POST(request) {
          const body = await request.json();
          const user = await db.user.findUnique({ where: { email: body.email } });
          if (!check(body.password, user.passwordHash)) return new Response(null);
          WRITES;
          return new Response(null);
        }
        """
        note = "export function note(what) { console.log(what); }\n"
        for writes, expected in (
            ("console.log(body)", ((EXPOSED, "check", 7),)),
            ("console.log(body.password)", ((EXPOSED, "check", 7),)),
            ("console.log(user)", ((EXPOSED, "found", 7),)),
            ("console.log(user.passwordHash)", ((EXPOSED, "found", 7),)),
            ("console.log(body.refreshToken)", ((EXPOSED, "check", 7),)),
            ("console.log(user.passwordHash.slice(0, 3))", ()),
            ("console.log(user.id, body.email)", ()),
            ("note(user)", ((EXPOSED, "check", 1),)),
            ("note(user.id)", ()),
        ):
            with self.subTest(writes):
                self.found(
                    {**NEXT, "lib/note.ts": note},
                    "app/route.ts",
                    text.replace("WRITES", writes),
                    *expected,
                )


class Robust(Case):
    APP = """
    const app = require("express")();
    const User = require("./models/user");
    app.post("/users", async (req, res) => {
      await User.create(req.body);
      res.sendStatus(204);
    });
    """

    def test_options_of_a_route_that_come_from_a_request(self):
        """The options are read without a function around them."""
        self.found(
            {"models/user.js": MONGOOSE_USER, "app.js": self.APP},
            "other.js",
            """
            const app = require("express")();
            function add(req) {
              app.post("/x", { ...req, a: 1 }, (request, response) => response.end());
              app.post("/y", { ...req.request }, (request, response) => response.end());
            }
            """,
            (DECIDES, "check", 4),
        )

    def test_function_with_much_to_follow_gets_a_second_turn(self):
        calls = "".join(
            f"  use({{ a: {i}, b: [x, {i}] }}, y.z[{i}]);\n" for i in range(90)
        )
        text = f"""
const app = require("express")();
const User = require("./models/user");
app.post("/users", async (req, res) => {{
  const x = req.body.x, y = req.query;
{calls}  await User.create(req.body);
}});
"""
        base = {"models/user.js": MONGOOSE_USER}
        with mock.patch.object(weakness_fields, "MAX_EACH", 200):
            result = scan({**base, "app.js": text})
        self.assertTrue(result["complete"], result["skipped"])
        self.assertEqual([e["class"] for e in result["entries"]], [DECIDES])

    def test_little_memory_costs_time_and_no_results(self):
        files = {"models/user.js": MONGOOSE_USER, "app.js": self.APP}
        with mock.patch.object(weakness_meaning, "MEMORY", -(1024**4)):
            result = scan({**files, "b.js": "function f(a) { return g(a); }\n"})
        self.assertEqual(result["failed"], [])
        self.assertTrue(result["complete"])
        self.assertEqual([e["path"] for e in result["entries"]], ["app.js"])

    def test_entry_with_an_empty_name(self):
        old = "function P() { this.kept = []; this.kept[''] = { a: 1 }; this.kept['*'] = 1; }\n"
        result = scan({"models/user.js": MONGOOSE_USER, "app.js": self.APP + old})
        self.assertTrue(result["complete"])
        self.assertEqual([e["path"] for e in result["entries"]], ["app.js"])

    def test_scopes_asked_of_another_service(self):
        base = {
            "models/user.js": MONGOOSE_USER,
            "models/link.js": """
            const mongoose = require("mongoose");
            const schema = new mongoose.Schema({
              host: String, clientId: String, scopes: String,
            });
            module.exports = mongoose.model("GitHost", schema);
            """,
            "models/grant.js": """
            const mongoose = require("mongoose");
            const schema = new mongoose.Schema({ name: String, scopes: [String] });
            module.exports = mongoose.model("Grant", schema);
            """,
        }
        self.found(
            base,
            "app.js",
            """
            const app = require("express")();
            const GitHost = require("./models/link");
            const Grant = require("./models/grant");
            app.post("/hosts", async (req, res) => {
              await GitHost.create(req.body);
              res.sendStatus(204);
            });
            app.post("/grants", async (req, res) => {
              await Grant.create(req.body);
              res.sendStatus(204);
            });
            """,
            (DECIDES, "check", 9),
        )

    def test_a_function_that_cannot_be_read_costs_only_its_file(self):
        start = weakness_fields.Judge.start

        def fails(judge, path, body):
            if path == "bad.js":
                raise AttributeError("no such thing")
            return start(judge, path, body)

        files = {"models/user.js": MONGOOSE_USER, "app.js": self.APP}
        with mock.patch.object(weakness_fields.Judge, "start", fails):
            result = scan({**files, "bad.js": "function f(a) { return a; }\n"})
        self.assertEqual(result["failed"], [])
        self.assertEqual([e["path"] for e in result["entries"]], ["app.js"])
        self.assertFalse(result["complete"])
        self.assertEqual(result["files"]["partly_examined"], 1)


class Kept(Case):
    """What is kept for later: one client for the server, one record for a request."""

    def test_prisma_client_that_is_kept_between_reloads(self):
        kept = """
        import { PrismaClient } from "@prisma/client";
        const globalForPrisma = globalThis as unknown as { prisma?: PrismaClient };
        export const db = globalForPrisma.prisma ?? new PrismaClient();
        if (process.env.NODE_ENV !== "production") globalForPrisma.prisma = db;
        """
        self.found(
            {**NEXT, "lib/db.ts": kept},
            "app/api/people/route.ts",
            """
            import { db } from "../../../lib/db";
            export async function POST(request: Request) {
              const data = await request.json();
              await db.user.create({ data });
              return Response.json({ ok: true });
            }
            """,
            (DECIDES, "check", 4),
        )

    FLASK = """
    import sqlite3
    from functools import wraps
    from flask import Flask, abort, g, jsonify, session
    app = Flask(__name__)
    SCHEMA = "CREATE TABLE members (id INTEGER, email TEXT, name TEXT, password_hash TEXT)"
    def get_db():
        if "db" not in g:
            g.db = sqlite3.connect("a.db")
        return g.db
    def one(sql, args=()):
        return get_db().execute(sql, args).fetchone()
    def login_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            member = one("SELECT COLUMNS FROM members WHERE id = ?", (session["id"],))
            if member is None:
                abort(401)
            g.member = member
            return view(*args, **kwargs)
        return wrapped
    @app.get("/me")
    @login_required
    def me():
        return jsonify(dict(g.member))
    @app.get("/name")
    @login_required
    def name():
        return jsonify(name=g.member["name"], id=g.member_id)
    """

    def test_record_that_flask_keeps_for_a_request(self):
        for columns, expected in (("*", ((EXPOSED, "found", 24),)), ("id, name", ())):
            with self.subTest(columns):
                self.found(
                    {}, "app.py", self.FLASK.replace("COLUMNS", columns), *expected
                )


class Decided(Case):
    """The server hides the secret, or decides itself who may set a field."""

    def test_secret_that_a_helper_hides(self):
        prisma = """
        model Relay {
          id       Int     @id
          host     String?
          password String?
        }
        """
        text = """
        import Fastify from "fastify";
        import { db } from "./lib/db";
        const app = Fastify();
        function shown(relay) {
          if (!relay) return relay;
          const view = { ...relay, password: relay.password ? "****" : null };
          return without(view, ["host"]);
        }
        function without(view, names) {
          if (!process.env.DEMO) return view;
          const copy = { ...view };
          for (const name of names) copy[name] = null;
          return copy;
        }
        app.get("/relay", async () => {
          const relay = await db.relay.findUnique({ where: { id: 1 } });
          return HOW;
        });
        """
        for how, expected in (
            ("shown(relay)", ()),
            ("relay", ((EXPOSED, "check", 17),)),
        ):
            with self.subTest(how):
                self.found(
                    {"prisma/schema.prisma": prisma, "lib/db.ts": PRISMA_CLIENT},
                    "server.ts",
                    text.replace("HOW", how),
                    *expected,
                )

    def test_field_that_only_an_administrator_changes(self):
        session = """
        import { jwtVerify } from "jose";
        export async function getSession(token) {
          if (!token) return null;
          const { payload } = await jwtVerify(token, process.env.KEY);
          return payload;
        }
        """
        text = """
        import { db } from "../lib/db";
        import { getSession } from "../lib/session";
        export async function PATCH(request) {
          const session = await getSession(request.headers.get("x"));
          if (!session) return new Response(null, { status: 401 });
          const { role, name } = await request.json();
          const changes = {};
          if (TEST) changes.role = role;
          if (name) changes.name = name;
          await db.user.update({ where: { id: session.id }, data: changes });
          return new Response(null);
        }
        """
        for test, expected in (
            ('role && session.role === "admin"', ()),
            ("role", ((DECIDES, "check", 10),)),
        ):
            with self.subTest(test):
                self.found(
                    {**NEXT, "lib/session.ts": session},
                    "app/route.ts",
                    text.replace("TEST", test),
                    *expected,
                )

    def test_other_writes_of_the_same_field_still_count(self):
        self.found(
            NEXT,
            "app/route.ts",
            """
            import { getServerSession } from "next-auth";
            import { db } from "../lib/db";
            export async function PATCH(request) {
              const { user } = await getServerSession();
              const body = await request.json();
              const changes = {};
              if (user.role === "admin") changes.role = body.role;
              await db.user.update({ where: { id: user.id }, data: changes });
              await db.user.update({ where: { id: user.id }, data: { role: body.role } });
              return new Response(null);
            }
            """,
            (DECIDES, "check", 9),
        )

    def test_middleware_is_read_and_not_only_its_name(self):
        text = """
        const app = require("express")();
        const User = require("./models/user");
        const { first } = require("./first");
        app.patch("/people/:id", first, async (req, res) => {
          await User.findByIdAndUpdate(req.params.id, { isAdmin: req.body.isAdmin });
          res.sendStatus(204);
        });
        """
        chief = """
        exports.first = (req, res, next) => {
          if (req.user.role !== "admin") return res.sendStatus(403);
          next();
        };
        """
        counts = """
        exports.first = (req, res, next) => {
          if (req.user.role === "admin") console.log("one of us");
          next();
        };
        """
        nobody = """
        exports.first = (req, res, next) => {
          if (req.user.role === "admin") return next();
          return next(NEXT);
        };
        """
        for files, expected in (
            ({"first.js": nobody.replace("NEXT", "null")}, ((DECIDES, "check", 5),)),
            ({"first.js": nobody.replace("NEXT", "new Error('no')")}, ()),
            ({"first.js": chief}, ()),
            ({"first.js": counts}, ((DECIDES, "check", 5),)),
            ({}, ((DECIDES, "check", 5),)),
        ):
            with self.subTest(files):
                base = {"models/user.js": MONGOOSE_USER, **files}
                self.found(base, "app.js", text, *expected)

    def test_decorator_is_read_and_not_only_its_name(self):
        text = """
        from functools import wraps
        from flask import Flask, abort, request
        from flask_login import current_user
        from models import User, db
        app = Flask(__name__)
        def first(view):
            @wraps(view)
            def inner(*args, **kwargs):
                if current_user.role WRONG "admin":
                    abort(403)
                return view(*args, **kwargs)
            return inner
        @app.post("/people/<int:key>")
        @first
        def change(key):
            person = db.session.get(User, key)
            person.is_admin = request.get_json()["is_admin"]
            db.session.commit()
            return "", 204
        """
        made = "\nfrom flask_sqlalchemy import SQLAlchemy\ndb = SQLAlchemy()\n"
        for wrong, expected in (("!=", ()), ("==", ((DECIDES, "check", 17),))):
            with self.subTest(wrong):
                self.found(
                    {"models.py": SQLALCHEMY + made},
                    "app.py",
                    text.replace("WRONG", wrong),
                    *expected,
                )

    def test_amount_without_a_stored_price(self):
        text = """
        const app = require("express")();
        const stripe = require("stripe")(process.env.KEY);
        app.post("/pay", async (req, res) => {
          const made = await stripe.paymentIntents.create({ amount: req.body.amount });
          res.json({ secret: made.client_secret });
        });
        """
        item = """
        const mongoose = require("mongoose");
        module.exports = mongoose.model("Item", new mongoose.Schema({ price: Number }));
        """
        self.found({}, "app.js", text, (DECIDES, "check", 4))
        self.found({"models/item.js": item}, "app.js", text, (DECIDES, "check", 4))

    def test_price_that_is_only_offered(self):
        base = {
            "models.js": """
            const mongoose = require("mongoose");
            exports.Item = mongoose.model("Item", new mongoose.Schema({ price: Number }));
            exports.Order = mongoose.model("Order", new mongoose.Schema({
              item: String, total: Number, offeredPrice: Number,
            }));
            """
        }
        text = """
        const app = require("express")();
        const { Order } = require("./models");
        app.post("/orders", async (req, res) => {
          await Order.create({ item: req.body.item, FIELD: req.body.price });
          res.sendStatus(204);
        });
        """
        for name, expected in (
            ("offeredPrice", ((DECIDES, "check", 4),)),
            ("total", ((DECIDES, "check", 4),)),
        ):
            with self.subTest(name):
                self.found(base, "app.js", text.replace("FIELD", name), *expected)

    def test_record_that_can_be_moved_to_another_workspace(self):
        text = """
        import { Column, Entity, PrimaryGeneratedColumn } from "typeorm";
        import express from "express";
        import { source } from "./source";
        @Entity()
        export class Recipe {
          @PrimaryGeneratedColumn("uuid") id: string;
          @Column() title: string;
          @Column() FIELD: string;
        }
        class RecipeInput {
          static toEntity(body: any): Recipe {
            const made = new Recipe();
            Object.assign(made, TAKEN);
            return made;
          }
        }
        const without = (body: any) => {
          const { id, FIELD, ...rest } = body;
          return rest;
        };
        const app = express();
        app.put("/recipes/:id", async (req, res) => {
          const recipes = source.getRepository(Recipe);
          const old = await recipes.findOneBy({ id: req.params.id, FIELD: req.user.FIELD });
          recipes.merge(old, RecipeInput.toEntity(req.body));
          await recipes.save(old);
          res.sendStatus(204);
        });
        """
        for field, taken, expected in (
            ("workspaceId", "body", ((DECIDES, "check", 13),)),
            ("workspaceId", "without(body)", ()),
            ("userId", "body", ()),
        ):
            with self.subTest(field=field, taken=taken):
                self.found(
                    {},
                    "recipes.ts",
                    text.replace("FIELD", field).replace("TAKEN", taken),
                    *expected,
                )

    def test_update_of_a_collection_by_its_id(self):
        self.found(
            {},
            "app.js",
            """
            const app = require("express")();
            const PocketBase = require("pocketbase");
            const db = new PocketBase(process.env.HOST);
            app.post("/people", async (req, res) => {
              await db.collection("people").update(req.body, { news: true });
              await db.collection("people").update(req.body.id, req.body);
              res.sendStatus(204);
            });
            """,
            (DECIDES, "check", 6),
        )

    def test_field_that_is_not_loaded(self):
        text = """
        import { Controller, Patch, Req } from "@nestjs/common";
        import { InjectRepository } from "@nestjs/typeorm";
        import { Column, Entity, PrimaryGeneratedColumn, Repository } from "typeorm";
        @Entity()
        export class User {
          @PrimaryGeneratedColumn("uuid") id: string;
          @Column() name: string;
          @Column({ HIDDEN }) passwordHash: string;
        }
        @Controller("users")
        export class UsersController {
          constructor(@InjectRepository(User) private readonly users: Repository<User>) {}
          @Patch("me")
          async rename(@Req() req: any) {
            const user = await this.users.findOneOrFail({ where: { id: req.user.id } });
            user.name = "x";
            return this.users.save(user);
          }
        }
        """
        for hidden, expected in (
            ("select: false", ()),
            ("nullable: true", ((EXPOSED, "found", 17),)),
        ):
            with self.subTest(hidden):
                self.found(
                    {}, "src/users.ts", text.replace("HIDDEN", hidden), *expected
                )

    def test_balance_that_somebody_keeps_for_himself(self):
        self.found(
            {},
            "app.py",
            """
            from flask import Flask, request
            from flask_login import current_user, login_required
            from flask_sqlalchemy import SQLAlchemy
            app = Flask(__name__)
            db = SQLAlchemy(app)
            class Account(db.Model):
                id = db.Column(db.Integer, primary_key=True)
                user_id = db.Column(db.Integer)
                label = db.Column(db.String)
                balance = db.Column(db.Float)
            @app.post("/accounts")
            @login_required
            def add():
                data = request.get_json()
                account = Account(balance=data["balance"], user_id=current_user.id)
                db.session.add(account)
                db.session.commit()
                return "", 204
            """,
        )


class Certain(Case):
    """What is found, and what is only a question."""

    BASE = {
        "models/user.js": """
            const mongoose = require("mongoose");
            module.exports = mongoose.model("User", new mongoose.Schema({
              email: String, passwordHash: String, resetCode: String }));
            """,
    }
    USERS = """
        const router = require("express").Router();
        const User = require("../models/user");
        router.get("/", async (req, res) => {
          res.json(await User.find());
        });
        module.exports = router;
        """
    APP = """
        const express = require("express");
        const app = express();
        app.use("/users", require("./routes/users"));
        app.listen(3000);
        """

    def test_code_that_nothing_loads_is_a_question(self):
        base = {**self.BASE, "index.js": self.APP}
        self.found(base, "routes/users.js", self.USERS, (EXPOSED, "found", 4))
        self.found(base, "routes/old.js", self.USERS, (EXPOSED, "check", 4))
        marked = self.USERS.replace(
            "router.get", "// An example, not used\n        router.get"
        )
        self.found(base, "routes/users.js", marked, (EXPOSED, "check", 5))

    def test_comment_that_only_gives_an_example_changes_nothing(self):
        base = {**self.BASE, "index.js": self.APP}
        for note in ("See https://example.com/users", "Such as a list, for example"):
            with self.subTest(note):
                text = self.USERS.replace(
                    "router.get", f"// {note}\n        router.get"
                )
                self.found(base, "routes/users.js", text, (EXPOSED, "found", 5))

    def test_folder_of_examples_is_a_question(self):
        app = self.APP.replace("./routes", "./examples")
        self.found(
            {**self.BASE, "index.js": app},
            "examples/users.js",
            self.USERS,
            (EXPOSED, "check", 4),
        )

    def test_one_field_that_opens_no_account_is_a_question(self):
        one = """
            const app = require("express")();
            const User = require("./models/user");
            app.get("/me/:id", async (req, res) => {
              const user = await User.findById(req.params.id);
              res.json({ value: user.FIELD });
            });
            """
        for field, certainty in (("passwordHash", "found"), ("resetCode", "check")):
            with self.subTest(field):
                self.found(
                    self.BASE,
                    "app.js",
                    one.replace("FIELD", field),
                    (EXPOSED, certainty, 5),
                )

    def test_settings_in_the_log(self):
        for text, expected in (
            ("`Key: ${!!process.env.STORE_TOKEN}`", ()),
            ("process.env.STORE_TOKEN ? 'yes' : 'no'", ()),
            (
                "process.env.STORE_URL && process.env.STORE_TOKEN",
                ((EXPOSED, "check", 1),),
            ),
        ):
            with self.subTest(text):
                self.found({}, "app.js", f"\nconsole.log({text});\n", *expected)

    def test_helper_that_is_passed_by_name_answers_nobody(self):
        self.found(
            self.BASE,
            "app.js",
            """
            const app = require("fastify")();
            const User = require("./models/user");
            const { queue } = require("./queue");
            function open(user) { return { id: user.id, email: user.email }; }
            async function refresh(user) {
              return queue(user.id, async () => {
                return await User.findById(user.id);
              });
            }
            app.get("/users", async () => {
              const users = await User.find();
              const fresh = await Promise.all(users.map(refresh));
              return fresh.map(open);
            });
            """,
        )

    def test_size_that_a_pipe_checks(self):
        text = """
            import { Controller, ParseFilePipeBuilder, Post, UploadedFile, UseInterceptors } from "@nestjs/common";
            import { FileInterceptor } from "@nestjs/platform-express";
            import { memoryStorage } from "multer";
            @Controller("photos")
            export class PhotosController {
              @Post()
              @UseInterceptors(FileInterceptor("photo", { storage: memoryStorage() }))
              add(@UploadedFile(PIPE) photo) {
                return { size: photo.size };
              }
            }
            """
        pipe = (
            "new ParseFilePipeBuilder().addMaxSizeValidator({ maxSize: 5000 }).build()"
        )
        # By then the whole file is in memory, so it stays a question.
        self.found({}, "app.ts", text.replace("PIPE", pipe), (UPLOAD, "check", 7))
        limited = text.replace(
            "memoryStorage() }", "memoryStorage(), limits: { fileSize: 5000 } }"
        )
        self.assertNotEqual(limited, text)
        self.found({}, "app.ts", limited.replace("PIPE", pipe))
        self.found({}, "app.ts", text.replace("PIPE", '"photo"'), (UPLOAD, "found", 7))


if __name__ == "__main__":
    unittest.main()
