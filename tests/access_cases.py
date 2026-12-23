"""Small fictional apps for test_weakness_access.

##### title|expected results     S, O, R, T and A stand for the classes, ? for a check
=== path of a file
"""

SCRIPT = r"""
##### next open delete|S?
=== app/api/invoices/[id]/route.ts
import { prisma } from "@/lib/prisma";
export async function DELETE(req: Request, { params }: { params: { id: string } }) {
  await prisma.invoice.delete({ where: { id: params.id } });
  return Response.json({ ok: true });
}
=== lib/prisma.ts
import { PrismaClient } from "@prisma/client";
export const prisma = new PrismaClient();
=== app/login/page.tsx
import { getServerSession } from "next-auth";
export default function P() { return <form/> }
##### next session no owner|O?
=== src/app/api/invoices/[id]/route.ts
import { prisma } from "@/lib/prisma";
import { getServerSession } from "next-auth";
export async function GET(req: Request, { params }) {
  const session = await getServerSession(authOptions);
  if (!session) return new Response("no", { status: 401 });
  const invoice = await prisma.invoice.findUnique({ where: { id: params.id } });
  return Response.json(invoice);
}
=== src/lib/prisma.ts
export const prisma = new PrismaClient();
##### next session with owner compare|
=== app/api/invoices/[id]/route.ts
import { prisma } from "@/lib/prisma";
export async function GET(req: Request, { params }) {
  const session = await getServerSession(authOptions);
  if (!session) return new Response("no", { status: 401 });
  const invoice = await prisma.invoice.findUnique({ where: { id: params.id } });
  if (invoice.userId !== session.user.id) return new Response("no", { status: 403 });
  return Response.json(invoice);
}
##### next session tied query|
=== app/api/invoices/[id]/route.ts
export async function GET(req: Request, { params }) {
  const { userId } = await auth();
  if (!userId) return new Response("no", { status: 401 });
  const invoice = await prisma.invoice.findFirst({ where: { id: params.id, userId } });
  return Response.json(invoice);
}
##### session read but not used|S?
=== app/api/invoices/[id]/route.ts
export async function DELETE(req: Request, { params }) {
  const session = await getServerSession(authOptions);
  await prisma.invoice.delete({ where: { id: params.id } });
}
##### helper in other file owner missing|O?
=== app/invoices/actions.ts
"use server";
import { requireUser } from "../../lib/auth";
import { removeInvoice } from "../../lib/invoices";
export async function remove(formData: FormData) {
  const user = await requireUser();
  await removeInvoice(formData.get("id") as string);
}
=== lib/auth.ts
import { auth } from "./next";
export async function requireUser() {
  const session = await auth();
  if (!session?.user) redirect("/login");
  return session.user;
}
=== lib/invoices.ts
import { db } from "./db";
import { invoices } from "./schema";
export async function removeInvoice(id: string) {
  return db.delete(invoices).where(eq(invoices.id, id));
}
=== lib/db.ts
export const db = drizzle(process.env.DATABASE_URL!);
=== lib/schema.ts
export const invoices = pgTable("invoices", { id: uuid("id"), userId: uuid("user_id") });
##### drizzle tied|
=== app/invoices/actions.ts
"use server";
import { invoices } from "../../lib/schema";
export async function remove(id: string) {
  const session = await auth();
  if (!session) throw new Error("no");
  await db.delete(invoices).where(and(eq(invoices.id, id), eq(invoices.userId, session.user.id)));
}
=== lib/schema.ts
export const invoices = pgTable("invoices", { id: uuid("id"), userId: uuid("user_id") });
##### middleware covers|
=== app/api/invoices/route.ts
export async function GET() { return Response.json(await prisma.invoice.findMany()); }
=== middleware.ts
import { withAuth } from "next-auth/middleware";
export default withAuth({});
export const config = { matcher: ["/api/invoices/:path*"] };
##### middleware elsewhere|S?
=== app/api/invoices/route.ts
export async function GET() { return Response.json(await prisma.invoice.findMany()); }
=== middleware.ts
export { default } from "next-auth/middleware";
export const config = { matcher: ["/dashboard/:path*"] };
##### clerk matcher protects dashboard only|S?
=== app/api/orders/route.ts
export async function GET() { return Response.json(await prisma.order.findMany()); }
=== middleware.ts
import { clerkMiddleware, createRouteMatcher } from "@clerk/nextjs/server";
const isProtectedRoute = createRouteMatcher(["/dashboard(.*)"]);
export default clerkMiddleware(async (auth, req) => { if (isProtectedRoute(req)) await auth.protect(); });
export const config = { matcher: ["/((?!_next).*)"] };
##### clerk public list|
=== app/api/orders/route.ts
export async function GET() { return Response.json(await prisma.order.findMany()); }
=== middleware.ts
import { clerkMiddleware, createRouteMatcher } from "@clerk/nextjs/server";
const isPublicRoute = createRouteMatcher(["/", "/sign-in(.*)"]);
export default clerkMiddleware(async (auth, req) => { if (!isPublicRoute(req)) await auth.protect(); });
##### express order of use|S?
=== server.js
const express = require("express");
const { requireAuth } = require("./auth");
const orders = require("./routes/orders");
const notes = require("./routes/notes");
const app = express();
app.use(express.json());
app.use("/api/orders", orders);
app.use(requireAuth);
app.use("/api/notes", notes);
=== auth.js
const jwt = require("jsonwebtoken");
function requireAuth(req, res, next) {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).end();
  try { req.user = jwt.verify(token, process.env.JWT_SECRET); next(); } catch { res.status(401).end(); }
}
module.exports = { requireAuth };
=== routes/orders.js
const router = require("express").Router();
const pool = require("../db");
router.get("/:id", async (req, res) => {
  const { rows } = await pool.query("SELECT * FROM orders WHERE id = $1", [req.params.id]);
  res.json(rows[0]);
});
module.exports = router;
=== routes/notes.js
const router = require("express").Router();
const pool = require("../db");
router.get("/:id", async (req, res) => {
  const { rows } = await pool.query("SELECT * FROM notes WHERE id = $1 AND user_id = $2", [req.params.id, req.user.id]);
  res.json(rows[0]);
});
module.exports = router;
##### express owner missing sql|O?
=== server.js
const app = require("express")();
app.delete("/orders/:id", requireAuth, async (req, res) => {
  await pool.query("DELETE FROM orders WHERE id = $1", [req.params.id]);
  res.end();
});
function requireAuth(req, res, next) { if (!req.session.userId) return res.sendStatus(401); next(); }
##### express token only present|S?
=== server.js
import express from "express"; import passport from "passport";
const app = express();
const guard = (req, res, next) => { if (!req.headers.authorization) return res.sendStatus(401); next(); };
app.get("/users", guard, async (req, res) => { res.json(await User.find()); });
##### express public products|
=== server.js
import express from "express"; import passport from "passport";
const app = express();
app.get("/products", async (req, res) => { res.json(await Product.find()); });
app.post("/login", async (req, res) => { const u = await User.findOne({ email: req.body.email }); });
app.get("/health", (req, res) => res.send("ok"));
##### mongoose member includes|
=== server.ts
import express from "express";
const router = express.Router();
router.put("/projects/:id", passport.authenticate("jwt"), async (req, res) => {
  const project = await Project.findById(req.params.id);
  if (!project.members.includes(req.user._id)) return res.sendStatus(403);
  project.name = req.body.name;
  await project.save();
});
##### mongoose owner missing|O?
=== server.ts
import express from "express";
const router = express.Router();
router.put("/orders/:id", passport.authenticate("jwt"), async (req, res) => {
  const order = await Order.findByIdAndUpdate(req.params.id, req.body);
  res.json(order);
});
##### admin role|
=== server.ts
import express from "express";
const router = express.Router();
router.delete("/users/:id", requireAuth, requireRole("admin"), async (req, res) => { await prisma.user.delete({ where: { id: req.params.id } }); });
##### fastify hook and prefix|S?
=== app.js
import Fastify from "fastify";
import userRoutes from "./users.js";
import openRoutes from "./open.js";
const app = Fastify();
app.register(userRoutes, { prefix: "/users" });
app.register(openRoutes, { prefix: "/orders" });
=== users.js
export default async function (fastify) {
  fastify.addHook("onRequest", async (request, reply) => { await request.jwtVerify(); });
  fastify.get("/me", async (request) => prisma.user.findUnique({ where: { id: request.user.id } }));
}
=== open.js
export default async function routes(fastify, opts) {
  fastify.delete("/:id", async (request, reply) => prisma.order.delete({ where: { id: request.params.id } }));
}
##### hono|O+ S+
=== index.ts
import { Hono } from "hono";
import { jwt } from "hono/jwt";
const app = new Hono();
app.get("/orders", async (c) => c.json(await db.select().from(orders)));
app.use("/api/*", jwt({ secret: "x" }));
app.get("/api/orders/:id", async (c) => { const o = await db.query.orders.findFirst({ where: eq(orders.id, c.req.param("id")) }); return c.json(o); });
app.get("/api/mine", async (c) => { const p = c.get("jwtPayload"); return c.json(await db.query.orders.findMany({ where: eq(orders.userId, p.sub) })); });
export default app;
##### nest|O+ S+
=== orders.controller.ts
import { Controller, Get, Param, UseGuards } from "@nestjs/common";
import { OrdersService } from "./orders.service";
import { JwtAuthGuard } from "./jwt.guard";
@Controller("orders")
export class OrdersController {
  constructor(private readonly orders: OrdersService) {}
  @UseGuards(JwtAuthGuard) @Get(":id") one(@Param("id") id: string) { return this.orders.one(id); }
  @Delete(":id") remove(@Param("id") id: string) { return this.orders.remove(id); }
  @UseGuards(JwtAuthGuard) @Get() all(@CurrentUser() user: User) { return this.orders.all(user.id); }
}
=== orders.service.ts
@Injectable()
export class OrdersService {
  constructor(@InjectRepository(Order) private readonly repo: Repository<Order>, private prisma: PrismaService) {}
  one(id: string) { return this.prisma.order.findUnique({ where: { id } }); }
  remove(id: string) { return this.prisma.order.delete({ where: { id } }); }
  all(userId: string) { return this.prisma.order.findMany({ where: { userId } }); }
}
=== jwt.guard.ts
import { AuthGuard } from "@nestjs/passport";
@Injectable() export class JwtAuthGuard extends AuthGuard("jwt") {}
##### nest global guard and public|
=== app.module.ts
@Module({ providers: [{ provide: APP_GUARD, useClass: JwtAuthGuard }] }) export class AppModule {}
=== c.ts
@Controller("orders") export class C { constructor(private prisma: PrismaService) {}
  @Get() all() { return this.prisma.order.findMany(); }
  @Public() @Get("x") pub() { return this.prisma.order.findMany(); } }
##### supabase user client silent, service flagged|S+
=== app/api/a/route.ts
import { createClient } from "@supabase/supabase-js";
const admin = createClient(process.env.URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
export async function DELETE(req: Request) { const { id } = await req.json(); await admin.from("orders").delete().eq("id", id); }
=== app/api/b/route.ts
import { createServerClient } from "@supabase/ssr";
export async function DELETE(req: Request) { const supabase = createServerClient(process.env.URL!, process.env.ANON!); const { id } = await req.json(); await supabase.from("orders").delete().eq("id", id); }
=== app/api/c/route.ts
import { createClient } from "@supabase/supabase-js";
const admin = createClient(process.env.URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
export async function DELETE(req: Request) { const { data: { user } } = await admin.auth.getUser(token); if (!user) return x; const { id } = await req.json(); await admin.from("orders").delete().eq("id", id).eq("user_id", user.id); }
##### webhook|T
=== app/api/webhooks/pay/route.ts
export async function POST(req: Request) { const event = await req.json(); await prisma.order.update({ where: { id: event.id }, data: { paid: true } }); }
=== app/api/webhooks/stripe/route.ts
export async function POST(req: Request) { const event = stripe.webhooks.constructEvent(await req.text(), headers().get("stripe-signature"), process.env.S); await prisma.order.update({ where: { id: event.id }, data: { paid: true } }); }
##### cron secret|
=== app/api/cleanup/route.ts
export async function GET(req: Request) {
  if (req.headers.get("authorization") !== `Bearer ${process.env.CRON_SECRET}`) return new Response("no", { status: 401 });
  await prisma.order.deleteMany({ where: { old: true } }); }
##### jwt decode|T
=== server.js
const express = require("express"); const jwt = require("jsonwebtoken"); const app = express();
app.get("/me", async (req, res) => { const u = jwt.decode(req.headers.authorization); if (!u) return res.end(); res.json(await User.findById(u.id)); });
##### wrapper hof in project|S+
=== app/api/orders/route.ts
import { withUser } from "@/lib/with";
export const GET = withUser(async (req, ctx, user) => Response.json(await prisma.order.findMany({ where: { userId: user.id } })));
export const DELETE = logged(async (req) => { const { id } = await req.json(); await prisma.order.delete({ where: { id } }); });
function logged(fn) { return async (req, ctx) => { console.log("x"); return fn(req, ctx); }; }
=== lib/with.ts
import { cookies } from "next/headers";
export function withUser(handler) { return async (req, ctx) => {
  const sid = cookies().get("sid")?.value; const session = await prisma.session.findUnique({ where: { id: sid } });
  if (!session) return new Response("no", { status: 401 }); return handler(req, ctx, session.user); }; }
##### pages api|S?
=== pages/api/users.js
export default async function handler(req, res) { if (req.method === "DELETE") { await prisma.user.delete({ where: { id: req.query.id } }); } res.end(); }
=== lib/a.ts
import NextAuth from "next-auth";
##### rate limit forwarded|A?
=== server.js
const app = require("express")(); const attempts = new Map();
app.post("/login", (req, res) => { const ip = req.headers["x-forwarded-for"]; const n = attempts.get(ip) || 0; attempts.set(ip, n + 1); });
##### neighbours need a role|R?
=== routes/groups.js
const router = require("express").Router();
router.post("/groups", requireAuth, requireAdmin, async (req, res) => { await prisma.group.create({ data: { n: 1 } }); });
router.put("/groups/:id", requireAuth, requireAdmin, async (req, res) => { await prisma.group.update({ where: { id: req.params.id } }); });
router.delete("/groups/:id", requireAuth, async (req, res) => { await prisma.group.delete({ where: { id: req.params.id } }); });
router.get("/groups", requireAuth, async (req, res) => { res.json(await prisma.group.findMany()); });
##### guard that only looks|S?
=== app.js
const app = require("express")();
app.use((req, res, next) => { if (req.session.userId) { console.log("hi"); } next(); });
app.get("/orders", async (req, res) => { res.json(await prisma.order.findMany()); });
##### guard with next in the good way|
=== app.js
const app = require("express")();
app.use((req, res, next) => { if (req.session.userId) { next(); } else { res.status(401).end(); } });
app.get("/orders", async (req, res) => { res.json(await prisma.order.findMany()); });
##### middleware loads and places|
=== app.js
const app = require("express")();
app.use(async (req, res, next) => { const me = await User.findById(req.session.userId); if (!me) return res.sendStatus(401); req.body.ownerId = me.id; req.me = me; next(); });
app.get("/orders/:id", async (req, res) => { res.json(await prisma.order.findFirst({ where: { id: req.params.id, ownerId: req.body.ownerId } })); });
app.get("/notes/:id", async (req, res) => { const n = await prisma.note.findUnique({ where: { id: req.params.id } }); if (n.userId !== req.me.id) return res.end(); res.json(n); });
"""

PYTHON = r"""
##### flask open and owner|O+ S+
=== app.py
from flask import Flask, request, session
from flask_login import login_required, current_user
from models import Invoice, db
app = Flask(__name__)
@app.route("/invoices/<int:id>")
@login_required
def one(id):
    invoice = Invoice.query.get_or_404(id)
    return invoice.json()
@app.route("/invoices/<int:id>/delete", methods=["POST"])
def delete(id):
    invoice = Invoice.query.get(id)
    db.session.delete(invoice)
    db.session.commit()
@app.route("/mine/<int:id>")
@login_required
def mine(id):
    invoice = Invoice.query.filter_by(id=id, user_id=current_user.id).first_or_404()
    return invoice.json()
@app.route("/cmp/<int:id>")
@login_required
def cmp(id):
    invoice = Invoice.query.get_or_404(id)
    if invoice.owner != current_user:
        abort(403)
    return invoice.json()
=== models.py
from flask_sqlalchemy import SQLAlchemy
db = SQLAlchemy()
class Invoice(db.Model):
    id = db.Column(db.Integer)
    user_id = db.Column(db.Integer)
##### flask custom decorator and before_request|R? S?
=== app.py
from flask import Flask, session, g, abort
from functools import wraps
import sqlite3
from admin import bp
app = Flask(__name__)
app.register_blueprint(bp, url_prefix="/admin")
def needs(f):
    @wraps(f)
    def inner(*args, **kwargs):
        if not session.get("user_id"):
            abort(401)
        return f(*args, **kwargs)
    return inner
@app.get("/orders")
@needs
def orders():
    return get_db().execute("select * from orders where user_id = ?", (session["user_id"],)).fetchall()
@app.get("/messages")
def messages():
    return get_db().execute("select * from messages").fetchall()
def get_db():
    return sqlite3.connect("x.db")
=== admin.py
from flask import Blueprint, session, redirect
bp = Blueprint("admin", __name__)
@bp.before_request
def check():
    if "user" not in session:
        return redirect("/login")
@bp.post("/orders/clear")
def clear():
    db.execute("delete from orders")
##### flask decorator above the route|S
=== app.py
from flask import Flask
from flask_login import login_required
app = Flask(__name__)
@login_required
@app.route("/messages")
def messages():
    return Message.query.all()
##### fastapi|O+ S?
=== main.py
from fastapi import FastAPI
from routers import notes, open_
app = FastAPI()
app.include_router(notes.router, prefix="/notes")
app.include_router(open_.router)
=== deps.py
from fastapi import Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer
from typing import Annotated
import jwt
oauth2 = OAuth2PasswordBearer(tokenUrl="token")
def get_db():
    yield SessionLocal()
async def get_current_user(token: Annotated[str, Depends(oauth2)], db: Session = Depends(get_db)):
    try:
        payload = jwt.decode(token, SECRET, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(401)
    user = db.get(User, payload["sub"])
    if user is None:
        raise HTTPException(401)
    return user
CurrentUser = Annotated[User, Depends(get_current_user)]
=== routers/__init__.py
=== routers/notes.py
from fastapi import APIRouter, Depends
from deps import CurrentUser, get_db, get_current_user
from models import Note
router = APIRouter()
@router.get("/{note_id}")
def read(note_id: int, user: CurrentUser, db: Session = Depends(get_db)):
    return db.query(Note).filter(Note.id == note_id).first()
@router.delete("/{note_id}")
def remove(note_id: int, user=Depends(get_current_user), db: Session = Depends(get_db)):
    note = db.get(Note, note_id)
    if note.owner_id != user.id:
        raise HTTPException(403)
    db.delete(note)
@router.get("/")
def mine(user: CurrentUser, db: Session = Depends(get_db)):
    return db.scalars(select(Note).where(Note.owner_id == user.id)).all()
=== routers/open_.py
from fastapi import APIRouter, Depends
from deps import oauth2, get_db
router = APIRouter()
@router.get("/orders")
def orders(token: str = Depends(oauth2), db: Session = Depends(get_db)):
    return db.query(Order).all()
=== models.py
class Note(Base):
    id: Mapped[int] = mapped_column(primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
##### fastapi router dependencies|
=== main.py
from fastapi import FastAPI, APIRouter, Depends
app = FastAPI()
router = APIRouter(dependencies=[Depends(get_current_user)])
@router.get("/orders")
def orders(db: Session = Depends(get_db)):
    return db.query(Order).all()
app.include_router(router)
##### django functions|O+ S+
=== shop/urls.py
from django.urls import path
from . import views
urlpatterns = [path("orders/<int:pk>/", views.order), path("orders/<int:pk>/x", views.remove), path("m/<int:pk>", views.mine), path("p/", views.products)]
=== shop/views.py
from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404
from .models import Order, Product
@login_required
def order(request, pk):
    order = get_object_or_404(Order, pk=pk)
    return render(request, "o.html", {"order": order})
def remove(request, pk):
    Order.objects.filter(pk=pk).delete()
@login_required
def mine(request, pk):
    order = get_object_or_404(Order, pk=pk, customer=request.user)
    return render(request, "o.html", {"order": order})
def products(request):
    return render(request, "p.html", {"p": Product.objects.all()})
=== shop/models.py
from django.db import models
class Order(models.Model):
    customer = models.ForeignKey(User, on_delete=models.CASCADE)
class Product(models.Model):
    name = models.CharField()
##### django classes|O+ S+ S+
=== shop/urls.py
from django.urls import path
from .views import *
router = DefaultRouter()
router.register(r"orders", OrderViewSet)
router.register(r"mine", MineViewSet)
urlpatterns = [path("i/<int:pk>", InvoiceDetail.as_view()), path("j/<int:pk>", InvoiceMine.as_view()), path("k/<int:pk>", InvoiceApi.as_view())]
=== shop/views.py
from django.views.generic import DetailView
from django.contrib.auth.mixins import LoginRequiredMixin
from rest_framework import viewsets
from rest_framework.views import APIView
from rest_framework.permissions import IsAuthenticated
from .models import Order, Invoice
class OrderViewSet(viewsets.ModelViewSet):
    queryset = Order.objects.all()
class MineViewSet(viewsets.ModelViewSet):
    permission_classes = [IsAuthenticated]
    def get_queryset(self):
        return Order.objects.filter(customer=self.request.user)
class InvoiceDetail(LoginRequiredMixin, DetailView):
    model = Invoice
class InvoiceMine(LoginRequiredMixin, DetailView):
    model = Invoice
    def get_queryset(self):
        return Invoice.objects.filter(owner=self.request.user)
class InvoiceApi(APIView):
    def delete(self, request, pk):
        invoice = Invoice.objects.get(pk=pk)
        invoice.delete()
=== shop/models.py
from django.db import models
class Order(models.Model):
    customer = models.ForeignKey(User, on_delete=models.CASCADE)
class Invoice(models.Model):
    owner = models.ForeignKey(User, on_delete=models.CASCADE)
##### django default permission|
=== shop/settings.py
REST_FRAMEWORK = {"DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"]}
=== shop/urls.py
from .views import OrderList
urlpatterns = [path("i/", OrderList.as_view())]
=== shop/views.py
class OrderList(APIView):
    def get(self, request):
        return Response(Order.objects.filter(customer=request.user))
##### jwt off, none|T T
=== app.py
import jwt
from flask import Flask, request
app = Flask(__name__)
def user():
    return jwt.decode(request.headers["Authorization"], options={"verify_signature": False})
@app.get("/a")
def a():
    u = user()
    if not u: abort(401)
    return "x"
@app.get("/b")
def b():
    u = jwt.decode(request.cookies["t"], KEY, algorithms=["none", "HS256"])
    return "x"
##### limiter address|A?
=== app.py
from flask import Flask, request
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
limiter = Limiter(get_remote_address, app=app)
##### login by header address|A?
=== app.py
from flask import Flask, request
app = Flask(__name__)
FAILED = {}
def client_ip():
    return request.headers.get("X-Forwarded-For", request.remote_addr).split(",")[0]
@app.post("/login")
def login():
    if FAILED_ATTEMPTS.get(client_ip(), 0) > 5: abort(429)
##### memory store|O+ S+
=== app.py
from flask import Flask, session
app = Flask(__name__)
NOTES = {}
@app.get("/notes/<id>")
def one(id):
    if "user_id" not in session: abort(401)
    return NOTES[id]
@app.delete("/notes/<id>")
def rm(id):
    del NOTES[id]
@app.get("/n/<id>")
def ok(id):
    if "user_id" not in session: abort(401)
    note = NOTES.get(id)
    if note["user_id"] != session["user_id"]: abort(403)
    return note
##### webhook hmac|T
=== app.py
from flask import Flask, request
import hmac, hashlib
app = Flask(__name__)
@app.post("/webhook/a")
def a():
    order = Order.query.get(request.json["id"]); order.paid = True; db.session.commit()
@app.post("/webhook/b")
def b():
    if not hmac.compare_digest(sign(request.data), request.headers["X-Sig"]): abort(400)
    order = Order.query.get(request.json["id"]); order.paid = True; db.session.commit()
"""

SHAPES = r"""
##### prisma user written but not looked for|O?
=== app/api/notes/[id]/route.ts
import { auth } from "@/auth";
export async function PUT(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const session = await auth();
  if (!session?.user) return Response.json({}, { status: 401 });
  const body = await req.json();
  const n = await prisma.note.update({ where: { id }, data: { text: body.text, editedBy: session.user.id } });
  return Response.json(n);
}
##### user id from the body|O?
=== app/api/profile/route.ts
import { auth } from "@/auth";
export async function POST(req: Request) {
  const session = await auth();
  if (!session) return new Response(null, { status: 401 });
  const { userId, name } = await req.json();
  await prisma.user.update({ where: { id: userId }, data: { name } });
  return Response.json({ ok: true });
}
##### early find then check of null|
=== app/api/notes/[id]/route.ts
export async function DELETE(req, { params }) {
  const user = await getCurrentUser();
  if (!user) return new Response(null, { status: 401 });
  const note = await prisma.note.findFirst({ where: { id: params.id, authorId: user.id } });
  if (!note) return new Response(null, { status: 404 });
  await prisma.note.delete({ where: { id: params.id } });
}
##### ownership helper unresolved|
=== app/api/notes/[id]/route.ts
import { assertOwner } from "@acme/access";
export async function DELETE(req, { params }) {
  const user = await requireUser();
  await assertOwner(user, params.id);
  await prisma.note.delete({ where: { id: params.id } });
}
##### express class controller|O? S+
=== src/app.ts
import express from "express";
import { orderRouter } from "./routes";
const app = express();
app.use("/api", orderRouter);
=== src/routes.ts
import { Router } from "express";
import { OrderController } from "./controller";
import { authenticate } from "./auth";
export const orderRouter = Router();
const c = new OrderController();
orderRouter.get("/orders/:id", authenticate, c.show);
orderRouter.delete("/orders/:id", c.remove.bind(c));
=== src/controller.ts
import { OrderService } from "./service";
export class OrderController {
  private service = new OrderService();
  show = async (req: Request, res: Response) => { res.json(await this.service.byId(req.params.id)); };
  async remove(req: Request, res: Response) { await this.service.remove(req.params.id); res.end(); }
}
=== src/service.ts
import { db } from "./db";
export class OrderService {
  async byId(id: string) { const [row] = await db("orders").where({ id }); return row; }
  async remove(id: string) { return db("orders").where("id", id).del(); }
}
=== src/db.ts
import knex from "knex";
export const db = knex({ client: "pg" });
=== src/auth.ts
import jwt from "jsonwebtoken";
export const authenticate = (req, res, next) => {
  const h = req.headers["authorization"];
  jwt.verify(h, process.env.JWT_SECRET!, (err, user) => { if (err) return res.sendStatus(403); req.user = user; next(); });
};
##### sqlite in one file|O+ S+
=== index.js
const express = require("express");
const Database = require("better-sqlite3");
const session = require("express-session");
const db = new Database("app.db");
const app = express();
app.use(session({ secret: process.env.S }));
function mustLogin(req, res, next) { if (!req.session.user) { return res.redirect("/login"); } next(); }
app.get("/messages/:id", mustLogin, (req, res) => { const m = db.prepare("SELECT * FROM messages WHERE id = ?").get(req.params.id); res.json(m); });
app.get("/inbox", mustLogin, (req, res) => { res.json(db.prepare("SELECT * FROM messages WHERE recipient_id = ?").all(req.session.user.id)); });
app.post("/messages/:id/delete", (req, res) => { db.prepare("DELETE FROM messages WHERE id = ?").run(req.params.id); res.end(); });
##### supabase server helper in other file|
=== app/actions.ts
"use server";
import { createClient } from "@/utils/supabase/server";
export async function removeNote(id: string) { const supabase = await createClient(); await supabase.from("notes").delete().eq("id", id); }
=== utils/supabase/server.ts
import { createServerClient } from "@supabase/ssr";
import { cookies } from "next/headers";
export async function createClient() { const store = await cookies(); return createServerClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!, { cookies: { getAll() { return store.getAll(); } } }); }
##### supabase admin helper in other file|S?
=== app/actions.ts
"use server";
import { supabaseAdmin } from "@/lib/admin";
export async function removeNote(id: string) { await supabaseAdmin.from("notes").delete().eq("id", id); }
=== app/remove.tsx
"use client";
import { removeNote } from "./actions";
export const Remove = ({ id }) => <button onClick={() => removeNote(id)}>Remove</button>;
=== lib/admin.ts
import { createClient } from "@supabase/supabase-js";
export const supabaseAdmin = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
=== app/login/page.tsx
import { auth } from "@clerk/nextjs";
##### flask jwt extended|O+ S+
=== app.py
from flask import Flask, request, jsonify
from flask_jwt_extended import jwt_required, get_jwt_identity
from models import Task
app = Flask(__name__)
@app.route("/tasks/<int:task_id>", methods=["PUT"])
@jwt_required()
def update(task_id):
    task = Task.query.get_or_404(task_id)
    task.title = request.json["title"]
    db.session.commit()
@app.route("/tasks", methods=["GET"])
@jwt_required()
def mine():
    return jsonify([t.to_dict() for t in Task.query.filter_by(user_id=get_jwt_identity()).all()])
@app.route("/tasks/<int:task_id>", methods=["DELETE"])
def remove(task_id):
    task = Task.query.get_or_404(task_id)
    db.session.delete(task)
    db.session.commit()
##### fastapi async sqlalchemy|O+
=== main.py
from fastapi import FastAPI, Depends, HTTPException
from sqlalchemy import select
app = FastAPI()
async def current(request: Request):
    user = await decode_session(request.cookies.get("session"))
    if not user:
        raise HTTPException(401)
    return user
@app.get("/invoices/{invoice_id}")
async def show(invoice_id: int, user: User = Depends(current), db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Invoice).where(Invoice.id == invoice_id))
    return result.scalar_one_or_none()
@app.get("/safe/{invoice_id}")
async def safe(invoice_id: int, user: User = Depends(current), db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Invoice).where(Invoice.id == invoice_id, Invoice.user_id == user.id))
    return result.scalar_one_or_none()
##### django function manual check|O?
=== a/urls.py
from . import views
urlpatterns = [path("doc/<int:doc_id>", views.doc), path("own/<int:doc_id>", views.own)]
=== a/views.py
def doc(request, doc_id):
    if not request.user.is_authenticated:
        return redirect("login")
    d = Document.objects.get(id=doc_id)
    return JsonResponse({"t": d.text})
def own(request, doc_id):
    if not request.user.is_authenticated:
        return redirect("login")
    d = request.user.documents.get(id=doc_id)
    return JsonResponse({"t": d.text})
##### drf modelviewset signed no owner|O?
=== a/urls.py
from .views import InvoiceViewSet
router.register("invoices", InvoiceViewSet)
urlpatterns = router.urls
=== a/views.py
from rest_framework import viewsets, permissions
class InvoiceViewSet(viewsets.ModelViewSet):
    queryset = Invoice.objects.all()
    permission_classes = [permissions.IsAuthenticated]
##### dev only and public signup|
=== app.py
from flask import Flask
from flask_login import login_user, login_required
app = Flask(__name__)
@app.post("/register")
def register():
    user = User(email=request.form["email"]); db.session.add(user); db.session.commit(); login_user(user)
@app.get("/blog/<slug>")
def post(slug):
    return Post.query.filter_by(slug=slug).first_or_404().body
##### node sqlite tied|
=== server.js
import express from "express";
import { DatabaseSync } from "node:sqlite";
const db = new DatabaseSync("a.db");
const app = express();
const notes = express.Router();
notes.use((req, res, next) => { if (!req.session.userId) return res.sendStatus(401); next(); });
notes.get("/:id", (req, res) => {
  const note = db.prepare('SELECT id FROM notes WHERE id = ? AND owner_id = ?').get(req.params.id, req.session.userId);
  if (!note) return res.sendStatus(404);
  res.json(note);
});
notes.delete("/:id", (req, res) => { db.prepare('DELETE FROM notes WHERE id = ? AND owner_id = ?').run(req.params.id, req.session.userId); res.end(); });
app.use("/notes", notes);
##### sql user only written|O?
=== server.js
const app = require("express")();
app.put("/orders/:id", requireAuth, async (req, res) => {
  await pool.query("UPDATE orders SET note = $1, updated_by = $2 WHERE id = $3", [req.body.note, req.user.id, req.params.id]); res.end(); });
##### guard from a package learned from siblings|S?
=== server.js
const app = require("express")();
const { gate } = require("@acme/web");
app.put("/orders/:id", gate, async (req, res) => { await prisma.order.update({ where: { id: req.params.id } }); });
app.put("/orders/:id/x", gate, async (req, res) => { await prisma.order.update({ where: { id: req.params.id } }); });
app.delete("/orders/:id", async (req, res) => { await prisma.order.delete({ where: { id: req.params.id } }); });
##### page that only looks whether the record is there|
=== app/(main)/links/[linkId]/page.tsx
import { prisma } from "@/lib/prisma";
import { LinkPage } from "./LinkPage";
export default async function Page({ params }) { const { linkId } = await params;
  const link = await prisma.invoice.findUnique({ where: { id: linkId } });
  if (!link) return null;
  return <LinkPage linkId={linkId} />; }
=== app/(main)/bills/[billId]/page.tsx
import { prisma } from "@/lib/prisma";
export default async function Page({ params }) { const { billId } = await params;
  const bill = await prisma.invoice.findUnique({ where: { id: billId } });
  if (!bill) return null;
  return <Bill bill={bill} />; }
=== app/api/x/route.ts
import { auth } from "@/auth";
export async function GET() { const s = await auth(); if (!s) return new Response("", { status: 401 }); return Response.json(1); }
##### members of the team in the address|O+
=== pages/api/teams/[teamId]/move.ts
import { getServerSession } from "next-auth/next";
export default async function handle(req, res) {
  const session = await getServerSession(req, res, options);
  if (!session) return res.status(401).end();
  const { teamId } = req.query;
  const team = await prisma.team.findUnique({ where: { id: teamId }, include: { users: { where: { userId: session.user.id } } } });
  if (!team || team.users.length === 0) return res.status(403).end();
  await prisma.document.updateMany({ where: { id: { in: req.body.ids }, teamId }, data: { folderId: req.body.folderId } });
  res.json({}); }
=== pages/api/documents/[id]/move.ts
import { getServerSession } from "next-auth/next";
export default async function handle(req, res) {
  const session = await getServerSession(req, res, options);
  if (!session) return res.status(401).end();
  await prisma.document.update({ where: { id: req.query.id }, data: { folderId: req.body.folderId } });
  res.json({}); }
##### groups of routes that a project makes itself|S+
=== server/groups.ts
class RouteGroup {
  constructor(first) { this.first = first; }
  delete(url, ...steps) { this.routes.push({ url, steps: [...this.first, ...steps] }); return this; }
}
class RouteGroups { group(...first) { const made = new RouteGroup(first); return made; } }
export async function adminOnly(ctx, next) { if (!ctx.state.user?.admin) ctx.throw(403, "Admin only"); return next(); }
const groups = new RouteGroups();
export const adminRoutes = groups.group(adminOnly);
export const publicRoutes = groups.group();
=== server/layouts.ts
import { adminRoutes, publicRoutes } from "./groups";
async function remove(ctx) { await prisma.invoice.delete({ where: { id: ctx.params.id } }); ctx.status = 204; }
adminRoutes.delete("/api/invoices/:id", remove);
publicRoutes.delete("/api/open/invoices/:id", remove);
##### role that the neighbours ask for|R? R?
=== server/groups.ts
import express from "express";
const router = express.Router();
function signedIn(req, res, next) { if (!req.session.userId) return res.status(401).end(); next(); }
function adminOnly(req, res, next) { if (!req.session.isAdmin) return res.status(403).end(); next(); }
router.use(signedIn);
router.get("/groups/:id", adminOnly, async (req, res) => res.json(await prisma.group.findUnique({ where: { id: req.params.id } })));
router.post("/groups", adminOnly, async (req, res) => res.json(await prisma.group.create({ data: { name: req.body.name } })));
router.delete("/groups/:id", adminOnly, async (req, res) => res.json(await prisma.group.delete({ where: { id: req.params.id } })));
router.get("/groups", async (req, res) => res.json(await prisma.group.findMany()));
router.post("/groups/:id/apps", async (req, res) => res.json(await prisma.group.update({ where: { id: req.params.id }, data: { apps: req.body.apps } })));
##### file written beside routes with a check|S?
=== server/upload.js
const app = require("express")();
const fs = require("fs");
module.exports = function (secureFnc) {
  app.get("/api/project", secureFnc, (req, res) => res.json(store));
  app.post("/api/project", secureFnc, (req, res) => { store.set(req.body); res.end(); });
  app.get("/api/devices", secureFnc, (req, res) => res.json(store.devices));
  app.post("/api/media", (req, res) => { fs.writeFileSync("/srv/media/" + req.body.name, req.body.data); res.json({}); });
  app.post("/api/restart", (req, res) => { runtime.restart(); res.json({}); });
};
const login = (req, res, next) => { if (!req.session.userId) return res.status(401).end(); next(); };
app.get("/me", login, (req, res) => res.json(1));
##### user as a field of the class around a route|
=== main.py
from fastapi import APIRouter, Depends, HTTPException
from fastapi_utils.cbv import cbv
router = APIRouter()
def get_admin(token: str = Depends(OAuth2PasswordBearer(tokenUrl="/login"))):
    user = read_token(token)
    if not user.is_admin: raise HTTPException(status_code=403)
    return user
class AdminBase:
    user: User = Depends(get_admin)
@cbv(router)
class Invoices(AdminBase):
    @router.delete("/invoices/{key}")
    def remove(self, key: int):
        self.session.delete(self.session.get(Invoice, key))
##### view that hands on to functions with a check|
=== views.py
from django.http import JsonResponse
from django.urls import path
def with_key(view):
    def inner(request, *args, **kwargs):
        try: request.project = Project.objects.get(api_key=request.headers["X-Api-Key"])
        except Project.DoesNotExist: return JsonResponse({}, status=401)
        return view(request, *args, **kwargs)
    return inner
@with_key
def make(request):
    return JsonResponse({"id": Ticket.objects.create(project=request.project).id})
@with_key
def every(request):
    return JsonResponse({"tickets": list(Ticket.objects.filter(project=request.project))})
def tickets(request):
    if request.method == "POST": return make(request)
    return every(request)
urlpatterns = [path("api/tickets/", tickets)]
##### check that is a method of the record|O+
=== models.py
from django.db import models
class Shelf(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    def raise_not_deletable(self, viewer):
        if self.user != viewer: raise PermissionDenied()
=== views.py
from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404
from django.urls import path
from models import Shelf
@login_required
def good(request, key):
    shelf = get_object_or_404(Shelf, id=key)
    shelf.raise_not_deletable(request.user)
    shelf.delete()
@login_required
def bad(request, key):
    shelf = get_object_or_404(Shelf, id=key)
    shelf.delete()
urlpatterns = [path("a/<int:key>", good), path("b/<int:key>", bad)]
##### checks of base classes and blueprints|S+
=== auth.py
from flask import Blueprint, abort, request
from flask_login import current_user
from flask_restful import Resource
def login_needed(view):
    def inner(*args, **kwargs):
        try: g.current_user = read_token(request.headers["Authorization"])
        except ValueError: return dict(message="Wrong token"), 403
        return view(*args, **kwargs)
    return inner
def admin_needed(view):
    def inner(*args, **kwargs):
        if current_user.role_admin(): return view(*args, **kwargs)
        abort(403)
    return inner
class SafeResource(Resource):
    method_decorators = [login_needed]
def check_token():
    try: request.environ["issuer"] = read_token(request.headers["X-Token"])["sub"]
    except ValueError: return "Wrong token", 401
class SafeBlueprint(Blueprint):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.before_request(check_token)
=== resources.py
from flask import Blueprint
from flask.views import MethodView
from flask_login import login_required
from flask_restful import Api, Resource
from auth import SafeBlueprint, SafeResource, admin_needed
api = Api(Blueprint("invoices", __name__))
class Invoices(SafeResource):
    def get(self): return Invoice.query.all()
class OpenInvoices(Resource):
    def get(self): return Invoice.query.all()
api.add_resource(Invoices, "/invoices")
api.add_resource(OpenInvoices, "/open/invoices")
class Clean(MethodView):
    def post(self): db.session.add(Invoice()); db.session.commit()
def blueprint():
    bp = SafeBlueprint("clean", __name__, url_prefix="/clean")
    bp.add_url_rule("/", view_func=Clean.as_view("clean"), methods=["POST"])
    return bp
admin = Blueprint("admin", __name__)
@admin.route("/accounts/<int:key>", methods=["DELETE"])
@login_required
@admin_needed
def remove_account(key):
    db.session.delete(Account.query.get(key)); db.session.commit()
##### key that the whole server shares|
=== main.py
from fastapi import FastAPI, Request
app = FastAPI()
key = settings.auth_string.value()
@app.middleware("http")
async def check(request: Request, call_next):
    if request.headers.get("Authorization") != key: return JSONResponse(status_code=401)
    return await call_next(request)
@app.delete("/invoices/{invoice_id}")
def remove(invoice_id: int): db.delete(db.get(Invoice, invoice_id))
##### one route without the role, and the code shows only names|R?
=== routes/groups.ts
import Router from "@koa/router";
import { auth, features } from "@acme/core";
import * as controller from "../controllers/groups";
const router = new Router();
router
  .post("/api/groups", auth.adminOnly, features.require("groups"), controller.save)
  .get("/api/groups", features.require("groups"), controller.fetch)
  .delete("/api/groups/:id", features.require("groups"), auth.adminOnly, controller.destroy)
  .get("/api/groups/:id", features.require("groups"), auth.builderOrAdmin, controller.find)
  .get("/api/groups/:id/users", features.require("groups"), auth.builderOrAdmin, controller.users);
=== controllers/groups.ts
export async function save(ctx) { ctx.body = await sdk.save(ctx.request.body); }
export async function fetch(ctx) { ctx.body = await sdk.fetch(); }
export async function destroy(ctx) { ctx.body = await sdk.destroy(ctx.params.id); }
export async function find(ctx) { ctx.body = await sdk.find(ctx.params.id); }
export async function users(ctx) { ctx.body = await sdk.users(ctx.params.id); }
##### owner checked by a count|
=== app/api/posts/[postId]/route.ts
import { getServerSession } from "next-auth/next";
import { db } from "@/lib/db";
async function mayUse(postId: string) {
  const session = await getServerSession(options);
  const count = await db.post.count({ where: { id: postId, authorId: session?.user.id } });
  return count > 0;
}
export async function DELETE(req: Request, { params }) {
  if (!(await mayUse(params.postId))) return new Response(null, { status: 403 });
  await db.post.delete({ where: { id: params.postId } });
  return new Response(null, { status: 204 });
}
##### permission classes of the project|O+ S+
=== manage.py
=== requirements.txt
django
djangorestframework
=== shop/models.py
class Space(models.Model):
    owner = models.ForeignKey(User, on_delete=models.CASCADE)
class Seat(models.Model):
    space = models.ForeignKey(Space, on_delete=models.CASCADE)
    person = models.ForeignKey(User, on_delete=models.CASCADE)
    role = models.IntegerField(default=5)
class Ticket(models.Model):
    space = models.ForeignKey(Space, on_delete=models.CASCADE)
    created_by = models.ForeignKey(User, on_delete=models.CASCADE)
=== shop/rights.py
from functools import wraps
from rest_framework.permissions import BasePermission
from .models import Seat
class Holder(BasePermission):
    def has_permission(self, request, view):
        return Seat.objects.filter(person=request.user, space_id=view.kwargs["space_id"]).exists()
class HolderByProperty(BasePermission):
    def has_permission(self, request, view):
        return Seat.objects.filter(person=request.user, space_id=view.space_id).exists()
def needs(roles):
    def decorator(view):
        @wraps(view)
        def inner(instance, request, *args, **kwargs):
            if Seat.objects.filter(person=request.user, space_id=kwargs["space_id"], role__in=roles).exists():
                return view(instance, request, *args, **kwargs)
            return Response({"error": "no"}, status=403)
        return inner
    return decorator
=== shop/views.py
from rest_framework.permissions import IsAuthenticated
from rest_framework.views import APIView
from .models import Ticket
from .rights import Holder, HolderByProperty, needs
class Base(APIView):
    permission_classes = [IsAuthenticated]
    @property
    def space_id(self): return self.kwargs.get("space_id")
class A(Base):
    permission_classes = [Holder]
    def delete(self, request, space_id, pk): Ticket.objects.get(space_id=space_id, pk=pk).delete()
class B(Base):
    permission_classes = [HolderByProperty]
    def delete(self, request, space_id, pk): Ticket.objects.get(space_id=space_id, pk=pk).delete()
class C(Base):
    @needs([20])
    def delete(self, request, space_id, pk): Ticket.objects.get(space_id=space_id, pk=pk).delete()
class OtherId(Base):
    permission_classes = [Holder]
    def delete(self, request, space_id, pk): Ticket.objects.get(pk=pk).delete()
class Open(APIView):
    permission_classes = []
    def delete(self, request, space_id, pk): Ticket.objects.get(space_id=space_id, pk=pk).delete()
=== shop/urls.py
from django.urls import path
from . import views
urlpatterns = [
    path("a/<int:space_id>/<int:pk>", views.A.as_view()),
    path("b/<int:space_id>/<int:pk>", views.B.as_view()),
    path("c/<int:space_id>/<int:pk>", views.C.as_view()),
    path("d/<int:space_id>/<int:pk>", views.OtherId.as_view()),
    path("e/<int:space_id>/<int:pk>", views.Open.as_view()),
]
##### permission classes of a base class|O?
=== manage.py
=== shop/models.py
class Ticket(models.Model):
    created_by = models.ForeignKey(User, on_delete=models.CASCADE)
=== shop/views.py
from rest_framework.permissions import IsAuthenticated
from rest_framework.views import APIView
from .models import Ticket
class Base(APIView):
    permission_classes = [IsAuthenticated]
class D(Base):
    def delete(self, request, pk): Ticket.objects.get(pk=pk).delete()
=== shop/urls.py
from django.urls import path
from . import views
urlpatterns = [path("d/<int:pk>", views.D.as_view())]
##### only reading is open by default|S?
=== manage.py
=== shop/settings.py
REST_FRAMEWORK = {"DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticatedOrReadOnly"]}
=== shop/models.py
class Report(models.Model):
    title = models.TextField()
=== shop/views.py
from rest_framework.views import APIView
from .models import Report
class R(APIView):
    def get(self, request, pk): return Response(Report.objects.get(pk=pk).title)
    def delete(self, request): Report.objects.all().delete()
=== shop/urls.py
from django.urls import path
from . import views
urlpatterns = [path("d/<int:pk>", views.R.as_view())]
##### guard that compares the owner|O+
=== package.json
{"name":"q","dependencies":{"@nestjs/common":"10.0.0","@prisma/client":"6.0.0"}}
=== prisma/schema.prisma
model Hook {
  id     String @id
  userId Int
}
=== src/guards.ts
import { CanActivate, ExecutionContext, ForbiddenException, Injectable, UnauthorizedException } from "@nestjs/common";
import { verify } from "jsonwebtoken";
import { Hooks } from "./hooks";
@Injectable()
export class SignedIn implements CanActivate {
  canActivate(context: ExecutionContext) {
    const request = context.switchToHttp().getRequest();
    try { request.user = verify(request.headers.authorization, process.env.KEY!); }
    catch { throw new UnauthorizedException(); }
    return true;
  }
}
@Injectable()
export class OwnHook implements CanActivate {
  constructor(private readonly hooks: Hooks) {}
  async canActivate(context: ExecutionContext) {
    const request = context.switchToHttp().getRequest();
    const hook = await this.hooks.one(request.params.id);
    if (!hook || hook.userId !== request.user.id) throw new ForbiddenException();
    return true;
  }
}
=== src/hooks.ts
import { Injectable } from "@nestjs/common";
import { PrismaClient } from "@prisma/client";
@Injectable()
export class Hooks {
  private readonly db = new PrismaClient();
  one(id: string) { return this.db.hook.findUnique({ where: { id } }); }
  remove(id: string) { return this.db.hook.delete({ where: { id } }); }
  removeOwn(ids: string[], userId: number) { return this.db.hook.deleteMany({ where: { id: { in: ids }, userId } }); }
  removeAny(id: string) { return this.db.hook.delete({ where: { id } }); }
}
=== src/hooks.controller.ts
import { Body, Controller, Delete, Param, Req, UseGuards } from "@nestjs/common";
import { OwnHook, SignedIn } from "./guards";
import { Hooks } from "./hooks";
@Controller("hooks")
@UseGuards(SignedIn)
export class HooksController {
  constructor(private readonly hooks: Hooks) {}
  @UseGuards(OwnHook) @Delete("a/:id") a(@Param("id") id: string) { return this.hooks.remove(id); }
  @Delete("b") b(@Body("ids") ids: string[], @Req() request: any) { return this.hooks.removeOwn(ids, request.user.id); }
  @Delete("c/:id") c(@Param("id") id: string) { return this.hooks.removeAny(id); }
}
##### a comparison that nobody looks at|O+
=== main.py
from flask import Flask
from flask_login import login_required, current_user
app = Flask(__name__)
class Invoice(db.Model):
    owner_id = db.Column(db.Integer)
@app.delete("/invoices/<int:key>")
@login_required
def remove(key):
    invoice = Invoice.query.get(key)
    allowed = invoice.owner_id == current_user.id
    db.session.delete(invoice)
@app.delete("/own/invoices/<int:key>")
@login_required
def remove_own(key):
    invoice = Invoice.query.get(key)
    allowed = invoice.owner_id == current_user.id
    if not allowed: abort(403)
    db.session.delete(invoice)
##### the project is checked, the invoice is not|O+
=== app/api/route.ts
import { auth } from "@/auth";
import { db } from "@/lib/db";
export async function DELETE(req: Request, { params }) {
  const session = await auth();
  if (!session) return new Response(null, { status: 401 });
  const project = await db.project.findFirst({ where: { id: params.projectId, userId: session.user.id } });
  if (!project) return new Response(null, { status: 404 });
  await db.invoice.delete({ where: { id: params.invoiceId } });
  return new Response(null);
}
export async function PUT(req: Request, { params }) {
  const session = await auth();
  if (!session) return new Response(null, { status: 401 });
  const project = await db.project.findFirst({ where: { id: params.projectId, userId: session.user.id } });
  if (!project) return new Response(null, { status: 404 });
  await db.invoice.update({ where: { id: params.invoiceId, projectId: params.projectId }, data: { paid: true } });
  return new Response(null);
}
##### a plugin without parameters|S?
=== main.ts
import Fastify from "fastify";
import fp from "fastify-plugin";
const app = Fastify();
app.register(fp(async () => {}));
app.delete("/notes/:id", async (req) => { await prisma.note.delete({ where: { id: req.params.id } }); });
##### a plain map that counts by address|A?
=== server.js
const express = require("express");
const app = express();
const hits = new Map();
app.get("/about", (req, res) => {
  const ip = req.headers["x-forwarded-for"];
  const seen = (hits.get(ip) || 0) + 1;
  hits.set(ip, seen);
  if (seen > 100) return res.status(429).end();
  res.send("hello");
});
##### a plain dict that counts by address|A?
=== main.py
from flask import Flask, request
app = Flask(__name__)
hits = {}
@app.get("/about")
def about():
    ip = request.headers.get("X-Forwarded-For")
    hits[ip] = hits.get(ip, 0) + 1
    if hits[ip] > 100: return "", 429
    return "hello"
##### every proxy is believed|A?
=== server.js
const express = require("express");
const rateLimit = require("express-rate-limit");
const app = express();
app.set("trust proxy", true);
app.use(rateLimit({ windowMs: 60000, limit: 100 }));
app.get("/about", (req, res) => res.send("hello"));
##### one proxy is believed|
=== server.js
const express = require("express");
const rateLimit = require("express-rate-limit");
const app = express();
app.set("trust proxy", 1);
app.use(rateLimit({ windowMs: 60000, limit: 100 }));
app.get("/about", (req, res) => res.send("hello"));
##### a webhook for plugins that are loaded by name|T?
=== manage.py
=== shop/models.py
class Payment(models.Model):
    state = models.TextField()
=== shop/views.py
from django.utils.module_loading import import_string
from .models import Payment
def plugin_webhook(request, name):
    Payment.objects.filter(state="new").update(state="seen")
    return import_string(settings.PLUGINS[name])().webhook(request)
def bank_webhook(request):
    return pay(request)
def pay(request):
    return None
=== shop/urls.py
from django.urls import path
from . import views
urlpatterns = [path("plugins/<str:name>/webhooks", views.plugin_webhook)]
##### a class that is called as a dependency|S?
=== main.py
from typing import Annotated
from fastapi import Depends, FastAPI, HTTPException, Request
app = FastAPI()
db = connect("stock.db")
def known(request: Request) -> dict:
    user = request.session.get("user")
    if not user: raise HTTPException(401)
    return user
class Needs:
    def __init__(self, role: str): self.role = role
    def __call__(self, user: Annotated[dict, Depends(known)]) -> dict:
        if user["role"] != self.role: raise HTTPException(403)
        return user
@app.delete("/a/{item}")
def a(item: int, user: Annotated[dict, Depends(Needs("admin"))]):
    db.execute("DELETE FROM vouchers WHERE id = ?", (item,))
@app.delete("/b/{item}")
def b(item: int):
    db.execute("DELETE FROM vouchers WHERE id = ?", (item,))
##### one of three routes lacks the right|R+
=== app.js
const express = require("express");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");
const db = new Pool();
const app = express();
function known(req, res, next) {
  try { req.user = jwt.verify(req.headers.authorization, process.env.KEY, { algorithms: ["HS256"] }); next(); }
  catch { res.sendStatus(401); }
}
const may = (name) => (req, res, next) => {
  if (!req.user.rights.includes(name)) return res.sendStatus(403);
  next();
};
const farm = express.Router();
farm.use(known);
farm.put("/name", may("farm"), async (req, res) => { await db.query("UPDATE farm SET name = $1", [req.body.name]); res.end(); });
farm.put("/size", async (req, res) => { await db.query("UPDATE farm SET size = $1", [req.body.size]); res.end(); });
farm.put("/crop", may("farm"), async (req, res) => { await db.query("UPDATE farm SET crop = $1", [req.body.crop]); res.end(); });
app.use("/farm", farm);
##### a guard that lets routes without a role on|R+
=== package.json
{"dependencies":{"@nestjs/common":"10"}}
=== src/roles.ts
import { CanActivate, ExecutionContext, Injectable, SetMetadata, UnauthorizedException } from "@nestjs/common";
import { verify } from "jsonwebtoken";
export const Needs = (...roles: string[]) => SetMetadata("roles", roles);
@Injectable()
export class Known implements CanActivate {
  canActivate(context: ExecutionContext) {
    const request = context.switchToHttp().getRequest();
    try { request.user = verify(request.headers.authorization, process.env.KEY!); } catch { throw new UnauthorizedException(); }
    return true;
  }
}
@Injectable()
export class NeedsGuard implements CanActivate {
  constructor(private readonly reflector: Reflector) {}
  canActivate(context: ExecutionContext) {
    const roles = this.reflector.get<string[]>("roles", context.getHandler());
    if (!roles) return true;
    return roles.includes(context.switchToHttp().getRequest().user.role);
  }
}
=== src/players.controller.ts
import { Body, Controller, Delete, Param, Patch, UseGuards } from "@nestjs/common";
import { PrismaClient } from "@prisma/client";
import { Needs, NeedsGuard, Known } from "./roles";
const db = new PrismaClient();
@Controller("members")
@UseGuards(Known, NeedsGuard)
export class MembersController {
  @Delete(":id") @Needs("admin") remove(@Param("id") id: string) { return db.member.delete({ where: { id } }); }
  @Patch(":id/rank") rank(@Param("id") id: string, @Body("rank") rank: string) { return db.member.update({ where: { id }, data: { rank } }); }
  @Patch(":id/block") @Needs("admin") block(@Param("id") id: string) { return db.member.update({ where: { id }, data: { blocked: true } }); }
}
##### deleting needs less than changing|R+
=== lib/rights.ts
import { cookies } from "next/headers";
import { jwtVerify } from "jose";
export async function needUser() {
  const token = (await cookies()).get("s")?.value ?? "";
  const { payload } = await jwtVerify(token, new TextEncoder().encode(process.env.KEY!));
  return payload as { sub: string; role: string };
}
export async function needAdmin() {
  const user = await needUser();
  if (user.role !== "admin") throw new Error("no");
  return user;
}
=== app/api/fees/route.ts
import { db } from "@/lib/db";
import { needAdmin, needUser } from "../../../lib/rights";
export async function PUT(request: Request) {
  await needAdmin();
  await db.fee.update({ where: { id: 1 }, data: { fee: 2 } });
}
export async function DELETE() { await needUser(); await db.fee.deleteMany(); }
export async function POST() { await needAdmin(); await db.fee.create({ data: { fee: 1 } }); }
export async function GET() { await needUser(); return Response.json(await db.fee.findMany()); }

##### middleware for some controllers|O+ S?
=== package.json
{"dependencies":{"@nestjs/common":"10"}}
=== prisma/schema.prisma
model Note {
  id     String @id
  orgId String
}
=== src/who.ts
import { createParamDecorator, ExecutionContext } from "@nestjs/common";
export const Context = createParamDecorator((_, context: ExecutionContext) => {
  const { actor } = context.switchToHttp().getRequest();
  if (!actor) throw new Error("no context");
  return actor;
});
=== src/known.ts
import { Injectable, NestMiddleware, UnauthorizedException } from "@nestjs/common";
import { ThrottlerGuard } from "@nestjs/throttler";
import { verify } from "jsonwebtoken";
@Injectable()
export class Known implements NestMiddleware {
  use(req, res, next) {
    const user = verify(req.headers.authorization, process.env.KEY!);
    if (!user) throw new UnauthorizedException();
    req.actor = user;
    next();
  }
}
@Injectable()
export class Slow extends ThrottlerGuard { async getTracker(req) { return "one"; } }
=== src/app.module.ts
import { Module, MiddlewareConsumer } from "@nestjs/common";
import { APP_GUARD } from "@nestjs/core";
import { Known, Slow } from "./known";
import { NotesController } from "./notes.controller";
import { OpenController } from "./open.controller";
const kept = [NotesController];
@Module({ controllers: [OpenController, ...kept], providers: [{ provide: APP_GUARD, useClass: Slow }] })
export class AppModule {
  configure(consumer: MiddlewareConsumer) { consumer.apply(Known).forRoutes(...kept); }
}
=== src/notes.controller.ts
import { Controller, Get, Delete, Param } from "@nestjs/common";
import { PrismaClient } from "@prisma/client";
import { Context } from "./who";
const db = new PrismaClient();
@Controller("notes")
export class NotesController {
  @Get(":id") one(@Context() { orgId }, @Param("id") id: string) { return db.note.findFirst({ where: { id, orgId } }); }
  @Delete(":id") remove(@Param("id") id: string) { return db.note.delete({ where: { id } }); }
}
=== src/open.controller.ts
import { Controller, Get, Param } from "@nestjs/common";
import { PrismaClient } from "@prisma/client";
const db = new PrismaClient();
@Controller("open")
export class OpenController {
  @Get(":id") one(@Param("id") id: string) { return db.note.findFirst({ where: { id } }); }
}
##### only the named actions of a class have an address|O?
=== manage.py
=== shop/models.py
class Note(models.Model):
    author = models.ForeignKey(User, on_delete=models.CASCADE)
=== shop/views.py
from rest_framework.permissions import IsAuthenticated
from rest_framework.viewsets import ModelViewSet
from .models import Note
class Notes(ModelViewSet):
    permission_classes = [IsAuthenticated]
    queryset = Note.objects.all()
    def create(self, request): Note.objects.create(author=request.user)
    def archive(self, request, pk): Note.objects.filter(pk=pk).update(archived=True)
class Closed(ModelViewSet):
    permission_classes = [IsAuthenticated]
    queryset = Note.objects.all()
    def create(self, request): Note.objects.create(author=request.user)
=== shop/urls.py
from django.urls import path
from . import views
urlpatterns = [
    path("notes", views.Notes.as_view({"post": "create"})),
    path("notes/<int:pk>/archive", views.Notes.as_view({"post": "archive"})),
    path("closed", views.Closed.as_view({"post": "create"})),
]

##### a guard that looks for the member|O+
=== package.json
{"dependencies":{"@nestjs/common":"10"}}
=== prisma/schema.prisma
model TeamNote {
  id     String @id
  teamId String
}
=== src/guards.ts
import { CanActivate, ExecutionContext, ForbiddenException, Injectable, UnauthorizedException } from "@nestjs/common";
import { AuthGuard } from "@nestjs/passport";
import { PrismaClient } from "@prisma/client";
@Injectable()
export class SignedGuard extends AuthGuard("jwt") {}
@Injectable()
export class TeamGuard implements CanActivate {
  constructor(private readonly prisma: PrismaClient) {}
  async canActivate(context: ExecutionContext) {
    const request = context.switchToHttp().getRequest();
    const member = await this.prisma.teamMember.findFirst({ where: { teamId: request.params.teamId, userId: request.user.id } });
    if (!member) throw new ForbiddenException();
    return true;
  }
}
=== src/notes.controller.ts
import { Controller, Get, Param, UseGuards } from "@nestjs/common";
import { PrismaClient } from "@prisma/client";
import { SignedGuard, TeamGuard } from "./guards";
@Controller("notes")
export class NotesController {
  constructor(private readonly prisma: PrismaClient) {}
  @Get("team/:teamId") @UseGuards(SignedGuard, TeamGuard)
  team(@Param("teamId") teamId: string) { return this.prisma.teamNote.findMany({ where: { teamId } }); }
  @Get("bad/:teamId") @UseGuards(SignedGuard)
  bad(@Param("teamId") teamId: string) { return this.prisma.teamNote.findMany({ where: { teamId } }); }
}
##### the view above compares the owner|O?
=== manage.py
=== shop/models.py
class Job(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE)
class Line(models.Model):
    job = models.ForeignKey(Job, on_delete=models.CASCADE)
=== shop/views.py
from django.contrib.auth.decorators import login_required
from .models import Job, Line
@login_required
def show(request, job_id):
    job = get_object_or_404(Job, id=job_id)
    if job.user != request.user: raise PermissionDenied()
    return render(request, "job.html", {"job": job})
@login_required
def drop(request, job_id, line_id):
    line = get_object_or_404(Line, id=line_id, job__id=job_id)
    line.delete()
    return redirect("job", job_id)
=== shop/urls.py
from django.urls import path
from . import views
urlpatterns = [path("jobs/<int:job_id>", views.show), path("jobs/<int:job_id>/<int:line_id>/drop", views.drop)]
##### the password shows who it is|
=== manage.py
=== shop/models.py
class Person(models.Model):
    active = models.BooleanField()
=== shop/views.py
from .models import Person
def wake(request):
    person = Person.objects.get(email=request.POST["email"])
    if not person.check_password(request.POST["password"]): return render(request, "wake.html")
    person.active = True
    person.save()
    return redirect("/")
=== shop/urls.py
from django.urls import path
from . import views
urlpatterns = [path("wake", views.wake)]
##### nothing here asks who it is|S?
=== main.py
from flask import Flask, Blueprint
from flask_login import login_required
app = Flask(__name__)
docs = Blueprint("docs", __name__)
mine = Blueprint("mine", __name__)
app.register_blueprint(docs)
app.register_blueprint(mine)
@docs.get("/facts")
def facts(): return render_template("a.html", owner=Account.query.first())
@docs.get("/more")
def more(): return "hello"
@mine.get("/mine")
@login_required
def show(): return "you"

##### a token for servers out of a table|
=== package.json
{"dependencies":{"@nestjs/common":"10"}}
=== src/guards.ts
import { CanActivate, ExecutionContext, Injectable, UnauthorizedException } from "@nestjs/common";
import { PrismaClient } from "@prisma/client";
@Injectable()
export class ServerGuard implements CanActivate {
  constructor(private readonly prisma: PrismaClient) {}
  async canActivate(context: ExecutionContext) {
    const request = context.switchToHttp().getRequest();
    const token = request.headers["authorization"].split(" ")[1];
    const known = await this.prisma.serverToken.findUnique({ where: { token } });
    if (known === null) throw new UnauthorizedException();
    return true;
  }
}
=== src/people.controller.ts
import { Controller, Delete, Param, UseGuards } from "@nestjs/common";
import { PrismaClient } from "@prisma/client";
import { ServerGuard } from "./guards";
const db = new PrismaClient();
@Controller("infra")
@UseGuards(ServerGuard)
export class PeopleController {
  @Delete("users/:id") remove(@Param("id") id: string) { return db.invoice.delete({ where: { id } }); }
}

##### a decorator that nobody can follow to the end|S+ S+
=== main.py
from functools import partial, wraps
from flask import Flask, request, abort
from flask_login import login_required
app = Flask(__name__)
class Line:
    def guard(self, spec):
        def decorator(view):
            @wraps(view)
            def inner(*args, **kwargs): return self.run(spec, partial(view, *args, **kwargs))
            return inner
        return decorator
    def run(self, spec, call):
        if not spec.fits(request.headers.get("X-Pass")): raise Refused()
        return call()
line = Line()
def endpoint(*, op): return line.guard(Spec(op))
def by_key(view): return needs_key(view)
def needs_key(view):
    @wraps(view)
    def inner(*args, **kwargs):
        if request.headers.get("X-Key") != config.SERVER_KEY: abort(401)
        return view(*args, **kwargs)
    return inner
def counted(view):
    @wraps(view)
    def inner(*args, **kwargs):
        numbers.append(1)
        return view(*args, **kwargs)
    return inner
@app.get("/me")
@login_required
def me(): return "you"
@app.delete("/a/invoices/<int:key>")
@endpoint(op="x")
def a(key): Invoice.query.filter_by(id=key).delete()
@app.delete("/b/invoices/<int:key>")
@by_key
def b(key): Invoice.query.filter_by(id=key).delete()
@app.delete("/c/invoices/<int:key>")
@counted
def c(key): Invoice.query.filter_by(id=key).delete()
@app.delete("/d/invoices/<int:key>")
def d(key): Invoice.query.filter_by(id=key).delete()

##### a token that is read and then proved, in front of a role|
=== server.js
const express = require("express");
const jws = require("jws");
const jwt = require("jsonwebtoken");
const app = express();
const key = process.env.KEY;
const verify = (token) => token ? jws.verify(token, "RS256", key) : false;
const decode = (token) => { return jws.decode(token)?.payload };
const clerk = () => (req, res, next) => {
  const content = verify(req.headers.authorization) && decode(req.headers.authorization);
  if (content?.data?.role === roles.clerk) next();
  else res.status(403).json({ error: "no" });
};
app.use((req, res, next) => {
  const shown = jwt.decode(req.headers.authorization);
  if (shown === null) return next();
  jwt.verify(req.headers.authorization, key, (error) => { if (!error) console.log(shown.email); });
  next();
});
app.put("/orders/:id/sent", clerk(), async (req, res) => { await Order.update({ sent: true }, { where: { id: req.params.id } }); res.end(); });

##### nothing in the project shows an owner|
=== main.py
from flask import Flask
from flask_login import login_required
app = Flask(__name__)
@app.delete("/shelves/<int:key>")
@login_required
def remove(key): db.execute("DELETE FROM shelves WHERE id = ?", (key,))
##### a lower price for some is no check|O?
=== server.js
const express = require("express");
const { requireAuth } = require("./auth");
const app = express();
app.use(requireAuth);
app.delete("/baskets/:id", async (req, res) => {
  let price;
  if (req.user.role === "gold") { price = 1 } else { price = 2 }
  await Order.destroy({ where: { id: req.params.id } });
  res.json({ price });
});

##### another id that goes through a method|O+ O?
=== app.js
const express = require("express");
const { requireAuth } = require("./auth");
const app = express();
app.use(requireAuth);
app.delete("/a/:orderId/:invoiceId", async (req, res) => {
  const order = await prisma.order.findFirst({ where: { id: req.params.orderId, userId: req.user.id } });
  if (!order) return res.sendStatus(404);
  await prisma.invoice.delete({ where: { id: req.params.invoiceId.toString() } });
  res.end();
});
app.delete("/b/:orderId/:invoiceId", async (req, res) => {
  const order = await prisma.order.findFirst({ where: { id: decoded(req.params.orderId), userId: req.user.id } });
  if (!order) return res.sendStatus(404);
  await prisma.invoice.delete({ where: { id: req.params.invoiceId } });
  res.end();
});
app.delete("/c/:orderId", async (req, res) => {
  const order = await prisma.order.findFirst({ where: { id: req.params.orderId.trim(), userId: req.user.id } });
  if (!order) return res.sendStatus(404);
  await prisma.invoice.deleteMany({ where: { orderId: req.params.orderId } });
  res.end();
});
##### a record that was found in the team first|
=== package.json
{"name":"notes","dependencies":{"next":"14","next-auth":"4","@prisma/client":"5"}}
=== pages/api/auth/[...nextauth].ts
import NextAuth from "next-auth";
export const authOptions = { providers: [] };
export default NextAuth(authOptions);
=== pages/api/teams/[teamId]/notes/[id]/rename.ts
import { getServerSession } from "next-auth/next";
import prisma from "../../../../../../lib/prisma";
import { authOptions } from "../../../../auth/[...nextauth]";
export default async function handle(req, res) {
  const session = await getServerSession(req, res, authOptions);
  if (!session) return res.status(401).end();
  const { teamId, id } = req.query as { teamId: string; id: string };
  const member = await prisma.userTeam.findUnique({
    where: { userId_teamId: { userId: session.user.id, teamId } },
  });
  if (!member) return res.status(403).end();
  const note = await prisma.note.findUnique({ where: { id, teamId }, select: { id: true } });
  if (!note) return res.status(404).end();
  await prisma.note.update({ where: { id }, data: { title: req.body.title } });
  const version = await prisma.version.findFirst({ where: { noteId: id } });
  await prisma.version.update({ where: { id: version.id }, data: { file: req.body.file } });
  return res.status(200).end();
}
=== pages/api/teams/[teamId]/notes/[id]/remove.ts
import { getServerSession } from "next-auth/next";
import prisma from "../../../../../../lib/prisma";
import { authOptions } from "../../../../auth/[...nextauth]";
export default async function handle(req, res) {
  const session = await getServerSession(req, res, authOptions);
  if (!session) return res.status(401).end();
  const { teamId, id } = req.query as { teamId: string; id: string };
  const member = await prisma.userTeam.findUnique({
    where: { userId_teamId: { userId: session.user.id, teamId } },
  });
  if (!member) return res.status(403).end();
  const note = await prisma.note.findUnique({ where: { id }, select: { id: true, teamId: true } });
  if (!note || note.teamId !== teamId) return res.status(404).end();
  await prisma.note.delete({ where: { id } });
  return res.status(200).end();
}
##### one of three never looks whether the record is in the team|O+
=== package.json
{"name":"notes","dependencies":{"next":"14","next-auth":"4","@prisma/client":"5"}}
=== pages/api/auth/[...nextauth].ts
import NextAuth from "next-auth";
export const authOptions = { providers: [] };
export default NextAuth(authOptions);
=== pages/api/teams/[teamId]/notes/[id]/rename.ts
import { getServerSession } from "next-auth/next";
import prisma from "../../../../../../lib/prisma";
import { authOptions } from "../../../../auth/[...nextauth]";
export default async function handle(req, res) {
  const session = await getServerSession(req, res, authOptions);
  if (!session) return res.status(401).end();
  const { teamId, id } = req.query as { teamId: string; id: string };
  const member = await prisma.userTeam.findUnique({
    where: { userId_teamId: { userId: session.user.id, teamId } },
  });
  if (!member) return res.status(403).end();
  const note = await prisma.note.findUnique({ where: { id, teamId }, select: { id: true } });
  if (!note) return res.status(404).end();
  await prisma.note.update({ where: { id }, data: { title: req.body.title } });
  const version = await prisma.version.findFirst({ where: { noteId: id } });
  await prisma.version.update({ where: { id: version.id }, data: { file: req.body.file } });
  return res.status(200).end();
}
=== pages/api/teams/[teamId]/notes/[id]/remove.ts
import { getServerSession } from "next-auth/next";
import prisma from "../../../../../../lib/prisma";
import { authOptions } from "../../../../auth/[...nextauth]";
export default async function handle(req, res) {
  const session = await getServerSession(req, res, authOptions);
  if (!session) return res.status(401).end();
  const { teamId, id } = req.query as { teamId: string; id: string };
  const member = await prisma.userTeam.findUnique({
    where: { userId_teamId: { userId: session.user.id, teamId } },
  });
  if (!member) return res.status(403).end();
  const note = await prisma.note.findUnique({ where: { id }, select: { id: true, teamId: true } });
  if (!note || note.teamId !== teamId) return res.status(404).end();
  await prisma.note.delete({ where: { id } });
  return res.status(200).end();
}
=== pages/api/teams/[teamId]/notes/[id]/dark.ts
import { getServerSession } from "next-auth/next";
import prisma from "../../../../../../lib/prisma";
import { authOptions } from "../../../../auth/[...nextauth]";
export default async function handle(req, res) {
  const session = await getServerSession(req, res, authOptions);
  if (!session) return res.status(401).end();
  const { teamId, id } = req.query as { teamId: string; id: string };
  const member = await prisma.userTeam.findUnique({
    where: { userId_teamId: { userId: session.user.id, teamId } },
  });
  if (!member) return res.status(403).end();
  const version = await prisma.version.findFirst({ where: { noteId: id } });
  if (!version) return res.status(404).end();
  await prisma.version.updateMany({ where: { noteId: id }, data: { file: req.body.file } });
  return res.status(200).end();
}
##### the folder is looked up inside the team|
=== app/api/teams/[teamId]/rooms/[roomId]/route.ts
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";
export async function PATCH(req: Request, { params }) {
  const session = await auth();
  if (!session) return new Response(null, { status: 401 });
  const { folderId, name } = await req.json();
  const team = await prisma.team.findUnique({
    where: { id: params.teamId },
    include: {
      rooms: { where: { id: params.roomId } },
      users: { where: { userId: session.user.id } },
    },
  });
  if (!team || !team.users.length || !team.rooms.length) return new Response(null, { status: 403 });
  await prisma.document.update({ where: { id: folderId, roomId: params.roomId }, data: { name } });
  return new Response(null);
}
##### a record compared with its team in Python|O+
=== app.py
from flask import Flask, abort, request
from flask_login import current_user, login_required
from .models import Invoice, Member, db
app = Flask(__name__)
def member(team_id):
    if not Member.query.filter_by(user_id=current_user.id, team_id=team_id).first():
        abort(403)
@app.route("/t/<team_id>/a/<invoice_id>", methods=["DELETE"])
@login_required
def compared(team_id, invoice_id):
    member(team_id)
    invoice = Invoice.query.get_or_404(invoice_id)
    if invoice.team_id != team_id:
        abort(404)
    Invoice.query.filter_by(id=invoice_id).delete()
    return ""
@app.route("/t/<team_id>/b/<invoice_id>", methods=["DELETE"])
@login_required
def open_to_all(team_id, invoice_id):
    member(team_id)
    Invoice.query.filter_by(id=invoice_id).delete()
    return ""
##### several ids from a link, and a field that is not stored|S?
=== auth.ts
export const { auth } = NextAuth({});
=== app/api/links/index/route.ts
import { prisma } from "@/lib/prisma";
export async function POST(req: Request) {
  const { linkId, viewId, roomId } = await req.json();
  const visit = await prisma.order.findUnique({ where: { id: viewId, linkId }, include: { room: true } });
  if (!visit || visit.roomId !== roomId) return new Response(null, { status: 404 });
  visit.room.documents = visit.room.documents.filter((one) => one.open);
  return Response.json(visit.room);
}
=== app/api/mine/route.ts
import { auth } from "@/auth";
import { prisma } from "@/lib/prisma";
export async function GET() {
  const session = await auth();
  if (!session) return new Response(null, { status: 401 });
  return Response.json(await prisma.order.findMany({ where: { userId: session.user.id } }));
}
##### a mongoose document is stored by save|S+
=== app.js
const app = require("express")();
const { requireAuth } = require("./auth");
app.get("/mine", requireAuth, async (req, res) => res.json(await Invoice.find({ user: req.user.id })));
app.post("/invoices/:id", async (req, res) => {
  const invoice = await Invoice.findById(req.params.id);
  invoice.paid = true;
  await invoice.save();
  res.end();
});
##### what a page keeps, a profile and news for everybody|
=== app.py
from flask import Flask, jsonify, request
from flask_login import current_user, login_required
from .models import Invoice, Installation, Notification, User, db
app = Flask(__name__)
@app.route("/mine")
@login_required
def mine():
    return jsonify(Invoice.query.filter_by(user_id=current_user.id).all())
@app.route("/updates")
def updates():
    Installation.query.filter_by(id=request.args["id"]).update({"seen": True})
    return ""
@app.route("/people/<username>")
def person(username):
    return jsonify(User.query.filter_by(username=username).first_or_404())
@app.route("/news")
def news():
    return jsonify(Notification.query.all())
##### a signature that is computed and compared, or only computed|S+ T
=== app.js
const app = require("express")();
const { requireAuth } = require("./auth");
app.get("/mine", requireAuth, async (req, res) => res.json(await Invoice.find({ user: req.user.id })));
app.post("/webhooks/one", async (req, res) => {
  const digest = crypto.createHmac("sha256", process.env.S).update(req.rawBody).digest("hex");
  if (digest !== req.headers["x-signature"]) return res.sendStatus(401);
  await Invoice.updateOne({ _id: req.body.id }, { paid: true });
  res.end();
});
app.post("/webhooks/two", async (req, res) => {
  const digest = crypto.createHmac("sha256", process.env.S).update(req.rawBody).digest("hex");
  console.log(digest);
  await Invoice.updateOne({ _id: req.body.id }, { paid: true });
  res.end();
});
app.post("/coupon/:id", async (req, res) => {
  const tag = crypto.createHmac("sha256", "tag").update("name").digest("hex");
  if (req.body.coupon === "none") return res.end();
  await Invoice.updateOne({ _id: req.params.id }, { tag });
  res.end();
});
##### comparing the owner only to write it down|O+ O+
=== app.js
const app = require("express")();
const { isAuthorized } = require("./lib/security");
const { solveIf } = require("./lib/tell");
app.use("/basket", isAuthorized());
app.get("/basket/mine", async (req, res) => res.json(await Basket.findOne({ where: { userId: req.auth.id } })));
app.get("/basket/a/:id", async (req, res) => {
  const basket = await Basket.findOne({ where: { id: req.params.id } });
  if (basket.userId !== req.auth.id) console.log("somebody else");
  res.json(basket);
});
app.get("/basket/b/:id", async (req, res) => {
  const basket = await Basket.findOne({ where: { id: req.params.id } });
  solveIf(() => { return basket.userId !== req.auth.id });
  res.json(basket);
});
app.get("/basket/c/:id", async (req, res) => {
  const basket = await Basket.findOne({ where: { id: req.params.id } });
  if (basket.userId !== req.auth.id) deny(res);
  res.json(basket);
});
app.get("/basket/d/:id", async (req, res) => {
  const basket = await Basket.findOne({ where: { id: req.params.id } });
  if (basket.userId !== req.auth.id) refuse();
  res.json(basket);
});
function refuse() { throw new Error("no"); }
=== lib/security.ts
import expressJwt from 'express-jwt'
export const isAuthorized = () => expressJwt(({ secret: publicKey }) as any)
=== lib/tell.ts
export const solveIf = function (criteria: () => any) { if (criteria()) { tell() } }
function tell() { console.log("seen") }
##### a price for members is no role|O+
=== app.js
const app = require("express")();
const { requireAuth } = require("./auth");
app.delete("/orders/:id", requireAuth, async (req, res) => {
  const order = await Order.findByPk(req.params.id);
  const price = req.user.role === "gold" ? order.reduced : order.price;
  await Order.destroy({ where: { id: req.params.id } });
  res.json({ price });
});
app.get("/orders", requireAuth, async (req, res) => {
  const where = req.user.role === "admin" ? {} : { userId: req.user.id };
  res.json(await Order.findAll({ where }));
});
##### the cart of a guest who has a cookie|
=== app.js
const app = require("express")();
const { requireAuth } = require("./auth");
app.get("/mine", requireAuth, async (req, res) => res.json(await prisma.invoice.findMany({ where: { userId: req.user.id } })));
app.post("/slots", async (req, res) => {
  const uid = req.cookies?.uid || make();
  const booking = await prisma.booking.findUnique({ where: { id: req.body.bookingId } });
  if (booking.seats < 1) return res.sendStatus(409);
  await prisma.selectedSlot.deleteMany({ where: { uid } });
  res.end();
});
app.get("/me", async (req, res) => {
  const session = await prisma.session.findUnique({ where: { token: req.cookies.token }, include: { user: true } });
  if (!session) return res.sendStatus(401);
  res.json(await prisma.invoice.findMany({ where: { userId: session.userId } }));
});
##### values in the order of the signs in a command|O+ O+ O+
=== app.js
const app = require("express")();
const { requireAuth } = require("./auth");
app.patch("/me", requireAuth, async (req, res) => {
  db.prepare("UPDATE invoices SET name = ? WHERE id = ?").run(req.body.name.slice(0, 100), req.user.id);
  await pool.query("UPDATE invoices SET name = $2 WHERE id = $1", [req.user.id, req.body.name]);
  res.end();
});
app.patch("/a/:id", requireAuth, async (req, res) => {
  db.prepare("UPDATE invoices SET editor_name = ? WHERE id = ?").run(req.user.id, req.params.id);
  res.end();
});
app.patch("/b/:id", requireAuth, async (req, res) => {
  await pool.query("UPDATE invoices SET editor_name = $2 WHERE id = $1", [req.params.id, req.user.id]);
  res.end();
});
=== app.py
from flask import Flask, request
from flask_login import current_user, login_required
app = Flask(__name__)
@app.route("/me", methods=["POST"])
@login_required
def me():
    db.execute("UPDATE invoices SET name = %s WHERE id = %s", (request.form["name"], current_user.id))
    return ""
@app.route("/c/<id>", methods=["POST"])
@login_required
def other(id):
    db.execute("UPDATE invoices SET editor = %s WHERE id = %s", (current_user.id, id))
    return ""
##### koa-jwt in front of a route|S?
=== app.js
const app = require("express")();
const koaJwt = require("koa-jwt");
app.delete("/a/:id", koaJwt({ secret: process.env.S }), async (req, res) => {
  await Invoice.destroy({ where: { id: req.params.id, userId: req.user.id } });
  res.end();
});
app.get("/size", async (req, res) => {
  require("child_process").exec("wc " + req.query.name);
  res.end();
});
##### a page that keeps who came by|
=== app.js
const app = require("express")();
const { requireAuth } = require("./auth");
app.get("/mine", requireAuth, async (req, res) => res.json(await prisma.invoice.findMany({ where: { userId: req.user.id } })));
app.get("/open/:id", async (req, res) => {
  await prisma.invoice.create({ data: { id: req.params.id } });
  res.end();
});
##### a look-up that nobody tests, and comparisons without effect|O+ O+ O?
=== app.js
const app = require("express")();
const { requireAuth } = require("./auth");
app.use(requireAuth);
const inTeam = async (req) => {
  const member = await prisma.member.findFirst({ where: { teamId: req.params.team, userId: req.user.id } });
  if (!member) throw new Error("no");
};
app.put("/a/:team/:id", async (req, res) => {
  await inTeam(req);
  const invoice = await prisma.invoice.findFirst({ where: { id: req.params.id, teamId: req.params.team } });
  console.log(invoice);
  await prisma.invoice.update({ where: { id: req.params.id }, data: { due: req.body.due } });
  res.end();
});
app.put("/b/:team/:id", async (req, res) => {
  await inTeam(req);
  const invoice = await prisma.invoice.findUnique({ where: { id: req.params.id } });
  const sameTeam = invoice.teamId === req.params.team;
  await prisma.invoice.update({ where: { id: req.params.id }, data: { due: req.body.due } });
  res.end();
});
app.put("/c/:team/:id", async (req, res) => {
  await inTeam(req);
  const invoice = await prisma.invoice.findUnique({ where: { id: req.params.id } });
  if (invoice.teamId !== req.params.team) console.log("other team");
  await prisma.invoice.update({ where: { id: req.params.id }, data: { due: req.body.due } });
  res.end();
});
app.put("/d/:team/:id", async (req, res) => {
  await inTeam(req);
  const invoice = await prisma.invoice.findFirstOrThrow({ where: { id: req.params.id, teamId: req.params.team } });
  await prisma.invoice.update({ where: { id: req.params.id }, data: { due: req.body.due } });
  res.end();
});
app.put("/e/:team/:id", async (req, res) => {
  await inTeam(req);
  const invoice = await prisma.invoice.findFirst({ where: { id: req.params.id, teamId: req.params.team } });
  await prisma.invoice.update({ where: { id: invoice.id }, data: { due: req.body.due } });
  res.end();
});
app.put("/f/:team/:id", async (req, res) => {
  await inTeam(req);
  const invoice = await load(req.params.id, req.params.team);
  await prisma.invoice.update({ where: { id: req.params.id }, data: { due: req.body.due } });
  res.end();
});
async function load(id, teamId) {
  const found = await prisma.invoice.findFirst({ where: { id, teamId } });
  return found ?? missing();
}
function missing() { throw new Error("no"); }
app.put("/g/:id", async (req, res) => {
  if (!req.body.due) throw new Error("when");
  const invoice = await prisma.invoice.findUnique({ where: { id: req.params.id } });
  if (invoice.userId !== req.user.id) refuse();
  await prisma.invoice.update({ where: { id: req.params.id }, data: { due: req.body.due } });
  res.end();
});
function refuse() { throw new Error("no"); }
##### a look-up in Django that does not come back without a record|O?
=== manage.py
=== shop/models.py
class Member(models.Model):
    team = models.ForeignKey(Team, on_delete=models.CASCADE)
    user = models.ForeignKey(User, on_delete=models.CASCADE)
class Invoice(models.Model):
    team = models.ForeignKey(Team, on_delete=models.CASCADE)
=== shop/views.py
from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404
from .models import Invoice, Member
@login_required
def a(request, team_id, pk):
    get_object_or_404(Member, team_id=team_id, user=request.user)
    get_object_or_404(Invoice, pk=pk, team_id=team_id)
    Invoice.objects.filter(pk=pk).update(paid=True)
@login_required
def b(request, team_id, pk):
    Member.objects.get(team_id=team_id, user=request.user)
    Invoice.objects.get(pk=pk, team_id=team_id)
    Invoice.objects.filter(pk=pk).update(paid=True)
@login_required
def c(request, team_id, pk):
    Member.objects.get(team_id=team_id, user=request.user)
    print(Invoice.objects.filter(pk=pk, team_id=team_id).first())
    Invoice.objects.filter(pk=pk).update(paid=True)
=== shop/urls.py
from django.urls import path
from . import views
urlpatterns = [path("a/<team_id>/<pk>", views.a), path("b/<team_id>/<pk>", views.b), path("c/<team_id>/<pk>", views.c)]
##### own decorators, a connection in g, and hooks|O? R+ S+ S+ T T
=== app.py
import sqlite3
from functools import wraps
from flask import Flask, abort, g, request, session
app = Flask(__name__)
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect("a.db")
    return g.db
def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        g.member = get_db().execute("SELECT id, role FROM users WHERE id = ?", (session.get("uid"),)).fetchone()
        if g.member is None:
            abort(401)
        return view(*args, **kwargs)
    return wrapped
def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if g.member[1] != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapped
@app.post("/admin/a/<int:i>")
@admin_required
def a(i):
    get_db().execute("DELETE FROM users WHERE id = ?", (i,))
    return "ok"
@app.post("/admin/b/<int:i>")
@admin_required
def b(i):
    get_db().execute("DELETE FROM bills WHERE id = ?", (i,))
    return "ok"
@app.post("/admin/role/<int:i>")
@login_required
def role(i):
    get_db().execute("UPDATE users SET role = ? WHERE id = ?", (request.form["role"], i))
    return "ok"
@app.post("/admin/export")
def export():
    return get_db().execute("SELECT * FROM invoices").fetchall()
from .shop import shop
app.register_blueprint(shop)
=== shop.py
from flask import Blueprint, abort, request
from .app import get_db, login_required
shop = Blueprint("shop", __name__)
@shop.post("/invoices/<int:i>")
@login_required
def invoice(i):
    get_db().execute("DELETE FROM invoices WHERE id = ?", (i,))
    return "ok"
@shop.post("/open/<int:i>")
def open_one(i):
    get_db().execute("DELETE FROM invoices WHERE id = ?", (i,))
    return "ok"
@shop.post("/hooks/payment")
def paid():
    get_db().execute("UPDATE invoices SET paid = 1 WHERE id = ?", (request.get_json()["id"],))
    return "ok"
=== hooks.js
const express = require("express");
const app = express();
const r = express.Router();
r.post("/payment", (req, res) => {
  db.prepare("UPDATE invoices SET paid = 1 WHERE id = ?").run(req.body.id);
  res.end();
});
app.use("/hooks", r);
##### a service sends messages to an address with its name|T?
=== app.js
const app = require("express")();
app.post("/api/stripe", (req, res) => {
  db.prepare("UPDATE invoices SET paid = 1 WHERE id = ?").run(req.body.id);
  res.end();
});
##### a table whose owner stands in the program|O?
=== app.js
const app = require("express")();
const { requireAuth } = require("./auth");
db.exec("CREATE TABLE IF NOT EXISTS parcels (id INTEGER PRIMARY KEY, user_id INTEGER, recipient TEXT)");
db.exec("CREATE TABLE colours (id INTEGER PRIMARY KEY, name TEXT)");
app.get("/parcels/:id", requireAuth, (req, res) => {
  res.json(db.prepare("SELECT * FROM parcels WHERE id = ?").get(req.params.id));
});
app.get("/colours/:id", requireAuth, (req, res) => {
  res.json(db.prepare("SELECT * FROM colours WHERE id = ?").get(req.params.id));
});
##### the session is checked, but not the token of an invitation|T
=== app/api/join/route.ts
import { cookies } from "next/headers";
import { jwtVerify, decodeJwt } from "jose";
async function getUser() {
  const token = (await cookies()).get("s")?.value;
  if (!token) return null;
  const { payload } = await jwtVerify(token, secret, { algorithms: ["HS256"] });
  return prisma.user.findUnique({ where: { id: Number(payload.sub) } });
}
export async function POST(req: Request) {
  const user = await getUser();
  if (!user) return Response.json({}, { status: 401 });
  const { token } = await req.json();
  const invite = decodeJwt(token);
  await prisma.user.update({ where: { id: user.id }, data: { teamId: Number(invite.teamId) } });
  return Response.json({});
}
export async function PUT(req: Request) {
  const user = await getUser();
  if (!user) return Response.json({}, { status: 401 });
  const { token } = await req.json();
  const invite = decodeJwt(token);
  await jwtVerify(token, keys[invite.kind], { algorithms: ["HS256"] });
  await prisma.user.update({ where: { id: user.id }, data: { teamId: Number(invite.teamId) } });
  return Response.json({});
}
##### django ninja|S+ S+
=== manage.py
=== notes/api.py
from ninja import NinjaAPI, Router
from ninja.security import HttpBearer, django_auth
from .models import Invoice
class Token(HttpBearer):
    def authenticate(self, request, token):
        return User.objects.filter(token=token).first()
api = NinjaAPI(auth=[Token(), django_auth])
bare = NinjaAPI(version="2")
@api.post("/a/{pk}")
def a(request, pk: int):
    Invoice.objects.filter(pk=pk, user=request.user).delete()
@api.post("/b/{pk}", auth=None)
def b(request, pk: int):
    Invoice.objects.filter(pk=pk).delete()
@bare.post("/c/{pk}")
def c(request, pk: int):
    Invoice.objects.filter(pk=pk).delete()
@bare.post("/d/{pk}", auth=django_auth)
def d(request, pk: int):
    Invoice.objects.filter(pk=pk, user=request.user).delete()
api.add_router("/more/", "notes.more.router")
bare.add_router("/open/", "notes.free.router")
=== notes/more.py
from ninja import Router
from .models import Invoice
router = Router()
@router.post("/{pk}")
def e(request, pk: int):
    Invoice.objects.filter(pk=pk, user=request.user).delete()
=== notes/free.py
from ninja import Router
from .models import Invoice
router = Router()
@router.post("/")
def f(request, title: str):
    Invoice.objects.create(title=title)
=== notes/models.py
class Invoice(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE)
##### an action that only the server uses|S?
=== lib/notes.actions.ts
"use server";
export async function notesOf(email: string) { return prisma.invoice.findMany({ where: { ownerId: email } }); }
=== lib/jobs.ts
import { notesOf } from "./notes.actions";
export async function send(all: string[]) { for (const one of all) await notesOf(one); }
=== app/page.tsx
import { auth } from "@/auth";
import { notesOf } from "@/lib/notes.actions";
export default async function Page() { const session = await auth(); if (!session) redirect("/login"); return <p>{(await notesOf(session.user.id)).length}</p>; }
##### an action that a page passes on|S?
=== lib/notes.actions.ts
"use server";
export async function drop(form: FormData) { await prisma.invoice.delete({ where: { id: form.get("id") } }); }
=== app/page.tsx
import { auth } from "@/auth";
import { drop } from "@/lib/notes.actions";
export default async function Page() { const session = await auth(); if (!session) redirect("/login"); return <form action={drop}></form>; }
##### a module that the app does not list|S+ S?
=== src/main.ts
import { AppModule } from "./app.module";
async function start() { const app = await NestFactory.create(AppModule); await app.listen(3000); }
=== src/app.module.ts
import { NotesModule } from "./notes.module";
@Module({ imports: [NotesModule] })
export class AppModule {}
=== src/notes.module.ts
import { NotesController } from "./notes.controller";
@Module({ controllers: [NotesController] })
@Global()
export class NotesModule {}
=== src/old.module.ts
import { OldController } from "./old.controller";
@Module({ controllers: [OldController] })
export class OldModule {}
=== src/notes.controller.ts
@Controller("notes")
export class NotesController { constructor(@InjectRepository(Invoice) private readonly repo: Repository<Invoice>) {}
  @Delete(":id") remove(@Param("id") id: string) { return this.repo.delete(id); } }
=== src/old.controller.ts
@Controller("old")
export class OldController { constructor(private readonly repo: Repository<Invoice>) {}
  @UseGuards(JwtAuthGuard) @Get() mine(@CurrentUser() user: User) { return this.repo.find({ where: { userId: user.id } }); }
  @Delete(":id") remove(@Param("id") id: string) { return this.repo.delete(id); } }
##### who orders for himself also lowers the stock|
=== src/orders.controller.ts
@Controller("orders")
@UseGuards(JwtAuthGuard)
export class OrdersController {
  constructor(private readonly orders: OrdersService) {}
  @Post() create(@Body() dto: Dto, @CurrentUser() user: { sub: string }) { return this.orders.create(user.sub, dto.itemId); }
  @Get(":id/public") @Public() findPublic(@Param("id") id: string) { return this.orders.findPublic(id); }
  @Patch(":id/status") @Roles("admin") @UseGuards(RolesGuard) state(@Param("id") id: string, @Body() dto: Dto) { return this.orders.setStatus(id, dto.status); }
  @Patch("items/:id") @Roles("admin") @UseGuards(RolesGuard) stock(@Param("id") id: string, @Body() dto: Dto) { return this.orders.setStock(id, dto.stock); }
}
=== src/orders.service.ts
import { OrdersController } from "./orders.controller";
@Injectable()
export class OrdersService {
  constructor(@InjectRepository(Order) private readonly repo: Repository<Order>, private readonly items: Repository<Item>) {}
  async create(userId: string, itemId: string) { await this.items.decrement({ id: itemId }, "stock", 1); return this.repo.save(this.repo.create({ userId, status: "new" })); }
  async findPublic(id: string) { const order = await this.repo.findOne({ where: { id } }); return { status: order.status }; }
  setStock(id: string, stock: number) { return this.items.update(id, { stock }); }
  setStatus(id: string, status: string) { return this.repo.update(id, { status }); }
}
=== src/roles.guard.ts
@Injectable()
export class RolesGuard implements CanActivate { constructor(private reflector: Reflector) {}
  canActivate(context: ExecutionContext) { const roles = this.reflector.get("roles", context.getHandler()); const { user } = context.switchToHttp().getRequest(); return roles.includes(user.role); } }
=== src/roles.ts
export const Roles = (...roles: string[]) => SetMetadata("roles", roles);
##### a router that is put in with a check|
=== main.py
from fastapi import FastAPI, Depends
from .routers import notes
from .deps import current_user
app = FastAPI()
app.include_router(notes.router, dependencies=[Depends(current_user)])
=== deps.py
def current_user(token: str = Depends(oauth2)):
    user = db.query(User).filter(User.token == token).first()
    if user is None:
        raise HTTPException(401)
    return user
=== routers/__init__.py
=== routers/notes.py
router = APIRouter()
@router.get("/totals")
def totals():
    return db.query(Invoice).all()
##### a blueprint that no app takes|S? S?
=== app.py
from flask import Flask
from flask_login import login_required
from .live import live
app = Flask(__name__)
app.register_blueprint(live)
=== live.py
live = Blueprint("live", __name__)
@live.delete("/invoices/<int:i>")
def drop(i):
    Invoice.query.filter_by(id=i).delete()
=== old.py
old = Blueprint("old", __name__)
@old.delete("/old/<int:i>")
def drop(i):
    Invoice.query.filter_by(id=i).delete()
##### a permission of a library with the id|
=== app.py
from flask import Flask
from flask_login import login_required, current_user
from .rights import NotePermission
app = Flask(__name__)
@app.get("/invoices/<int:key>")
@login_required
def one(key):
    if not NotePermission(key).can():
        return "", 403
    return Invoice.query.get(key).text
@app.get("/invoices/<int:key>/lines")
@login_required
def lines(key):
    return Invoice.query.filter_by(id=key, user_id=current_user.id).first().lines
=== rights.py
from flask_principal import Permission
class NotePermission(Permission):
    def __init__(self, key):
        super().__init__(Need("note", key))
##### a helper that checks and then deletes, and the route only tells|
=== app.py
from flask import Flask
from flask_login import login_required, current_user
app = Flask(__name__)
def may_edit(shelf):
    if not shelf.is_public and not shelf.user_id == int(current_user.id):
        log.error("no")
        return False
    if shelf.is_public and not current_user.role_edit_shelfs():
        log.info("no")
        return False
    return True
def drop(shelf):
    if not shelf or not may_edit(shelf):
        return False
    ub.session.delete(shelf)
    return True
@app.post("/shelf/<int:key>")
@login_required
def one(key):
    shelf = ub.session.query(ub.Invoice).filter(ub.Invoice.id == key).first()
    try:
        if not drop(shelf):
            flash("Error", category="error")
        else:
            flash("ok", category="success")
    except InvalidRequestError:
        ub.session.rollback()
    return redirect("/")
@app.get("/shelf")
@login_required
def all():
    return ub.session.query(ub.Invoice).filter(ub.Invoice.user_id == current_user.id).all()
##### a record that must not be there yet, and one that is only looked for|
=== app.py
from flask import Flask, jsonify, request
from flask_login import login_required, current_user
app = Flask(__name__)
@app.post("/devices")
@login_required
def add():
    if Device.query.get(request.json["id"]):
        return "", 409
    db.session.add(Device(id=request.json["id"], user_id=current_user.id))
    return jsonify([d.name for d in Device.query.filter_by(user_id=current_user.id)])
@app.get("/devices/<int:key>")
@login_required
def one(key):
    return Device.query.filter_by(id=key, user_id=current_user.id).first().name
##### what may be done with a code out of a mail, and by staff|
=== manage.py
=== shop/models.py
class Invoice(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE)
=== shop/views.py
from django.contrib.auth.decorators import login_required, user_passes_test
from .models import Invoice
@user_passes_test(lambda u: u.is_superuser)
def drop(request, key):
    Invoice.objects.get(pk=key).delete()
    return redirect("all")
@login_required
def stop(request, key, token):
    invoice = Invoice.objects.get(pk=key, mail_token=token)
    invoice.delete()
    return redirect("all")
@login_required
def one(request, key):
    return render(request, "one.html", {"one": Invoice.objects.get(pk=key, user=request.user)})
def many(request):
    return render(request, "x.html", {"address": reverse(drop, args=[1])})
=== shop/urls.py
from django.urls import path
from . import views
urlpatterns = [path("a/<int:key>", views.drop), path("b/<int:key>/<token>", views.stop), path("c/<int:key>", views.one), path("d", views.many)]
##### only how many people there are|
=== app.js
import express from "express";
const app = express();
app.get("/first", (req, res) => { const row = db.prepare("SELECT COUNT(*) AS n FROM users WHERE owner = 1").get(); res.json(row.n > 0); });
app.get("/users", requireAuth, (req, res) => { res.json(db.prepare("SELECT * FROM users").all()); });
##### a field with a long name takes no time|S?
=== app.js
import express from "express";
const app = express();
app.get("/me", requireAuth, (req, res) => res.json(1));
app.delete("/invoices/:id", async (req, res) => { await prisma.invoice.delete({ where: { id: req.params.id, abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz: 1 } }); });
##### a helper that asks somebody else who sent the request|
=== router.ts
import express from "express";
export async function createRouter(options) {
  const router = express.Router();
  const whoIs = async (req) => { const credentials = await options.httpAuth.credentials(req, { allow: ["user"] }); return credentials.principal.ref; };
  router.put("/invoices/:id", async (req, res) => { const ref = await whoIs(req); await options.store.set({ ref, id: req.params.id }); res.json(await prisma.invoice.update({ where: { id: req.params.id }, data: { ref } })); });
  return router;
}
=== app.js
import express from "express";
const app = express();
app.delete("/invoices/:id", requireAuth, async (req, res) => res.json(await prisma.invoice.delete({ where: { id: req.params.id, userId: req.user.id } })));
##### a list that everybody may see, and a record that a new one points to|O?
=== models.py
class Invoice(db.Model):
    user_id = db.Column(db.ForeignKey("user.id"))
class Line(db.Model):
    invoice_id = db.Column(db.ForeignKey("invoice.id"))
=== app.py
from flask import Flask, render_template, request
from flask_login import login_required, current_user
from .models import Invoice, Line
app = Flask(__name__)
@app.get("/invoices")
@login_required
def many():
    return render_template("a.html", all=Invoice.query.filter_by(privacy="public", id=request.args["id"]).all())
@app.post("/lines")
@login_required
def add():
    invoice = Invoice.query.get(request.json["invoice"])
    db.session.add(Line(invoice=invoice, user=current_user))
    return "", 201
@app.get("/invoices/<int:key>")
@login_required
def one(key):
    return Invoice.query.filter_by(id=key, user_id=current_user.id).first().text
##### py records that are not public are private|O+
=== app.py
from flask import Flask
from flask_login import current_user, login_required
from models import Invoice
app = Flask(__name__)
@app.get("/a/<int:key>")
@login_required
def hidden(key):
    return Invoice.query.filter_by(id=key, is_public=False).first().text
@app.get("/b/<int:key>")
@login_required
def shown(key):
    return Invoice.query.filter_by(id=key, is_public=True).first().text
@app.get("/c")
@login_required
def mine():
    return {"all": [i.text for i in Invoice.query.filter_by(user_id=current_user.id)]}
=== models.py
from flask_sqlalchemy import SQLAlchemy
db = SQLAlchemy()
class Invoice(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"))
    text = db.Column(db.String)
    is_public = db.Column(db.Boolean)
##### py whoever may read a public record may not delete it|O+
=== app.py
from flask import Flask
from flask_login import current_user, login_required
from models import Invoice
app = Flask(__name__)
@app.delete("/a/<int:key>")
@login_required
def drop(key):
    Invoice.query.filter_by(id=key, is_public=True).delete()
    return ""
@app.get("/c")
@login_required
def mine():
    return {"all": [i.text for i in Invoice.query.filter_by(user_id=current_user.id)]}
=== models.py
from flask_sqlalchemy import SQLAlchemy
db = SQLAlchemy()
class Invoice(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"))
    text = db.Column(db.String)
    is_public = db.Column(db.Boolean)
##### js the visitor chooses whether hidden records are read|O+
=== app.js
const app = require("express")();
const { PrismaClient } = require("@prisma/client");
const prisma = new PrismaClient();
const { signedIn } = require("./signed");
app.get("/a/:id", signedIn, async (req, res) => {
  res.json(await prisma.invoice.findFirst({ where: { id: req.params.id, isPublic: req.query.open } }));
});
app.get("/b/:id", signedIn, async (req, res) => {
  res.json(await prisma.invoice.findFirst({ where: { id: req.params.id, publishedAt: { not: null } } }));
});
app.get("/c", signedIn, async (req, res) => {
  res.json(await prisma.invoice.findMany({ where: { userId: req.user.id } }));
});
=== signed.js
exports.signedIn = (req, res, next) => (req.user ? next() : res.status(401).end());
=== schema.prisma
model Invoice {
  id String @id
  userId String
  isPublic Boolean
  publishedAt DateTime?
}
##### js the team stands with the person who signs in|O+
=== app.js
const app = require("express")();
const pg = require("pg");
const db = new pg.Pool();
const signedIn = (req, res, next) => (req.user ? next() : res.status(401).end());
app.get("/invoices", signedIn, async (req, res) => {
  const found = await db.query("SELECT * FROM invoices WHERE team_id = $1", [req.user.teamId]);
  res.json(found.rows);
});
app.get("/invoices/:id", signedIn, async (req, res) => {
  const found = await db.query("SELECT * FROM invoices WHERE id = $1", [req.params.id]);
  res.json(found.rows[0]);
});
=== schema.sql
CREATE TABLE users (
  id serial PRIMARY KEY,
  password text,
  team_id integer
);
CREATE TABLE teams (
  id serial PRIMARY KEY,
  name text
);
CREATE TABLE invoices (
  id serial PRIMARY KEY,
  team_id integer,
  total integer
);
##### py a record leaves through its own method|O?
=== app.py
from flask import Flask, jsonify
from flask_login import current_user, login_required
from models import Trip
app = Flask(__name__)
@app.get("/trips")
@login_required
def mine():
    return jsonify([t.id for t in Trip.query.filter_by(user_id=current_user.id)])
@app.get("/trips/<int:key>")
@login_required
def one(key):
    return jsonify(Trip.query.get_or_404(key).as_dict())
@app.get("/trips/<int:key>/open")
@login_required
def is_open(key):
    if not Trip.query.get_or_404(key).is_open():
        return "", 409
    return "", 204
=== models.py
from flask_sqlalchemy import SQLAlchemy
db = SQLAlchemy()
class Trip(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"))
    def as_dict(self):
        return {"id": self.id}
    def is_open(self):
        return self.id > 0
##### js everybody else who changes a price needs a role|R?
=== app.js
const app = require("express")();
const pg = require("pg");
const db = new pg.Pool();
const signedIn = (req, res, next) => (req.session.user ? next() : res.status(401).end());
app.delete("/prices/:id", signedIn, async (req, res) => {
  if (req.session.user.role !== "chief") return res.status(403).end();
  await db.query("DELETE FROM prices WHERE id = $1", [req.params.id]);
  res.end();
});
app.put("/prices/:id", signedIn, async (req, res) => {
  if (req.session.user.role !== "chief") return res.status(403).end();
  await db.query("UPDATE prices SET amount = $1 WHERE id = $2", [req.body.amount, req.params.id]);
  res.end();
});
app.post("/prices", signedIn, async (req, res) => {
  await db.query("INSERT INTO prices (room, amount) VALUES ($1, $2)", [req.body.room, req.body.amount]);
  res.end();
});
app.post("/reviews", signedIn, async (req, res) => {
  await db.query("INSERT INTO reviews (author, text) VALUES ($1, $2)", [req.session.user.id, req.body.text]);
  res.end();
});
##### py a check above the route is found also where something is made|S
=== app.py
from flask import Flask, request
from flask_login import login_required
from models import Invoice, db
app = Flask(__name__)
@login_required
@app.post("/invoices")
def make():
    db.session.add(Invoice(text=request.form["text"]))
    db.session.commit()
    return ""
@app.get("/mine")
@login_required
def mine():
    return ""
=== models.py
from flask_sqlalchemy import SQLAlchemy
db = SQLAlchemy()
class Invoice(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    text = db.Column(db.String)
##### py whoever says login required, and what one user keeps for himself|
=== app.py
from flask import Flask, request
from functools import wraps
from .models import Note, db
from .second import maybe_second_step
app = Flask(__name__)
def app_login_required(function):
    @wraps(function)
    @maybe_second_step
    def inner(*args, **kwargs):
        return function(*args, **kwargs)
    return inner
@app.post("/notes/<int:key>")
@app_login_required
def change(key):
    Note.query.filter_by(id=key).update({"text": request.form["text"]})
    return ""
=== second.py
def maybe_second_step(function):
    return function
=== models.py
from flask_sqlalchemy import SQLAlchemy
db = SQLAlchemy()
class Note(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    text = db.Column(db.String)
##### js what a visitor may leave without an account|
=== app.js
const app = require("express")();
const { requireAuth } = require("./auth");
app.get("/mine", requireAuth, async (req, res) => res.json(await prisma.notification.findMany({ where: { userId: req.user.id } })));
app.post("/notifications", async (req, res) => {
  await prisma.notification.create({ data: { text: req.body.text } });
  res.end();
});
##### py a permission in Django REST that is refused by a method|
=== views.py
from rest_framework import viewsets
from rest_framework.request import Request
from rest_framework.response import Response
from .models import Project
from .tasks import project_removal
class ProjectViewSet(viewsets.ModelViewSet):
    queryset = Project.objects.none()
    def destroy(self, request: Request, *args, **kwargs):
        instance = self.get_object()
        if not request.user.has_perm("project.edit", instance):
            self.permission_denied(request, "Can not delete project")
        project_removal.delay(instance.pk, request.user.pk)
        return Response(status=204)
    def other(self, request):
        return Response(1)
class NoteViewSet(viewsets.ModelViewSet):
    queryset = Project.objects.none()
    def perm_check(self, request, instance):
        if not request.user.has_perm("project.edit", instance):
            self.permission_denied(request, "Can not delete project")
    def destroy(self, request: Request, *args, **kwargs):
        instance = self.get_object()
        self.perm_check(request, instance)
        project_removal.delay(instance.pk, request.user.pk)
        return Response(status=204)
=== models.py
from django.db import models
class Project(models.Model):
    name = models.TextField()
=== tasks.py
from .celery import app
@app.task
def project_removal(pk, uid):
    pass
=== urls.py
from rest_framework import routers
from .views import ProjectViewSet, NoteViewSet
router = routers.DefaultRouter()
router.register("projects", ProjectViewSet)
router.register("notes", NoteViewSet)
urlpatterns = router.urls
##### py nothing in one way does not hide the record in the other|O+ O+ O+
=== app.py
from flask import Flask, jsonify, request
from flask_login import current_user, login_required
from models import Invoice
app = Flask(__name__)
DRAFT = None
@app.get("/a/<int:key>")
@login_required
def one(key):
    row = None if request.args.get("draft") else Invoice.query.get(key)
    return jsonify(row)
@app.get("/b/<int:key>")
@login_required
def two(key):
    row = None
    if not request.args.get("draft"):
        row = Invoice.query.get(key)
    return jsonify(row)
@app.get("/d/<int:key>")
@login_required
def three(key):
    row = DRAFT if request.args.get("draft") else Invoice.query.get(key)
    return jsonify(row)
@app.get("/c")
@login_required
def mine():
    return jsonify([i.text for i in Invoice.query.filter_by(user_id=current_user.id)])
=== models.py
from flask_sqlalchemy import SQLAlchemy
db = SQLAlchemy()
class Invoice(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"))
    text = db.Column(db.String)
##### js null in one way does not hide the record in the other|O+
=== app.js
const app = require("express")();
const { requireAuth } = require("./auth");
app.get("/mine", requireAuth, async (req, res) => res.json(await prisma.invoice.findMany({ where: { userId: req.user.id } })));
app.get("/invoices/:id", requireAuth, async (req, res) => {
  const row = req.query.draft ? null : await prisma.invoice.findUnique({ where: { id: req.params.id } });
  res.json(row);
});
##### js a profile is private with a phone number, and not with a name|S? S? S?
=== server.js
const app = require("express")();
const pg = require("pg");
const db = new pg.Pool();
const signedIn = (req, res, next) => (req.session.userId ? next() : res.status(401).end());
app.get("/invoices", signedIn, async (req, res) => {
  const { rows } = await db.query("SELECT id, total FROM invoices WHERE user_id = $1", [req.session.userId]);
  res.json(rows);
});
app.get("/profiles/:id", async (req, res) => {
  const { rows } = await db.query("SELECT name, phone FROM profiles WHERE id = $1", [req.params.id]);
  res.json(rows[0]);
});
app.get("/cards/:id", async (req, res) => {
  const { rows } = await db.query("SELECT name, picture FROM profiles WHERE id = $1", [req.params.id]);
  res.json(rows[0]);
});
app.get("/helpers/:id", async (req, res) => {
  const { rows } = await db.query("SELECT * FROM helpers WHERE id = $1", [req.params.id]);
  const answer = await ask(rows[0].api_key, req.query.text);
  res.json(answer);
});
app.get("/shops/:id", async (req, res) => {
  const { rows } = await db.query("SELECT name, phone, address FROM shops WHERE id = $1", [req.params.id]);
  res.json(rows[0]);
});
app.get("/members", async (req, res) => {
  const { rows } = await db.query("SELECT name, email FROM members");
  res.json(rows.map((row) => ({ name: row.name, email: row.email })));
});
##### py what the fields of a member hold|S?
=== app.py
from flask import Flask, jsonify
from flask_login import current_user, login_required
from models import Invoice, Member, Profile
app = Flask(__name__)
@app.get("/invoices")
@login_required
def mine():
    return jsonify([i.id for i in Invoice.query.filter_by(user_id=current_user.id)])
@app.get("/members/<int:key>")
def member(key):
    return jsonify(Member.query.get_or_404(key).as_dict())
@app.get("/profiles/<int:key>")
def profile(key):
    return jsonify(Profile.query.get_or_404(key).as_dict())
=== models.py
from flask_sqlalchemy import SQLAlchemy
db = SQLAlchemy()
class Invoice(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"))
class Member(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    birth_date = db.Column(db.Date)
class Profile(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    picture = db.Column(db.String)
##### ts a Supabase client with the service key reads a phone number|S?
=== app/api/profile/route.ts
import { createClient } from "@supabase/supabase-js";
const admin = createClient(process.env.URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
export async function GET(request: Request) {
  const id = new URL(request.url).searchParams.get("id");
  const { data } = await admin.from("profiles").select("full_name, phone").eq("user_id", id).single();
  return Response.json(data);
}
=== app/api/invoices/route.ts
import { getServerSession } from "next-auth";
import { prisma } from "@/lib/prisma";
export async function GET() {
  const session = await getServerSession();
  if (!session) return new Response("", { status: 401 });
  return Response.json(await prisma.invoice.findMany({ where: { userId: session.user.id } }));
}
##### js what the fields of a member hold in Mongoose, Drizzle and TypeORM|S? S? S?
=== server.js
const app = require("express")();
const { Member, Profile } = require("./models");
const signedIn = (req, res, next) => (req.session.userId ? next() : res.status(401).end());
app.get("/invoices", signedIn, async (req, res) => res.json(await Invoice.find({ userId: req.session.userId })));
app.get("/members/:id", async (req, res) => res.json(await Member.findById(req.params.id)));
app.get("/profiles/:id", async (req, res) => res.json(await Profile.findById(req.params.id)));
=== models.js
const mongoose = require("mongoose");
const memberSchema = new mongoose.Schema({ name: { type: String, required: true }, email: String }, { timestamps: true });
exports.Member = mongoose.model("Member", memberSchema);
exports.Profile = mongoose.model("Profile", new mongoose.Schema({ name: { type: String, phone: false }, picture: String }));
=== drizzle/server.ts
import express from "express";
import { eq } from "drizzle-orm";
import { db } from "./db";
import { contactProfiles } from "./schema";
const app = express();
app.get("/contacts/:id", async (req, res) => {
  const rows = await db.select().from(contactProfiles).where(eq(contactProfiles.id, req.params.id));
  res.json(rows[0]);
});
=== drizzle/schema.ts
import { pgTable, text } from "drizzle-orm/pg-core";
export const contactProfiles = pgTable("contact_profiles", {
  id: text("id").primaryKey(),
  birthDate: text("birth_date"),
});
=== typeorm/server.ts
import express from "express";
import { source } from "./source";
import { TeamMember } from "./member";
const app = express();
app.get("/team/:id", async (req, res) => {
  res.json(await source.getRepository(TeamMember).findOne({ where: { id: req.params.id } }));
});
=== typeorm/member.ts
import { Column, Entity, PrimaryGeneratedColumn } from "typeorm";
@Entity({ name: "team_members" })
export class TeamMember {
  @PrimaryGeneratedColumn() id: string;
  @Column({ nullable: true }) phoneNumber?: string;
}
##### ts the status of a ticket and a zip code do not make it public|O+ O+ S? S?
=== app/api/invoices/[id]/route.ts
import { getServerSession } from "next-auth";
import { prisma } from "@/lib/prisma";
export async function GET(request: Request, { params }: { params: { id: string } }) {
  const session = await getServerSession();
  if (!session) return new Response("", { status: 401 });
  return Response.json(await prisma.invoice.findFirst({ where: { id: params.id, userId: session.user.id } }));
}
=== app/api/invoices/[id]/open/route.ts
import { getServerSession } from "next-auth";
import { prisma } from "@/lib/prisma";
export async function GET(request: Request, { params }: { params: { id: string } }) {
  const session = await getServerSession();
  if (!session) return new Response("", { status: 401 });
  return Response.json(await prisma.invoice.findFirst({ where: { id: params.id, status: "open" } }));
}
=== app/api/invoices/[id]/near/route.ts
import { getServerSession } from "next-auth";
import { prisma } from "@/lib/prisma";
export async function GET(request: Request, { params }: { params: { id: string } }) {
  const session = await getServerSession();
  if (!session) return new Response("", { status: 401 });
  const zip = new URL(request.url).searchParams.get("zip");
  return Response.json(await prisma.invoice.findFirst({ where: { id: params.id, zipCode: zip } }));
}
=== app/api/active/[id]/route.ts
import { prisma } from "@/lib/prisma";
export async function GET(request: Request, { params }: { params: { id: string } }) {
  return Response.json(await prisma.invoice.findFirst({ where: { id: params.id, status: "active" } }));
}
=== app/api/zip/[id]/route.ts
import { prisma } from "@/lib/prisma";
export async function GET(request: Request, { params }: { params: { id: string } }) {
  const zip = new URL(request.url).searchParams.get("zip");
  return Response.json(await prisma.invoice.findFirst({ where: { id: params.id, zipCode: zip } }));
}
=== app/api/shared/[id]/route.ts
import { prisma } from "@/lib/prisma";
export async function GET(request: Request, { params }: { params: { id: string } }) {
  return Response.json(await prisma.invoice.findFirst({ where: { id: params.id, visibility: "open" } }));
}
=== app/api/published/[id]/route.ts
import { prisma } from "@/lib/prisma";
export async function GET(request: Request, { params }: { params: { id: string } }) {
  return Response.json(await prisma.invoice.findFirst({ where: { id: params.id, status: "published" } }));
}
=== app/api/invited/[id]/route.ts
import { prisma } from "@/lib/prisma";
export async function GET(request: Request, { params }: { params: { id: string } }) {
  const code = new URL(request.url).searchParams.get("code");
  return Response.json(await prisma.invoice.findFirst({ where: { id: params.id, inviteCode: code } }));
}
##### py a job that gets the record and the user ties nothing|O+
=== app/views.py
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.http import JsonResponse
from django.shortcuts import get_object_or_404
from .models import Invoice, Line
@login_required
def show(request, key):
    invoice = get_object_or_404(Invoice, id=key)
    if invoice.user != request.user:
        raise PermissionDenied()
    return JsonResponse({"total": invoice.total})
@login_required
def again(request, key):
    invoice = get_object_or_404(Invoice, id=key)
    invoice = copy(request.user, invoice, invoice.lines.filter(kept=True))
    invoice.start()
    return JsonResponse({"total": invoice.total})
def copy(user, invoice, lines):
    made = Invoice.objects.create(user=user, total=invoice.total)
    if not lines:
        return made
    for line in lines:
        add(made, line)
    return made
def add(made, line):
    Line(invoice=made, text=line.text).save()
=== app/models.py
from celery import shared_task
from django.contrib.auth.models import User
from django.db import models
@shared_task
def send_invoice(key):
    return key
class Invoice(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    total = models.IntegerField()
    def start(self):
        task = send_invoice.delay(self.id)
        self.task = task.id
        self.save(update_fields=["task"])
class Line(models.Model):
    invoice = models.ForeignKey(Invoice, on_delete=models.CASCADE)
    text = models.TextField()
=== app/urls.py
from django.urls import path
from . import views
urlpatterns = [path("invoices/<int:key>", views.show), path("invoices/<int:key>/again", views.again)]
##### ts a comparison inside the field for who may see it|S?
=== app/api/shared/[id]/route.ts
import { prisma } from "@/lib/prisma";
export async function GET(request: Request, { params }: { params: { id: string } }) {
  return Response.json(await prisma.invoice.findFirst({ where: { id: params.id, visibility: { equals: "open" } } }));
}
=== app/api/active/[id]/route.ts
import { prisma } from "@/lib/prisma";
export async function GET(request: Request, { params }: { params: { id: string } }) {
  return Response.json(await prisma.invoice.findFirst({ where: { id: params.id, status: { equals: "open" } } }));
}
##### py a class in front of the whole app asks who it is|
=== app/main.py
from fastapi import FastAPI
from app.gate import Gate
from app.routes import router
def create_app():
    app = FastAPI()
    app.add_middleware(Gate, settings=1)
    app.include_router(router, prefix="/api")
    return app
app = create_app()
=== app/gate.py
from starlette.responses import JSONResponse
from starlette.requests import Request
class Gate:
    def __init__(self, app, settings):
        self.app = app
    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope["path"].startswith("/api/"):
            request = Request(scope)
            token = self.store.find(request.headers.get("authorization"))
            if token is None or not token.may(right_for(request.method, scope["path"])):
                await JSONResponse({}, status_code=401)(scope, receive, send)
                return
        await self.app(scope, receive, send)
=== app/routes.py
from fastapi import APIRouter
from app.db import session, Customer
router = APIRouter()
@router.get("/customers/{key}")
def one(key: int):
    return session.query(Customer).filter(Customer.id == key).first()
@router.delete("/customers/{key}")
def gone(key: int):
    session.query(Customer).filter(Customer.id == key).delete()
##### py a class in front of the whole app that asks nobody|S?
=== main.py
from fastapi import FastAPI
from starlette.middleware.base import BaseHTTPMiddleware
from .db import session, Customer
class Log(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        print(request.url.path, request.headers.get("authorization") is None)
        return await call_next(request)
class Size:
    def __init__(self, app):
        self.app = app
    async def __call__(self, scope, receive, send):
        if int(dict(scope["headers"]).get(b"content-length", 0)) > 1000:
            await JSONResponse({}, status_code=413)(scope, receive, send)
            return
        await self.app(scope, receive, send)
app = FastAPI()
app.add_middleware(Log)
app.add_middleware(Size)
app.add_middleware(CORSMiddleware, allow_origins=["*"])
@app.get("/api/customers/{key}")
def one(key: int):
    return session.query(Customer).filter(Customer.id == key).first()
##### js a public form, and a clean-up that nobody chooses|
=== server.js
const app = require("express")();
const signedIn = (req, res, next) => (req.session.userId ? next() : res.status(401).end());
app.get("/patients", signedIn, async (req, res) => res.json(await Patient.find({ userId: req.session.userId })));
// for everybody who wants to become a patient
app.post("/apply", async (req, res) => res.json(await Patient.create({ name: req.body.name })));
app.post("/runs", async (req, res) => { await Run.deleteMany({ old: true }); res.end(); });
##### js a token for another server is no account|S?
=== a.js
const app = require("express")();
const jwt = require("jsonwebtoken");
const mine = jwt.sign({ iss: "me" }, process.env.KEY);
app.delete("/orders/:id", async (req, res) => { await Order.deleteOne({ _id: req.params.id }); res.end(); });
app.get("/patients", async (req, res) => res.json(await Patient.find()));
=== b.js
const app = require("express")();
app.delete("/invoices/:id", async (req, res) => { await Invoice.deleteOne({ _id: req.params.id }); res.end(); });
##### js a password is checked, and no other route asks|S? S?
=== a.js
const app = require("express")();
const bcrypt = require("bcrypt");
app.post("/login", async (req, res) => { const u = await User.findOne({ name: req.body.name }); if (!(await bcrypt.compare(req.body.password, u.hash))) return res.status(401).end(); res.json({ ok: true }); });
app.delete("/orders/:id", async (req, res) => { await Order.deleteOne({ _id: req.params.id }); res.end(); });
app.delete("/invoices/:id", async (req, res) => { await Invoice.deleteOne({ _id: req.params.id }); res.end(); });
"""
