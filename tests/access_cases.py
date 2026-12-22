"""Small fictional apps for test_weakness_access.

##### title|expected results     S, O, R, T and A stand for the classes, ? for a check
=== path of a file
"""

SCRIPT = r"""
##### next open delete|S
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
##### next session no owner|O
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
##### session read but not used|S
=== app/api/invoices/[id]/route.ts
export async function DELETE(req: Request, { params }) {
  const session = await getServerSession(authOptions);
  await prisma.invoice.delete({ where: { id: params.id } });
}
##### helper in other file owner missing|O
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
##### middleware elsewhere|S
=== app/api/invoices/route.ts
export async function GET() { return Response.json(await prisma.invoice.findMany()); }
=== middleware.ts
export { default } from "next-auth/middleware";
export const config = { matcher: ["/dashboard/:path*"] };
##### clerk matcher protects dashboard only|S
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
##### express order of use|S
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
##### express owner missing sql|O
=== server.js
const app = require("express")();
app.delete("/orders/:id", requireAuth, async (req, res) => {
  await pool.query("DELETE FROM orders WHERE id = $1", [req.params.id]);
  res.end();
});
function requireAuth(req, res, next) { if (!req.session.userId) return res.sendStatus(401); next(); }
##### express token only present|S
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
##### mongoose owner missing|O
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
##### fastify hook and prefix|S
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
##### hono|O S
=== index.ts
import { Hono } from "hono";
import { jwt } from "hono/jwt";
const app = new Hono();
app.get("/orders", async (c) => c.json(await db.select().from(orders)));
app.use("/api/*", jwt({ secret: "x" }));
app.get("/api/orders/:id", async (c) => { const o = await db.query.orders.findFirst({ where: eq(orders.id, c.req.param("id")) }); return c.json(o); });
app.get("/api/mine", async (c) => { const p = c.get("jwtPayload"); return c.json(await db.query.orders.findMany({ where: eq(orders.userId, p.sub) })); });
export default app;
##### nest|O S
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
##### supabase user client silent, service flagged|S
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
##### wrapper hof in project|S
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
##### pages api|S
=== pages/api/users.js
export default async function handler(req, res) { if (req.method === "DELETE") { await prisma.user.delete({ where: { id: req.query.id } }); } res.end(); }
=== lib/a.ts
import NextAuth from "next-auth";
##### rate limit forwarded|A?
=== server.js
const app = require("express")(); const attempts = new Map();
app.post("/login", (req, res) => { const ip = req.headers["x-forwarded-for"]; const n = attempts.get(ip) || 0; attempts.set(ip, n + 1); });
##### neighbours need a role|R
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
##### flask open and owner|O S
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
##### flask custom decorator and before_request|R? S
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
##### fastapi|O S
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
##### django functions|O S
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
##### django classes|O S S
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
##### memory store|O S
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
