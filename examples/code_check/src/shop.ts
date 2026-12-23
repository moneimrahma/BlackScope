import express from "express";
import { readFile } from "node:fs/promises";
import pg from "pg";
import { requireSignIn } from "./session.ts";

const app = express();
const db = new pg.Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false },
});
app.use(express.json());

app.get("/products", async (req, res) => {
  const found = await db.query(
    `SELECT id, name, price FROM products WHERE name LIKE '%${req.query.search}%'`,
  );
  res.json(found.rows);
});

app.get("/photos", async (req, res) => {
  const photo = await readFile("photos/" + req.query.name);
  res.type("image/jpeg").send(photo);
});

app.post("/orders", requireSignIn, async (req, res) => {
  await db.query("INSERT INTO orders (customer, product) VALUES ($1, $2)", [
    res.locals.customer,
    req.body.product,
  ]);
  res.sendStatus(201);
});

app.delete("/orders/:id", async (req, res) => {
  await db.query("DELETE FROM orders WHERE id = $1", [req.params.id]);
  res.sendStatus(204);
});

app.listen(8080);
