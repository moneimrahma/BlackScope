import type { NextFunction, Request, Response } from "express";
import jwt from "jsonwebtoken";

const PUBLIC_KEY = process.env.SESSION_PUBLIC_KEY!;

export function requireSignIn(req: Request, res: Response, next: NextFunction) {
  const token = req.headers.authorization?.replace("Bearer ", "") ?? "";
  try {
    res.locals.customer = jwt.verify(token, PUBLIC_KEY, { algorithms: ["RS256"] }).sub;
  } catch {
    return res.status(401).json({ error: "Please sign in" });
  }
  next();
}
