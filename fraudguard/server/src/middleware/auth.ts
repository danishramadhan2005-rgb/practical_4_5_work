import type { NextFunction, Request, Response } from "express";
import { pool } from "../db.js";
import { verifyToken, type AccessClaims } from "../security/tokens.js";
import { ah } from "../util.js";

export interface AuthUser {
  id: number; email: string; role: string; balance: number;
  status: string; totpEnabled: boolean; createdAt: Date;
}

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express { interface Request { user?: AuthUser } }
}

// Проверяет JWT из cookie и загружает пользователя из базы.
// Если учётная запись заморожена, доступ запрещается сразу, даже при действующем токене
export const requireAuth = ah(async (req: Request, res: Response, next: NextFunction) => {
  const token = req.cookies?.access as string | undefined;
  const claims = token ? verifyToken<AccessClaims>(token, "access") : null;
  if (!claims) return res.status(401).json({ error: "Требуется вход" });
  const { rows: [u] } = await pool.query(
    "SELECT id, email, role, balance, status, totp_enabled, created_at FROM users WHERE id = $1", [claims.sub]);
  if (!u) return res.status(401).json({ error: "Требуется вход" });
  if (u.status === "frozen") return res.status(403).json({ error: "Учётная запись заморожена, обратитесь в поддержку" });
  req.user = { id: u.id, email: u.email, role: u.role, balance: Number(u.balance), status: u.status,
    totpEnabled: u.totp_enabled, createdAt: u.created_at };
  next();
});

export const requireRole = (role: string) => (req: Request, res: Response, next: NextFunction) => {
  if (req.user?.role !== role) return res.status(403).json({ error: "Недостаточно прав" });
  next();
};
