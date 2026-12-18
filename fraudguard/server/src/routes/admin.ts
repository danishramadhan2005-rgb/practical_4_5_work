import { Router } from "express";
import { pool } from "../db.js";
import { redis } from "../redis.js";
import { requireAuth, requireRole } from "../middleware/auth.js";
import { logEvent } from "../services/events.js";
import { executeTransfer } from "../services/transferService.js";
import { ah, clientIp } from "../util.js";

export const adminRouter = Router();
adminRouter.use(requireAuth, requireRole("admin"));

adminRouter.get("/events", ah(async (req, res) => {
  const severity = typeof req.query.severity === "string" ? req.query.severity : null;
  const { rows } = await pool.query(
    `SELECT id, type, severity, email, ip, details, created_at AS "createdAt" FROM security_events
     WHERE ($1::text IS NULL OR severity = $1) ORDER BY id DESC LIMIT 100`, [severity]);
  res.json(rows);
}));

adminRouter.get("/stats", ah(async (_req, res) => {
  const [users, transfers, events, frozen, blocked] = await Promise.all([
    pool.query("SELECT count(*)::int AS n FROM users"),
    pool.query("SELECT status, count(*)::int AS n FROM transfers GROUP BY status"),
    pool.query("SELECT severity, count(*)::int AS n FROM security_events WHERE created_at > now() - interval '24 hours' GROUP BY severity"),
    pool.query("SELECT count(*)::int AS n FROM users WHERE status = 'frozen'"),
    redis.keys("block:ip:*"),
  ]);
  res.json({
    users: users.rows[0].n,
    transfers: Object.fromEntries(transfers.rows.map((r) => [r.status, r.n])),
    events24h: Object.fromEntries(events.rows.map((r) => [r.severity, r.n])),
    frozenUsers: frozen.rows[0].n,
    blockedIps: blocked.length,
  });
}));

adminRouter.get("/transfers", ah(async (req, res) => {
  const status = typeof req.query.status === "string" ? req.query.status : null;
  const { rows } = await pool.query(
    `SELECT t.id, u.email, t.recipient, t.amount, t.status, t.risk_score AS "riskScore", t.reasons, t.created_at AS "createdAt"
     FROM transfers t JOIN users u ON u.id = t.user_id
     WHERE ($1::text IS NULL OR t.status = $1) ORDER BY t.id DESC LIMIT 100`, [status]);
  res.json(rows);
}));

adminRouter.get("/users", ah(async (req, res) => {
  const status = typeof req.query.status === "string" ? req.query.status : null;
  const { rows } = await pool.query(
    `SELECT id, email, role, status, balance, totp_enabled AS "totpEnabled", created_at AS "createdAt"
     FROM users WHERE ($1::text IS NULL OR status = $1) ORDER BY id DESC LIMIT 100`, [status]);
  res.json(rows);
}));

adminRouter.get("/blocked-ips", ah(async (_req, res) => {
  const keys = await redis.keys("block:ip:*");
  const out = await Promise.all(keys.map(async (k) => ({
    ip: k.replace("block:ip:", ""), reason: await redis.get(k), ttlSec: await redis.ttl(k) })));
  res.json(out);
}));

adminRouter.post("/blocked-ips/unblock", ah(async (req, res) => {
  const ip = String(req.body?.ip ?? "");
  if (!/^[0-9a-fA-F:.]{3,45}$/.test(ip)) return res.status(400).json({ error: "Некорректный IP" });
  await redis.del(`block:ip:${ip}`, `lf:ip:${ip}`, `cs:ip:${ip}`);
  res.json({ ok: true });
}));

// Решение аналитика по операции из очереди проверки
adminRouter.post("/transfers/:id/:action(approve|reject)", ah(async (req, res) => {
  const id = Number(req.params.id);
  const { rows: [t] } = await pool.query("SELECT id, user_id, amount, status FROM transfers WHERE id = $1", [id]);
  if (!t || t.status !== "review") return res.status(404).json({ error: "Операция не найдена или уже обработана" });
  const admin = req.user!;
  if (req.params.action === "approve") {
    if (!(await executeTransfer(t.id, t.user_id, Number(t.amount)))) {
      return res.status(409).json({ error: "Не удалось выполнить перевод (недостаточно средств)" });
    }
  } else {
    await pool.query("UPDATE transfers SET status = 'rejected' WHERE id = $1", [id]);
  }
  await logEvent({ type: req.params.action === "approve" ? "TRANSFER_APPROVED" : "TRANSFER_REJECTED", severity: "info",
    userId: admin.id, email: admin.email, ip: clientIp(req), details: { transferId: id } });
  res.json({ id, status: req.params.action === "approve" ? "completed" : "rejected" });
}));

adminRouter.post("/users/:id/unfreeze", ah(async (req, res) => {
  const { rowCount } = await pool.query("UPDATE users SET status = 'active' WHERE id = $1 AND status = 'frozen'", [Number(req.params.id)]);
  if (!rowCount) return res.status(404).json({ error: "Учётная запись не найдена или не заморожена" });
  await logEvent({ type: "ACCOUNT_UNFROZEN", severity: "info", userId: req.user!.id, email: req.user!.email, ip: clientIp(req),
    details: { target: Number(req.params.id) } });
  res.json({ ok: true });
}));
