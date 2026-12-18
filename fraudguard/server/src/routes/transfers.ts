import { Router } from "express";
import { z } from "zod";
import { pool } from "../db.js";
import { redis } from "../redis.js";
import { requireAuth } from "../middleware/auth.js";
import { transferLimiter } from "../middleware/rateLimit.js";
import { validate } from "../middleware/validate.js";
import { decrypt } from "../security/crypto.js";
import { deviceFingerprint } from "../security/fingerprint.js";
import { verifyTotp } from "../security/totp.js";
import { assessTransfer } from "../services/antifraud.js";
import { logEvent } from "../services/events.js";
import { totpFailure, totpLocked } from "../services/loginGuard.js";
import { executeTransfer } from "../services/transferService.js";
import { ah, clientIp } from "../util.js";

export const transfersRouter = Router();
transfersRouter.use(requireAuth);

const transferSchema = z.object({
  recipient: z.string().regex(/^\d{16}$/, "Номер карты — 16 цифр"),
  amount: z.number().positive("Сумма должна быть положительной").max(1_000_000).multipleOf(0.01),
});

// Создание перевода с оценкой риска: allow -> 201, review -> 202, block -> 403
transfersRouter.post("/", transferLimiter, validate(transferSchema), ah(async (req, res) => {
  const user = req.user!;
  const { recipient, amount } = req.body as z.infer<typeof transferSchema>;
  const ip = clientIp(req);
  if (amount > user.balance) return res.status(400).json({ error: "Недостаточно средств" });

  const risk = await assessTransfer({ userId: user.id, amount, recipient, ip, fingerprint: deviceFingerprint(req) });
  const status = risk.decision === "allow" ? "pending" : risk.decision === "review" ? "review" : "blocked";
  const { rows: [t] } = await pool.query(
    `INSERT INTO transfers (user_id, recipient, amount, status, risk_score, reasons, ip, fingerprint)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id`,
    [user.id, recipient, amount, status, risk.score, JSON.stringify(risk.reasons), ip, deviceFingerprint(req)]);

  if (risk.decision === "allow") {
    const ok = await executeTransfer(t.id, user.id, amount);
    if (!ok) return res.status(409).json({ error: "Не удалось выполнить перевод (недостаточно средств)" });
    return res.status(201).json({ id: t.id, status: "completed", risk });
  }

  if (risk.decision === "review") {
    await logEvent({ type: "TRANSFER_REVIEW", severity: "medium", userId: user.id, email: user.email, ip,
      details: { transferId: t.id, amount, score: risk.score } });
    // с 2FA клиент подтверждает операцию кодом, без 2FA — решает аналитик
    return res.status(202).json({ id: t.id, status: "review", risk, next: user.totpEnabled ? "confirm_totp" : "wait_for_analyst" });
  }

  await logEvent({ type: "TRANSFER_BLOCKED", severity: "high", userId: user.id, email: user.email, ip,
    details: { transferId: t.id, amount, score: risk.score } });
  // 3 заблокированные операции за сутки -> заморозка учётной записи
  const { rows: [b] } = await pool.query(
    "SELECT count(*)::int AS n FROM transfers WHERE user_id = $1 AND status = 'blocked' AND created_at > now() - interval '1 day'", [user.id]);
  let frozen = false;
  if (b.n >= 3) {
    await pool.query("UPDATE users SET status = 'frozen' WHERE id = $1", [user.id]);
    await logEvent({ type: "ACCOUNT_FROZEN", severity: "critical", userId: user.id, email: user.email, ip,
      details: { blockedTransfers: b.n } });
    frozen = true;
  }
  res.status(403).json({ id: t.id, status: "blocked", risk, frozen });
}));

// Подтверждение подозрительного перевода кодом TOTP
transfersRouter.post("/:id/confirm", validate(z.object({ code: z.string().regex(/^\d{6}$/) })), ah(async (req, res) => {
  const user = req.user!;
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).json({ error: "Некорректный номер операции" });
  const { rows: [t] } = await pool.query(
    "SELECT id, amount, status FROM transfers WHERE id = $1 AND user_id = $2", [id, user.id]);
  if (!t || t.status !== "review") return res.status(404).json({ error: "Операция не найдена или не требует подтверждения" });
  if (!user.totpEnabled) return res.status(400).json({ error: "Подтверждение кодом недоступно: 2FA не включена" });
  if (await totpLocked(user.id)) return res.status(429).json({ error: "Слишком много неверных кодов, повторите через 5 мин" });

  const { rows: [u] } = await pool.query("SELECT totp_secret FROM users WHERE id = $1", [user.id]);
  const step = verifyTotp(decrypt(u.totp_secret), req.body.code);
  if (step === null) {
    await totpFailure(user.id);
    await logEvent({ type: "TOTP_FAILED", severity: "medium", userId: user.id, email: user.email, ip: clientIp(req) });
    return res.status(401).json({ error: "Неверный код" });
  }
  if (!(await redis.set(`totp:used:${user.id}:${step}`, "1", "EX", 120, "NX"))) {
    await logEvent({ type: "TOTP_REPLAY", severity: "high", userId: user.id, email: user.email, ip: clientIp(req) });
    return res.status(401).json({ error: "Код уже использован" });
  }
  const ok = await executeTransfer(t.id, user.id, Number(t.amount));
  if (!ok) return res.status(409).json({ error: "Не удалось выполнить перевод" });
  res.json({ id: t.id, status: "completed" });
}));

transfersRouter.get("/", ah(async (req, res) => {
  const { rows } = await pool.query(
    `SELECT id, recipient, amount, status, risk_score AS "riskScore", reasons, created_at AS "createdAt"
     FROM transfers WHERE user_id = $1 ORDER BY id DESC LIMIT 50`, [req.user!.id]);
  res.json(rows);
}));
