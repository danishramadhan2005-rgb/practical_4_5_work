import { Router } from "express";
import { z } from "zod";
import { pool } from "../db.js";
import { redis } from "../redis.js";
import { requireAuth } from "../middleware/auth.js";
import { validate } from "../middleware/validate.js";
import { decrypt, encrypt } from "../security/crypto.js";
import { generateSecret, otpauthUri, verifyTotp } from "../security/totp.js";
import { logEvent } from "../services/events.js";
import { ah, clientIp } from "../util.js";

export const twofaRouter = Router();
twofaRouter.use(requireAuth);

// Шаг 1: генерируем секрет, сохраняем его в зашифрованном виде и возвращаем адрес для QR-кода
twofaRouter.post("/setup", ah(async (req, res) => {
  const user = req.user!;
  if (user.totpEnabled) return res.status(409).json({ error: "Двухфакторная аутентификация уже включена" });
  const secret = generateSecret();
  await pool.query("UPDATE users SET totp_secret = $1 WHERE id = $2", [encrypt(secret), user.id]);
  res.json({ otpauthUri: otpauthUri(secret, user.email), secret });
}));

// Шаг 2: 2FA включается только после ввода правильного кода,
// чтобы пользователь не «запер» себя неверно сохранённым секретом
twofaRouter.post("/enable", validate(z.object({ code: z.string().regex(/^\d{6}$/) })), ah(async (req, res) => {
  const user = req.user!;
  const { rows: [u] } = await pool.query("SELECT totp_secret, totp_enabled FROM users WHERE id = $1", [user.id]);
  if (u.totp_enabled) return res.status(409).json({ error: "Двухфакторная аутентификация уже включена" });
  if (!u.totp_secret) return res.status(400).json({ error: "Сначала выполните настройку" });
  const step = verifyTotp(decrypt(u.totp_secret), req.body.code);
  if (step === null) return res.status(401).json({ error: "Неверный код" });
  await redis.set(`totp:used:${user.id}:${step}`, "1", "EX", 120, "NX");
  await pool.query("UPDATE users SET totp_enabled = true WHERE id = $1", [user.id]);
  await logEvent({ type: "TOTP_ENABLED", severity: "info", userId: user.id, email: user.email, ip: clientIp(req) });
  res.json({ ok: true });
}));
