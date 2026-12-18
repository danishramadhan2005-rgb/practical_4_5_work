import { Router } from "express";
import { z } from "zod";
import { config } from "../config.js";
import { pool } from "../db.js";
import { redis } from "../redis.js";
import { validate } from "../middleware/validate.js";
import { requireAuth } from "../middleware/auth.js";
import { authLimiter } from "../middleware/rateLimit.js";
import { DUMMY_HASH, hashPassword, verifyPassword } from "../security/password.js";
import { decrypt } from "../security/crypto.js";
import { deviceFingerprint } from "../security/fingerprint.js";
import { clearAuthCookie, setAuthCookie, signAccess, signMfa, verifyToken, type MfaClaims } from "../security/tokens.js";
import { verifyTotp } from "../security/totp.js";
import { logEvent } from "../services/events.js";
import { accountLockSeconds, completeLogin, registerFailure, totpFailure, totpLocked } from "../services/loginGuard.js";
import { sendVerificationEmail } from "../services/mailer.js";
import { ah, clientIp, randomToken, sha256 } from "../util.js";

export const authRouter = Router();

// ---------- Задание 1: регистрация и подтверждение email ----------
const password = z.string().min(10, "Не менее 10 символов").max(128)
  .regex(/[a-z]/, "Нужна строчная буква").regex(/[A-Z]/, "Нужна заглавная буква")
  .regex(/\d/, "Нужна цифра").regex(/[^A-Za-z0-9]/, "Нужен спецсимвол");

const registerSchema = z.object({
  email: z.string().trim().toLowerCase().email("Некорректный email").max(254),
  password,
});

authRouter.post("/register", authLimiter, validate(registerSchema), ah(async (req, res) => {
  const { email, password } = req.body as z.infer<typeof registerSchema>;
  const hash = await hashPassword(password);
  const { rows } = await pool.query(
    "INSERT INTO users (email, password_hash) VALUES ($1, $2) ON CONFLICT (email) DO NOTHING RETURNING id",
    [email, hash]);
  if (rows.length) {
    const token = randomToken();
    // в базе хранится только хеш токена: утечка базы не даёт готовых ссылок подтверждения
    await pool.query("INSERT INTO email_tokens VALUES ($1, $2, now() + interval '24 hours')", [sha256(token), rows[0].id]);
    await sendVerificationEmail(email, `${config.appUrl}/verify-email?token=${token}`);
    await logEvent({ type: "REGISTERED", severity: "info", userId: rows[0].id, email, ip: clientIp(req) });
  }
  // одинаковый ответ для нового и занятого адреса: нельзя выяснить, кто зарегистрирован
  res.status(202).json({ message: "Если адрес свободен, на него отправлено письмо для подтверждения" });
}));

authRouter.post("/verify-email", validate(z.object({ token: z.string().min(20).max(100) })), ah(async (req, res) => {
  // DELETE ... RETURNING делает токен одноразовым
  const { rows } = await pool.query(
    "DELETE FROM email_tokens WHERE token_hash = $1 RETURNING user_id, expires_at", [sha256(req.body.token)]);
  if (!rows.length || new Date(rows[0].expires_at) < new Date()) {
    return res.status(400).json({ error: "Ссылка недействительна" });
  }
  const { rows: [u] } = await pool.query("UPDATE users SET email_verified = true WHERE id = $1 RETURNING email", [rows[0].user_id]);
  await logEvent({ type: "EMAIL_VERIFIED", severity: "info", userId: rows[0].user_id, email: u.email, ip: clientIp(req) });
  res.json({ message: "Адрес подтверждён" });
}));

// ---------- Задание 2 и 3: вход, сеанс, 2FA, защита от подбора ----------
const loginSchema = z.object({
  email: z.string().trim().toLowerCase().email().max(254),
  password: z.string().min(1).max(128),
});

authRouter.post("/login", authLimiter, validate(loginSchema), ah(async (req, res) => {
  const { email, password } = req.body as z.infer<typeof loginSchema>;
  const ip = clientIp(req);

  // 1. дешёвая проверка до дорогой: заблокированной учётной записи отказываем сразу
  const lock = await accountLockSeconds(email);
  if (lock > 0) {
    return res.status(429).json({ error: `Учётная запись временно заблокирована. Повторите через ${Math.ceil(lock / 60)} мин` });
  }

  // 2. verifyPassword выполняется всегда (для несуществующего email — с DUMMY_HASH),
  //    иначе по времени ответа можно узнать, какие адреса зарегистрированы
  const { rows: [u] } = await pool.query(
    "SELECT id, email, role, password_hash, email_verified, totp_enabled, status FROM users WHERE email = $1", [email]);
  const ok = await verifyPassword(password, u?.password_hash ?? DUMMY_HASH);

  // 3. одинаковое сообщение для «нет пользователя» и «неверный пароль»
  if (!u || !ok) {
    await registerFailure(email, ip);
    return res.status(401).json({ error: "Неверный email или пароль" });
  }
  if (!u.email_verified) return res.status(403).json({ error: "Подтвердите адрес электронной почты" });
  if (u.status === "frozen") return res.status(403).json({ error: "Учётная запись заморожена, обратитесь в поддержку" });

  const fp = deviceFingerprint(req);
  if (u.totp_enabled) {
    // двухшаговый вход: пароль верен, нужен код TOTP
    return res.json({ mfaRequired: true, mfaToken: signMfa(u.id, fp) });
  }
  await completeLogin(u.id, u.email, ip, fp);
  setAuthCookie(res, signAccess(u.id, u.role));
  res.json({ ok: true });
}));

const totpSchema = z.object({ mfaToken: z.string(), code: z.string().regex(/^\d{6}$/) });

authRouter.post("/login/totp", authLimiter, validate(totpSchema), ah(async (req, res) => {
  const ip = clientIp(req);
  const claims = verifyToken<MfaClaims>(req.body.mfaToken, "mfa");
  if (!claims || claims.fp !== deviceFingerprint(req)) {
    return res.status(401).json({ error: "Сеанс входа истёк, войдите заново" });
  }
  const { rows: [u] } = await pool.query("SELECT id, email, role, totp_secret, status FROM users WHERE id = $1", [claims.sub]);
  if (!u || u.status === "frozen") return res.status(403).json({ error: "Учётная запись недоступна" });
  if (await totpLocked(u.id)) return res.status(429).json({ error: "Слишком много неверных кодов, повторите через 5 мин" });

  const step = verifyTotp(decrypt(u.totp_secret), req.body.code);
  if (step === null) {
    await totpFailure(u.id);
    await logEvent({ type: "TOTP_FAILED", severity: "medium", userId: u.id, email: u.email, ip });
    return res.status(401).json({ error: "Неверный код" });
  }
  // одноразовость: ключ живёт 120 с — дольше окна проверки ±30 с
  const fresh = await redis.set(`totp:used:${u.id}:${step}`, "1", "EX", 120, "NX");
  if (!fresh) {
    await logEvent({ type: "TOTP_REPLAY", severity: "high", userId: u.id, email: u.email, ip });
    return res.status(401).json({ error: "Код уже использован" });
  }
  await completeLogin(u.id, u.email, ip, claims.fp);
  setAuthCookie(res, signAccess(u.id, u.role));
  res.json({ ok: true });
}));

authRouter.post("/logout", (_req, res) => { clearAuthCookie(res); res.json({ ok: true }); });

authRouter.get("/me", requireAuth, (req, res) => {
  const u = req.user!;
  res.json({ id: u.id, email: u.email, role: u.role, balance: u.balance, totpEnabled: u.totpEnabled });
});
