import { pool } from "../db.js";
import { redis } from "../redis.js";
import { subnet } from "../util.js";
import { logEvent } from "./events.js";

export const LIMITS = {
  accountFailures: 5, accountWindowSec: 15 * 60,   // 5 ошибок за 15 мин -> блокировка учётной записи
  ipFailures: 20, ipWindowSec: 60 * 60,            // 20 ошибок с IP за час -> блокировка IP
  stuffingEmails: 10, stuffingWindowSec: 10 * 60,  // 10 разных email с IP за 10 мин -> credential stuffing
  ipBlockSec: 60 * 60,
  totpFailures: 5, totpWindowSec: 5 * 60,          // 5 неверных кодов TOTP за 5 мин -> временный отказ
};

// Фиксированное окно: INCR + EXPIRE NX в одной транзакции
async function incrWindow(key: string, windowSec: number): Promise<number> {
  const [[, count]] = (await redis.multi().incr(key).expire(key, windowSec, "NX").exec()) as [[null, number]];
  return count;
}

async function blockIp(ip: string, type: "IP_BLOCKED" | "CREDENTIAL_STUFFING", details: Record<string, unknown>) {
  const ok = await redis.set(`block:ip:${ip}`, type, "EX", LIMITS.ipBlockSec, "NX");
  if (ok) await logEvent({ type, severity: "high", ip, details });
}

export async function registerFailure(email: string, ip: string): Promise<void> {
  const acct = await incrWindow(`lf:acct:${email}`, LIMITS.accountWindowSec);
  const byIp = await incrWindow(`lf:ip:${ip}`, LIMITS.ipWindowSec);
  await redis.multi().sadd(`cs:ip:${ip}`, email).expire(`cs:ip:${ip}`, LIMITS.stuffingWindowSec, "NX").exec();
  const distinct = await redis.scard(`cs:ip:${ip}`);
  await logEvent({ type: "LOGIN_FAILED", severity: "low", email, ip, details: { acct, byIp } });

  if (acct === LIMITS.accountFailures) {
    await logEvent({ type: "ACCOUNT_LOCKED", severity: "medium", email, ip, details: { failures: acct } });
  }
  if (distinct >= LIMITS.stuffingEmails) {
    await blockIp(ip, "CREDENTIAL_STUFFING", { distinctEmails: distinct });
  } else if (byIp >= LIMITS.ipFailures) {
    await blockIp(ip, "IP_BLOCKED", { failures: byIp });
  }
}

// Сколько секунд осталось до снятия блокировки учётной записи (0 — не заблокирована)
export async function accountLockSeconds(email: string): Promise<number> {
  const count = Number(await redis.get(`lf:acct:${email}`) ?? 0);
  if (count < LIMITS.accountFailures) return 0;
  return Math.max(await redis.ttl(`lf:acct:${email}`), 1);
}

export const clearFailures = (email: string) => redis.del(`lf:acct:${email}`);

// Неверные коды второго фактора тоже считаются: иначе 6 цифр можно перебрать
export async function totpFailure(userId: number): Promise<boolean> {
  return (await incrWindow(`lf:totp:${userId}`, LIMITS.totpWindowSec)) >= LIMITS.totpFailures;
}
export async function totpLocked(userId: number): Promise<boolean> {
  return Number(await redis.get(`lf:totp:${userId}`) ?? 0) >= LIMITS.totpFailures;
}

// После успешного входа: учёт устройства и сети, событие LOGIN_SUCCESS
export async function completeLogin(userId: number, email: string, ip: string, fingerprint: string): Promise<void> {
  const { rows: known } = await pool.query("SELECT 1 FROM devices WHERE user_id = $1 AND fingerprint = $2", [userId, fingerprint]);
  if (!known.length) {
    const { rows: [c] } = await pool.query("SELECT count(*)::int AS n FROM devices WHERE user_id = $1", [userId]);
    await pool.query("INSERT INTO devices (user_id, fingerprint, last_ip) VALUES ($1, $2, $3)", [userId, fingerprint, ip]);
    if (c.n > 0) await logEvent({ type: "NEW_DEVICE_LOGIN", severity: "medium", userId, email, ip });
  } else {
    await pool.query("UPDATE devices SET last_ip = $3 WHERE user_id = $1 AND fingerprint = $2", [userId, fingerprint, ip]);
  }
  // GETSET: записать подсеть текущего входа и получить подсеть предыдущего
  const net = subnet(ip);
  const prev = await redis.getset(`net:last:${userId}`, net);
  if (prev && prev !== net) await logEvent({ type: "NEW_NETWORK_LOGIN", severity: "low", userId, email, ip, details: { from: prev, to: net } });
  await clearFailures(email);
  await logEvent({ type: "LOGIN_SUCCESS", severity: "info", userId, email, ip });
}
