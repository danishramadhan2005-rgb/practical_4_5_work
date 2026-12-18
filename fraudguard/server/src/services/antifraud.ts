import { pool } from "../db.js";
import { redis } from "../redis.js";
import { subnet } from "../util.js";

export interface RiskReason { rule: string; points: number; description: string }
export type Decision = "allow" | "review" | "block";
export interface RiskResult { score: number; decision: Decision; reasons: RiskReason[] }
export interface TransferContext {
  userId: number; amount: number; recipient: string; ip: string; fingerprint: string;
  now?: Date; // время передаётся параметром, чтобы правила можно было проверить тестом
}

export const THRESHOLDS = { REVIEW: 30, BLOCK: 70 };

const rub = (n: number) => n.toLocaleString("ru-RU");

export async function assessTransfer(ctx: TransferContext): Promise<RiskResult> {
  const now = ctx.now ?? new Date();
  const reasons: RiskReason[] = [];
  const add = (rule: string, points: number, description: string) => reasons.push({ rule, points, description });

  // --- данные, нужные правилам ---
  const { rows: [user] } = await pool.query("SELECT balance, created_at, email FROM users WHERE id = $1", [ctx.userId]);
  const { rows: [hist] } = await pool.query(
    `SELECT count(*)::int AS n, coalesce(avg(amount), 0)::float AS avg
     FROM transfers WHERE user_id = $1 AND status = 'completed'`, [ctx.userId]);
  const { rows: [vel] } = await pool.query(
    `SELECT count(*)::int AS n FROM transfers
     WHERE user_id = $1 AND created_at > $2::timestamptz - interval '10 minutes'`, [ctx.userId, now]);
  const { rows: [dev] } = await pool.query(
    "SELECT first_seen FROM devices WHERE user_id = $1 AND fingerprint = $2", [ctx.userId, ctx.fingerprint]);
  const { rows: [older] } = dev ? await pool.query(
    "SELECT count(*)::int AS n FROM devices WHERE user_id = $1 AND first_seen < $2", [ctx.userId, dev.first_seen]) : { rows: [{ n: 0 }] };
  const { rows: [knownRecipient] } = await pool.query(
    "SELECT count(*)::int AS n FROM transfers WHERE user_id = $1 AND recipient = $2 AND status = 'completed'",
    [ctx.userId, ctx.recipient]);
  const { rows: [fails] } = await pool.query(
    `SELECT count(*)::int AS n FROM security_events
     WHERE email = $1 AND type = 'LOGIN_FAILED' AND created_at > $2::timestamptz - interval '1 hour'`, [user.email, now]);
  const { rows: recent } = await pool.query(
    `SELECT DISTINCT recipient FROM transfers
     WHERE user_id = $1 AND created_at > $2::timestamptz - interval '1 hour'`, [ctx.userId, now]);
  const lastNet = await redis.get(`net:last:${ctx.userId}`);

  const balance = Number(user.balance);
  const accountAgeMs = now.getTime() - new Date(user.created_at).getTime();

  // --- правила ---
  if (hist.n >= 3 && ctx.amount > hist.avg * 5) {
    add("AMOUNT_ANOMALY", 30, `Сумма в ${(ctx.amount / hist.avg).toFixed(1)} раза больше средней`);
  }
  if (hist.n < 3 && ctx.amount > 20_000) {
    add("LARGE_FIRST_TRANSFERS", 20, `Крупная сумма (${rub(ctx.amount)} ₽) среди первых операций`);
  }
  if (vel.n >= 3) add("VELOCITY", 25, `Операций за последние 10 минут: ${vel.n}`);
  if (!dev) add("UNKNOWN_DEVICE", 25, "С этого устройства не выполнялся вход");
  if (dev && now.getTime() - new Date(dev.first_seen).getTime() < 3_600_000 && older.n > 0) {
    add("NEW_DEVICE", 15, "Устройство добавлено менее часа назад");
  }
  if (lastNet && subnet(ctx.ip) !== lastNet) add("NEW_NETWORK", 10, "Подсеть отличается от подсети последнего входа");
  if (knownRecipient.n === 0 && ctx.amount >= 10_000) add("NEW_RECIPIENT", 15, "Первый перевод этому получателю");
  if (accountAgeMs < 86_400_000 && ctx.amount >= 5_000) add("NEW_ACCOUNT", 20, "Учётной записи меньше суток");
  if (ctx.amount >= balance * 0.9 && ctx.amount > 0) add("DRAIN_BALANCE", 20, "Сумма — не менее 90% баланса");
  if (fails.n >= 3) add("RECENT_LOGIN_FAILURES", 15, `Неудачных входов за последний час: ${fails.n}`);
  const hour = now.getHours();
  if (hour >= 0 && hour < 5) add("NIGHT_TIME", 5, "Операция ночью (00:00–05:00)");

  // --- два собственных правила ---
  // ROUND_AMOUNT: мошенники часто запрашивают «круглые» суммы. Ложное срабатывание: перевод арендной платы 30 000 ₽
  if (ctx.amount >= 10_000 && ctx.amount % 10_000 === 0) add("ROUND_AMOUNT", 10, "Круглая сумма, кратная 10 000 ₽");
  // MANY_RECIPIENTS: быстрый вывод средств «по кругу» на разные счета. Ложное срабатывание: оплата нескольких счетов подряд
  const others = recent.map((r) => r.recipient as string).filter((r) => r !== ctx.recipient);
  if (others.length >= 3 && !recent.some((r) => r.recipient === ctx.recipient)) {
    add("MANY_RECIPIENTS", 15, `Новый получатель при ${others.length} других за последний час`);
  }

  const score = Math.min(100, reasons.reduce((s, r) => s + r.points, 0));
  const decision: Decision = score >= THRESHOLDS.BLOCK ? "block" : score >= THRESHOLDS.REVIEW ? "review" : "allow";
  return { score, decision, reasons };
}
