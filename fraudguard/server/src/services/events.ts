import { pool } from "../db.js";

export type Severity = "info" | "low" | "medium" | "high" | "critical";
export interface SecurityEvent {
  type: string; severity: Severity; userId?: number | null; email?: string | null;
  ip?: string | null; details?: Record<string, unknown>;
}

// Каждое событие пишется в таблицу security_events и выводится одной строкой JSON
// (удобно для систем сбора журналов: ELK, Loki, SIEM)
export async function logEvent(e: SecurityEvent): Promise<void> {
  const line = { ts: new Date().toISOString(), type: e.type, severity: e.severity,
    userId: e.userId ?? null, email: e.email ?? null, ip: e.ip ?? null, details: e.details ?? {} };
  console.log(JSON.stringify(line));
  try {
    await pool.query(
      "INSERT INTO security_events (user_id, email, type, severity, ip, details) VALUES ($1, $2, $3, $4, $5, $6)",
      [e.userId ?? null, e.email ?? null, e.type, e.severity, e.ip ?? null, JSON.stringify(e.details ?? {})]);
  } catch (err) {
    console.error("Не удалось записать событие:", (err as Error).message);
  }
}
