import { pool } from "../db.js";

// Списание в транзакции с блокировкой строки пользователя (SELECT ... FOR UPDATE).
// Без блокировки два параллельных перевода прочитают один баланс и оба пройдут проверку (гонка)
export async function executeTransfer(transferId: number, userId: number, amount: number): Promise<boolean> {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const { rows: [u] } = await client.query("SELECT balance FROM users WHERE id = $1 FOR UPDATE", [userId]);
    if (Number(u.balance) < amount) { await client.query("ROLLBACK"); return false; }
    const { rowCount } = await client.query(
      "UPDATE transfers SET status = 'completed' WHERE id = $1 AND status IN ('pending', 'review')", [transferId]);
    if (!rowCount) { await client.query("ROLLBACK"); return false; } // операцию уже обработали
    await client.query("UPDATE users SET balance = balance - $1 WHERE id = $2", [amount, userId]);
    await client.query("COMMIT");
    return true;
  } catch (e) {
    await client.query("ROLLBACK");
    throw e;
  } finally {
    client.release();
  }
}
