import pg from "pg";
import { config } from "./config.js";
import { hashPassword } from "./security/password.js";

// Пул соединений: соединения переиспользуются, число ограничено (защита базы от перегрузки)
export const pool = new pg.Pool({ connectionString: config.databaseUrl, max: 10, idleTimeoutMillis: 30_000, statement_timeout: 10_000 });

// Схема создаётся при запуске сервера
export async function migrate(): Promise<void> {
  await pool.query(`
CREATE TABLE IF NOT EXISTS users (
  id SERIAL PRIMARY KEY, email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user',
  email_verified BOOLEAN NOT NULL DEFAULT false,
  totp_secret TEXT, totp_enabled BOOLEAN NOT NULL DEFAULT false,
  balance NUMERIC(12,2) NOT NULL DEFAULT 100000,
  status TEXT NOT NULL DEFAULT 'active', -- active | frozen
  created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS email_tokens (token_hash TEXT PRIMARY KEY,
  user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires_at TIMESTAMPTZ NOT NULL);
CREATE TABLE IF NOT EXISTS devices (user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  fingerprint TEXT NOT NULL, first_seen TIMESTAMPTZ NOT NULL DEFAULT now(), last_ip TEXT,
  PRIMARY KEY (user_id, fingerprint));
CREATE TABLE IF NOT EXISTS transfers (id SERIAL PRIMARY KEY, user_id INT NOT NULL REFERENCES users(id),
  recipient TEXT NOT NULL, amount NUMERIC(12,2) NOT NULL, status TEXT NOT NULL,
  risk_score INT NOT NULL, reasons JSONB NOT NULL DEFAULT '[]', ip TEXT, fingerprint TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS security_events (id BIGSERIAL PRIMARY KEY, user_id INT, email TEXT,
  type TEXT NOT NULL, severity TEXT NOT NULL, ip TEXT, details JSONB NOT NULL DEFAULT '{}',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS idx_transfers_user_created ON transfers (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_created ON security_events (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_events_email_type ON security_events (email, type, created_at DESC);
`);
}

// Учётная запись администратора создаётся при запуске из ADMIN_EMAIL и ADMIN_PASSWORD
export async function ensureAdmin(): Promise<void> {
  const { rows } = await pool.query("SELECT id FROM users WHERE email = $1", [config.adminEmail]);
  if (rows.length) return;
  const hash = await hashPassword(config.adminPassword);
  await pool.query(
    "INSERT INTO users (email, password_hash, role, email_verified) VALUES ($1, $2, 'admin', true) ON CONFLICT (email) DO NOTHING",
    [config.adminEmail, hash]);
  console.log(JSON.stringify({ msg: "Создана учётная запись администратора", email: config.adminEmail }));
}
