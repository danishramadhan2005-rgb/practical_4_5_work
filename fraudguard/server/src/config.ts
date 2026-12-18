// Конфигурация читается из переменных окружения.
// Для разработки подходят значения по умолчанию; в лабораторной работе они задаются в файле .env

// TRUST_PROXY: число доверенных прокси (1) или "true"/"false"
function parseTrustProxy(value: string | undefined): number | boolean {
  if (value === "true") return true;
  if (value === "false" || value === undefined || value === "") return 0;
  const n = Number(value);
  return Number.isNaN(n) ? 0 : n;
}

// Секреты и пароли в коде не хранятся: без обязательной переменной приложение не запускается
function required(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`Не задана переменная окружения ${name} (см. .env.example)`);
  return v;
}

export const config = {
  port: Number(process.env.PORT ?? 3000),
  isProd: process.env.NODE_ENV === "production",
  databaseUrl: required("DATABASE_URL"),
  redisUrl: process.env.REDIS_URL ?? "redis://localhost:6379",
  jwtSecret: required("JWT_SECRET"),
  dataKey: required("DATA_KEY"), // 32 байта для AES-256
  appUrl: process.env.APP_URL ?? "http://localhost:5173",
  mailMode: process.env.MAIL_MODE ?? "smtp",
  smtpHost: process.env.SMTP_HOST ?? "localhost",
  smtpPort: Number(process.env.SMTP_PORT ?? 1025),
  trustProxy: parseTrustProxy(process.env.TRUST_PROXY),
  adminEmail: process.env.ADMIN_EMAIL ?? "admin@fraudguard.local",
  adminPassword: required("ADMIN_PASSWORD"),
};
