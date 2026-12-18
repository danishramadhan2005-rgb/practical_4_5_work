import cookieParser from "cookie-parser";
import express from "express";
import type { ErrorRequestHandler } from "express";
import helmet from "helmet";
import { config } from "./config.js";
import { ensureAdmin, migrate, pool } from "./db.js";
import { redis } from "./redis.js";
import { apiLimiter, ipBlocklist } from "./middleware/rateLimit.js";
import { adminRouter } from "./routes/admin.js";
import { authRouter } from "./routes/auth.js";
import { transfersRouter } from "./routes/transfers.js";
import { twofaRouter } from "./routes/twofa.js";

await migrate();
await ensureAdmin();

const app = express();
app.set("trust proxy", config.trustProxy);   // сколько прокси перед приложением считать доверенными
app.disable("x-powered-by");                 // не сообщать, что сервер работает на Express
app.use(helmet());                           // заголовки безопасности
app.use(express.json({ limit: "10kb" }));    // тела больше 10 КБ отклоняются с кодом 413
app.use(cookieParser());

// проверка работоспособности — без лимитов (её вызывает healthcheck контейнера)
app.get("/api/health", (_req, res) => { res.json({ status: "ok" }); });

// порядок важен: дешёвые проверки раньше дорогих
app.use("/api", ipBlocklist, apiLimiter);
app.use("/api/auth", authRouter);
app.use("/api/2fa", twofaRouter);
app.use("/api/transfers", transfersRouter);
app.use("/api/admin", adminRouter);

app.use("/api", (_req, res) => { res.status(404).json({ error: "Не найдено" }); });

// централизованный обработчик ошибок: без стека вызовов в ответе
const errorHandler: ErrorRequestHandler = (err, _req, res, _next) => {
  if (err?.type === "entity.too.large") return res.status(413).json({ error: "Слишком большой запрос" });
  if (err instanceof SyntaxError && "body" in err) return res.status(400).json({ error: "Некорректный JSON" });
  console.error(JSON.stringify({ msg: "Внутренняя ошибка", error: String(err?.message ?? err) }));
  res.status(500).json({ error: "Внутренняя ошибка сервера" });
};
app.use(errorHandler);

const server = app.listen(config.port, () => console.log(JSON.stringify({ msg: "FraudGuard API запущен", port: config.port })));
// тайм-ауты: защита от Slowloris (заголовки по одному байту удерживают соединения)
server.headersTimeout = 10_000;
server.requestTimeout = 15_000;
server.keepAliveTimeout = 5_000;

// корректное завершение: закрываем соединения при остановке контейнера (SIGTERM)
for (const sig of ["SIGTERM", "SIGINT"] as const) {
  process.on(sig, () => { server.close(() => { void pool.end(); redis.disconnect(); process.exit(0); }); });
}
