import type { RequestHandler } from "express";
import { rateLimit } from "express-rate-limit";
import { RedisStore, type RedisReply } from "rate-limit-redis";
import { redis } from "../redis.js";
import { logEvent } from "../services/events.js";
import { ah, clientIp } from "../util.js";

// Счётчики хранятся в Redis: лимит общий для всех экземпляров приложения и переживает перезапуск
const store = (prefix: string) => new RedisStore({
  prefix,
  sendCommand: (command: string, ...args: string[]) => redis.call(command, ...args) as Promise<RedisReply>,
});

function limiter(name: string, windowMs: number, limit: number) {
  return rateLimit({
    windowMs, limit, standardHeaders: "draft-7", legacyHeaders: false,
    store: store(`rl:${name}:`),
    handler: (req, res, _next, options) => {
      void logEvent({ type: "RATE_LIMITED", severity: "low", ip: clientIp(req), details: { limiter: name } });
      res.status(options.statusCode).json({ error: "Слишком много запросов, повторите позже" });
    },
  });
}

export const apiLimiter = limiter("api", 60_000, 300);          // весь API: 300 в минуту
export const authLimiter = limiter("auth", 60_000, 10);         // вход и регистрация: 10 в минуту
export const transferLimiter = limiter("transfer", 60_000, 20); // переводы: 20 в минуту

// Дешёвая проверка раньше дорогих: заблокированный IP отсекается до обращения к базе
export const ipBlocklist: RequestHandler = ah(async (req, res, next) => {
  if (await redis.exists(`block:ip:${clientIp(req)}`)) {
    return res.status(403).json({ error: "Доступ с вашего адреса ограничен" });
  }
  next();
});
