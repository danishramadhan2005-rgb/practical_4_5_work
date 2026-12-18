import { createHash, randomBytes } from "node:crypto";
import type { NextFunction, Request, RequestHandler, Response } from "express";

// Express 4 не передаёт обработчику ошибок исключения из асинхронных функций,
// поэтому все асинхронные обработчики маршрутов оборачиваются функцией ah
export const ah = (fn: (req: Request, res: Response, next: NextFunction) => Promise<unknown>): RequestHandler =>
  (req, res, next) => { fn(req, res, next).catch(next); };

export const randomToken = (): string => randomBytes(32).toString("base64url");
export const sha256 = (s: string): string => createHash("sha256").update(s).digest("hex");

// IP клиента. При настройке trust proxy Express берёт его из X-Forwarded-For
export const clientIp = (req: Request): string => (req.ip ?? "unknown").replace(/^::ffff:/, "");

// Подсеть /24 для IPv4 (для IPv6 — первые 4 группы): признак «новой сети»
export function subnet(ip: string): string {
  if (ip.includes(".")) return ip.split(".").slice(0, 3).join(".") + ".0/24";
  return ip.split(":").slice(0, 4).join(":") + "::/64";
}
