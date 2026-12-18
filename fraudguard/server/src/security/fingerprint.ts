import type { Request } from "express";
import { sha256 } from "../util.js";

// Отпечаток устройства: клиент присылает X-Device-Id, сервер хеширует его вместе с User-Agent.
// Это лишь один из признаков риска, а не средство аутентификации: клиент может его подделать
export function deviceFingerprint(req: Request): string {
  return sha256(`${req.header("x-device-id") ?? "unknown"}|${req.header("user-agent") ?? ""}`);
}
