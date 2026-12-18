import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { config } from "../config.js";

const key = Buffer.from(config.dataKey, "hex"); // 32 байта -> AES-256
if (key.length !== 32) throw new Error("DATA_KEY должен содержать 64 hex-символа (32 байта)");

// AES-256-GCM: шифрование и тег аутентичности за один проход. Формат: iv.tag.шифртекст
export function encrypt(plain: string): string {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const data = Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]);
  return [iv, cipher.getAuthTag(), data].map((b) => b.toString("base64url")).join(".");
}

export function decrypt(token: string): string {
  const [iv, tag, data] = token.split(".").map((s) => Buffer.from(s, "base64url"));
  const decipher = createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);                       // изменённый шифртекст не расшифруется
  return Buffer.concat([decipher.update(data), decipher.final()]).toString("utf8");
}
