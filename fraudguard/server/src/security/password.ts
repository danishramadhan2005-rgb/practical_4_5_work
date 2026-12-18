import { randomBytes, scrypt, timingSafeEqual } from "node:crypto";
import { promisify } from "node:util";

const scryptAsync = promisify(scrypt) as (pwd: string, salt: Buffer, keylen: number,
  opts: { N: number; r: number; p: number }) => Promise<Buffer>;

const N = 16384, r = 8, p = 1, KEYLEN = 32;

// Формат хранения: scrypt$N$r$p$соль$хеш — параметры хранятся вместе с хешем,
// поэтому их можно усилить позже, не ломая старые записи
export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(16);
  const hash = await scryptAsync(password, salt, KEYLEN, { N, r, p });
  return ["scrypt", N, r, p, salt.toString("base64"), hash.toString("base64")].join("$");
}

export async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const [alg, n, rr, pp, saltB64, hashB64] = stored.split("$");
  if (alg !== "scrypt") return false;
  const expected = Buffer.from(hashB64, "base64");
  const actual = await scryptAsync(password, Buffer.from(saltB64, "base64"), expected.length,
    { N: Number(n), r: Number(rr), p: Number(pp) });
  return timingSafeEqual(actual, expected); // сравнение за постоянное время
}

// Хеш-«пустышка» для несуществующих пользователей: время ответа не выдаёт, есть ли такой email
export const DUMMY_HASH = await hashPassword(randomBytes(16).toString("hex"));
