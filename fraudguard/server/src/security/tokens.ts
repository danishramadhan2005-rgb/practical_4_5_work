import jwt from "jsonwebtoken";
import type { Response } from "express";
import { config } from "../config.js";

export interface AccessClaims { sub: number; role: string; purpose: "access" }
export interface MfaClaims { sub: number; fp: string; purpose: "mfa" }

const ALG = "HS256" as const;

export function signAccess(userId: number, role: string): string {
  return jwt.sign({ sub: userId, role, purpose: "access" }, config.jwtSecret, { algorithm: ALG, expiresIn: "30m" });
}

// Короткоживущий токен второго шага (5 минут), привязан к отпечатку устройства
export function signMfa(userId: number, fp: string): string {
  return jwt.sign({ sub: userId, fp, purpose: "mfa" }, config.jwtSecret, { algorithm: ALG, expiresIn: "5m" });
}

// Явный список algorithms защищает от подмены алгоритма (alg: none)
export function verifyToken<T extends { purpose: string }>(token: string, purpose: T["purpose"]): T | null {
  try {
    const claims = jwt.verify(token, config.jwtSecret, { algorithms: [ALG] }) as unknown as T;
    return claims.purpose === purpose ? claims : null;
  } catch {
    return null;
  }
}

export function setAuthCookie(res: Response, token: string): void {
  res.cookie("access", token, {
    httpOnly: true,            // недоступна из JavaScript (защита от кражи через XSS)
    secure: config.isProd,     // только по HTTPS в рабочем режиме
    sameSite: "strict",        // не отправляется с чужих сайтов (защита от CSRF)
    maxAge: 30 * 60 * 1000,
  });
}

export const clearAuthCookie = (res: Response): void => { res.clearCookie("access"); };
