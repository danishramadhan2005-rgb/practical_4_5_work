import { Redis } from "ioredis";
import { config } from "./config.js";

// Redis хранит счётчики, блокировки и использованные коды TOTP (всё с TTL)
export const redis = new Redis(config.redisUrl, { maxRetriesPerRequest: 3 });
redis.on("error", (e) => console.error("Redis error:", e.message));
