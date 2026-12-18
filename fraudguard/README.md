# FraudGuard

Учебное приложение: верификация пользователей, антифрод, защита от DoS.
Express + TypeScript + PostgreSQL + Redis, клиент на React + Vite.

## Запуск
1. `docker compose -f deploy/dev-compose.yml up -d` (PostgreSQL, Redis, Mailpit http://localhost:8025)
2. `cd server && npm install && npm run dev`  (порт 3000)
3. `cd client && npm install && npm run dev`  (порт 5173)

Администратор создаётся при первом запуске из ADMIN_EMAIL / ADMIN_PASSWORD.
Сценарии атак: `node scripts/simulate.mjs bruteforce|stuffing|fraud|spoof` (переменная BASE_URL).
