import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// Запросы /api уходят на сервер Express: для браузера всё выглядит как один источник (нет CORS)
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, proxy: { '/api': 'http://localhost:3000' } },
})
