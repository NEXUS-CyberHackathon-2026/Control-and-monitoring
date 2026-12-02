import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// כל הבקשות לבקרה עוברות דרך שרת הפיתוח של Vite (בלי צורך ב-CORS בבקרה):
//   /ctrl/ws       → ws://127.0.0.1:8000/ws
//   /ctrl/approve  → http://127.0.0.1:8000/approve
const CTRL_URL = process.env.CTRL_URL || 'http://127.0.0.1:8000'

export default defineConfig({
  plugins: [react()],
  server: {
    proxy: {
      '/ctrl': {
        target: CTRL_URL,
        ws: true,
        changeOrigin: true,
        rewrite: path => path.replace(/^\/ctrl/, ''),
      },
    },
  },
})
