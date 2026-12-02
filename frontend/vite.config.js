import react from '@vitejs/plugin-react'
import { defineConfig, loadEnv } from 'vite'

// Proxy בפיתוח: הדפדפן מדבר רק עם שרת ה-Vite, ולכן אין צורך ב-CORS בשירותים.
//   /ctrl/*   → Control  (REST + WebSocket ‏/ctrl/ws)
//   /parser/* → Parser   (אנליטיקה)
// אפשר לשנות יעדים ב-.env.local: NEXUS_CONTROL_URL / NEXUS_PARSER_URL
export default defineConfig(({ mode }) => {
    const env = loadEnv(mode, process.cwd(), 'NEXUS_')
    const control = env.NEXUS_CONTROL_URL || 'http://127.0.0.1:8000'
    const parser = env.NEXUS_PARSER_URL || 'http://127.0.0.1:8002'
    return {
        plugins: [react()],
        server: {
            proxy: {
                '/ctrl': { target: control, changeOrigin: true, ws: true, rewrite: p => p.replace(/^\/ctrl/, '') },
                '/parser': { target: parser, changeOrigin: true, rewrite: p => p.replace(/^\/parser/, '') },
            },
        },
    }
})
