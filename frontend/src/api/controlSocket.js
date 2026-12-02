// חיבור WebSocket יחיד לבקרה (WS /ws), עם חיבור מחדש (exponential backoff + jitter).
// לא מפענח ולא שומר נתונים – רק מעביר הודעות ומצב חיבור הלאה (ניהול הנתונים ב-store).

export class ControlSocket {
    constructor(url, { onMessage, onOpen, onClose, maxDelayMs = 15000 } = {}) {
        this.url = url;
        this.onMessage = onMessage;
        this.onOpen = onOpen;
        this.onClose = onClose;
        this.maxDelayMs = maxDelayMs;
        this.attempt = 0;
        this.socket = null;
        this.timer = null;
        this.stopped = true;
    }

    start() {
        this.stopped = false;
        this.connect();
    }

    stop() {
        this.stopped = true;
        clearTimeout(this.timer);
        if (this.socket) {
            this.socket.onclose = null;
            this.socket.close();
            this.socket = null;
        }
    }

    connect() {
        if (this.stopped) return;
        let socket;
        try {
            socket = new WebSocket(this.url);
        } catch {
            this.scheduleReconnect();
            return;
        }
        this.socket = socket;
        socket.onopen = () => {
            this.attempt = 0;
            this.onOpen?.();
        };
        socket.onmessage = message => {
            try {
                this.onMessage?.(JSON.parse(message.data));
            } catch {
                // הודעה שאינה JSON – מתעלמים (השרת שולח רק JSON)
            }
        };
        socket.onclose = event => {
            this.socket = null;
            this.onClose?.({ code: event.code, attempt: this.attempt });
            this.scheduleReconnect();
        };
        socket.onerror = () => socket.close();
    }

    scheduleReconnect() {
        if (this.stopped) return;
        const base = Math.min(this.maxDelayMs, 1000 * 2 ** this.attempt);
        const delay = base / 2 + Math.random() * base / 2;
        this.attempt += 1;
        this.nextRetryAt = Date.now() + delay;
        this.timer = setTimeout(() => this.connect(), delay);
    }
}
