// מצב החיבור כפי שמוצג לאנליסט: עדכני / לא עדכני / מתחבר מחדש / מנותק.
import { useEffect, useState } from 'react';

import { useSoc } from '../store/socContext';

export const STALE_AFTER_MS = 15000;

export function useNow(intervalMs = 1000) {
    const [now, setNow] = useState(() => Date.now());
    useEffect(() => {
        const timer = setInterval(() => setNow(Date.now()), intervalMs);
        return () => clearInterval(timer);
    }, [intervalMs]);
    return now;
}

export function useConnectionStatus() {
    const { state } = useSoc();
    const now = useNow(1000);
    const c = state.connection;
    const silentMs = c.lastMessageAt ? now - c.lastMessageAt : null;
    let level, text;
    if (c.ws === 'open' && c.backendUp !== false) {
        if (c.sync === 'syncing') [level, text] = ['anomaly', 'משלים נתונים…'];
        else if (silentMs != null && silentMs > STALE_AFTER_MS) [level, text] = ['warning', 'מחובר – אין נתונים חדשים'];
        else if (c.lastMessageAt == null) [level, text] = ['anomaly', 'מחובר – ממתין לנתונים'];
        else [level, text] = ['normal', 'חי'];
    } else if (c.ws === 'connecting') {
        [level, text] = ['anomaly', 'מתחבר…'];
    } else {
        [level, text] = ['critical', c.backendUp === false ? 'הבקרה לא זמינה' : 'מנותק – מנסה להתחבר מחדש'];
    }
    return { level, text, silentMs, now, ...c };
}
