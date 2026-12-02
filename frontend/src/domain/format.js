// עיצוב זמנים ומספרים. כל הזמנים במערכת ב-UTC; מוצגים בשעון מקומי עם תאריך כשצריך.

export const toMs = t => (t ? Date.parse(t) : NaN);

export function fmtTime(t, { seconds = true } = {}) {
    const ms = toMs(t);
    if (Number.isNaN(ms)) return '—';
    return new Date(ms).toLocaleTimeString('he-IL', { hour: '2-digit', minute: '2-digit', ...(seconds ? { second: '2-digit' } : {}), hour12: false });
}

export function fmtDateTime(t) {
    const ms = toMs(t);
    if (Number.isNaN(ms)) return '—';
    return new Date(ms).toLocaleString('he-IL', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
}

export function fmtAgo(ms, now = Date.now()) {
    if (!ms) return 'אף פעם';
    const s = Math.max(0, Math.round((now - ms) / 1000));
    if (s < 60) return `לפני ${s} שנ'`;
    if (s < 3600) return `לפני ${Math.round(s / 60)} דק'`;
    return `לפני ${Math.round(s / 3600)} שע'`;
}

export function fmtNum(v, digits = 2) {
    if (v == null || Number.isNaN(v)) return '—';
    const n = Number(v);
    if (Math.abs(n) >= 1e9) return `${(n / 1e9).toFixed(1)}G`;
    if (Math.abs(n) >= 1e6) return `${(n / 1e6).toFixed(1)}M`;
    if (Math.abs(n) >= 1e4) return `${(n / 1e3).toFixed(0)}k`;
    return n.toLocaleString('he-IL', { maximumFractionDigits: digits });
}

export const fmtPct = (v, digits = 0) => (v == null ? '—' : `${(Number(v) * 100).toFixed(digits)}%`);

export function fmtValue(v) {
    if (v == null) return '—';
    if (typeof v === 'boolean') return v ? 'true' : 'false';
    if (typeof v === 'number') return fmtNum(v, 3);
    if (typeof v === 'object') return JSON.stringify(v);
    return String(v);
}
