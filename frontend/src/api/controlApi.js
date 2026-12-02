// Control (מערכת הבקרה) – נקודת הכניסה המרכזית. כל הנתיבים כאן קיימים בקוד של control/app.
import { fetchJson, withQuery } from './http';

// globalThis.NEXUS_CONTROL_BASE – רק לבדיקות אינטגרציה ב-Node (בדפדפן לא קיים)
export const CONTROL_BASE = import.meta.env?.VITE_CONTROL_BASE || globalThis.NEXUS_CONTROL_BASE || '/ctrl';
const url = (path, params) => withQuery(`${CONTROL_BASE}${path}`, params);

export function controlSocketUrl() {
    const base = CONTROL_BASE.startsWith('http')
        ? CONTROL_BASE.replace(/^http/, 'ws')
        : `${window.location.protocol === 'https:' ? 'wss' : 'ws'}://${window.location.host}${CONTROL_BASE}`;
    return `${base}/ws`;
}

export const controlApi = {
    health: opts => fetchJson(url('/health'), opts),
    stats: opts => fetchJson(url('/stats'), opts),
    components: opts => fetchJson(url('/components'), opts),

    // GET /incidents – בלי פרמטרים מחזיר את כולם (תאימות); B4: status/verdict/updated_since/offset/limit
    incidents: (params, opts) => fetchJson(url('/incidents', params), opts),
    incident: (id, opts) => fetchJson(url(`/incidents/${encodeURIComponent(id)}`), { ...opts, allow404: true }),
    incidentEvents: (id, params, opts) => fetchJson(url(`/incidents/${encodeURIComponent(id)}/events`, params), opts),
    incidentDetections: (id, params, opts) =>
        fetchJson(url(`/incidents/${encodeURIComponent(id)}/detections`, params), opts),
    incidentOptions: (id, opts) =>
        fetchJson(url(`/incidents/${encodeURIComponent(id)}/options`), { ...opts, allow404: true }),
    incidentRecovery: (id, opts) => fetchJson(url(`/incidents/${encodeURIComponent(id)}/recovery`), opts),
    incidentActions: (id, opts) => fetchJson(url(`/incidents/${encodeURIComponent(id)}/actions`), opts),

    // B4: דפדוף לפי seq (סדר קבלה) + סינון זמן
    events: (params, opts) => fetchJson(url('/events', params), opts),
    event: (id, opts) => fetchJson(url(`/events/${encodeURIComponent(id)}`), { ...opts, allow404: true }),
    detections: (params, opts) => fetchJson(url('/detections', params), opts),
    detection: (id, opts) => fetchJson(url(`/detections/${encodeURIComponent(id)}`), { ...opts, allow404: true }),
    // B1: הניתוח המלא. 404 = לא זמין (נפלט ממגבלת השמירה או שירות זיהוי ישן)
    detectionAnalysis: (id, opts) =>
        fetchJson(url(`/detections/${encodeURIComponent(id)}/analysis`), { ...opts, allow404: true }),
};

// מושך דפים לפי after_seq עד הסוף (או עד maxItems). מחזיר {items, lastSeq, truncated}.
export async function fetchAllAfter(fetchPage, { afterSeq = 0, pageSize = 1000, maxItems = 5000, signal } = {}) {
    let cursor = afterSeq;
    const items = [];
    for (;;) {
        const page = await fetchPage({ after_seq: cursor, limit: pageSize }, { signal });
        items.push(...page.items);
        const next = page.next_after_seq ?? cursor;
        if (!page.has_more || next === cursor) return { items, lastSeq: next, truncated: false };
        cursor = next;
        if (items.length >= maxItems) return { items, lastSeq: cursor, truncated: true };
    }
}
