// Parser (מעבד המידע) – האנליטיקה מחושבת שם על אותו זרם אירועים שהבקרה מעבירה.
// הבקרה לא חושפת את /analytics, ולכן זו הקריאה היחידה שלא עוברת דרכה (נשלפת רק במסכים שצריכים אותה).
import { fetchJson, withQuery } from './http';

export const PARSER_BASE = import.meta.env?.VITE_PARSER_BASE || globalThis.NEXUS_PARSER_BASE || '/parser';
const url = (path, params) => withQuery(`${PARSER_BASE}${path}`, params);

export const parserApi = {
    health: opts => fetchJson(url('/health'), opts),
    overview: opts => fetchJson(url('/analytics/overview'), opts),
    volume: (sinceMinutes, opts) => fetchJson(url('/analytics/volume', { since_minutes: sinceMinutes }), opts),
    security: (sinceMinutes, opts) => fetchJson(url('/analytics/security', { since_minutes: sinceMinutes }), opts),
    metrics: opts => fetchJson(url('/analytics/metrics'), opts),
    metricSeries: (metric, params, opts) =>
        fetchJson(url(`/analytics/metrics/${encodeURIComponent(metric)}`, params), opts),
    anomalies: (params, opts) => fetchJson(url('/analytics/anomalies', params), opts),
    heatmap: (resolutionSeconds, opts) =>
        fetchJson(url('/analytics/heatmap', { resolution_seconds: resolutionSeconds }), opts),
    network: opts => fetchJson(url('/analytics/network'), opts),
};
