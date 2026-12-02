// בניית התראות מנתונים אמיתיים בלבד. שלושה סוגים נפרדים:
//   attack / fault – אירוע אבטחה מהבקרה (אחד לכל incident מקובץ, לא אחד לכל זיהוי)
//   recurrence     – ההתאוששות דיווחה "resolved" אבל הזיהוי ממשיך (detections_after_resolution)
//   anomaly        – חריגה סטטיסטית מה-Parser (EWMA / קפיצת קצב / דבר חדש / כלל) – לא החלטת זיהוי
import { ANOMALY_KIND_LABEL, VERDICT_LABEL, componentShortName } from './labels';
import { routeHref } from '../hooks/useHashRoute';

const clip = (text, n = 220) => (text && text.length > n ? `${text.slice(0, n)}…` : text || '');

export function incidentAlerts(incidents) {
    const out = [];
    for (const incident of incidents) {
        const verdict = incident.detection?.verdict;
        if (verdict !== 'attack' && verdict !== 'fault') continue;
        const comps = incident.components?.length ? incident.components : incident.detection?.components || [];
        const severity = incident.investigation?.severity || (verdict === 'attack' ? 'high' : 'medium');
        out.push({
            id: `inc:${incident.incident_id}`, kind: verdict, level: verdict === 'attack' ? 'critical' : 'warning',
            severity, incidentId: incident.incident_id, components: comps,
            time: incident.last_event_time || incident.created_at, createdAt: incident.created_at,
            title: `${VERDICT_LABEL[verdict]} · ${comps.map(componentShortName).join(', ') || 'רכיב לא ידוע'}`,
            text: clip(incident.latest_detection?.reason || incident.detection?.reason),
            status: incident.status, detectionCount: incident.detection_count || 1,
            href: routeHref('investigation', [incident.incident_id]),
        });
        if (incident.detections_after_resolution > 0) {
            out.push({
                id: `recur:${incident.incident_id}`, kind: 'recurrence', level: 'warning', severity: 'medium',
                incidentId: incident.incident_id, components: comps,
                time: incident.last_detection_after_resolution || incident.last_event_time,
                title: `הבעיה נמשכת אחרי "נסגר" · ${comps.map(componentShortName).join(', ')}`,
                text: `שירות ההתאוששות דיווח שהאירוע נסגר, אבל ${incident.detections_after_resolution} זיהויים נוספים הגיעו מאז.`,
                status: incident.status, detectionCount: incident.detections_after_resolution,
                href: routeHref('investigation', [incident.incident_id]),
            });
        }
    }
    return out;
}

export function anomalyAlerts(anomalies) {
    return (anomalies || []).map(a => ({
        id: `an:${a.time}:${a.kind}:${a.metric}:${a.event_id || a.component_id || ''}`,
        kind: 'anomaly', level: 'anomaly', severity: a.score >= 0.75 ? 'high' : a.score >= 0.5 ? 'medium' : 'low',
        components: a.component_id ? [a.component_id] : [], time: a.time, eventId: a.event_id, score: a.score,
        anomalyKind: a.kind, metric: a.metric,
        title: `${ANOMALY_KIND_LABEL[a.kind] || a.kind} · ${a.component_id ? componentShortName(a.component_id) : 'כלל המערכת'}`,
        text: a.message,
        href: routeHref('analytics', [], { metric: a.kind === 'metric_spike' ? a.metric : undefined,
            component: a.component_id || undefined, t: a.time, event: a.event_id || undefined }),
    }));
}

export function sortAlerts(alerts) {
    return [...alerts].sort((a, b) => Date.parse(b.time || 0) - Date.parse(a.time || 0));
}
