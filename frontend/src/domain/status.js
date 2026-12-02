// מיפוי אחיד מערכים של ה-Backend לרמות סטטוס ויזואליות.
// אדום = מתקפה/קריטי · כתום = אזהרה/תקלה · צהוב = חריגה סטטיסטית · ירוק = תקין.
// כל רמה מוצגת תמיד עם אייקון ותווית (לא רק צבע).

export const LEVELS = {
    critical: { color: 'var(--st-critical)', text: 'קריטי' },
    warning: { color: 'var(--st-warning)', text: 'אזהרה' },
    anomaly: { color: 'var(--st-anomaly)', text: 'חריגה' },
    normal: { color: 'var(--st-normal)', text: 'תקין' },
    unknown: { color: 'var(--text-3)', text: 'לא ידוע' },
};

export const verdictLevel = verdict => ({ attack: 'critical', fault: 'warning', normal: 'normal' }[verdict] || 'unknown');

export const severityLevel = severity =>
    ({ critical: 'critical', error: 'critical', warning: 'warning', informational: 'normal',
       high: 'critical', medium: 'warning', low: 'anomaly' }[severity] || 'unknown');

export const componentStatusLevel = status =>
    ({ ok: 'normal', degraded: 'warning', down: 'critical', isolated: 'critical' }[status] || 'unknown');

export const isOpenIncident = incident => incident && incident.status !== 'resolved';

// מצב המערכת הכולל: הגרוע מבין אירועים פתוחים ומצב הרכיבים
export function systemStatus(incidents, components, connection) {
    // בלי השלמה מוצלחת אחת מהבקרה אין לנו מושג מה המצב – לא מציגים "תקין"
    if (connection && !connection.lastSyncAt) {
        return connection.backendUp === false || connection.ws === 'closed'
            ? { level: 'unknown', text: 'מצב לא ידוע', detail: 'אין חיבור לבקרה – אין נתונים' }
            : { level: 'unknown', text: 'טוען…', detail: 'ממתין לנתונים מהבקרה' };
    }
    if (connection && connection.backendUp === false) {
        return { level: 'unknown', text: 'מצב לא ידוע', detail: 'החיבור לבקרה אבד – הנתונים המוצגים עשויים להיות לא עדכניים' };
    }
    const open = incidents.filter(isOpenIncident);
    if (open.some(i => i.detection?.verdict === 'attack')) {
        return { level: 'critical', text: 'מתקפה פעילה', detail: `${open.filter(i => i.detection?.verdict === 'attack').length} אירועי תקיפה פתוחים` };
    }
    const badComponents = components.filter(c => c.status && c.status !== 'ok');
    if (open.length || badComponents.length) {
        return {
            level: 'warning', text: 'תקלה / רכיב פגוע',
            detail: [open.length && `${open.length} אירועים פתוחים`, badComponents.length && `${badComponents.length} רכיבים לא תקינים`]
                .filter(Boolean).join(' · '),
        };
    }
    return { level: 'normal', text: 'המערכת תקינה', detail: 'אין אירועים פתוחים' };
}

// צבעי סדרות בגרפים – נפרדים מצבעי הסטטוס (נבדקו לעיוורון צבעים מול רקע כהה)
export const SERIES = ['var(--series-1)', 'var(--series-2)', 'var(--series-3)', 'var(--series-4)', 'var(--series-other)'];
export const CATEGORY_SERIES = [
    ['telemetry', 'טלמטריה', SERIES[0]], ['network', 'רשת', SERIES[1]], ['auth', 'הזדהות', SERIES[2]],
    ['change', 'שינוי תצורה/תוכן', SERIES[3]], ['external', 'דיווח חיצוני', SERIES[4]],
];
