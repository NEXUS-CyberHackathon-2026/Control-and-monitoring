// המלצות תגובה – רק ממה שקיים במערכת: אפשרויות הבלימה ששירות contain החזיר (07_options),
// הערכות ההתאוששות ששירות recover החזיר (09_recovery), והמדדים שה-Parser מודד לרכיבים שנפגעו.
// שום דבר כאן לא מבצע פעולה ולא מציג פעולה כאילו בוצעה.
import { RISK_LABEL } from './labels';

// דחיפות = החמורה מבין שתי הערכות החומרה שקיימות במערכת: של שירות המחקר ושל מנוע הזיהוי.
// רק להמלצה המומלצת – השאר "חלופה".
const URGENCY = { critical: 'מיידית', high: 'מיידית', medium: 'גבוהה', low: 'רגילה' };
const RANK = { low: 0, medium: 1, high: 2, critical: 3 };

export function incidentUrgency(incident, detectionSeverity) {
    const candidates = [incident.investigation?.severity, detectionSeverity].filter(s => s in RANK);
    const severity = candidates.length
        ? candidates.reduce((a, b) => (RANK[b] > RANK[a] ? b : a))
        : (incident.detection?.verdict === 'attack' ? 'high' : 'medium');
    return { severity, text: URGENCY[severity], sources: { investigation: incident.investigation?.severity || null, detection: detectionSeverity || null } };
}

export function buildContainment(incident, options, appliedActions, detectionSeverity) {
    const urgency = incidentUrgency(incident, detectionSeverity);
    const applied = new Map((appliedActions || []).map(a => [a.option_id, a]));
    const list = (options?.options || []).map(o => ({
        ...o,
        urgency: o.recommended ? urgency.text : 'חלופה',
        urgencyLevel: o.recommended ? (['critical', 'high'].includes(urgency.severity) ? 'critical' : 'warning') : 'unknown',
        riskText: RISK_LABEL[o.risk] || o.risk,
        executed: applied.get(o.option_id) || null,      // רק אם הבקרה רשמה פעולה שבוצעה בפועל
    }));
    list.sort((a, b) => Number(b.recommended) - Number(a.recommended));
    let missingReason = null;
    if (!list.length) {
        if (incident.detection?.verdict === 'fault') missingReason = 'תקלה טכנית: הבקרה מעבירה תקלות ישירות להתאוששות, בלי שלב בלימה.';
        else if (incident.status === 'investigating') missingReason = 'האירוע עדיין בשלב המחקר – אפשרויות בלימה מתקבלות רק אחרי שהמחקר מסתיים (אם המחקר נכשל, האירוע נשאר בשלב הזה).';
        else if (incident.status === 'detected') missingReason = 'האירוע זוהה וטרם נשלח למחקר.';
        else missingReason = 'שירות הבלימה לא החזיר אפשרויות לאירוע הזה.';
    }
    return { urgency, options: list, missingReason };
}

export function buildRecovery(incident, recoveries, parserComponents, metricsIndex) {
    const latest = recoveries[recoveries.length - 1] || null;
    const components = incident.components?.length ? incident.components : incident.detection?.components || [];
    // מדדים שכדאי לעקוב אחריהם: מה שה-Parser באמת מודד לרכיבים שנפגעו, עם הערך האחרון
    const monitor = [];
    for (const [metric, comps] of Object.entries(metricsIndex || {})) {
        for (const component of comps) {
            if (!components.includes(component) || metric === 'ingest_delay_sec') continue;
            const last = parserComponents?.[component]?.last_metrics?.[metric];
            monitor.push({ metric, component, last });
        }
    }
    let missingReason = null;
    if (!latest) {
        if (incident.detection?.verdict === 'attack') missingReason = 'במתקפה, ההתאוששות מתחילה רק אחרי שפעולת בלימה אושרה במפורש ובוצעה. לא אושרה פעולה.';
        else missingReason = 'שירות ההתאוששות עדיין לא החזיר הערכה לאירוע הזה.';
    }
    return {
        latest, history: recoveries, monitor, missingReason,
        steps: (latest?.services || []).slice().sort((a, b) => a.priority - b.priority),
    };
}
