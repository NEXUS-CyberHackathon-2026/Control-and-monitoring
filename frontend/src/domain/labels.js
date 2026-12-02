// תוויות בעברית לכל הערכים שמגיעים מה-Backend. רק תרגום – בלי לוגיקה.
import { assets } from '../data/assets';

export const VERDICT_LABEL = { attack: 'מתקפה', fault: 'תקלה', normal: 'תקין' };
export const SEVERITY_LABEL = { informational: 'מידע', warning: 'אזהרה', error: 'שגיאה', critical: 'קריטי' };
export const INCIDENT_SEVERITY_LABEL = { low: 'נמוכה', medium: 'בינונית', high: 'גבוהה', critical: 'קריטית' };
export const CATEGORY_LABEL = {
    telemetry: 'טלמטריה', network: 'רשת', auth: 'הזדהות', change: 'שינוי תצורה/תוכן', external: 'דיווח חיצוני',
};
export const SOURCE_LABEL = { city_system: 'מערכת העירייה', police: 'משטרה', mda: 'מד"א', waze: 'Waze' };
export const PHASE_LABEL = {
    detected: 'זוהה', investigating: 'בחקירה', containing: 'ממתין לבלימה', recovering: 'בהתאוששות', resolved: 'נסגר',
};
export const PHASES = ['detected', 'investigating', 'containing', 'recovering', 'resolved'];
export const EVENT_TYPE_LABEL = {
    HEALTH: 'בריאות רכיב', STATUS: 'סטטוס', NETWORK: 'תקשורת', LOGIN: 'התחברות', LOGIN_FAILED: 'התחברות כושלת',
    CONFIG_CHANGE: 'שינוי הגדרה', CONTENT_CHANGE: 'שינוי תוכן', PRIVILEGE_CHANGE: 'שינוי הרשאות',
    POLICE_REPORT: 'דיווח משטרה', PRIORITY_REQUEST: 'בקשת תיעדוף', TRAFFIC_ALERT: 'התראת תנועה',
};
export const ANOMALY_KIND_LABEL = {
    metric_spike: 'חריגת מדד (EWMA)', rate_spike: 'קפיצת קצב', novelty: 'דבר חדש', rule: 'כלל חשוד',
};
export const CATEGORY_GROUP_LABEL = {
    credential_attack: 'ניצול הזדהות', privilege_escalation: 'הסלמת הרשאות', lateral_movement: 'תנועה רוחבית/סריקה',
    exfiltration: 'הוצאת מידע', tampering: 'שיבוש הגדרות/תוכן', component_failure: 'כשל רכיב',
    resource_exhaustion: 'עומס משאבים', stream_degradation: 'ירידת איכות וידאו', power: 'חשמל/סוללה',
    connectivity: 'תקשורת',
};
export const ACTION_LABEL = {
    isolate: 'בידוד רכיב', shutdown: 'כיבוי רכיב', switch_to_fallback: 'מעבר למצב גיבוי', restore_config: 'שחזור הגדרות',
    reset_credentials: 'איפוס הרשאות', block_ip: 'חסימת IP',
};
export const STOPS_THREAT_LABEL = { full: 'עוצר לגמרי', partial: 'עוצר חלקית', none: 'לא עוצר' };
export const RISK_LABEL = { low: 'נמוך', medium: 'בינוני', high: 'גבוה' };
export const SERVICE_LABEL = {
    traffic_flow: 'זרימת תנועה', video_monitoring: 'ניטור וידאו', road_info: 'מידע לנהגים', parking: 'חניה',
    emergency_priority: 'תיעדוף חירום',
};
export const COMPONENT_STATUS_LABEL = { ok: 'תקין', degraded: 'פגוע חלקית', down: 'לא פעיל', isolated: 'מבודד' };
export const METRIC_LABEL = {
    cpu_pct: 'מעבד', memory_pct: 'זיכרון', fps: 'פריימים לשנייה', latency_ms: 'השהיה', battery: 'סוללה',
    signal_dbm: 'עוצמת אות', green_sec: 'זמן ירוק', bytes_sent: 'בתים שנשלחו', duration_ms: 'משך חיבור',
    status_level: 'רמת סטטוס', ingest_delay_sec: 'השהיית קבלה',
};
export const RATE_METRIC_LABEL = {
    events: 'אירועים', login_failed: 'התחברויות כושלות', network_failed: 'חיבורים שנכשלו',
    external_bytes_out: 'בתים לחו"ל', changes: 'שינויים', error_status: 'דיווחי שגיאה',
    distinct_dst_ports: 'פורטים שונים',
};

const ASSET_BY_ID = Object.fromEntries(assets.map(a => [a.component_id, a]));
export function componentName(id) {
    if (!id) return '—';
    const asset = ASSET_BY_ID[id];
    return asset ? `${asset.name} (${id})` : id;
}
export function componentShortName(id) {
    return ASSET_BY_ID[id]?.name || id || '—';
}

export const label = (map, key) => (key == null ? '—' : map[key] ?? key);
