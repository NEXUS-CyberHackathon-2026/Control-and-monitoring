// תרגום הנתונים מהבקרה לטקסט בעברית שמוצג על המסך
import { nameOf } from './assets';

export const ZONES = { core: 'מרכז הבקרה העירוני', A: 'אזור A', B: 'אזור B' };

export const SERVICES = {
    traffic_flow: 'זרימת תנועה (רמזורים)',
    road_info: 'מידע לנהגים (שלטים)',
    video_monitoring: 'ניטור וידאו',
    emergency_priority: 'תיעדוף רכבי חירום',
    parking: 'חניה',
};

export const ATTACK_TYPES = {
    compromised_admin_account: 'השתלטות על חשבון מנהל',
    suspicious_configuration_change: 'שינוי תצורה חשוד',
    unknown: 'לא ידוע עדיין',
    fault: 'תקלה טכנית',
};

// חומרה → מקום על הסקאלה 1–5
export const SEVERITY = { low: 1, medium: 2, high: 4, critical: 5 };

export const ACTIONS = {
    isolate: id => `בידוד ${nameOf(id)} מהרשת`,
    shutdown: id => `כיבוי ${nameOf(id)}`,
    reset_credentials: id => `איפוס סיסמאות המנהל ב${nameOf(id)}`,
    restore_config: id => `שחזור ההגדרות של ${nameOf(id)}`,
    switch_to_fallback: id => `מעבר למצב גיבוי ב${nameOf(id)}`,
    block_ip: () => 'חסימת כתובת ה-IP של התוקף',
};
export const actionText = (action, target) => (ACTIONS[action] || (() => `${action} ${target}`))(target);

export const RISK = { low: 'Low', medium: 'Medium', high: 'High' };

export const STATUS = { ok: 'תקין', degraded: 'פגוע', down: 'לא פעיל', isolated: 'מבודד' };

// משפט קצר לכל אירוע (EVENT מהמעבד)
export function describeEvent(e) {
    const d = e.details || {};
    switch (e.event_type) {
        case 'LOGIN_FAILED': return `ניסיון התחברות כושל (${d.user ?? '?'}) מ-${d.src_ip ?? '?'}`;
        case 'LOGIN': return `התחברות ${d.user ?? ''} מ-${d.src_ip ?? '?'}` + (d.after_failures ? ` אחרי ${d.after_failures} כישלונות` : '');
        case 'CONFIG_CHANGE': return `שינוי תצורה: ${d.param} ${d.old} ← ${d.new}` + (e.actor ? ` (ע״י ${e.actor})` : '');
        case 'CONTENT_CHANGE': return `תוכן השלט שונה ל-"${d.new}"` + (e.actor ? ` (ע״י ${e.actor})` : '');
        case 'NETWORK': return d.new_connection ? `חיבור חדש ל-${d.dst}` : `תעבורת רשת ל-${d.dst ?? '?'}`;
        case 'STATUS': return d.stream === 'lag' ? 'שידור המצלמה מקוטע' : 'עדכון סטטוס';
        case 'HEALTH':
            if (d.reason === 'low_battery') return `סוללה חלשה (${d.battery}%)`;
            if (d.reason === 'stream_lag') return 'עיכוב בשידור הווידאו';
            return `בדיקת תקינות: ${d.status ?? ''}`;
        case 'POLICE_REPORT': return `משטרה: ${d.text}`;
        case 'TRAFFIC_ALERT': return `Waze: עומס ברמה ${d.level} ברח׳ ${d.street} (${d.reports} דיווחים)`;
        case 'PRIORITY_REQUEST': return `מד״א: בקשת תיעדוף ${d.ambulance_id} ${d.result === 'granted' ? 'אושרה' : 'נדחתה'}`;
        default: return e.event_type;
    }
}

export const hhmmss = t => new Date(t).toLocaleTimeString('he-IL', { hour12: false });
export const dateTime = t => {
    const d = new Date(t);
    return `${d.toLocaleDateString('he-IL')} · ${d.toLocaleTimeString('he-IL', { hour: '2-digit', minute: '2-digit', hour12: false })}`;
};
