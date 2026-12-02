// מרכז התראות: מתקפות / תקלות / "נמשך אחרי סגירה" / חריגות סטטיסטיות – מופרדים, עם סינון וסימון כנקרא.
import { useMemo, useState } from 'react';
import { CheckCheck, ExternalLink } from 'lucide-react';

import { Card, EmptyState, ErrorState, LevelIcon, Segmented, Select, StatusBadge } from '../components/soc/ui';
import { fmtDateTime, fmtNum } from '../domain/format';
import { INCIDENT_SEVERITY_LABEL, PHASE_LABEL, componentShortName, label } from '../domain/labels';
import { LEVELS } from '../domain/status';
import { useAlerts } from '../hooks/useAlerts';
import { useOpenEvent } from '../store/uiContext';

const KINDS = [
    { value: '', label: 'הכל' }, { value: 'attack', label: 'מתקפות' }, { value: 'fault', label: 'תקלות' },
    { value: 'recurrence', label: 'נמשך אחרי סגירה' }, { value: 'anomaly', label: 'חריגות סטטיסטיות' },
];
const KIND_EXPLAIN = {
    attack: 'החלטת זיהוי attack (חוקים + מודל) – אירוע אבטחה מקובץ',
    fault: 'החלטת זיהוי fault – תקלה טכנית',
    recurrence: 'ההתאוששות דיווחה שהאירוע נסגר, אבל הזיהוי ממשיך',
    anomaly: 'חריגה סטטיסטית מה-Parser – אינה החלטת זיהוי בפני עצמה',
};

export default function Alerts({ route }) {
    const { alerts, markRead, anomaliesStatus } = useAlerts();
    const openEvent = useOpenEvent();
    const [kind, setKind] = useState(route.query.kind || '');
    const [severity, setSeverity] = useState('');
    const [readFilter, setReadFilter] = useState('unread');
    const [component, setComponent] = useState('');

    const filtered = useMemo(() => alerts.filter(a =>
        (!kind || a.kind === kind) && (!severity || a.severity === severity)
        && (readFilter === 'all' || (readFilter === 'unread' ? !a.read : a.read))
        && (!component || a.components.includes(component))), [alerts, kind, severity, readFilter, component]);
    const counts = useMemo(() => Object.fromEntries(KINDS.slice(1).map(k =>
        [k.value, alerts.filter(a => a.kind === k.value && !a.read).length])), [alerts]);
    const components = [...new Set(alerts.flatMap(a => a.components))].sort();

    return (
        <div className="grid">
            {KINDS.slice(1).map(k => (
                <div key={k.value} className="card kpi clickable span-3" role="button" tabIndex={0}
                    style={{ '--c': LEVELS[{ attack: 'critical', fault: 'warning', recurrence: 'warning', anomaly: 'anomaly' }[k.value]].color }}
                    onClick={() => setKind(k.value)} onKeyDown={e => e.key === 'Enter' && setKind(k.value)}>
                    <div className="l">{k.label}</div>
                    <div className="v">{counts[k.value]}</div>
                    <div className="s">לא נקראו · {KIND_EXPLAIN[k.value]}</div>
                </div>
            ))}
            <Card className="span-12" title="התראות" subtitle={`${fmtNum(filtered.length)} מוצגות מתוך ${fmtNum(alerts.length)}`}
                actions={<button className="btn" disabled={!filtered.some(a => !a.read)}
                    onClick={() => markRead(filtered.filter(a => !a.read).map(a => a.id))}>
                    <CheckCheck size={14} /> סימון המוצגות כנקראו</button>}>
                <div className="filters">
                    <label className="field">סוג<Segmented value={kind} onChange={setKind} options={KINDS} /></label>
                    <Select label="חומרה" value={severity} onChange={setSeverity}
                        options={Object.entries(INCIDENT_SEVERITY_LABEL).map(([value, l]) => ({ value, label: l }))} />
                    <Select label="רכיב" value={component} onChange={setComponent}
                        options={components.map(c => ({ value: c, label: componentShortName(c) }))} />
                    <label className="field">מצב קריאה<Segmented value={readFilter} onChange={setReadFilter} options={[
                        { value: 'unread', label: 'לא נקראו' }, { value: 'read', label: 'נקראו' }, { value: 'all', label: 'הכל' }]} /></label>
                </div>
                {anomaliesStatus.error && <ErrorState error={anomaliesStatus.error} what="החריגות מה-Parser" />}
                {filtered.length ? (
                    <div className="list">
                        {filtered.slice(0, 300).map(a => (
                            <div key={a.id} className={`alert-item ${a.read ? 'read' : ''}`} style={{ '--c': LEVELS[a.level].color }}>
                                <LevelIcon level={a.level} size={18} />
                                <div>
                                    <h4>{a.title}</h4>
                                    <p>{a.text}</p>
                                    <div className="meta">
                                        <span>{fmtDateTime(a.time)}</span>
                                        <StatusBadge level={a.level} text={KINDS.find(k => k.value === a.kind)?.label} />
                                        <span>חומרה: {label(INCIDENT_SEVERITY_LABEL, a.severity)}</span>
                                        {a.incidentId && <span className="mono">{a.incidentId} · {label(PHASE_LABEL, a.status)}</span>}
                                        {a.detectionCount > 1 && <span>{fmtNum(a.detectionCount)} זיהויים</span>}
                                        {a.score != null && <span>ציון {a.score.toFixed(2)}</span>}
                                    </div>
                                </div>
                                <div className="acts">
                                    <a className="btn primary" href={a.href} onClick={() => markRead([a.id])}>
                                        <ExternalLink size={13} />{a.kind === 'anomaly' ? 'מעבר לזמן בגרף' : 'פתיחת חקירה'}</a>
                                    {a.eventId && <button className="btn" onClick={() => openEvent(a.eventId)}>האירוע שגרם</button>}
                                    {!a.read && <button className="btn ghost" onClick={() => markRead([a.id])}>סימון כנקרא</button>}
                                </div>
                            </div>
                        ))}
                        {filtered.length > 300 && <div className="note">מוצגות 300 הראשונות – צמצמו בעזרת הסינון.</div>}
                    </div>
                ) : <EmptyState>אין התראות שמתאימות לסינון.</EmptyState>}
                <div className="note">סימון "נקרא" נשמר בדפדפן הזה בלבד. התראת אירוע אבטחה היא אחת לכל אירוע מקובץ, גם אם הוא זוהה מאות פעמים.</div>
            </Card>
        </div>
    );
}
