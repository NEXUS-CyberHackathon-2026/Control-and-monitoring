// ניטור חי: טבלת אירועים שמתעדכנת מה-WS, עם סינון, הקפאה, ועמודת החלטת הזיהוי של כל אירוע (לפי trigger_event_id).
import { useMemo, useState } from 'react';
import { Pause, Play } from 'lucide-react';

import { Card, EmptyState, Segmented, Select, StatusBadge } from '../components/soc/ui';
import { fmtNum, fmtPct, fmtTime } from '../domain/format';
import {
    CATEGORY_LABEL, EVENT_TYPE_LABEL, PHASE_LABEL, SEVERITY_LABEL, VERDICT_LABEL, componentShortName, label,
} from '../domain/labels';
import { severityLevel, verdictLevel } from '../domain/status';
import { RANGES, latestTime, withinRange } from '../domain/time';
import { useConnectionStatus } from '../hooks/useConnectionStatus';
import { routeHref } from '../hooks/useHashRoute';
import { eventsList, incidentsByEvent } from '../store/selectors';
import { useSoc } from '../store/socContext';
import { useOpenEvent } from '../store/uiContext';

const PAGE = 100;

export default function LiveMonitor({ route }) {
    const { state } = useSoc();
    const conn = useConnectionStatus();
    const openEvent = useOpenEvent();
    const [filters, setFilters] = useState({ component: route.query.component || '', severity: '', type: '', verdict: '',
        range: '', text: '' });
    const [frozen, setFrozen] = useState(null);       // צילום של הרשימה בזמן הקפאה
    const [page, setPage] = useState(0);
    const set = key => value => { setFilters(f => ({ ...f, [key]: value })); setPage(0); };

    const live = useMemo(() => eventsList(state), [state]);
    const events = frozen || live;
    const byEvent = useMemo(() => incidentsByEvent(state), [state]);
    const reference = useMemo(() => latestTime(events), [events]);

    const rows = useMemo(() => {
        const out = [];
        for (let i = events.length - 1; i >= 0; i--) {
            const e = events[i];
            const detectionId = state.detections.byTrigger[e.event_id];
            const record = detectionId ? state.detections.byId[detectionId] : null;
            const verdict = record?.detection.verdict || 'none';
            if (filters.component && (e.component_id || e.source) !== filters.component) continue;
            if (filters.severity && e.severity !== filters.severity) continue;
            if (filters.type && e.event_type !== filters.type) continue;
            if (filters.verdict && verdict !== filters.verdict) continue;
            if (!withinRange(e.time, filters.range, reference)) continue;
            if (filters.text && !`${e.event_id} ${e.generator_event_id || ''} ${JSON.stringify(e.details)}`.toLowerCase()
                .includes(filters.text.toLowerCase())) continue;
            out.push({ e, record, incidents: byEvent[e.event_id] || [] });
        }
        return out;
    }, [events, filters, reference, state.detections, byEvent]);

    const options = useMemo(() => ({
        components: [...new Set(live.map(e => e.component_id || e.source))].sort(),
        types: [...new Set(live.map(e => e.event_type))].sort(),
    }), [live]);
    const shown = rows.slice(page * PAGE, page * PAGE + PAGE);
    const pages = Math.max(1, Math.ceil(rows.length / PAGE));

    return (
        <Card title="אירועים בזמן אמת"
            subtitle={`${fmtNum(live.length)} אירועים במטמון המקומי (seq ${state.connection.historyFromSeq ?? '—'}–${state.lastSeq}) · סה"כ בבקרה: ${fmtNum(state.stats?.events_total)} · חדש ראשון`}
            actions={<>
                <StatusBadge level={conn.level} text={conn.text} />
                <button className="btn" onClick={() => setFrozen(f => (f ? null : live))} aria-pressed={Boolean(frozen)}>
                    {frozen ? <><Play size={13} /> המשך עדכון ({fmtNum(live.length - frozen.length)} חדשים)</> : <><Pause size={13} /> הקפאה</>}
                </button>
            </>}>
            <div className="filters">
                <Select label="רכיב" value={filters.component} onChange={set('component')}
                    options={options.components.map(c => ({ value: c, label: componentShortName(c) }))} />
                <Select label="חומרה" value={filters.severity} onChange={set('severity')}
                    options={Object.entries(SEVERITY_LABEL).map(([value, l]) => ({ value, label: l }))} />
                <Select label="סוג אירוע" value={filters.type} onChange={set('type')}
                    options={options.types.map(t => ({ value: t, label: label(EVENT_TYPE_LABEL, t) }))} />
                <Select label="תוצאת זיהוי" value={filters.verdict} onChange={set('verdict')}
                    options={[...Object.entries(VERDICT_LABEL).map(([value, l]) => ({ value, label: l })), { value: 'none', label: 'אין זיהוי' }]} />
                <label className="field">טווח זמן (מהאירוע האחרון)
                    <Segmented value={filters.range} onChange={set('range')} options={RANGES} />
                </label>
                <label className="field">חיפוש (מזהה / תוכן)
                    <input value={filters.text} onChange={e => set('text')(e.target.value)} placeholder="evt-…, src_ip…" />
                </label>
            </div>
            {rows.length ? (
                <>
                    <div className="table-wrap" style={{ '--max-h': '640px' }}>
                        <table className="t">
                            <thead><tr>
                                <th>זמן</th><th>רכיב</th><th>סוג אירוע</th><th>קטגוריה</th><th>חומרה</th>
                                <th>תוצאת זיהוי</th><th className="num">ביטחון</th><th>סטטוס טיפול</th><th>מזהה</th>
                            </tr></thead>
                            <tbody>
                                {shown.map(({ e, record, incidents }) => (
                                    <tr key={e.event_id} className="click" onClick={() => openEvent(e.event_id)}>
                                        <td className="mono">{fmtTime(e.time)}</td>
                                        <td>{componentShortName(e.component_id || e.source)}</td>
                                        <td>{label(EVENT_TYPE_LABEL, e.event_type)}</td>
                                        <td>{label(CATEGORY_LABEL, e.category)}</td>
                                        <td>{e.severity ? <StatusBadge level={severityLevel(e.severity)} text={label(SEVERITY_LABEL, e.severity)} /> : '—'}</td>
                                        <td>{record ? <StatusBadge level={verdictLevel(record.detection.verdict)} text={label(VERDICT_LABEL, record.detection.verdict)} />
                                            : <span className="muted">—</span>}</td>
                                        <td className="num">{record ? fmtPct(record.detection.confidence) : '—'}</td>
                                        <td onClick={ev => ev.stopPropagation()}>
                                            {incidents.length ? incidents.map(id => (
                                                <a key={id} className="chip" href={routeHref('investigation', [id])}>
                                                    {id} · {label(PHASE_LABEL, state.incidents[id]?.status)}
                                                </a>
                                            )) : <span className="muted">לא חלק מאירוע</span>}
                                        </td>
                                        <td className="mono muted">{e.event_id}</td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                    <div className="pager">
                        <span>{fmtNum(rows.length)} תוצאות</span>
                        <button className="btn" disabled={page === 0} onClick={() => setPage(p => p - 1)}>הקודם</button>
                        <span>עמוד {page + 1} מתוך {pages}</span>
                        <button className="btn" disabled={page >= pages - 1} onClick={() => setPage(p => p + 1)}>הבא</button>
                    </div>
                </>
            ) : <EmptyState>{live.length ? 'אין אירועים שמתאימים לסינון.' : 'עדיין לא התקבלו אירועים מהבקרה.'}</EmptyState>}
            <div className="note">
                "תוצאת זיהוי" = ההחלטה על חלון 5 הדקות שהסתיים באירוע הזה (מקושרת לפי trigger_event_id, לא לפי סדר הודעות).
                "סטטוס טיפול" = אירועי האבטחה שהאירוע הוא ראיה בהם.
            </div>
        </Card>
    );
}
