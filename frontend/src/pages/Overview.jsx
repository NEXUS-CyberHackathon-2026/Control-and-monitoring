// תמונת מצב: סטטוס כללי, מדדים מרכזיים, התראות בולטות, גרפים וסטטוס רכיבים – הכל מנתונים אמיתיים.
import { useMemo, useState } from 'react';
import { Activity, Bug, CheckCircle2, Inbox, Search, ShieldAlert } from 'lucide-react';

import { parserApi } from '../api/parserApi';
import { LinesChart, StackedBarsChart } from '../components/soc/charts';
import { BarList, Card, EmptyState, ErrorState, Kpi, LevelIcon, Loading, Segmented, StatusBadge } from '../components/soc/ui';
import { fmtNum, fmtTime } from '../domain/format';
import {
    COMPONENT_STATUS_LABEL, METRIC_LABEL, SEVERITY_LABEL, componentName, componentShortName, label,
} from '../domain/labels';
import { CATEGORY_SERIES, LEVELS, componentStatusLevel, severityLevel, systemStatus } from '../domain/status';
import { RANGES, bucketize } from '../domain/time';
import { useAlerts } from '../hooks/useAlerts';
import { routeHref } from '../hooks/useHashRoute';
import { usePolling } from '../hooks/usePolling';
import { componentsList, detectionsList, incidentsList } from '../store/selectors';
import { useSoc } from '../store/socContext';

const VERDICT_SERIES = [
    { key: 'attack', label: 'מתקפה', color: LEVELS.critical.color },
    { key: 'fault', label: 'תקלה', color: LEVELS.warning.color },
    { key: 'normal', label: 'תקין', color: LEVELS.normal.color },
];
const SEVERITY_ORDER = ['critical', 'error', 'warning', 'informational'];
const SHOWN_METRICS = ['cpu_pct', 'memory_pct', 'fps', 'latency_ms', 'battery', 'green_sec'];

export default function Overview() {
    const { state } = useSoc();
    const { alerts, markRead } = useAlerts();
    const [range, setRange] = useState('60');
    const volume = usePolling(({ signal }) => parserApi.volume(range || undefined, { signal }), 5000, [range]);
    const overview = usePolling(({ signal }) => parserApi.overview({ signal }), 5000);

    const incidents = useMemo(() => incidentsList(state), [state]);
    const components = useMemo(() => componentsList(state), [state]);
    const stats = state.stats;
    const status = systemStatus(incidents, components, state.connection);
    const known = Boolean(state.connection.lastSyncAt);       // לפני השלמה מוצלחת – "—" ולא 0
    const underInvestigation = incidents.filter(i => ['investigating', 'containing'].includes(i.status)).length;
    const openAttacks = incidents.filter(i => i.detection?.verdict === 'attack');
    const openFaults = incidents.filter(i => i.detection?.verdict === 'fault');
    const byVerdict = stats?.detections_by_verdict || {};
    const parserComponents = Object.fromEntries((overview.data?.components || []).map(c => [c.component_id, c]));

    const verdictRows = useMemo(() => bucketize(detectionsList(state), r => r.window_end, r => r.detection.verdict,
        ['attack', 'fault', 'normal']), [state]);
    const anomalyRows = useMemo(() => (volume.data || []).map(r => ({ t: r.t, anomalies: r.anomalies })), [volume.data]);
    const urgent = alerts.filter(a => !a.read && a.kind !== 'anomaly').slice(0, 5);

    return (
        <div className="grid">
            {/* ---- KPI ---- */}
            <Kpi className="span-3" label="מצב המערכת" icon={ShieldAlert} level={status.level}
                value={<span style={{ fontSize: 18 }}><LevelIcon level={status.level} /> {status.text}</span>} sub={status.detail} />
            <Kpi className="span-3" label="אירועים שהתקבלו" icon={Inbox} value={fmtNum(stats?.events_total)}
                sub={stats ? `${fmtNum(stats.detections_total)} החלטות זיהוי (אחת לכל אירוע)` : 'טוען…'}
                onClick={() => (window.location.hash = routeHref('live'))} />
            <Kpi className="span-2" label="חלונות תקינים" icon={CheckCircle2} level="normal" value={stats ? fmtNum(byVerdict.normal ?? 0) : '—'}
                sub="החלטות זיהוי normal" />
            <Kpi className="span-2" label="חריגות סטטיסטיות" icon={Activity} level="anomaly"
                value={overview.data ? fmtNum(overview.data.totals.anomalies) : '—'} sub="EWMA / קצב / חדש (Parser)"
                onClick={() => (window.location.hash = routeHref('analytics'))} />
            <Kpi className="span-2" label="בחקירה כעת" icon={Search} level={underInvestigation ? 'warning' : undefined}
                value={known ? underInvestigation : '—'} sub="investigating / containing" />
            <Kpi className="span-3" label="מתקפות שזוהו" icon={ShieldAlert} level="critical" value={known ? openAttacks.length : '—'}
                sub={`אירועי אבטחה (מקובצים) · ${fmtNum(byVerdict.attack ?? 0)} החלטות attack`}
                onClick={() => (window.location.hash = routeHref('alerts', [], { kind: 'attack' }))} />
            <Kpi className="span-3" label="תקלות שזוהו" icon={Bug} level="warning" value={known ? openFaults.length : '—'}
                sub={`אירועי תקלה (מקובצים) · ${fmtNum(byVerdict.fault ?? 0)} החלטות fault`}
                onClick={() => (window.location.hash = routeHref('alerts', [], { kind: 'fault' }))} />
            <Card className="span-6" title="חומרת האירועים שהתקבלו" subtitle="לפי שדה severity מהמקור (כל האירועים מאז ההפעלה)">
                {stats ? <BarList rows={SEVERITY_ORDER.map(s => ({
                    key: s, label: <><LevelIcon level={severityLevel(s)} size={12} /> {SEVERITY_LABEL[s]}</>,
                    value: stats.events_by_severity?.[s] || 0, color: LEVELS[severityLevel(s)].color,
                }))} format={fmtNum} /> : <Loading />}
            </Card>

            {/* ---- התראות בולטות ---- */}
            <Card className="span-12" title="התראות פתוחות שדורשות טיפול"
                subtitle="מתקפות ותקלות שלא סומנו כנקראו. חריגות סטטיסטיות – במרכז ההתראות"
                actions={<a className="btn" href={routeHref('alerts')}>לכל ההתראות</a>}>
                {urgent.length ? (
                    <div className="list">
                        {urgent.map(a => (
                            <div key={a.id} className="alert-item" style={{ '--c': LEVELS[a.level].color }}>
                                <LevelIcon level={a.level} size={18} />
                                <div>
                                    <h4>{a.title}</h4>
                                    <p>{a.text}</p>
                                    <div className="meta">
                                        <span>{fmtTime(a.time)}</span>
                                        {a.incidentId && <span className="mono">{a.incidentId}</span>}
                                        {a.detectionCount > 1 && <span>{a.detectionCount} זיהויים מקובצים</span>}
                                    </div>
                                </div>
                                <div className="acts">
                                    <a className="btn primary" href={a.href}>פתיחת חקירה</a>
                                    <button className="btn ghost" onClick={() => markRead([a.id])}>סימון כנקרא</button>
                                </div>
                            </div>
                        ))}
                    </div>
                ) : <EmptyState>אין מתקפות או תקלות פתוחות שלא נקראו.</EmptyState>}
            </Card>

            {/* ---- גרפים ---- */}
            <Card className="span-8" title="נפח אירועים לאורך זמן" subtitle="לפי קטגוריה, בדליים של 10 שניות (Parser). גרירת הסרגל למטה = זום"
                actions={<Segmented value={range} onChange={setRange} options={RANGES} />}>
                {volume.error && !volume.data ? <ErrorState error={volume.error} what="נפח האירועים" />
                    : volume.data ? <StackedBarsChart rows={volume.data}
                        series={CATEGORY_SERIES.map(([key, l, color]) => ({ key, label: l, color }))} />
                        : <Loading />}
            </Card>
            <Card className="span-4" title="התפלגות החלטות הזיהוי" subtitle="normal / fault / attack – כל ההחלטות מאז ההפעלה">
                {stats ? <BarList rows={VERDICT_SERIES.map(s => ({
                    key: s.key, label: <><LevelIcon level={{ attack: 'critical', fault: 'warning', normal: 'normal' }[s.key]} size={12} /> {s.label}</>,
                    value: byVerdict[s.key] || 0, color: s.color,
                }))} format={fmtNum} /> : <Loading />}
                <div className="note">החלטה אחת לכל אירוע: הבקרה שולחת לזיהוי חלון של 5 דקות שמסתיים באירוע.</div>
            </Card>

            <Card className="span-8" title="החלטות הזיהוי לאורך זמן" subtitle={`לפי דקה · מבוסס על ${fmtNum(state.detections.order.length)} ההחלטות האחרונות שנטענו`}>
                {verdictRows.length ? <StackedBarsChart rows={verdictRows} series={VERDICT_SERIES} /> : <EmptyState />}
            </Card>
            <Card className="span-4" title="אירועים לפי רכיב" subtitle="כל האירועים מאז ההפעלה">
                {stats ? <BarList rows={Object.entries(stats.events_by_component || {}).sort((a, b) => b[1] - a[1])
                    .map(([k, v]) => ({ key: k, label: componentShortName(k), value: v, color: 'var(--series-1)' }))} format={fmtNum} />
                    : <Loading />}
            </Card>

            <Card className="span-12" title="מגמת חריגות סטטיסטיות" subtitle="מספר החריגות בכל דלי זמן (EWMA, קפיצות קצב, דברים חדשים, כללים) – Parser">
                {anomalyRows.length ? <LinesChart rows={anomalyRows} height={170}
                    series={[{ key: 'anomalies', label: 'חריגות', color: LEVELS.anomaly.color }]} /> : <EmptyState />}
            </Card>

            {/* ---- רכיבים ---- */}
            <Card className="span-12" title="סטטוס רכיבים ומדדים מרכזיים"
                subtitle="סטטוס: הבקרה (מתעדכן בבלימה/התאוששות) · מדדים אחרונים וחריגות: Parser · לחיצה = אנליטיקה של הרכיב">
                <div className="comp-grid">
                    {components.map(c => {
                        const p = parserComponents[c.component_id] || {};
                        const level = componentStatusLevel(c.status);
                        const reported = p.status && p.status !== 'unknown' ? p.status : null;
                        return (
                            <a key={c.component_id} className="comp" style={{ '--c': LEVELS[level].color, color: 'inherit' }}
                                href={routeHref('analytics', [], { component: c.component_id })}>
                                <div className="name">{componentShortName(c.component_id)}<span className="mono muted">{c.component_id}</span></div>
                                <div style={{ marginTop: 6, display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                                    <StatusBadge level={level} text={label(COMPONENT_STATUS_LABEL, c.status)} title="סטטוס בבקרה" />
                                    {reported && <span className="chip" title="הסטטוס האחרון שהרכיב דיווח">מדווח: {reported}</span>}
                                    {p.anomalies > 0 && <StatusBadge level="anomaly" text={`${p.anomalies} חריגות`} />}
                                </div>
                                <div className="metrics">
                                    {SHOWN_METRICS.filter(m => p.last_metrics?.[m] != null)
                                        .map(m => <div key={m}>{METRIC_LABEL[m]}: <b>{fmtNum(p.last_metrics[m])}</b></div>)}
                                    {!p.last_metrics && <span>אין מדדים מה-Parser</span>}
                                    <div>אירועים: {fmtNum(p.events ?? 0)} · {c.type || ''} · אזור {c.zone || '—'}</div>
                                </div>
                            </a>
                        );
                    })}
                    {!components.length && <Loading text={`טוען רכיבים… ${componentName('')}`} />}
                </div>
            </Card>
        </div>
    );
}
