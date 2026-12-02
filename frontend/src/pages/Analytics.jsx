// אנליטיקה מתקדמת – כל הנתונים מה-Parser (EWMA, קצבים, heatmap, גרף תקשורת, חריגות).
// ניווט מחריגה: ?metric=&component=&t=&event= → בחירת המדד/הרכיב, קו בזמן החריגה, ופתיחת האירוע שגרם לה.
import { useEffect, useMemo, useState } from 'react';
import { Crosshair } from 'lucide-react';

import { parserApi } from '../api/parserApi';
import { ControlChart, LinesChart } from '../components/soc/charts';
import CommGraph from '../components/soc/CommGraph';
import { Card, EmptyState, ErrorState, Loading, Segmented, Select, StatusBadge } from '../components/soc/ui';
import { fmtNum, fmtTime } from '../domain/format';
import { ANOMALY_KIND_LABEL, METRIC_LABEL, RATE_METRIC_LABEL, componentShortName, label } from '../domain/labels';
import { LEVELS, SERIES } from '../domain/status';
import { RANGES, snapToRow } from '../domain/time';
import { usePolling } from '../hooks/usePolling';
import { eventsList } from '../store/selectors';
import { useSoc } from '../store/socContext';
import { useOpenEvent } from '../store/uiContext';
import { useAnomalies } from '../store/anomalyContext';

const SECURITY_SERIES = [
    { key: 'login_failed', label: 'התחברויות כושלות', color: SERIES[0] },
    { key: 'network_failed', label: 'חיבורים שנכשלו', color: SERIES[1] },
    { key: 'changes', label: 'שינויי תצורה/תוכן', color: SERIES[2] },
    { key: 'external_logins', label: 'התחברויות מבחוץ', color: SERIES[3] },
];
const UNITS = { cpu_pct: '%', memory_pct: '%', fps: 'fps', latency_ms: 'ms', battery: '%', signal_dbm: 'dBm', green_sec: 's',
    bytes_sent: 'B', duration_ms: 'ms', status_level: '', ingest_delay_sec: 's' };

export default function Analytics({ route }) {
    const { state } = useSoc();
    const openEvent = useOpenEvent();
    const { anomalies } = useAnomalies();
    const q = route.query;
    const [range, setRange] = useState(q.t ? '' : '60');
    const [metric, setMetric] = useState(q.metric || 'cpu_pct');
    const [component, setComponent] = useState(q.component || '');
    const [focus, setFocus] = useState(q.t || null);
    const [cell, setCell] = useState(null);
    const [anomalyKind, setAnomalyKind] = useState('');

    // הגעה מחריגה (?event=): פותחים את האירוע שגרם לה. שאר הפרמטרים מאתחלים את המצב (המסך ממופתח לפי ה-query)
    useEffect(() => {
        if (q.event) openEvent(q.event);
    }, [q.event, openEvent]);

    const since = range || undefined;
    const index = usePolling(({ signal }) => parserApi.metrics({ signal }), 15000);
    const series = usePolling(({ signal }) => parserApi.metricSeries(metric, { since_minutes: since }, { signal }), 5000, [metric, since]);
    const security = usePolling(({ signal }) => parserApi.security(since, { signal }), 5000, [since]);
    const heat = usePolling(({ signal }) => parserApi.heatmap(60, { signal }), 10000);
    const network = usePolling(({ signal }) => parserApi.network({ signal }), 10000);

    const metricComponents = index.data?.[metric] || [];
    const selected = component && metricComponents.includes(component) ? component : metricComponents[0] || '';
    const points = series.data?.series.find(s => s.component_id === selected)?.points || [];
    const focusRow = snapToRow(points.map(p => ({ t: p.t })), focus);
    const securityRows = security.data || [];

    const baselineRows = (series.data?.series || []).map(s => {
        const last = s.points[s.points.length - 1];
        const anomalies = s.points.filter(p => p.anomaly).length;
        return { component: s.component_id, last, anomalies };
    });

    const anomalyList = (anomalies.data || []).filter(a => !anomalyKind || a.kind === anomalyKind);
    const cellEvents = useMemo(() => {
        if (!cell) return [];
        const start = Date.parse(cell.t), end = start + (heat.data?.resolution_seconds || 60) * 1000;
        return eventsList(state).filter(e => (e.component_id || e.source) === cell.component
            && Date.parse(e.time) >= start && Date.parse(e.time) < end);
    }, [cell, state, heat.data]);
    const cellAnomalies = cell ? (anomalies.data || []).filter(a => (a.component_id || 'external') === cell.component
        && Date.parse(a.time) >= Date.parse(cell.t) && Date.parse(a.time) < Date.parse(cell.t) + (heat.data?.resolution_seconds || 60) * 1000) : [];

    const goToAnomaly = a => {
        if (a.kind === 'metric_spike') {
            setMetric(a.metric);
            if (a.component_id) setComponent(a.component_id);
        }
        setFocus(a.time);
        setRange('');
        window.scrollTo({ top: 0, behavior: 'smooth' });
    };

    return (
        <div className="grid">
            <Card className="span-12" title="EWMA Control Chart – ערך בפועל מול הצפוי"
                subtitle="קו כחול = הערך שדווח · קו מקווקו = הממוצע הנע (baseline) · פס = טווח תקין (±4σ) · נקודה צהובה = חריגה. לחיצה על נקודה פותחת את האירוע"
                actions={<>
                    <Select label="מדד" value={metric} allLabel={null} onChange={v => { setMetric(v); setFocus(null); }}
                        options={Object.keys(index.data || { [metric]: [] }).map(m => ({ value: m, label: `${label(METRIC_LABEL, m)} (${m})` }))} />
                    <Select label="רכיב" value={selected} allLabel={null} onChange={setComponent}
                        options={metricComponents.map(c => ({ value: c, label: componentShortName(c) }))} />
                    <label className="field">טווח<Segmented value={range} onChange={setRange} options={RANGES} /></label>
                    {focus && <button className="btn" onClick={() => setFocus(null)}><Crosshair size={13} /> ביטול סימון {fmtTime(focus)}</button>}
                </>}>
                {series.error && !series.data ? <ErrorState error={series.error} what="סדרת המדד" />
                    : !series.data ? <Loading />
                        : points.length ? <ControlChart points={points} unit={UNITS[metric]} label={label(METRIC_LABEL, metric)}
                            focusTime={focusRow} onPointClick={p => p.event_id && openEvent(p.event_id)} />
                            : <EmptyState>אין נקודות למדד הזה ברכיב הזה בטווח שנבחר.</EmptyState>}
            </Card>

            <Card className="span-6" title={`${label(METRIC_LABEL, metric)}: ערך אחרון מול baseline`} subtitle="לכל רכיב שמדווח את המדד">
                {baselineRows.length ? (
                    <div className="table-wrap" style={{ '--max-h': '300px' }}>
                        <table className="t">
                            <thead><tr><th>רכיב</th><th className="num">אחרון</th><th className="num">צפוי</th><th>טווח תקין</th><th className="num">חריגות</th><th /></tr></thead>
                            <tbody>
                                {baselineRows.map(r => {
                                    const out = r.last && (r.last.v > r.last.upper || r.last.v < r.last.lower);
                                    return (
                                        <tr key={r.component} className={`click ${r.component === selected ? 'sel' : ''}`} onClick={() => setComponent(r.component)}>
                                            <td>{componentShortName(r.component)}</td>
                                            <td className="num">{fmtNum(r.last?.v)}</td>
                                            <td className="num">{fmtNum(r.last?.expected)}</td>
                                            <td className="mono">{fmtNum(r.last?.lower)} – {fmtNum(r.last?.upper)}</td>
                                            <td className="num">{r.anomalies}</td>
                                            <td>{out ? <StatusBadge level="anomaly" text="מחוץ לטווח" /> : <StatusBadge level="normal" text="בטווח" />}</td>
                                        </tr>
                                    );
                                })}
                            </tbody>
                        </table>
                    </div>
                ) : <EmptyState />}
            </Card>
            <Card className="span-6" title="ביצועי רכיבים – השוואה" subtitle={`${label(METRIC_LABEL, metric)} בכל הרכיבים (small multiples)`}>
                <div className="grid">
                    {(series.data?.series || []).slice(0, 6).map(s => (
                        <div key={s.component_id} className="span-6">
                            <div className="muted" style={{ fontSize: 12 }}>{componentShortName(s.component_id)}</div>
                            <LinesChart rows={s.points.map(p => ({ t: p.t, v: p.v }))} height={110} brush={false}
                                series={[{ key: 'v', label: label(METRIC_LABEL, metric), color: 'var(--series-1)' }]} />
                        </div>
                    ))}
                </div>
            </Card>

            <Card className="span-8" title="אותות אבטחה וקפיצות קצב" subtitle="ספירה בכל דלי של 10 שניות · לחיצה על נקודת זמן מסמנת אותה">
                {security.error && !security.data ? <ErrorState error={security.error} what="אותות האבטחה" />
                    : securityRows.length ? <LinesChart rows={securityRows} series={SECURITY_SERIES}
                        focusTime={snapToRow(securityRows, focus)} onClickTime={t => setFocus(t)} /> : <Loading />}
            </Card>
            <Card className="span-4" title='נתונים שנשלחו ליעדים חיצוניים (MB)' subtitle="הוצאת מידע וגם גיבוי לענן נראים כאן – בדקו את היעד בגרף התקשורת">
                {securityRows.length ? <LinesChart rows={securityRows} height={220} formatValue={v => fmtNum(v, 1)}
                    series={[{ key: 'external_mb_out', label: 'MB לחו"ל', color: SERIES[3] }]}
                    focusTime={snapToRow(securityRows, focus)} /> : <Loading />}
                {securityRows.length > 0 && <LinesChart rows={securityRows} height={120} brush={false}
                    series={[{ key: 'distinct_dst_ports', label: 'פורטים שונים ממקור אחד (סריקה)', color: SERIES[2] }]} />}
                <div className="note">הגרף התחתון: מספר הפורטים השונים ממקור אחד בכל דלי (סימן לסריקה).</div>
            </Card>

            <Card className="span-12" title="Heatmap: רכיב × זמן" subtitle="כהות = מספר החריגות בדקה · לחיצה על תא = האירועים והחריגות של אותה דקה">
                {heat.error && !heat.data ? <ErrorState error={heat.error} what="ה-heatmap" />
                    : heat.data ? <Heatmap heat={heat.data} selected={cell} onSelect={setCell} /> : <Loading />}
                {cell && (
                    <div style={{ marginTop: 10 }}>
                        <div className="section-title">{componentShortName(cell.component)} · {fmtTime(cell.t)} – {cellAnomalies.length} חריגות, {cellEvents.length} אירועים במטמון</div>
                        {cellAnomalies.map(a => <div key={`${a.time}${a.metric}${a.event_id}`} className="note">⚠ {a.message}</div>)}
                        <div className="chips" style={{ marginTop: 6 }}>
                            {cellEvents.slice(0, 60).map(e => <button key={e.event_id} className="chip" onClick={() => openEvent(e.event_id)}>
                                {fmtTime(e.time)} {e.event_type}</button>)}
                        </div>
                        {!cellEvents.length && <div className="note">האירועים של הדקה הזו כבר לא במטמון המקומי (מוצגים {fmtNum(state.events.order.length)} האחרונים).</div>}
                    </div>
                )}
            </Card>

            <Card className="span-7" title="גרף תקשורת בין רכיבים" subtitle="כל הזרימות שנראו מאז ההפעלה · ריחוף על קשת = פרטים">
                {network.data ? (network.data.edges.length ? <CommGraph graph={network.data} /> : <EmptyState />) : <Loading />}
            </Card>
            <Card className="span-5" title="זרימות רשת" subtitle="ממוין לפי מספר חיבורים">
                {network.data ? (
                    <div className="table-wrap" style={{ '--max-h': '400px' }}>
                        <table className="t">
                            <thead><tr><th>מקור</th><th>יעד</th><th>פורט</th><th className="num">חיבורים</th><th className="num">בתים</th><th className="num">נכשלו</th><th /></tr></thead>
                            <tbody>{network.data.edges.map((e, i) => (
                                <tr key={i}><td className="mono">{e.source}</td><td className="mono">{e.target}</td><td>{e.port}</td>
                                    <td className="num">{e.count}</td><td className="num">{fmtNum(e.bytes)}</td><td className="num">{e.failed}</td>
                                    <td>{e.known ? <span className="muted">שגרתי</span> : <StatusBadge level="warning" text="לא שגרתי" />}</td></tr>
                            ))}</tbody>
                        </table>
                    </div>
                ) : <Loading />}
            </Card>

            <Card className="span-12" title="חריגות שזוהו" subtitle="לחיצה על 'לזמן' = בחירת המדד והרכיב וסימון הזמן בגרפים · 'אירוע' = פתיחת האירוע שגרם לחריגה"
                actions={<Select label="סוג" value={anomalyKind} onChange={setAnomalyKind}
                    options={Object.entries(ANOMALY_KIND_LABEL).map(([value, l]) => ({ value, label: l }))} />}>
                {anomalyList.length ? (
                    <div className="table-wrap" style={{ '--max-h': '380px' }}>
                        <table className="t">
                            <thead><tr><th>זמן</th><th>סוג</th><th>רכיב</th><th>מדד</th><th className="num">ערך</th><th className="num">צפוי</th>
                                <th className="num">z</th><th className="num">ציון</th><th>תיאור</th><th /></tr></thead>
                            <tbody>{anomalyList.slice(0, 300).map(a => (
                                <tr key={`${a.time}${a.kind}${a.metric}${a.event_id}`}>
                                    <td className="mono">{fmtTime(a.time)}</td>
                                    <td><StatusBadge level="anomaly" text={label(ANOMALY_KIND_LABEL, a.kind)} /></td>
                                    <td>{a.component_id ? componentShortName(a.component_id) : <span className="muted">כלל המערכת</span>}</td>
                                    <td className="mono">{label(RATE_METRIC_LABEL, a.metric)}</td>
                                    <td className="num">{typeof a.value === 'number' ? fmtNum(a.value) : <span className="mono">{a.value ?? '—'}</span>}</td>
                                    <td className="num">{fmtNum(a.expected)}</td>
                                    <td className="num">{a.z ?? '—'}</td>
                                    <td className="num">{a.score.toFixed(2)}</td>
                                    <td>{a.message}</td>
                                    <td style={{ whiteSpace: 'nowrap' }}>
                                        <button className="btn" onClick={() => goToAnomaly(a)}>לזמן</button>{' '}
                                        {a.event_id && <button className="btn" onClick={() => openEvent(a.event_id)}>אירוע</button>}
                                    </td>
                                </tr>
                            ))}</tbody>
                        </table>
                    </div>
                ) : <EmptyState>אין חריגות.</EmptyState>}
            </Card>
        </div>
    );
}

function Heatmap({ heat, selected, onSelect }) {
    const max = Math.max(1, ...heat.anomalies.flat());
    const step = Math.max(1, Math.ceil(heat.times.length / 90));
    const cols = [];
    for (let i = 0; i < heat.times.length; i += step) cols.push(i);
    return (
        <div style={{ overflowX: 'auto' }}>
            <table className="heat">
                <tbody>
                    {heat.components.map((comp, ci) => (
                        <tr key={comp}>
                            <th>{componentShortName(comp)}</th>
                            {cols.map(i => {
                                let a = 0, e = 0;
                                for (let j = i; j < Math.min(i + step, heat.times.length); j++) { a += heat.anomalies[j][ci]; e += heat.events[j][ci]; }
                                const on = selected?.component === comp && selected?.t === heat.times[i];
                                return (
                                    <td key={i} className={on ? 'on' : ''} title={`${componentShortName(comp)} · ${fmtTime(heat.times[i])} · ${a} חריגות · ${e} אירועים`}
                                        onClick={() => onSelect({ component: comp, t: heat.times[i] })}
                                        style={{ background: a ? `color-mix(in srgb, ${LEVELS.anomaly.color} ${25 + Math.round((75 * a) / max)}%, var(--surface-2))` : 'var(--surface-2)' }} />
                                );
                            })}
                        </tr>
                    ))}
                    <tr><th />{cols.map((i, k) => <th key={i} style={{ fontSize: 10, color: 'var(--text-3)' }}>
                        {k % Math.ceil(cols.length / 8) === 0 ? fmtTime(heat.times[i], { seconds: false }) : ''}</th>)}</tr>
                </tbody>
            </table>
            <div className="note">כל עמודה = {Math.round((heat.resolution_seconds * step) / 60)} דק'. "external" = חריגות ברמת המערכת (קצבים).</div>
        </div>
    );
}
