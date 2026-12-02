// חקירת אירוע: רשימת אירועי אבטחה, ולכל אירוע – תמונה מלאה של תהליך הזיהוי וההחלטה.
//   #/investigation              → רשימה
//   #/investigation/<incident>   → אירוע אבטחה (מקובץ) – כל הראיות, ההחלטה, המחקר, יומן הקיבוץ
//   #/investigation/det/<id>     → זיהוי בודד (גם בלי אירוע אבטחה – למשל החלטת normal)
import { useEffect, useMemo, useState } from 'react';
import { AlertTriangle, LifeBuoy } from 'lucide-react';

import { parserApi } from '../api/parserApi';
import { ControlChart } from '../components/soc/charts';
import DecisionPanel from '../components/soc/DecisionPanel';
import {
    Card, EmptyState, ErrorState, KeyValue, Loading, Select, StatusBadge, Unavailable,
} from '../components/soc/ui';
import { fmtDateTime, fmtNum, fmtPct, fmtTime } from '../domain/format';
import {
    CATEGORY_GROUP_LABEL, EVENT_TYPE_LABEL, INCIDENT_SEVERITY_LABEL, METRIC_LABEL, PHASES, PHASE_LABEL, SERVICE_LABEL,
    VERDICT_LABEL, componentShortName, label,
} from '../domain/labels';
import { LEVELS, severityLevel, verdictLevel } from '../domain/status';
import { snapToRow } from '../domain/time';
import { routeHref } from '../hooks/useHashRoute';
import { loadAnalysis, useIncidentDetail } from '../hooks/useIncidentDetail';
import { usePolling } from '../hooks/usePolling';
import { incidentsList } from '../store/selectors';
import { useSoc } from '../store/socContext';
import { useOpenEvent } from '../store/uiContext';

export default function Investigation({ route }) {
    const [first, second] = route.params;
    if (first === 'det' && second) return <DetectionView detectionId={second} />;
    if (first) return <IncidentView incidentId={first} />;
    return <IncidentList />;
}

function IncidentList() {
    const { state } = useSoc();
    const [verdict, setVerdict] = useState('');
    const [status, setStatus] = useState('');
    const incidents = useMemo(() => incidentsList(state).filter(i =>
        (!verdict || i.detection?.verdict === verdict) && (!status || i.status === status)), [state, verdict, status]);
    return (
        <Card title="אירועי אבטחה" subtitle="כל זיהוי חוזר של אותו אירוע מקובץ לאירוע אחד (B2). בחרו אירוע לחקירה">
            <div className="filters">
                <Select label="תוצאה" value={verdict} onChange={setVerdict} options={[{ value: 'attack', label: 'מתקפה' }, { value: 'fault', label: 'תקלה' }]} />
                <Select label="שלב" value={status} onChange={setStatus} options={PHASES.map(p => ({ value: p, label: PHASE_LABEL[p] }))} />
            </div>
            {incidents.length ? (
                <div className="table-wrap">
                    <table className="t">
                        <thead><tr><th>אירוע</th><th>תוצאה</th><th>שלב</th><th>רכיבים</th><th>קטגוריות</th>
                            <th className="num">זיהויים</th><th className="num">ראיות</th><th>פעילות ראשונה–אחרונה</th><th>חומרה (מחקר)</th></tr></thead>
                        <tbody>{incidents.map(i => (
                            <tr key={i.incident_id} className="click" onClick={() => (window.location.hash = routeHref('investigation', [i.incident_id]))}>
                                <td className="mono">{i.incident_id}</td>
                                <td><StatusBadge level={verdictLevel(i.detection?.verdict)} text={label(VERDICT_LABEL, i.detection?.verdict)} /></td>
                                <td>{label(PHASE_LABEL, i.status)}{i.detections_after_resolution > 0 && <> <StatusBadge level="warning" text="נמשך אחרי סגירה" /></>}</td>
                                <td>{(i.components || []).map(componentShortName).join(', ')}</td>
                                <td><div className="chips">{(i.categories || []).map(c => <span className="chip" key={c}>{label(CATEGORY_GROUP_LABEL, c)}</span>)}</div></td>
                                <td className="num">{fmtNum(i.detection_count)}</td>
                                <td className="num">{fmtNum(i.events?.length ?? i.event_count)}</td>
                                <td className="mono">{fmtTime(i.first_event_time)} – {fmtTime(i.last_event_time)}</td>
                                <td>{i.investigation ? <StatusBadge level={severityLevel(i.investigation.severity)} text={label(INCIDENT_SEVERITY_LABEL, i.investigation.severity)} /> : <span className="muted">—</span>}</td>
                            </tr>
                        ))}</tbody>
                    </table>
                </div>
            ) : <EmptyState>אין אירועי אבטחה.</EmptyState>}
        </Card>
    );
}

function PhaseSteps({ status }) {
    const index = PHASES.indexOf(status);
    return (
        <div className="steps" aria-label="שלב הטיפול">
            {PHASES.map((p, i) => <div key={p} className={`step ${i < index ? 'done' : i === index ? 'now' : ''}`}>{PHASE_LABEL[p]}</div>)}
        </div>
    );
}

function IncidentView({ incidentId }) {
    const d = useIncidentDetail(incidentId);
    const openEvent = useOpenEvent();
    const incident = d.incident;

    if (d.notFound) return <ErrorState error={{ detail: `האירוע ${incidentId} לא נמצא בבקרה` }} what="האירוע" />;
    if (d.error && !incident) return <ErrorState error={d.error} what="האירוע" />;
    if (!incident) return <Loading text="טוען את האירוע…" />;

    const verdict = incident.detection.verdict;
    const latest = incident.latest_detection || incident.detection;
    const addedBy = {};
    for (const entry of d.mergeLog) for (const id of entry.added_event_ids) addedBy[id] ||= entry.detection_id;
    const analysisState = d.analysis?.loading ? 'טוען את הניתוח…'
        : d.analysis?.error ? `שגיאה בטעינת הניתוח: ${d.analysis.error.detail || d.analysis.error.message}`
            : 'הניתוח המלא של הזיהויים באירוע הזה כבר לא שמור בבקרה (מגבלת שמירה), או ששירות הזיהוי לא החזיר אותו.';

    return (
        <div className="grid">
            <Card className="span-12" title={<>{incident.incident_id} · {label(VERDICT_LABEL, verdict)}</>}
                subtitle={`נפתח ${fmtDateTime(incident.created_at)} · עודכן ${fmtDateTime(incident.updated_at)}`}
                actions={<>
                    <StatusBadge level={verdictLevel(verdict)} text={label(VERDICT_LABEL, verdict)} />
                    <a className="btn" href={routeHref('response', [incident.incident_id])}><LifeBuoy size={13} /> המלצות תגובה</a>
                    <a className="btn" href={routeHref('investigation')}>כל האירועים</a>
                </>}>
                <PhaseSteps status={incident.status} />
                {incident.detections_after_resolution > 0 && (
                    <div className="banner" style={{ '--c': LEVELS.warning.color, marginTop: 10 }}>
                        <AlertTriangle size={16} color={LEVELS.warning.color} />
                        <span>שירות ההתאוששות דיווח שהאירוע נסגר, אבל <strong>{incident.detections_after_resolution}</strong> זיהויים נוספים הגיעו מאז
                            (אחרון {fmtDateTime(incident.last_detection_after_resolution)}). ייתכן שהבעיה לא נפתרה בפועל.</span>
                    </div>
                )}
                <div className="grid" style={{ marginTop: 10 }}>
                    <div className="span-6">
                        <KeyValue rows={[
                            ['ביטחון (זיהוי אחרון)', fmtPct(latest.confidence)],
                            ['זיהויים שקובצו', fmtNum(incident.detection_count)],
                            ['ראיות (אירועים)', fmtNum(incident.events.length)],
                            ['טווח פעילות', `${fmtDateTime(incident.first_event_time)} – ${fmtDateTime(incident.last_event_time)}`],
                            ['רכיבים', <div className="chips">{incident.components.map(c => <span className="chip" key={c}>{componentShortName(c)}</span>)}</div>],
                            ['קטגוריות', <div className="chips">{incident.categories.map(c => <span className="chip" key={c}>{label(CATEGORY_GROUP_LABEL, c)}</span>)}</div>],
                            ['IP חיצוניים', incident.external_ips.length ? <span className="mono">{incident.external_ips.join(', ')}</span> : 'לא נצפו'],
                        ]} />
                    </div>
                    <div className="span-6">
                        <div className="section-title" style={{ marginTop: 0 }}>הסבר ההחלטה (מנוע הזיהוי)</div>
                        <p style={{ margin: 0, color: 'var(--text-2)', fontSize: 12.5 }}>{latest.reason || incident.detection.reason}</p>
                        {incident.investigation?.summary && <>
                            <div className="section-title">סיכום המחקר</div>
                            <p style={{ margin: 0, color: 'var(--text-2)', fontSize: 12.5 }}>{incident.investigation.summary}</p>
                        </>}
                    </div>
                </div>
            </Card>

            <div className="span-12" style={{ display: 'grid', gap: 'var(--gap)' }}>
                {d.analysis?.detectionId && d.analysis.detectionId !== d.analysis.wanted && (
                    <div className="note">הניתוח של {d.analysis.wanted} לא שמור – מוצג הניתוח של {d.analysis.detectionId} (האחרון שעדיין שמור).</div>
                )}
                <DecisionPanel analysis={d.analysis?.report} analysisState={analysisState} />
            </div>

            <Card className="span-7" title="ציר זמן של הראיות" subtitle="כל אירועי הראיה באירוע המקובץ, לפי זמן · לחיצה = פרטי האירוע">
                <div className="table-wrap" style={{ '--max-h': '460px' }}>
                    <table className="t">
                        <thead><tr><th>זמן</th><th>רכיב</th><th>סוג</th><th>פרט</th><th>צורף ע"י זיהוי</th></tr></thead>
                        <tbody>{incident.events.map(e => (
                            <tr key={e.event_id} className="click" onClick={() => openEvent(e.event_id)}>
                                <td className="mono">{fmtTime(e.time)}</td>
                                <td>{componentShortName(e.component_id || e.source)}</td>
                                <td>{label(EVENT_TYPE_LABEL, e.event_type)}</td>
                                <td className="muted">{briefDetails(e)}</td>
                                <td className="mono muted">{addedBy[e.event_id] || '—'}</td>
                            </tr>
                        ))}</tbody>
                    </table>
                </div>
            </Card>

            <Card className="span-5" title="תוצאות שירות המחקר" subtitle="investigation service">
                <InvestigationResult incident={incident} />
            </Card>

            <IncidentMetrics incident={incident} />

            <Card className="span-12" title="יומן קיבוץ: הזיהויים שצורפו לאירוע הזה"
                subtitle="למה כל זיהוי צורף (חפיפת ראיות, רכיבים, קטגוריה, IP) ואילו אירועים הוסיף · 'ניתוח' = הצגת תהליך ההחלטה של אותו זיהוי למעלה">
                {d.mergeLog.length ? (
                    <div className="table-wrap" style={{ '--max-h': '360px' }}>
                        <table className="t">
                            <thead><tr><th>זיהוי</th><th>סוף חלון</th><th>תוצאה</th><th className="num">ביטחון</th><th className="num">ראיות חדשות</th>
                                <th className="num">ציון התאמה</th><th>נימוק הקיבוץ</th><th /></tr></thead>
                            <tbody>{[...d.mergeLog].reverse().slice(0, 500).map(m => (
                                <tr key={m.detection_id} className={m.detection_id === d.selectedDetection ? 'sel' : ''}>
                                    <td className="mono">{m.detection_id}</td>
                                    <td className="mono">{fmtTime(m.window_end)}</td>
                                    <td><StatusBadge level={verdictLevel(m.verdict)} text={label(VERDICT_LABEL, m.verdict)} /></td>
                                    <td className="num">{fmtPct(m.confidence)}</td>
                                    <td className="num">{m.added_event_ids.length}</td>
                                    <td className="num">{m.score == null ? '—' : m.score.toFixed(2)}</td>
                                    <td className="muted">{m.rationale}</td>
                                    <td><button className="btn" onClick={() => { d.selectDetection(m.detection_id); window.scrollTo({ top: 300, behavior: 'smooth' }); }}>ניתוח</button></td>
                                </tr>
                            ))}</tbody>
                        </table>
                    </div>
                ) : d.loading ? <Loading /> : <EmptyState />}
                {d.mergeLog.length > 500 && <div className="note">מוצגים 500 האחרונים מתוך {fmtNum(d.mergeLog.length)}.</div>}
            </Card>
        </div>
    );
}

function briefDetails(e) {
    const x = e.details || {};
    if (e.event_type === 'CONFIG_CHANGE') return `${x.param}: ${x.old} → ${x.new}${x.user ? ` (${x.user})` : ''}`;
    if (e.event_type === 'CONTENT_CHANGE') return `${x.old_text} → ${x.new_text}`;
    if (e.event_type?.startsWith('LOGIN')) return `${x.user} מ-${x.src_ip} (${x.method || ''})`;
    if (e.event_type === 'NETWORK') return `${x.src_ip} → ${x.dst_ip}:${x.dst_port} · ${x.result} · ${fmtNum(x.bytes_sent)}B`;
    if (e.event_type === 'TRAFFIC_ALERT') return `${x.alert_type} ${x.street} רמה ${x.level}`;
    if (e.event_type === 'POLICE_REPORT') return x.text;
    return [x.status, x.reason, x.error_code, x.message].filter(Boolean).join(' · ');
}

function InvestigationResult({ incident }) {
    const inv = incident.investigation;
    if (!inv) {
        if (incident.detection.verdict === 'fault') {
            return (
                <>
                    <Unavailable>תקלות לא נשלחות לשירות המחקר (מסלול ההתאוששות). להלן ההקשר המינימלי שהבקרה בנתה מהזיהוי ושלחה להתאוששות:</Unavailable>
                    {incident.recovery_context ? <KeyValue rows={[
                        ['רכיב מקור', incident.recovery_context.entry_point],
                        ['רכיבים', incident.recovery_context.affected_components.join(', ')],
                        ['שירותים', incident.recovery_context.affected_services.map(s => label(SERVICE_LABEL, s)).join(', ')],
                        ['חומרה', label(INCIDENT_SEVERITY_LABEL, incident.recovery_context.severity)],
                    ]} /> : <div className="note">עדיין לא נשלח להתאוששות.</div>}
                </>
            );
        }
        return <Unavailable>{incident.status === 'investigating'
            ? 'המחקר עדיין לא הושלם. אם הסטטוס לא משתנה – ייתכן ששירות המחקר נכשל עבור האירוע הזה (ראו לוג השירות).'
            : 'אין תוצאת מחקר לאירוע הזה.'}</Unavailable>;
    }
    return (
        <>
            <KeyValue rows={[
                ['סוג', inv.attack_type],
                ['חומרה', <StatusBadge level={severityLevel(inv.severity)} text={label(INCIDENT_SEVERITY_LABEL, inv.severity)} />],
                inv.confidence != null && ['ביטחון המחקר', fmtPct(inv.confidence)],
                ['נקודת כניסה', inv.entry_point || <span className="muted">לא נקבעה{incident.containment_entry_point_fallback
                    ? ` (לבלימה נשלח ${incident.containment_entry_point_fallback} כחלופה)` : ''}</span>],
                ['רכיבים שנפגעו', inv.affected_components.map(componentShortName).join(', ') || '—'],
                inv.at_risk_components?.length > 0 && ['רכיבים בסיכון', inv.at_risk_components.map(componentShortName).join(', ')],
                ['שירותים שנפגעו', inv.affected_services.map(s => label(SERVICE_LABEL, s)).join(', ') || '—'],
                inv.at_risk_services?.length > 0 && ['שירותים בסיכון', inv.at_risk_services.map(s => label(SERVICE_LABEL, s)).join(', ')],
                inv.emergency_impact && ['השפעה על חירום', `${inv.emergency_impact.status} · ${inv.emergency_impact.reason}${inv.emergency_impact.fallback ? ` · חלופה: ${inv.emergency_impact.fallback}` : ''}`],
            ]} />
            {inv.timeline?.length > 0 && <>
                <div className="section-title">ציר זמן של המחקר</div>
                {inv.timeline.slice(0, 12).map(t => <div className="note" key={t.event_id}>{fmtTime(t.time)} · {t.what}</div>)}
            </>}
            {inv.limitations?.length > 0 && <>
                <div className="section-title">מגבלות המחקר</div>
                {inv.limitations.map((l, i) => <div className="note" key={i}>• {l}</div>)}
            </>}
        </>
    );
}

// מדדים בפועל מול הטווח התקין (EWMA) סביב זמן האירוע, לרכיבים שבאירוע
function IncidentMetrics({ incident }) {
    const index = usePolling(({ signal }) => parserApi.metrics({ signal }), 0);
    const options = useMemo(() => Object.entries(index.data || {}).flatMap(([metric, comps]) =>
        comps.filter(c => incident.components.includes(c)).map(c => ({ value: `${metric}|${c}`, label: `${label(METRIC_LABEL, metric)} · ${componentShortName(c)}` }))),
    [index.data, incident.components]);
    const [choice, setChoice] = useState('');
    const value = choice || options[0]?.value || '';
    const [metric, component] = value.split('|');
    const series = usePolling(({ signal }) => (metric ? parserApi.metricSeries(metric, { component_id: component }, { signal }) : Promise.resolve(null)), 15000, [metric, component]);
    const from = Date.parse(incident.first_event_time) - 5 * 60000, to = Date.parse(incident.last_event_time) + 5 * 60000;
    const points = (series.data?.series?.[0]?.points || []).filter(p => Date.parse(p.t) >= from && Date.parse(p.t) <= to);
    const openEvent = useOpenEvent();
    return (
        <Card className="span-12" title="מדדים בפועל מול טווח תקין סביב האירוע" subtitle="מה-Parser: הערך, הצפוי (EWMA) והטווח התקין, 5 דקות לפני ואחרי הפעילות באירוע"
            actions={options.length > 0 && <Select label="מדד · רכיב" value={value} onChange={setChoice} allLabel={null} options={options} />}>
            {!options.length ? (index.loading ? <Loading /> : <Unavailable>לרכיבים באירוע אין מדדים מספריים ב-Parser.</Unavailable>)
                : points.length ? <ControlChart points={points} label={label(METRIC_LABEL, metric)} height={240}
                    focusTime={snapToRow(points, incident.first_event_time)} onPointClick={p => p.event_id && openEvent(p.event_id)} />
                    : series.loading ? <Loading /> : <EmptyState>אין נקודות בטווח הזמן של האירוע.</EmptyState>}
        </Card>
    );
}

function DetectionView({ detectionId }) {
    const [result, setResult] = useState({ loading: true });
    useEffect(() => {
        const controller = new AbortController();
        loadAnalysis([detectionId], controller.signal)
            .then(r => setResult({ loading: false, ...r }))
            .catch(error => setResult({ loading: false, error }));
        return () => controller.abort();
    }, [detectionId]);
    if (result.loading) return <Loading text="טוען את הניתוח…" />;
    if (result.error) return <ErrorState error={result.error} what="הניתוח" />;
    return (
        <div style={{ display: 'grid', gap: 'var(--gap)' }}>
            {result.record && (
                <Card title={`זיהוי ${detectionId}`} subtitle={`הופעל ע"י האירוע ${result.record.trigger_event_id} · seq ${result.record.seq}`}
                    actions={result.record.incident_id && <a className="btn" href={routeHref('investigation', [result.record.incident_id])}>לאירוע {result.record.incident_id}</a>}>
                    <p style={{ margin: 0, color: 'var(--text-2)' }}>{result.record.detection.reason}</p>
                </Card>
            )}
            <DecisionPanel analysis={result.report}
                analysisState={`הניתוח של ${detectionId} לא שמור בבקרה (${result.tried?.[0]?.reason || 'לא נמצא'}).`} />
        </div>
    );
}
