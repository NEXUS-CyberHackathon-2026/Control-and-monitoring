// תגובה והתאוששות – המלצות בלבד (קריאה בלבד). אין כאן כפתור שמבצע פעולה על רכיבים.
import { useMemo, useState } from 'react';
import { Info } from 'lucide-react';

import { parserApi } from '../api/parserApi';
import { Card, EmptyState, ErrorState, KeyValue, Loading, Select, StatusBadge, Unavailable } from '../components/soc/ui';
import { fmtDateTime, fmtNum, fmtPct } from '../domain/format';
import {
    ACTION_LABEL, COMPONENT_STATUS_LABEL, INCIDENT_SEVERITY_LABEL, METRIC_LABEL, PHASE_LABEL, SERVICE_LABEL,
    STOPS_THREAT_LABEL, VERDICT_LABEL, componentShortName, label,
} from '../domain/labels';
import { buildContainment, buildRecovery } from '../domain/response';
import { LEVELS, componentStatusLevel } from '../domain/status';
import { routeHref } from '../hooks/useHashRoute';
import { useIncidentDetail } from '../hooks/useIncidentDetail';
import { usePolling } from '../hooks/usePolling';
import { incidentsList } from '../store/selectors';
import { useSoc } from '../store/socContext';

const RISK_LEVEL = { low: 'normal', medium: 'warning', high: 'critical' };
const SERVICE_LEVEL = { ok: 'normal', degraded: 'warning', down: 'critical' };

export default function Response({ route }) {
    const { state } = useSoc();
    const incidents = useMemo(() => incidentsList(state), [state]);
    const [pick, setPick] = useState('');
    const selected = route.params[0] || pick || incidents.find(i => i.status !== 'resolved')?.incident_id || incidents[0]?.incident_id;

    return (
        <div className="grid">
            <div className="span-12 banner" style={{ '--c': 'var(--accent)', marginBottom: 0 }}>
                <Info size={18} color="var(--accent)" aria-hidden />
                <div className="grow">
                    <strong>המלצות בלבד – שום פעולה לא בוצעה מהמסך הזה.</strong>
                    {' '}ההמלצות מגיעות משירותי הבלימה וההתאוששות. ביצוע פעולה על רכיב מחייב אישור מפורש (POST /approve בבקרה),
                    {' '}והאפשרות הזו לא זמינה בממשק בשלב הזה.
                </div>
            </div>
            <Card className="span-12" title="בחירת אירוע"
                actions={<Select label="אירוע" value={selected || ''} allLabel={null} onChange={id => { setPick(id); window.location.hash = routeHref('response', [id]); }}
                    options={incidents.map(i => ({ value: i.incident_id, label: `${i.incident_id} · ${label(VERDICT_LABEL, i.detection?.verdict)} · ${label(PHASE_LABEL, i.status)}` }))} />}>
                {!incidents.length && <EmptyState>אין אירועי אבטחה – אין המלצות.</EmptyState>}
            </Card>
            {selected && <ResponseDetail key={selected} incidentId={selected} />}
        </div>
    );
}

function ResponseDetail({ incidentId }) {
    const { state } = useSoc();
    const d = useIncidentDetail(incidentId);
    const overview = usePolling(({ signal }) => parserApi.overview({ signal }), 10000);
    const metricsIndex = usePolling(({ signal }) => parserApi.metrics({ signal }), 30000);
    const incident = d.incident;
    if (d.error && !incident) return <ErrorState error={d.error} what="האירוע" />;
    if (!incident) return <Loading />;

    const detectionSeverity = d.analysis?.report?.severity;
    const containment = buildContainment(incident, d.options, d.actions, detectionSeverity);
    const parserComponents = Object.fromEntries((overview.data?.components || []).map(c => [c.component_id, c]));
    const recovery = buildRecovery(incident, d.recoveries, parserComponents, metricsIndex.data);
    const verdict = incident.detection.verdict;

    return (
        <>
            <Card className="span-12" title={<>{incident.incident_id} · {label(VERDICT_LABEL, verdict)}</>}
                actions={<a className="btn" href={routeHref('investigation', [incident.incident_id])}>לחקירה</a>}>
                <KeyValue rows={[
                    ['שלב', label(PHASE_LABEL, incident.status)],
                    ['חומרה – שירות המחקר', incident.investigation ? label(INCIDENT_SEVERITY_LABEL, incident.investigation.severity) : 'לא נקבעה'],
                    ['חומרה – מנוע הזיהוי', detectionSeverity ? label(INCIDENT_SEVERITY_LABEL, detectionSeverity) : (d.analysis?.loading ? 'טוען…' : 'לא זמין')],
                    ['דחיפות ההמלצה המומלצת', `${containment.urgency.text} (לפי החומרה הגבוהה מבין השתיים)`],
                    ['רכיבים', (incident.components || []).map(c => (
                        <span key={c} style={{ marginInlineEnd: 6 }}>
                            <StatusBadge level={componentStatusLevel(state.components[c]?.status)}
                                text={`${componentShortName(c)}: ${label(COMPONENT_STATUS_LABEL, state.components[c]?.status)}`} />
                        </span>))],
                ]} />
            </Card>

            <Card className="span-7" title="בלימה (Containment)" subtitle="אפשרויות לעצירת האיום ששירות הבלימה הציע – ממוינות: המומלצת קודם">
                {containment.options.length ? (
                    <div className="list">
                        {containment.options.map(o => (
                            <div key={o.option_id} className="alert-item" style={{ '--c': LEVELS[RISK_LEVEL[o.risk] || 'unknown'].color, gridTemplateColumns: '1fr auto' }}>
                                <div>
                                    <h4>{label(ACTION_LABEL, o.action)} · {componentShortName(o.target)}
                                        {' '}{o.recommended && <StatusBadge level="normal" text="מומלץ" />}</h4>
                                    <p>{o.reason}</p>
                                    <div className="meta">
                                        <span>דחיפות: <b>{o.urgency}</b></span>
                                        <span>עוצר את האיום: {label(STOPS_THREAT_LABEL, o.stops_threat)}</span>
                                        <span>סיכון: <StatusBadge level={RISK_LEVEL[o.risk] || 'unknown'} text={o.riskText} /></span>
                                        <span>פגיעה בשירותים: {o.service_impact.length ? o.service_impact.map(s => label(SERVICE_LABEL, s)).join(', ') : 'אין'}</span>
                                        <span className="mono">{o.option_id}</span>
                                    </div>
                                </div>
                                <div className="acts">
                                    {o.executed
                                        ? <StatusBadge level={o.executed.applied ? 'warning' : 'unknown'}
                                            text={o.executed.applied ? `בוצע (אושר ע"י ${o.executed.approved_by})` : 'נשלח – לא הוחל'} />
                                        : <span className="chip">המלצה – לא בוצע</span>}
                                </div>
                            </div>
                        ))}
                    </div>
                ) : <Unavailable>{containment.missingReason}</Unavailable>}
                {incident.containment_entry_point_fallback && (
                    <div className="note">המחקר לא קבע נקודת כניסה; שירות הבלימה קיבל את {incident.containment_entry_point_fallback} כחלופה – שקלו זאת בבחינת ההמלצות.</div>
                )}
                {d.actions.length > 0 && <>
                    <div className="section-title">פעולות שנרשמו בבקרה</div>
                    {d.actions.map(a => <div className="note" key={a.action_id}>{a.action_id} · {label(ACTION_LABEL, a.action)} · {a.target} · {a.applied ? 'הוחל' : 'לא הוחל'} · אושר ע"י {a.approved_by}</div>)}
                </>}
            </Card>

            <Card className="span-5" title="התאוששות (Recovery)" subtitle="הערכת שירות ההתאוששות: מצב כל שירות והצעד הבא">
                {recovery.latest ? (
                    <>
                        <KeyValue rows={[
                            ['מצב כולל', <StatusBadge level={recovery.latest.overall === 'resolved' ? 'normal' : 'warning'}
                                text={recovery.latest.overall === 'resolved' ? 'הושלם (לפי השירות)' : 'בהתאוששות'} />],
                            ['התקדמות', `${recovery.latest.progress_pct}%`],
                            ['הערכות שהתקבלו', recovery.history.length],
                        ]} />
                        {incident.detections_after_resolution > 0 && (
                            <div className="banner" style={{ '--c': LEVELS.warning.color, marginTop: 8 }}>
                                למרות "הושלם", הזיהוי ממשיך ({incident.detections_after_resolution} זיהויים) – ההתאוששות לא אומתה בפועל.
                            </div>
                        )}
                        <div className="section-title">צעדים ובדיקות אימות (לפי סדר עדיפות)</div>
                        <div className="table-wrap" style={{ '--max-h': '260px' }}>
                            <table className="t">
                                <thead><tr><th>#</th><th>שירות</th><th>מצב</th><th>צעד הבא / אימות</th></tr></thead>
                                <tbody>{recovery.steps.map(s => (
                                    <tr key={s.service}><td>{s.priority}</td><td>{label(SERVICE_LABEL, s.service)}</td>
                                        <td><StatusBadge level={SERVICE_LEVEL[s.status] || 'unknown'} text={s.status} /></td>
                                        <td>{s.next_step}</td></tr>
                                ))}</tbody>
                            </table>
                        </div>
                    </>
                ) : <Unavailable>{recovery.missingReason}</Unavailable>}
                {incident.recovery_context && <div className="note">ההקשר שנשלח להתאוששות נבנה מהזיהוי (תקלה – בלי מחקר).</div>}
            </Card>

            <Card className="span-12" title="מדדים למעקב לאישור ההתאוששות" subtitle="המדדים שה-Parser מודד בפועל לרכיבים באירוע, עם הערך האחרון · לחיצה = הגרף באנליטיקה">
                {recovery.monitor.length ? (
                    <div className="chips">{recovery.monitor.map(m => (
                        <a key={`${m.metric}${m.component}`} className="chip" href={routeHref('analytics', [], { metric: m.metric, component: m.component })}>
                            {componentShortName(m.component)} · {label(METRIC_LABEL, m.metric)}: <b>{m.last != null ? fmtNum(m.last) : '—'}</b>
                        </a>
                    ))}</div>
                ) : <Unavailable>{metricsIndex.loading ? 'טוען…' : 'לרכיבים באירוע אין מדדים מספריים ב-Parser.'}</Unavailable>}
                <div className="note">החזרה לטווח התקין בגרף ה-EWMA, יחד עם הפסקת הזיהויים, היא האינדיקציה שההתאוששות הצליחה.
                    {' '}ביטחון הזיהוי האחרון: {fmtPct((incident.latest_detection || incident.detection).confidence)} · עודכן {fmtDateTime(incident.updated_at)}</div>
            </Card>
        </>
    );
}
