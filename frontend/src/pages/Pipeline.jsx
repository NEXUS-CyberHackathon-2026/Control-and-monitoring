// תהליך הזיהוי: כל השלבים שאירוע עובר, מהקליטה ועד ההחלטה והטיפול – עם הקלט, הפלט, הסטטוס והראיות של כל שלב.
import { useEffect, useMemo, useState } from 'react';
import { ArrowLeft } from 'lucide-react';

import { controlApi } from '../api/controlApi';
import { ProbabilityBars } from '../components/soc/DecisionPanel';
import { Card, EmptyState, ErrorState, Loading, StatusBadge, Unavailable } from '../components/soc/ui';
import { buildDecision } from '../domain/decision';
import { fmtPct, fmtTime } from '../domain/format';
import { EVENT_TYPE_LABEL, VERDICT_LABEL, componentShortName, label } from '../domain/labels';
import { STAGE_STATUS, buildStages } from '../domain/pipeline';
import { LEVELS, verdictLevel } from '../domain/status';
import { routeHref } from '../hooks/useHashRoute';
import { useAnomalies } from '../store/anomalyContext';
import { eventsList } from '../store/selectors';
import { useSoc } from '../store/socContext';
import { useOpenEvent } from '../store/uiContext';

export default function Pipeline({ route }) {
    const { state } = useSoc();
    const eventId = route.params[0];
    const recent = useMemo(() => eventsList(state).slice(-400).reverse(), [state]);
    const interesting = recent.filter(e => {
        const id = state.detections.byTrigger[e.event_id];
        return id && state.detections.byId[id].detection.verdict !== 'normal';
    }).slice(0, 8);
    return (
        <div className="grid">
            <Card className="span-12" title="בחירת אירוע למעקב"
                subtitle="בחרו אירוע (או פתחו מפאנל האירוע: 'הצגת כל השלבים'). מוצגים אירועים אחרונים שהפעילו החלטת attack/fault">
                <div className="chips">
                    {interesting.map(e => (
                        <a key={e.event_id} className="chip" href={routeHref('pipeline', [e.event_id])}>
                            {fmtTime(e.time)} · {componentShortName(e.component_id || e.source)} · {label(EVENT_TYPE_LABEL, e.event_type)}
                            {' '}· {label(VERDICT_LABEL, state.detections.byId[state.detections.byTrigger[e.event_id]].detection.verdict)}
                        </a>
                    ))}
                    {recent[0] && <a className="chip" href={routeHref('pipeline', [recent[0].event_id])}>האירוע האחרון ({recent[0].event_id})</a>}
                </div>
                {!recent.length && <EmptyState>עדיין לא התקבלו אירועים.</EmptyState>}
            </Card>
            {eventId ? <EventPipeline key={eventId} eventId={eventId} /> : null}
            <HowItFits />
        </div>
    );
}

function EventPipeline({ eventId }) {
    const { state } = useSoc();
    const openEvent = useOpenEvent();
    const { anomalies } = useAnomalies();
    const [data, setData] = useState({ loading: true });
    // טעינה מחדש כשהאירוע המקושר מתקדם שלב (מחקר הסתיים, התאוששות…)
    const triggered = state.detections.byId[state.detections.byTrigger[eventId]];
    const incidentStatus = triggered?.incident_id ? state.incidents[triggered.incident_id]?.status : null;

    useEffect(() => {
        const controller = new AbortController();
        const signal = controller.signal;
        (async () => {
            const ev = await controlApi.event(eventId, { signal });
            if (ev.notFound) return setData({ loading: false, notFound: true });
            const record = ev.data.detection;
            let report = null, incident = null, mergeEntry = null, options = null, recoveries = [];
            if (record) {
                const analysis = await controlApi.detectionAnalysis(record.detection.detection_id, { signal });
                report = analysis.notFound ? null : analysis.data.analysis;
                const incidentId = record.incident_id;
                if (incidentId) {
                    const inc = await controlApi.incident(incidentId, { signal });
                    incident = inc.notFound ? null : inc.data;
                    for (let offset = 0; !mergeEntry && offset < 20000; offset += 1000) {
                        const page = await controlApi.incidentDetections(incidentId, { offset, limit: 1000 }, { signal });
                        mergeEntry = page.items.find(m => m.detection_id === record.detection.detection_id) || null;
                        if (!page.has_more) break;
                    }
                    const opt = await controlApi.incidentOptions(incidentId, { signal });
                    options = opt.notFound ? null : opt.data;
                    recoveries = await controlApi.incidentRecovery(incidentId, { signal });
                }
            }
            setData({ loading: false, event: ev.data.event, seq: ev.data.seq, record, report, incident, mergeEntry, options, recoveries });
        })().catch(error => !signal.aborted && setData({ loading: false, error }));
        return () => controller.abort();
    }, [eventId, incidentStatus]);

    if (data.loading) return <div className="span-12"><Loading text="טוען את שלבי העיבוד…" /></div>;
    if (data.notFound) return <div className="span-12"><ErrorState error={{ detail: `האירוע ${eventId} לא נמצא בבקרה` }} what="האירוע" /></div>;
    if (data.error) return <div className="span-12"><ErrorState error={data.error} what="שלבי העיבוד" /></div>;

    const parserAnomalies = (anomalies.data || []).filter(a => a.event_id === eventId);
    const stages = buildStages({ ...data, parserAnomalies });
    const decision = buildDecision(data.report);
    return (
        <>
            <Card className="span-12" title={`האירוע ${eventId} · ${label(EVENT_TYPE_LABEL, data.event.event_type)} · ${componentShortName(data.event.component_id || data.event.source)}`}
                subtitle={`${data.event.time} · seq ${data.seq}`}
                actions={<>
                    <button className="btn" onClick={() => openEvent(eventId)}>פרטי האירוע</button>
                    {data.record?.analysis_available && <a className="btn" href={routeHref('investigation', ['det', data.record.detection.detection_id])}>פירוק ההחלטה</a>}
                    {data.incident && <a className="btn primary" href={routeHref('investigation', [data.incident.incident_id])}>לאירוע {data.incident.incident_id}</a>}
                </>}>
                <div className="steps">
                    {stages.map(s => <div key={s.id} className={`step ${s.status === 'done' ? 'done' : s.status === 'pending' || s.status === 'failed' ? 'now' : ''}`}>{s.title}</div>)}
                </div>
                {data.record && !data.report && <div className="note" style={{ marginTop: 8 }}>
                    הניתוח המלא של הזיהוי הזה לא שמור (מגבלת שמירה בבקרה) – שלבי המודל והחוקים מוצגים כ"אין מידע שמור"; התוצאה הסופית ידועה.</div>}
            </Card>

            {decision?.ml && (
                <Card className="span-12" title="איך שלוש השיטות מגיעות להחלטה אחת" subtitle="הערכים האמיתיים של החלון הזה">
                    <div className="grid" style={{ alignItems: 'stretch' }}>
                        <MiniBox title="חוקים" level={verdictLevel(decision.rulesVerdict)} className="span-3">
                            <StatusBadge level={verdictLevel(decision.rulesVerdict)} text={label(VERDICT_LABEL, decision.rulesVerdict)} />
                            <div className="note">{decision.ruleApplied}</div>
                        </MiniBox>
                        <MiniBox title="Random Forest" level={verdictLevel(decision.ml.verdict)} className="span-3">
                            <ProbabilityBars probabilities={decision.ml.probabilities} />
                        </MiniBox>
                        <MiniBox title="Isolation Forest" level="anomaly" className="span-2">
                            <div style={{ fontSize: 22, fontWeight: 700 }}>{decision.ml.anomaly_score.toFixed(2)}</div>
                            <div className="note">ציון חריגות (תומך, לא מכריע סוג)</div>
                        </MiniBox>
                        <div className="span-1" style={{ display: 'grid', placeItems: 'center', gridColumn: 'span 1' }}><ArrowLeft size={26} color="var(--text-3)" /></div>
                        <MiniBox title="איחוד → החלטה" level={verdictLevel(decision.final)} className="span-3">
                            <StatusBadge level={verdictLevel(decision.final)} text={`${label(VERDICT_LABEL, decision.final)} · ${fmtPct(decision.confidence)}`} />
                            <div className="note">{decision.explanation}</div>
                        </MiniBox>
                    </div>
                </Card>
            )}

            <Card className="span-12" title="השלבים בפועל" subtitle="מטרה · קלט · פלט · סטטוס · ראיות/מאפיינים שנוצרו בשלב">
                {stages.map((s, i) => {
                    const [level, text] = STAGE_STATUS[s.status];
                    return (
                        <div className="stage" key={s.id} style={{ '--c': LEVELS[level].color }}>
                            <div className="num">{i + 1}</div>
                            <div>
                                <h4>{s.title} <span className="chip mono">{s.service}</span> <StatusBadge level={level} text={text} /></h4>
                                <div className="purpose">{s.purpose}</div>
                                <div className="io">
                                    <div><b>קלט</b>{s.input}</div>
                                    <div><b>פלט</b>{s.output}</div>
                                </div>
                                {s.evidence.length > 0 && <ul style={{ margin: '6px 0 0', paddingInlineStart: 18, fontSize: 12, color: 'var(--text-2)' }}>
                                    {s.evidence.map((e, j) => <li key={j}>{e}</li>)}</ul>}
                            </div>
                        </div>
                    );
                })}
            </Card>
        </>
    );
}

const MiniBox = ({ title, level, className, children }) => (
    <div className={`card ${className}`} style={{ background: 'var(--surface-2)', borderTop: `3px solid ${LEVELS[level]?.color}` }}>
        <h4 style={{ margin: '0 0 6px', fontSize: 13 }}>{title}</h4>{children}
    </div>
);

function HowItFits() {
    return (
        <Card className="span-12" title="איך שלוש שיטות הזיהוי עובדות יחד" subtitle="קבוע – מתאר את הקוד (Identification/detection/engine)">
            <div className="grid">
                <div className="span-4"><b>מנוע חוקים</b><div className="note">ארבעה מנועים (תנועה רוחבית, חריגות, תקלות, קורלציה) מול baseline ו-assets; ממצאים מקובצים לאשכולות, הקשר חיצוני מחזק או מסביר, וכלל החלטה קובע normal/fault/attack. שקוף ומוסבר, אבל קשיח.</div></div>
                <div className="span-4"><b>Random Forest</b><div className="note">מסווג מפוקח על 57 מאפייני חלון שמקודדים "כוונה" (מקור חיצוני, ניצול הזדהות, שינוי לא בטיחותי) מול "פיזיקה" (timeouts, קודי שגיאה, ירידה במדדים). נותן הסתברות לכל תוצאה.</div></div>
                <div className="span-4"><b>Isolation Forest</b><div className="note">אומן רק על חלונות תקינים; מודד כמה החלון חריג – גם לתרחיש שלא נראה באימון. לבד הוא לא מבדיל בין תקלה למתקפה, ולכן משמש כאות תומך.</div></div>
                <div className="span-12"><Unavailable>
                    <b>איחוד (late fusion):</b> אם החוקים והמודל מסכימים – הביטחון משולב 1−(1−p₁)(1−p₂). אם לא מסכימים והמודל בטוח (≥60%) – תוצאת המודל, עם הראיות של המאפיינים שהכריעו.
                    {' '}אם המודל לא בטוח – החלטת החוקים נשמרת והביטחון יורד. בחלון עם פחות מ-100 אירועים המודל לא מופעל (מחוץ להתפלגות האימון).
                </Unavailable></div>
            </div>
        </Card>
    );
}
