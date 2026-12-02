// הדמיית תהליך ההחלטה: חוקים | Random Forest | Isolation Forest → איחוד → החלטה סופית, ולמה מתקפה ולא תקלה.
import { ArrowLeft } from 'lucide-react';

import { buildDecision } from '../../domain/decision';
import { fmtNum, fmtPct } from '../../domain/format';
import { VERDICT_LABEL, label } from '../../domain/labels';
import { LEVELS, verdictLevel } from '../../domain/status';
import { useOpenEvent } from '../../store/uiContext';
import { Card, StatusBadge, Unavailable } from './ui';

const PROB_ORDER = ['attack', 'fault', 'normal'];
const MODE_LABEL = { agree: 'הסכמה', override: 'המודל הכריע', rules_kept: 'החוקים נשמרו', rules_only: 'חוקים בלבד' };
const KIND_LEVEL = { attack_indicator: 'critical', suspicious: 'warning', fault: 'warning', anomaly: 'anomaly' };
const KIND_LABEL = { attack_indicator: 'אינדיקטור התקפי', suspicious: 'חשוד', fault: 'תקלה', anomaly: 'חריגה' };
const SIDE = { attack: ['critical', 'מצביע על מתקפה'], fault: ['warning', 'מצביע על תקלה'], context: ['unknown', 'כללי'] };

export function ProbabilityBars({ probabilities }) {
    return PROB_ORDER.map(k => (
        <div className="prob" key={k}>
            <span>{label(VERDICT_LABEL, k)}</span>
            <div className="track"><div className="fill" style={{ width: `${(probabilities[k] || 0) * 100}%`, '--c': LEVELS[verdictLevel(k)].color }} /></div>
            <span className="val">{fmtPct(probabilities[k], 1)}</span>
        </div>
    ));
}

export default function DecisionPanel({ analysis, analysisState }) {
    const openEvent = useOpenEvent();
    if (!analysis) {
        return (
            <Card title="תהליך ההחלטה של מנוע הזיהוי">
                <Unavailable>{analysisState || 'הניתוח המלא לא זמין לזיהוי הזה.'}</Unavailable>
            </Card>
        );
    }
    const d = buildDecision(analysis);
    return (
        <>
            <Card title="תהליך ההחלטה: שלוש שיטות → החלטה היברידית" subtitle={`זיהוי ${d.detectionId} · חלון ${d.window?.start || ''} – ${d.window?.end || ''}`}>
                <div className="grid">
                    <div className="card span-4" style={{ background: 'var(--surface-2)' }}>
                        <h4 style={{ margin: '0 0 6px' }}>1 · מנוע חוקים</h4>
                        <StatusBadge level={verdictLevel(d.rulesVerdict)} text={label(VERDICT_LABEL, d.rulesVerdict)} />
                        <div className="note">{d.ruleApplied || '—'}</div>
                        <div className="note">ציון חשד: {fmtNum(d.ruleScore)} · אינדיקטורים התקפיים: {d.attackIndicators ?? '—'} · ראיות עצמאיות: {d.independentEvidence ?? '—'}</div>
                        <div className="note">מנועים: {d.engineResults.map(e => `${e.engine} (${e.findings} ממצאים)`).join(' · ')}</div>
                    </div>
                    <div className="card span-4" style={{ background: 'var(--surface-2)' }}>
                        <h4 style={{ margin: '0 0 6px' }}>2 · Random Forest (מסווג)</h4>
                        {d.ml ? <>
                            <ProbabilityBars probabilities={d.ml.probabilities} />
                            <div className="note">הסתברות לכל תוצאה, מ-300 עצים שאומנו על חלונות מתויגים.</div>
                        </> : <Unavailable>{d.mlSkipped || 'המודל לא הופעל'}</Unavailable>}
                    </div>
                    <div className="card span-4" style={{ background: 'var(--surface-2)' }}>
                        <h4 style={{ margin: '0 0 6px' }}>3 · Isolation Forest (חריגות)</h4>
                        {d.ml ? <>
                            <div className="prob">
                                <span>ציון</span>
                                <div className="track"><div className="fill" style={{ width: `${d.ml.anomaly_score * 100}%`, '--c': LEVELS.anomaly.color }} /></div>
                                <span className="val">{d.ml.anomaly_score.toFixed(2)}</span>
                            </div>
                            <div className="note">החלון חריג יותר מ-{fmtPct(d.ml.anomaly_score)} מהחלונות התקינים שהמודל ראה באימון.
                                {' '}מודד "עד כמה חריג", לא "איזה סוג" – לא מבדיל לבד בין תקלה למתקפה.</div>
                        </> : <Unavailable>לא הופעל</Unavailable>}
                    </div>
                </div>
                <div className="banner" style={{ '--c': LEVELS[verdictLevel(d.final)].color, marginTop: 12, marginBottom: 0 }}>
                    <ArrowLeft size={16} aria-hidden />
                    <div className="grow">
                        <strong>החלטה סופית (איחוד): {label(VERDICT_LABEL, d.final)} · ביטחון {fmtPct(d.confidence)}</strong>
                        {' '}<span className="chip">{MODE_LABEL[d.mode]}</span>
                        <div className="note" style={{ color: 'var(--text-2)' }}>{d.explanation}</div>
                    </div>
                    <StatusBadge level={verdictLevel(d.final)} text={label(VERDICT_LABEL, d.final)} />
                </div>
            </Card>

            <Card title="למה מתקפה ולא תקלה (ולהפך)?"
                subtitle="המאפיינים שהכריעו במודל: הערך בחלון מול הממוצע בחלונות תקינים (z), משוקלל בחשיבות המאפיין ביער">
                {d.attackVsFault && (
                    <div className="note" style={{ color: 'var(--text-1)', fontSize: 13, marginBottom: 8 }}>
                        P(מתקפה) = {fmtPct(d.attackVsFault.pAttack, 1)} מול P(תקלה) = {fmtPct(d.attackVsFault.pFault, 1)} ·
                        {' '}משקל המאפיינים: צד המתקפה {fmtNum(d.attackSideWeight, 2)} מול צד התקלה {fmtNum(d.faultSideWeight, 2)}
                    </div>
                )}
                {d.features.length ? (
                    <div className="table-wrap" style={{ '--max-h': '360px' }}>
                        <table className="t">
                            <thead><tr><th>מאפיין</th><th>מצביע על</th><th className="num">ערך בחלון</th><th className="num">ממוצע תקין</th>
                                <th className="num">z</th><th className="num">חשיבות</th><th style={{ width: 160 }}>משקל</th></tr></thead>
                            <tbody>{d.features.map(f => (
                                <tr key={f.feature}>
                                    <td>{f.description} <span className="mono muted">{f.feature}</span></td>
                                    <td><StatusBadge level={SIDE[f.side][0]} text={SIDE[f.side][1]} /></td>
                                    <td className="num">{fmtNum(f.value)}</td><td className="num">{fmtNum(f.normal_mean)}</td>
                                    <td className="num">{f.z > 0 ? '+' : ''}{fmtNum(f.z, 1)}</td>
                                    <td className="num">{fmtNum(f.importance, 3)}</td>
                                    <td><div className="prob" style={{ gridTemplateColumns: '1fr', margin: 0 }}><div className="track">
                                        <div className="fill" style={{ width: `${Math.min(100, (f.weight / Math.max(...d.features.map(x => x.weight))) * 100)}%`, '--c': LEVELS[SIDE[f.side][0]].color }} />
                                    </div></div></td>
                                </tr>
                            ))}</tbody>
                        </table>
                    </div>
                ) : <Unavailable>אין מאפיינים חריגים (z ≥ 2) בחלון הזה{d.mlSkipped ? ' – המודל לא הופעל' : ''}.</Unavailable>}
            </Card>

            <Card title="ראיות מנוע החוקים" subtitle="כל קבוצת ראיות: סוג, מה נמצא, ואילו אירועים תומכים (לחיצה = פתיחת האירוע)">
                {d.evidence.length ? (
                    <div className="list">{d.evidence.map((e, i) => (
                        <div key={i} className="alert-item" style={{ '--c': LEVELS[KIND_LEVEL[e.kind] || 'unknown'].color, gridTemplateColumns: '1fr' }}>
                            <div>
                                <h4><StatusBadge level={KIND_LEVEL[e.kind] || 'unknown'} text={KIND_LABEL[e.kind] || e.kind} /> {e.description}</h4>
                                <div className="meta"><span className="mono">{e.type}</span><span>מנועים: {e.engines.join(', ')}</span>
                                    <span>משקל {fmtNum(e.weight)}</span><span>רכיבים: {e.components.join(', ')}</span></div>
                                {e.supporting?.length > 0 && <details><summary className="note">{e.supporting.length} ממצאים תומכים</summary>
                                    <ul style={{ margin: '4px 0', paddingInlineStart: 18, fontSize: 12, color: 'var(--text-2)' }}>
                                        {e.supporting.slice(0, 30).map((s, j) => <li key={j}>{s}</li>)}</ul></details>}
                                <div className="chips" style={{ marginTop: 6 }}>{e.event_ids.slice(0, 40).map(id =>
                                    <button key={id} className="chip mono" onClick={() => openEvent(id)}>{id}</button>)}
                                    {e.event_ids.length > 40 && <span className="chip">+{e.event_ids.length - 40}</span>}</div>
                            </div>
                        </div>
                    ))}</div>
                ) : <Unavailable>מנוע החוקים לא מצא ראיות בחלון הזה.</Unavailable>}
                {d.entryPoint && <div className="note">נקודת כניסה אפשרית (חוקים): {d.entryPoint.component_id} – {d.entryPoint.reason}</div>}
                {d.missing.length > 0 && <div className="note">מידע חסר: {d.missing.join(' · ')}</div>}
                {d.context.length > 0 && <>
                    <div className="section-title">הקשר חיצוני (משטרה / Waze / מד"א)</div>
                    {d.context.slice(0, 12).map(c => <div className="note" key={c.event_id}>
                        <span className="chip">{c.role}</span> {c.description} {c.counted_as_evidence ? '(נספר כראיה)' : '(לא נספר כראיה)'}</div>)}
                </>}
            </Card>
        </>
    );
}
