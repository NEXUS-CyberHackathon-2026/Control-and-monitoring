// מסך המחקר: מתמלא מהזיהוי (detection) ואחר כך מתוצאת המחקר (investigation)
import Typed from './Typed';
import { assetById, nameOf } from '../data/assets';
import { ATTACK_TYPES, SEVERITY, ZONES, dateTime, describeEvent } from '../data/labels';

export default function ResearchPanel({ incident, investigation }) {
    const det = incident?.detection;
    const entry = investigation?.entry_point || det?.components?.[0];
    const first = incident?.events?.[0];
    const done = Boolean(investigation);
    const cls = (base, ok) => `${base}${ok ? '' : ' scan'}`;

    // מה נפגע: נקודת הכניסה + הרכיבים שהמחקר מצא, ולכל אחד האירוע האחרון שלו
    const damaged = done ? [...new Set([investigation.entry_point, ...(investigation.affected_components || [])].filter(Boolean))] : [];
    // מה קרה לרכיב: עדיפות לשינוי שהתוקף עשה (הגדרות / תוכן), אחרת האירוע האחרון שלו
    const lastEvent = id => {
        const evs = [...(incident?.events || [])].reverse().filter(e => e.component_id === id && e.source === 'city_system');
        return evs.find(e => e.event_type === 'CONFIG_CHANGE' || e.event_type === 'CONTENT_CHANGE') || evs[0];
    };
    const sev = SEVERITY[investigation?.severity];

    return (
        <section className="scr" id="research">
            <h2><span className="t" style={{ fontSize: 24 }}>מחקר</span><small className={done ? '' : 'dots'}>{done ? 'המחקר הושלם' : 'המחקר מתבצע'}</small></h2>
            <div className="body">
                <div className={cls('card compname', entry)} id="cName">
                    <div className="lbl">שם הרכיב</div>
                    <div className="n">{entry ? <Typed text={nameOf(entry)} /> : '—'}</div>
                    <div className="id">{entry}</div>
                </div>
                <div className="stat">
                    <div className={cls('card', det)} id="cStat">
                        <div className="lbl">סטטוס</div>
                        {det ? <div className="badge">{det.verdict === 'attack' ? 'מתקפה' : 'תקלה'}</div> : <div className="pending">בבדיקה</div>}
                    </div>
                    <div className={cls('card', first)} id="cWhen">
                        <div className="lbl">זמן ומיקום האירוע</div>
                        <div className="v">{first ? <Typed text={`${dateTime(first.time)} · ${ZONES[assetById[entry]?.zone] || ''}`} /> : '—'}</div>
                    </div>
                </div>
                <div className={cls('card damage', done)} id="cDamage">
                    <div className="lbl">מה הנזק שנגרם – היקף התקיפה</div>
                    {done ? (
                        <div>
                            <div className="big">{damaged.length} רכיבים נפגעו</div>
                            <ul>{damaged.map((id, i) => {
                                const ev = lastEvent(id);
                                const what = id === investigation.entry_point ? 'נקודת הכניסה – בשליטת התוקף' : (ev ? describeEvent(ev) : 'הושפע');
                                return <li key={id} style={{ animationDelay: `${.2 + i * .12}s` }}>{nameOf(id)} <b dir="ltr">{id}</b> – {what}</li>;
                            })}</ul>
                        </div>
                    ) : <div className="pending">ממתין לממצאים</div>}
                </div>
                <div className={cls('card sev', sev)} id="cSev">
                    <div className="lbl">חומרת האירוע</div>
                    <div className="scale">
                        <div className="bar" />
                        <span className="tk" style={{ right: 0 }}>1 · הכי נמוך</span>
                        <span className="tk" style={{ left: 0 }}>5 · הכי גבוה</span>
                        <div className="mk" style={{ right: sev ? `${(sev - 1) * 25}%` : 0 }}>{sev ?? '?'}</div>
                    </div>
                </div>
                <div className={cls('card evid', det?.reason)} id="cEvid">
                    <div className="lbl">ראיות (Correlation)</div>
                    {det?.reason ? <div title={det.reason}><Typed text={det.reason} ms={8} /></div> : <div className="pending">ממתין לממצאים</div>}
                </div>
                <div className={cls('card atype', done)} id="cType">
                    <div className="lbl">סוג התקיפה</div>
                    <div className={`v${done ? '' : ' pending'}`}>{done ? <Typed text={ATTACK_TYPES[investigation.attack_type] || investigation.attack_type} ms={30} /> : '—'}</div>
                </div>
            </div>
        </section>
    );
}
