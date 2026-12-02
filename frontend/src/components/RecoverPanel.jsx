// מסך ההתאוששות: התקדמות, סדר עדיפויות (RECOVERY) ומצב הרכיבים (component_status)
import { assets } from '../data/assets';
import { SERVICES, STATUS } from '../data/labels';

export default function RecoverPanel({ recovery, components, incident }) {
    const pct = recovery?.progress_pct ?? 0;
    const resolved = recovery?.overall === 'resolved' || incident?.status === 'resolved';
    const services = [...(recovery?.services || [])].sort((a, b) => a.priority - b.priority);
    const pending = services.filter(s => s.status !== 'ok');
    // רכיבים שעוד לא חזרו למצב תקין (למשל mgmt-01 שבודד בבלימה)
    const notOk = assets.filter(a => (components[a.component_id] || 'ok') !== 'ok');
    const steps = [
        ...pending.map(s => s.next_step),
        ...notOk.map(a => `להחזיר את ${a.component_id} (${STATUS[components[a.component_id]] || components[a.component_id]}) לפעולה רגילה אחרי בדיקה`),
    ];
    const proposal = steps.length ? steps.join(' · ') : (recovery ? 'כל השירותים והרכיבים חזרו לפעול.' : 'ממתין להערכת ההתאוששות');

    return (
        <section className="scr" id="recover">
            <h2><span className="t" style={{ fontSize: 24 }}>התאוששות</span></h2>
            <div className="body">
                <div className="card prog">
                    <b style={{ fontSize: 18 }}>מצב התקדמות ההתאוששות</b>
                    <div className="track"><div className="fill" style={{ width: `${pct}%` }} /></div>
                    <div className="pct">{pct}%</div>
                </div>
                <div className="prop">
                    <div className="card"><div className="lbl">הצעה להתאוששות</div><div className="v">{proposal}</div></div>
                    {resolved
                        ? <div className="card done">ההתאוששות הושלמה בהצלחה</div>
                        : <div className="card"><div className="lbl">הודעה</div><div className="pending">תופיע כשכל השירותים יחזרו לפעול</div></div>}
                </div>
                <div className="cols">
                    <div><h3>סדר עדיפויות להתאוששות</h3><div className="list">
                        {services.map((s, i) => (
                            <div className="card sm item pop" style={{ '--d': `${.15 + i * .09}s` }} key={s.service}>
                                <span className="nm">{s.priority}</span>
                                <div><div className="n">{SERVICES[s.service] || s.service}</div><div className="why">{s.next_step}</div></div>
                                <div className="id">{STATUS[s.status] || s.status}</div>
                            </div>
                        ))}
                    </div></div>
                    <div><h3>מצב הרכיבים</h3><div className="list">
                        {assets.map((a, i) => {
                            const st = components[a.component_id] || 'ok';
                            const ok = st === 'ok';
                            return (
                                <div className={`card sm item pop${ok ? '' : ' cur'}`} style={{ '--d': `${.25 + i * .09}s` }} key={a.component_id}>
                                    <span className="nm">{i + 1}</span>
                                    <div><div className="n">{a.name}</div><div className="id">{a.component_id}</div></div>
                                    <div className="st"><span className={`g1${ok ? ' on' : ''}`}>תקין</span>{!ok && <span className="r1 on">{STATUS[st] || st}</span>}</div>
                                </div>
                            );
                        })}
                    </div></div>
                </div>
            </div>
        </section>
    );
}
