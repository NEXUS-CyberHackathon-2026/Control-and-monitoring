// מסך הבלימה: החלופות מהבלימה (OPTIONS), המומלצת מסומנת, והמפעיל מאשר → POST /approve
import { useState } from 'react';
import { nameOf } from '../data/assets';
import { RISK, SERVICES, actionText } from '../data/labels';

const RISK_CLASS = { low: 'low', medium: 'mid', high: 'hi' };

export default function ContainPanel({ options, action, onApprove }) {
    const list = options?.options || [];
    const recommended = list.find(o => o.recommended) || list[0];
    // הבחירה שמורה יחד עם מזהה התקרית, כך שתקרית חדשה מתחילה שוב מהחלופה המומלצת
    const [selected, setSelected] = useState({ incident: null, id: null });
    const selectedId = selected.incident === options?.incident_id ? selected.id : null;
    const setSelectedId = id => setSelected({ incident: options?.incident_id, id });
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');
    const opt = list.find(o => o.option_id === selectedId) || recommended;

    const approve = async () => {
        setBusy(true); setError('');
        try { await onApprove(options.incident_id, opt.option_id); }
        catch (e) { setError(e.message); }
        finally { setBusy(false); }
    };

    return (
        <section className="scr" id="contain">
            <h2><span className="t" style={{ fontSize: 24 }}>בלימה</span><small>{action ? 'הבלימה בוצעה' : 'ממתין לאישור צוות ה-SOC'}</small></h2>
            <div className="body">
                {!opt ? <div className="card w1"><div className="pending">ממתין לחלופות מהבלימה</div></div> : <>
                    <div className="card w1">
                        <div className="lbl">{opt === recommended ? 'הצעה לבלימה (מומלצת)' : 'חלופה שנבחרה'}</div>
                        <div className="huge">{actionText(opt.action, opt.target)}</div>
                    </div>
                    <div className="card w2"><div className="lbl">איזה מכשיר נבלום</div><div className="huge">{nameOf(opt.target)} · <span dir="ltr">{opt.target}</span></div></div>
                    <div className="card w3">
                        <div className="lbl">רמת סיכון – עד כמה הבלימה עלולה לגרום נזק</div>
                        <div className="chips">{['low', 'medium', 'high'].map(r => <span key={r} className={opt.risk === r ? RISK_CLASS[r] : ''}>{RISK[r]}</span>)}</div>
                    </div>
                    <div className="card w4">
                        <div className="lbl">השפעה על שירותים – אילו שירותים בעיר ייפגעו בפועל מהבלימה</div>
                        <div className="chips">
                            {opt.service_impact.length === 0
                                ? <span className="okk">אין פגיעה צפויה בשירותים</span>
                                : opt.service_impact.map(s => <span key={s} className="dg">{SERVICES[s] || s}</span>)}
                            {opt.stops_threat === 'full' && <span className="okk">עוצר את התוקף לגמרי</span>}
                        </div>
                    </div>
                    <div className="card w5 decide">
                        <div className="alts">
                            <div className="lbl">חלופות</div>
                            {list.map(o => (
                                <button key={o.option_id} className={`opt${o.option_id === opt.option_id ? ' sel' : ''}`} disabled={Boolean(action)}
                                    onClick={() => setSelectedId(o.option_id)} title={o.reason}>
                                    {o.recommended && '★ '}{actionText(o.action, o.target)}
                                </button>
                            ))}
                        </div>
                        <button className="go" onClick={approve} disabled={busy || Boolean(action)}>
                            {action ? 'בוצע ✓' : busy ? 'שולח…' : 'אישור בלימה'}
                        </button>
                        {error && <div className="err">{error}</div>}
                    </div>
                </>}
                {action?.applied && (
                    <div className="toast" id="cToast"><div>
                        <svg viewBox="0 0 52 52" fill="none" stroke="#fff" strokeWidth="5" strokeLinecap="round" strokeLinejoin="round"><circle cx="26" cy="26" r="23" strokeWidth="3" opacity=".5" /><path d="M14 27l8 8 16-17" /></svg>
                        הבלימה הושלמה בהצלחה<br /><span style={{ fontSize: 20, fontWeight: 600 }}>עוברים להתאוששות</span>
                    </div></div>
                )}
            </div>
        </section>
    );
}
