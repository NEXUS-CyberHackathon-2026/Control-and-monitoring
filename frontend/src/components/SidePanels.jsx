// רשימת אירועי חריגה + רציפות תפקודית + רכיבים מבודדים / לא פעילים
import { useEffect, useRef, useState } from 'react';
import { assets } from '../data/assets';
import { describeEvent, hhmmss } from '../data/labels';

const COLORS = { ok: 'var(--ok)', orange: 'var(--warn)', red: 'var(--bad)' };

export function EventList({ events, color }) {
    return (
        <div className="card" id="events">
            <div className="t">רשימת אירועי חריגה</div>
            <div id="evlist">
                {events.length === 0 ? (
                    <div className="empty"><div>
                        <svg viewBox="0 0 48 48" fill="none" stroke="#1e6b35" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round"><path d="M24 4 8 10v12c0 10 7 18 16 22 9-4 16-12 16-22V10L24 4Z" /><path d="m17 24 5 5 9-10" /></svg>
                        אין אירועי חריגה
                    </div></div>
                ) : events.map(e => (
                    <div className="ev" key={e.event_id}>
                        <i style={{ background: COLORS[color] }} />
                        <div><span className="tm">{hhmmss(e.time)}</span> · <code>{e.component_id ?? e.source}</code><div>{describeEvent(e)}</div></div>
                    </div>
                ))}
            </div>
        </div>
    );
}

// מספר שעולה/יורד בהנפשה
function Count({ value }) {
    const [shown, setShown] = useState(value);
    const [bump, setBump] = useState(false);
    const from = useRef(value);
    useEffect(() => {
        if (from.current === value) return;
        const start = from.current, t0 = performance.now();
        setBump(true);
        let raf;
        const f = t => {
            const p = Math.min(1, (t - t0) / 600);
            setShown(Math.round(start + (value - start) * p));
            if (p < 1) raf = requestAnimationFrame(f); else { from.current = value; setBump(false); }
        };
        raf = requestAnimationFrame(f);
        return () => cancelAnimationFrame(raf);
    }, [value]);
    return <div className={`num${bump ? ' bump' : ''}`}>{shown}</div>;
}

export function Side({ health, isolated, down }) {
    const TOTAL = assets.length;
    const { green, orange, red } = health;
    const seg = [[green, '#1e6b35'], [orange, '#ff8019'], [red, '#ff1a1a']];
    let off = 25;
    return (
        <div className="side">
            <div className="card" id="cont">
                <div className="t">רציפות תפקודית</div>
                <div id="donutwrap">
                    <svg id="donut" viewBox="0 0 42 42">
                        <circle cx="21" cy="21" r="15.9" fill="none" stroke="#ffffff55" strokeWidth="6" />
                        {seg.map(([v, c]) => {
                            const p = v / TOTAL * 100;
                            const el = <circle key={c} cx="21" cy="21" r="15.9" fill="none" stroke={c} strokeWidth="6" strokeDasharray={`${p} ${100 - p}`} strokeDashoffset={off} />;
                            off -= p;
                            return el;
                        })}
                        <text x="21" y="23.5" textAnchor="middle" fontSize="7" fontWeight="900" fill="#1f2328">{green}/{TOTAL}</text>
                    </svg>
                    <div className="legend" id="legend">
                        <div><i style={{ background: '#1e6b35' }} /><span><b>{green}</b> תקין (כולל רכיבים שהתאוששו)</span></div>
                        <div><i style={{ background: '#ff8019' }} /><span><b>{orange}</b> חריג שעוד לא עבר מחקר (לא ידוע או אנומליה)</span></div>
                        <div><i style={{ background: '#ff1a1a' }} /><span><b>{red}</b> לא תקין – עבר מחקר ועוד לא עבר בלימה</span></div>
                    </div>
                </div>
            </div>
            <div className="card pillc"><div className="t">רכיבים<br />מבודדים</div><div><Count value={isolated.length} /><div className="ids">{isolated.join(', ')}</div></div></div>
            <div className="card pillc"><div className="t">רכיבים<br />שאינם פעילים</div><div><Count value={down.length} /><div className="ids">{down.join(', ')}</div></div></div>
        </div>
    );
}
