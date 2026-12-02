// NEXUS – מסך הבקרה. העיצוב לפי "NEXUS – הדמיה ורוד", הנתונים חיים מהבקרה (WebSocket).
// המסך עובר בין 4 מצבים לפי סטטוס התקרית: ניטור → מחקר → מחקר+בלימה → התאוששות
import { useEffect, useMemo, useRef, useState } from 'react';
import logoSvg from './assets/nexus-logo.svg?raw';
import { assets } from './data/assets';
import { useNexus, GRAPHS } from './hooks/useNexus';
import MonitorCard from './components/MonitorCard';
import CityMap from './components/CityMap';
import { EventList, Side } from './components/SidePanels';
import ResearchPanel from './components/ResearchPanel';
import ContainPanel from './components/ContainPanel';
import RecoverPanel from './components/RecoverPanel';
import './App.css';

const SHOW_RESOLVED_MS = 8000;   // כמה זמן מסך ההתאוששות נשאר אחרי שהתקרית נסגרה

// המסך מצויר ברוחב 1920 ומוקטן/מוגדל לגודל החלון (כמו בהדמיה)
function useFit(innerRef, stageRef) {
    useEffect(() => {
        const inner = innerRef.current, stage = stageRef.current;
        const fit = () => {
            const w = inner.clientWidth, h = inner.clientHeight, k = w / 1920;
            stage.style.width = `${w / k}px`;
            stage.style.height = `${h / k}px`;
            stage.style.transform = `scale(${k})`;
        };
        const ro = new ResizeObserver(fit);
        ro.observe(inner);
        fit();
        return () => ro.disconnect();
    }, [innerRef, stageRef]);
}

function useClock() {
    const [now, setNow] = useState(() => new Date());
    useEffect(() => { const t = setInterval(() => setNow(new Date()), 1000); return () => clearInterval(t); }, []);
    return now;
}

export default function App() {
    const nexus = useNexus();
    const { incidents, investigations, options, actions, recovery, components, series } = nexus;
    const innerRef = useRef(null), stageRef = useRef(null);
    useFit(innerRef, stageRef);
    const now = useClock();


    const all = useMemo(() => Object.values(incidents).sort((a, b) => a.created_at.localeCompare(b.created_at)), [incidents]);
    const open = all.filter(i => i.status !== 'resolved');
    const attacks = all.filter(i => i.detection.verdict === 'attack');
    const focus = [...attacks].reverse().find(i => i.status !== 'resolved')
        || [...attacks].reverse().find(i => i.resolved_at && now - i.resolved_at < SHOW_RESOLVED_MS);
    const fid = focus?.incident_id;
    const inv = fid && (investigations[fid] || focus.investigation);
    const act = fid && actions[fid];

    // באנר + הבהוב בשניות הראשונות של תקרית תקיפה חדשה
    const bannerOn = Boolean(focus && focus.status !== 'resolved' && focus.seen_at && now - focus.seen_at < 2600);

    // איזה מסך מוצג
    let screen = 'main';
    if (focus) {
        const justContained = act && now - act.received_at < 2600;   // מציגים את הודעת ההצלחה לפני מעבר להתאוששות
        if (justContained && options[fid]) screen = 'contain';
        else if (focus.status === 'recovering' || focus.status === 'resolved') screen = 'recover';
        else if (focus.status === 'containing' && options[fid]) screen = 'contain';
        else screen = 'research';
    }
    const wallClass = { main: '', research: 'split', contain: 'split quarters', recover: 'split' }[screen];

    // רשימת אירועי חריגה: הראיות של כל התקריות הפתוחות
    const anomalyEvents = useMemo(() => {
        const map = new Map();
        open.forEach(i => i.events.forEach(e => map.set(e.event_id, e)));
        return [...map.values()].sort((a, b) => b.time.localeCompare(a.time)).slice(0, 14);
    }, [open]);
    const evColor = inv ? 'red' : open.length ? 'orange' : 'ok';

    // רכיבים לפי מצב
    const investigated = inv ? [inv.entry_point, ...(inv.affected_components || [])].filter(Boolean) : [];
    // רכיבים בתקרית פתוחה שעוד לא נבלמה
    const inOpen = new Set(open.filter(i => !actions[i.incident_id]).flatMap(i => i.detection.components));
    const hot = assets.map(a => a.component_id).filter(id => inOpen.has(id) || investigated.includes(id) || (components[id] && components[id] !== 'ok'));
    const health = { green: 0, orange: 0, red: 0 };
    assets.forEach(({ component_id: id }) => {
        if (investigated.includes(id) && !act && focus?.status !== 'resolved') health.red++;
        else if (inOpen.has(id) || (components[id] && components[id] !== 'ok')) health.orange++;
        else health.green++;
    });
    const isolated = Object.keys(components).filter(id => components[id] === 'isolated');
    const down = Object.keys(components).filter(id => components[id] === 'down');
    const arcs = inv?.entry_point ? (inv.affected_components || []).filter(c => c !== inv.entry_point).map(c => [inv.entry_point, c]) : [];

    return (
        <div id="outer"><div id="inner" ref={innerRef}>
            <div id="flash" key={`f${fid}`} className={bannerOn ? 'on' : ''} />
            <div id="banner" className={bannerOn ? 'on' : ''}>
                <svg viewBox="0 0 24 24" fill="none" stroke="#fff" strokeWidth="2.4" strokeLinejoin="round"><path d="M12 3 2 21h20L12 3Z" /><path d="M12 10v5M12 18h.01" /></svg>
                זוהתה חריגה – נפתח מחקר
            </div>
            <div id="stage" ref={stageRef}>
                <header>
                    <span dangerouslySetInnerHTML={{ __html: logoSvg }} />
                    <div className="clock">
                        <span className={`conn${nexus.connected ? ' on' : ''}`} title={nexus.connected ? 'מחובר לבקרה' : 'אין חיבור לבקרה'} />
                        {now.toLocaleTimeString('he-IL', { hour12: false })}
                    </div>
                </header>
                <div id="wall" className={wallClass}>
                    <section className="scr" id="main">
                        <div id="graphs">
                            {GRAPHS.map((g, i) => <MonitorCard key={g.k} graph={g} points={series[g.k]} tick={series.tick} delay={i * .06} />)}
                        </div>
                        <div id="lower">
                            <CityMap hot={hot} arcs={arcs} />
                            <EventList events={anomalyEvents} color={evColor} />
                            <Side health={health} isolated={isolated} down={down} />
                        </div>
                    </section>
                    <div id="right" className={screen === 'recover' ? 'hide' : ''}>
                        {focus && <ResearchPanel incident={focus} investigation={inv} />}
                        {focus && <ContainPanel options={options[fid]} action={act} onApprove={nexus.approve} />}
                    </div>
                    {screen === 'recover' && <RecoverPanel recovery={recovery[fid]} components={components} incident={focus} />}
                </div>
            </div>
        </div></div>
    );
}
