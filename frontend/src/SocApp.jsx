// אפליקציית ה-SOC: מעטפת, ניווט, מצב חיבור, התראות קופצות וניתוב למסכים. נתונים אמיתיים בלבד.
import { useCallback, useEffect, useMemo, useState } from 'react';
import {
    Activity, Bell, GitBranch, LayoutDashboard, LifeBuoy, RefreshCw, Search, Shield, ShieldAlert, X,
} from 'lucide-react';

import EventDrawer from './components/soc/EventDrawer';
import { StatusBadge } from './components/soc/ui';
import { fmtAgo, fmtDateTime } from './domain/format';
import { VERDICT_LABEL, componentShortName } from './domain/labels';
import { LEVELS, systemStatus } from './domain/status';
import { useAlerts } from './hooks/useAlerts';
import { useConnectionStatus } from './hooks/useConnectionStatus';
import { routeHref, useHashRoute } from './hooks/useHashRoute';
import Alerts from './pages/Alerts';
import Analytics from './pages/Analytics';
import Investigation from './pages/Investigation';
import LiveMonitor from './pages/LiveMonitor';
import Overview from './pages/Overview';
import Pipeline from './pages/Pipeline';
import Response from './pages/Response';
import { AnomalyProvider } from './store/AnomalyProvider';
import { SocDataProvider } from './store/SocDataProvider';
import { componentsList, incidentsList } from './store/selectors';
import { useSoc } from './store/socContext';
import { EventDrawerContext } from './store/uiContext';
import './styles/soc.css';

const PAGES = [
    { id: 'overview', label: 'תמונת מצב', icon: LayoutDashboard, component: Overview },
    { id: 'live', label: 'ניטור חי', icon: Activity, component: LiveMonitor },
    { id: 'alerts', label: 'מרכז התראות', icon: Bell, component: Alerts },
    { id: 'investigation', label: 'חקירת אירועים', icon: Search, component: Investigation },
    { id: 'analytics', label: 'אנליטיקה', icon: Activity, component: Analytics },
    { id: 'response', label: 'תגובה והתאוששות', icon: LifeBuoy, component: Response },
    { id: 'pipeline', label: 'תהליך הזיהוי', icon: GitBranch, component: Pipeline },
];


function ConnectionIndicator() {
    const { state, actions } = useSoc();
    const c = useConnectionStatus();
    return (
        <div className="conn" title={c.syncError ? `שגיאת השלמה: ${c.syncError}` : ''}>
            <span className={`dot ${c.level === 'normal' ? 'pulse' : ''}`} style={{ '--c': LEVELS[c.level].color }} />
            <b>{c.text}</b>
            <span className="muted">עדכון אחרון: {c.lastMessageAt ? `${fmtAgo(c.lastMessageAt, c.now)}` : '—'}</span>
            {c.reconnects > 0 && <span className="muted">· {c.reconnects} חיבורים מחדש</span>}
            {state.connection.sync === 'error' && <span style={{ color: 'var(--st-critical)' }}>· השלמת נתונים נכשלה</span>}
            <button className="btn ghost" onClick={actions.resync} title="השלמת נתונים מהבקרה עכשיו" aria-label="רענון"><RefreshCw size={13} /></button>
        </div>
    );
}

function Toasts() {
    const { state } = useSoc();
    const [hidden, setHidden] = useState(() => new Set());
    const [now, setNow] = useState(() => Date.now());
    useEffect(() => {
        const t = setInterval(() => setNow(Date.now()), 2000);
        return () => clearInterval(t);
    }, []);
    const visible = state.alertFeed
        .filter(a => now - a.at < 20000 && !hidden.has(a.incident_id))
        .map(a => state.incidents[a.incident_id]).filter(Boolean).slice(-3);
    if (!visible.length) return null;
    return (
        <div className="toast-stack" aria-live="assertive">
            {visible.map(incident => {
                const level = incident.detection?.verdict === 'attack' ? 'critical' : 'warning';
                return (
                    <div className="toast" key={incident.incident_id} style={{ '--c': LEVELS[level].color }} role="alert">
                        <h4><ShieldAlert size={15} color={LEVELS[level].color} />
                            {VERDICT_LABEL[incident.detection?.verdict]} חדש/ה · {incident.incident_id}
                            <button className="btn ghost" style={{ marginInlineStart: 'auto' }} aria-label="סגירה"
                                onClick={() => setHidden(h => new Set(h).add(incident.incident_id))}><X size={13} /></button>
                        </h4>
                        <p>{(incident.components || incident.detection?.components || []).map(componentShortName).join(', ')}
                            {' · '}{fmtDateTime(incident.created_at)}</p>
                        <a className="btn primary" href={routeHref('investigation', [incident.incident_id])}>פתיחת חקירה</a>
                    </div>
                );
            })}
        </div>
    );
}

function Shell() {
    const route = useHashRoute();
    const { state } = useSoc();
    const { alerts } = useAlerts();
    const [eventId, setEventId] = useState(null);
    const openEvent = useCallback(id => setEventId(id), []);
    const page = PAGES.find(p => p.id === route.page) || PAGES[0];
    const PageComponent = page.component;
    const status = useMemo(() => systemStatus(incidentsList(state), componentsList(state), state.connection), [state]);
    const unreadCritical = alerts.filter(a => !a.read && a.level === 'critical').length;
    const unreadOther = alerts.filter(a => !a.read && a.level !== 'critical').length;
    const gaps = state.connection.gaps;

    return (
        <EventDrawerContext.Provider value={openEvent}>
            <div className="soc" dir="rtl">
                <nav className="soc-nav" aria-label="ניווט ראשי">
                    <div className="soc-brand">
                        <Shield size={30} color="var(--accent)" />
                        <div><h1>NEXUS</h1><p>מרכז ניטור סייבר עירוני</p></div>
                    </div>
                    {PAGES.map(p => (
                        <a key={p.id} href={routeHref(p.id)} className={p.id === page.id ? 'active' : ''}>
                            <p.icon size={16} />{p.label}
                            {p.id === 'alerts' && (unreadCritical
                                ? <span className="count" title="התראות קריטיות שלא נקראו">{unreadCritical}</span>
                                : unreadOther ? <span className="count warn">{unreadOther}</span> : null)}
                        </a>
                    ))}
                    <div className="spacer" />
                    <div className="foot">נתונים: Control ‏(WS + REST) · אנליטיקה: Parser</div>
                </nav>
                <header className="soc-top">
                    <h2>{page.label}</h2>
                    <StatusBadge level={status.level} text={status.text} title={status.detail} />
                    <span className="muted" style={{ fontSize: 12 }}>{status.detail}</span>
                    <span className="grow" />
                    <ConnectionIndicator />
                </header>
                <main className="soc-main">
                    {state.connection.backendRestarts > 0 && (
                        <div className="banner" style={{ '--c': LEVELS.anomaly.color }}>
                            <strong>הבקרה הופעלה מחדש</strong> ({fmtDateTime(new Date(state.connection.lastRestartAt).toISOString())}) –
                            {' '}המצב שלה נשמר בזיכרון בלבד, ולכן הנתונים שלפני ההפעלה מחדש אינם זמינים יותר. הנתונים נטענו מחדש.
                        </div>
                    )}
                    {gaps.length > 0 && (
                        <div className="banner" style={{ '--c': LEVELS.warning.color }}>
                            <strong>חסרים נתונים מקומיים:</strong> אחרי ניתוק ארוך נטענו רק {''}
                            האירועים האחרונים. טווח seq {gaps[gaps.length - 1].fromSeq}–{gaps[gaps.length - 1].toSeq} לא מוצג בטבלה
                            (הסכומים והגרפים מהשרת מלאים).
                        </div>
                    )}
                    {/* מפתח לפי הפרמטרים: ניווט עם פרמטרים חדשים (למשל מחריגה) מאתחל את המסך מהם */}
                    <PageComponent key={`${page.id}?${JSON.stringify(route.params)}${JSON.stringify(route.query)}`} route={route} />
                </main>
                <Toasts />
                {eventId && <EventDrawer key={eventId} eventId={eventId} onClose={() => setEventId(null)} />}
            </div>
        </EventDrawerContext.Provider>
    );
}

export default function SocApp() {
    return (
        <SocDataProvider>
            <AnomalyProvider>
                <Shell />
            </AnomalyProvider>
        </SocDataProvider>
    );
}
