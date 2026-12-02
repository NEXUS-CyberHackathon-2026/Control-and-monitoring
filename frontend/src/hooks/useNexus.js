// חיבור חי לבקרה: WebSocket אחד (/ctrl/ws) + אישור פעולה (POST /ctrl/approve).
// כל הודעה מהבקרה מגיעה במעטפת {type, incident_id, time, data} (סעיף 3 ב-PDF).
import { useEffect, useReducer, useRef, useState, useCallback } from 'react';
import { assets } from '../data/assets';

const WS_URL = `${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/ctrl/ws`;
const API = '/ctrl';

// ---------- מצב המערכת ----------
const initial = {
    connected: false,
    components: Object.fromEntries(assets.map(a => [a.component_id, 'ok'])),
    incidents: {},        // incident_id → ManagedIncident (status, detection, events, investigation)
    investigations: {},   // incident_id → INVESTIGATION
    options: {},          // incident_id → OPTIONS
    actions: {},          // incident_id → ACTION + תוצאה
    recovery: {},         // incident_id → RECOVERY
    lastEvent: null,
};

function reducer(state, msg) {
    const id = msg.incident_id;
    switch (msg.type) {
        case 'connected': return { ...state, connected: msg.value };
        case 'snapshot': {
            const incidents = { ...state.incidents };
            const investigations = { ...state.investigations };
            msg.data.forEach(inc => {
                incidents[inc.incident_id] = { ...inc, seen_at: 0, resolved_at: inc.status === 'resolved' ? 0 : null };
                if (inc.investigation) investigations[inc.incident_id] = inc.investigation;
            });
            return { ...state, incidents, investigations };
        }
        case 'component_status':
            return { ...state, components: { ...state.components, [msg.data.component_id]: msg.data.status } };
        case 'incident': {
            // seen_at = מתי הפרונט ראה את התקרית לראשונה (לבאנר); resolved_at = מתי נסגרה
            const prev = state.incidents[msg.data.incident_id];
            const inc = {
                ...msg.data,
                seen_at: prev?.seen_at ?? Date.now(),
                resolved_at: msg.data.status === 'resolved' ? (prev?.resolved_at ?? Date.now()) : null,
            };
            return { ...state, incidents: { ...state.incidents, [inc.incident_id]: inc } };
        }
        case 'investigation':
            return { ...state, investigations: { ...state.investigations, [id ?? msg.data.incident_id]: msg.data } };
        case 'options':
            return { ...state, options: { ...state.options, [id ?? msg.data.incident_id]: msg.data } };
        case 'action':
            // received_at: כדי להשאיר את הודעת "הבלימה הושלמה" על המסך כמה שניות
            return { ...state, actions: { ...state.actions, [id ?? msg.data.incident_id]: { ...msg.data, received_at: Date.now() } } };
        case 'recovery':
            return { ...state, recovery: { ...state.recovery, [id ?? msg.data.incident_id]: msg.data } };
        case 'event':
            return { ...state, lastEvent: msg.data };
        default:
            return state;
    }
}

// ---------- גרפים: כמה אירועים בשנייה מכל מקור ----------
export const GRAPHS = [
    { k: 'tc', n: 'בקרי רמזורים', c: '--c-pink', match: e => e.component_id === 'tc-01' && e.source === 'city_system' },
    { k: 'vms', n: 'שילוט אלקטרוני', c: '--c-purple', match: e => e.component_id === 'vms-01' && e.source === 'city_system' },
    { k: 'pol', n: 'דיווחי משטרה', c: '--c-green', match: e => e.source === 'police' },
    { k: 'cam', n: 'מצלמות תנועה ואבטחה', c: '--c-orange', match: e => e.component_id === 'cam-01' && e.source === 'city_system' },
    { k: 'mda', n: 'מד״א – תיעדוף חירום', c: '--c-yellow', match: e => e.source === 'mda' || e.component_id === 'prio-01' },
    { k: 'waze', n: 'Waze – דיווחי תנועה', c: '--logo', match: e => e.source === 'waze' },
    { k: 'mgmt', n: 'שרת ניהול עירוני', c: '--c-red', match: e => e.component_id === 'mgmt-01' && e.source === 'city_system' },
];
export const POINTS = 32;
const emptySeries = () => Array.from({ length: POINTS }, () => ({ v: 0, a: 0, ids: [] }));

export function useNexus() {
    const [state, dispatch] = useReducer(reducer, initial);
    const [series, setSeries] = useState(() => Object.fromEntries(GRAPHS.map(g => [g.k, emptySeries()])));
    const bucket = useRef(Object.fromEntries(GRAPHS.map(g => [g.k, []])));   // אירועים של השנייה הנוכחית
    const evidence = useRef(new Set());                                        // event_id שהזיהוי סימן כחריגה

    // WebSocket עם חיבור מחדש אוטומטי
    useEffect(() => {
        let ws, retry, closed = false;
        const connect = () => {
            ws = new WebSocket(WS_URL);
            ws.onopen = () => {
                dispatch({ type: 'connected', value: true });
                // תקריות שכבר פתוחות בבקרה (אם הפרונט עלה באמצע)
                fetch(`${API}/incidents`).then(r => r.ok ? r.json() : []).then(data => dispatch({ type: 'snapshot', data })).catch(() => {});
            };
            ws.onmessage = ev => {
                let msg;
                try { msg = JSON.parse(ev.data); } catch { return; }
                if (msg.type === 'event') {
                    GRAPHS.forEach(g => { if (g.match(msg.data)) bucket.current[g.k].push(msg.data.event_id); });
                }
                if (msg.type === 'detection' && msg.data.verdict !== 'normal') {
                    msg.data.evidence.forEach(e => evidence.current.add(e));
                }
                dispatch(msg);
            };
            ws.onclose = () => {
                dispatch({ type: 'connected', value: false });
                if (!closed) retry = setTimeout(connect, 2000);
            };
        };
        connect();
        return () => { closed = true; clearTimeout(retry); ws?.close(); };
    }, []);

    // כל שנייה: נקודה חדשה בכל גרף (החדשה משמאל, כמו בהדמיה)
    useEffect(() => {
        const timer = setInterval(() => {
            setSeries(prev => {
                const next = {};
                GRAPHS.forEach(g => {
                    const ids = bucket.current[g.k];
                    bucket.current[g.k] = [];
                    const mark = p => ({ ...p, a: p.ids.some(id => evidence.current.has(id)) ? 1 : 0 });
                    next[g.k] = [{ v: ids.length, a: 0, ids }, ...prev[g.k].slice(0, POINTS - 1)].map(mark);
                });
                next.tick = (prev.tick || 0) + 1;
                return next;
            });
        }, 1000);
        return () => clearInterval(timer);
    }, []);

    const approve = useCallback(async (incident_id, option_id) => {
        const res = await fetch(`${API}/approve`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ incident_id, option_id, approved_by: 'operator' }),
        });
        if (!res.ok) throw new Error(`האישור נכשל (${res.status})`);
        return res.json();
    }, []);

    return { ...state, series, approve };
}
