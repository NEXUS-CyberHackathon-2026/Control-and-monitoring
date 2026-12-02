// ספק הנתונים: חיבור WS יחיד לבקרה + השלמה ב-REST אחרי פתיחה/ניתוק/רענון.
// כל ה-I/O כאן; המסכים רק קוראים מה-store דרך hooks.
import { useCallback, useEffect, useMemo, useReducer, useRef } from 'react';

import { controlApi, controlSocketUrl } from '../api/controlApi';
import { ControlSocket } from '../api/controlSocket';
import { SocContext } from './socContext';
import { initialState, socReducer } from './socReducer';
import { syncOnce } from './sync';

const FLUSH_MS = 250;          // איסוף הודעות WS לעדכון אחד (עומס של עשרות הודעות בשנייה)
const STATS_POLL_MS = 5000;
const HEALTH_POLL_MS = 10000;

export function SocDataProvider({ children }) {
    const [state, dispatch] = useReducer(socReducer, initialState);
    const stateRef = useRef(state);
    const queue = useRef([]);
    const flushTimer = useRef(null);
    const syncRunning = useRef(false);
    const syncAgain = useRef(false);
    const requestedIncidents = useRef(new Set());

    useEffect(() => {
        stateRef.current = state;
    }, [state]);

    const flush = useCallback(() => {
        flushTimer.current = null;
        const messages = queue.current;
        queue.current = [];
        if (messages.length) dispatch({ type: 'messages', messages, at: Date.now() });
    }, []);

    // השלמת נתונים. אם התבקשה השלמה נוספת בזמן ריצה – רצים שוב בסוף (לולאה, לא רקורסיה)
    const sync = useCallback(async reason => {
        if (syncRunning.current) {
            syncAgain.current = true;
            return;
        }
        syncRunning.current = true;
        let why = reason;
        do {
            syncAgain.current = false;
            await syncOnce(why, () => stateRef.current, dispatch);
            why = 'retry';
        } while (syncAgain.current);
        syncRunning.current = false;
    }, []);

    // WS אחד לכל האפליקציה
    useEffect(() => {
        const socket = new ControlSocket(controlSocketUrl(), {
            onMessage: message => {
                queue.current.push(message);
                if (!flushTimer.current) flushTimer.current = setTimeout(flush, FLUSH_MS);
            },
            onOpen: () => {
                dispatch({ type: 'ws', status: 'open' });
                sync('connected');                       // גם אחרי חיבור מחדש – משלים את מה שפוספס
            },
            onClose: () => dispatch({ type: 'ws', status: 'closed' }),
        });
        socket.start();
        return () => {
            socket.stop();
            clearTimeout(flushTimer.current);
        };
    }, [flush, sync]);

    // בריאות + סטטיסטיקה (הסכומים הכוללים מהשרת – המטמון המקומי מוגבל)
    useEffect(() => {
        let cancelled = false;
        const health = async () => {
            try {
                await controlApi.health({ timeoutMs: 4000 });
                if (!cancelled) dispatch({ type: 'health', up: true });
            } catch {
                if (!cancelled) dispatch({ type: 'health', up: false });
            }
        };
        const stats = async () => {
            if (document.hidden) return;
            try {
                const value = await controlApi.stats({ timeoutMs: 4000 });
                if (!cancelled) dispatch({ type: 'stats', stats: value });
            } catch { /* מצב החיבור מוצג מ-health/WS */ }
        };
        health();
        const h = setInterval(health, HEALTH_POLL_MS);
        const s = setInterval(stats, STATS_POLL_MS);
        return () => {
            cancelled = true;
            clearInterval(h);
            clearInterval(s);
        };
    }, []);

    // אירוע אבטחה שהגיע רק כעדכון חלקי (incident_update לפני שנטען) – מביאים עותק מלא פעם אחת
    useEffect(() => {
        for (const incident of Object.values(state.incidents)) {
            if (!incident.partial || requestedIncidents.current.has(incident.incident_id)) continue;
            requestedIncidents.current.add(incident.incident_id);
            controlApi.incident(incident.incident_id)
                .then(result => !result.notFound && dispatch({ type: 'incident/loaded', incident: result.data }))
                .catch(() => requestedIncidents.current.delete(incident.incident_id));
        }
    }, [state.incidents]);

    const actions = useMemo(() => ({
        resync: () => sync('manual'),
        async loadIncident(id, { signal } = {}) {
            const result = await controlApi.incident(id, { signal });
            if (!result.notFound) dispatch({ type: 'incident/loaded', incident: result.data });
            return result.notFound ? null : result.data;
        },
        async loadIncidentExtras(id, { signal } = {}) {
            const [options, recoveries, applied] = await Promise.all([
                controlApi.incidentOptions(id, { signal }),
                controlApi.incidentRecovery(id, { signal }),
                controlApi.incidentActions(id, { signal }),
            ]);
            if (!options.notFound) dispatch({ type: 'incident/options', incidentId: id, options: options.data });
            dispatch({ type: 'incident/recoveries', recoveries });
            dispatch({ type: 'incident/actions', incidentId: id, actions: applied });
        },
    }), [sync]);

    const value = useMemo(() => ({ state, actions }), [state, actions]);
    return <SocContext.Provider value={value}>{children}</SocContext.Provider>;
}
