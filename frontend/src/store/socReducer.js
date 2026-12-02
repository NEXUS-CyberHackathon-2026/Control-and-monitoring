// מצב הנתונים של ה-SOC – reducer טהור (בלי I/O), כדי שאפשר יהיה לבדוק אותו לבד.
//
// עקרונות:
//  • מניעת כפילויות: אירוע לפי event_id, זיהוי לפי detection_id, אירוע אבטחה לפי incident_id.
//    אותה הודעה שמגיעה פעמיים (WS + השלמה ב-REST אחרי ניתוק) לא משנה כלום בפעם השנייה.
//  • incident: גרסה חדשה מחליפה ישנה רק אם updated_at שלה לא ישן יותר (הודעות יכולות להגיע לא בסדר).
//  • זיכרון מוגבל: MAX_EVENTS / MAX_DETECTIONS האחרונים לפי seq. הסכומים הכוללים מגיעים מ-/stats של השרת.

export const MAX_EVENTS = 5000;
export const MAX_DETECTIONS = 5000;

export const initialState = {
    connection: {
        ws: 'connecting',          // connecting | open | closed
        sync: 'idle',              // idle | syncing | ok | error
        lastMessageAt: null,
        lastSyncAt: null,
        syncError: null,
        backendUp: null,           // מבדיקת /health
        reconnects: 0,
        historyFromSeq: null,      // מאיזה seq יש היסטוריה מקומית
        gaps: [],                  // [{fromSeq, toSeq, reason}] – טווחים שלא נטענו (רק אם הפער ענק)
        backendRestarts: 0,        // הבקרה הופעלה מחדש (המצב שלה בזיכרון → המונים התאפסו) – המטמון נוקה
        lastRestartAt: null,
    },
    lastSeq: 0,
    events: { byId: {}, order: [] },              // order = event_id ממוין לפי seq
    detections: { byId: {}, byTrigger: {}, order: [] },
    incidents: {},
    options: {},
    recoveries: {},
    actions: {},
    components: {},
    stats: null,
    alertFeed: [],                                // אירועי אבטחה חדשים שהגיעו בזמן אמת (להתראה בולטת)
};

const time = t => (t ? Date.parse(t) : 0);

// ---------------------------------------------------------------- events
function addEvents(state, items) {
    let changed = false;
    const byId = { ...state.events.byId };
    let order = state.events.order;
    let lastSeq = state.lastSeq;
    const fresh = [];
    for (const { seq, event } of items) {
        if (!event?.event_id || byId[event.event_id]) continue;
        byId[event.event_id] = { ...event, seq: seq ?? null };
        fresh.push(event.event_id);
        if (seq && seq > lastSeq) lastSeq = seq;
        changed = true;
    }
    if (!changed) return state;
    order = [...order, ...fresh];
    // מיון לפי seq רק אם הגיע משהו לא בסדר (השלמה אחרי ניתוק)
    const seqOf = id => byId[id].seq ?? Number.MAX_SAFE_INTEGER;
    for (let i = order.length - fresh.length; i < order.length && i > 0; i++) {
        if (seqOf(order[i - 1]) > seqOf(order[i])) {
            order.sort((a, b) => seqOf(a) - seqOf(b));
            break;
        }
    }
    if (order.length > MAX_EVENTS) {
        const removed = order.slice(0, order.length - MAX_EVENTS);
        order = order.slice(-MAX_EVENTS);
        for (const id of removed) delete byId[id];
    }
    return { ...state, events: { byId, order }, lastSeq };
}

// ---------------------------------------------------------------- detections
export function detectionFromMessage(message) {
    const { trigger_event_id, window_start, window_end, analysis_available, ...detection } = message.data;
    return {
        seq: message.seq ?? null, trigger_event_id, window_start, window_end,
        analysis_available: Boolean(analysis_available), incident_id: null, detection,
    };
}

function addDetections(state, records) {
    let changed = false;
    const byId = { ...state.detections.byId };
    const byTrigger = { ...state.detections.byTrigger };
    let order = state.detections.order;
    const fresh = [];
    for (const record of records) {
        const id = record?.detection?.detection_id;
        if (!id) continue;
        if (record.trigger_event_id && !byTrigger[record.trigger_event_id]) {
            byTrigger[record.trigger_event_id] = id;
            changed = true;
        }
        if (byId[id]) {
            if (record.incident_id && !byId[id].incident_id) {
                byId[id] = { ...byId[id], incident_id: record.incident_id };
                changed = true;
            }
            continue;
        }
        byId[id] = record;
        fresh.push(id);
        changed = true;
    }
    if (!changed) return state;
    order = [...order, ...fresh];
    const seqOf = id => byId[id].seq ?? Number.MAX_SAFE_INTEGER;
    order.sort((a, b) => seqOf(a) - seqOf(b));
    if (order.length > MAX_DETECTIONS) {
        const removed = order.slice(0, order.length - MAX_DETECTIONS);
        order = order.slice(-MAX_DETECTIONS);
        for (const id of removed) {
            if (byTrigger[byId[id].trigger_event_id] === id) delete byTrigger[byId[id].trigger_event_id];
            delete byId[id];
        }
    }
    return { ...state, detections: { byId, byTrigger, order } };
}

// ---------------------------------------------------------------- incidents
function upsertIncident(state, incident, { live = false } = {}) {
    if (!incident?.incident_id) return state;
    const current = state.incidents[incident.incident_id];
    if (current && !current.partial && time(incident.updated_at) < time(current.updated_at)) return state;
    const merged = { ...incident, partial: false };
    let alertFeed = state.alertFeed;
    if (live && !current) {
        alertFeed = [...alertFeed, { incident_id: incident.incident_id, at: Date.now() }].slice(-50);
    }
    let detections = state.detections;
    for (const detectionId of incident.detection_ids || []) {      // קישור זיהוי → אירוע אבטחה
        const record = detections.byId[detectionId];
        if (record && !record.incident_id) {
            detections = { ...detections, byId: { ...detections.byId, [detectionId]: { ...record, incident_id: incident.incident_id } } };
        }
    }
    return { ...state, detections, alertFeed, incidents: { ...state.incidents, [incident.incident_id]: merged } };
}

function patchIncident(state, patch) {
    const id = patch.incident_id;
    const current = state.incidents[id];
    if (current && time(patch.updated_at) < time(current.updated_at)) return state;
    const merge = patch.merge || {};
    const next = {
        ...(current || { incident_id: id, partial: true, events: [], detection_ids: [] }),
        status: patch.status ?? current?.status,
        detection_count: patch.detection_count,
        last_event_time: patch.last_event_time,
        updated_at: patch.updated_at,
        components: patch.components,
        categories: patch.categories,
        external_ips: patch.external_ips,
        event_count: patch.event_count,
        detections_after_resolution: patch.detections_after_resolution ?? current?.detections_after_resolution ?? 0,
        latest_detection: merge.detection_id ? {
            detection_id: merge.detection_id, verdict: merge.verdict, confidence: merge.confidence,
            components: merge.components, evidence: merge.evidence,
            reason: current?.latest_detection?.detection_id === merge.detection_id ? current.latest_detection.reason : null,
        } : current?.latest_detection,
        detection_ids: merge.detection_id && !(current?.detection_ids || []).includes(merge.detection_id)
            ? [...(current?.detection_ids || []), merge.detection_id] : current?.detection_ids || [],
    };
    let detections = state.detections;
    if (merge.detection_id && detections.byId[merge.detection_id] && !detections.byId[merge.detection_id].incident_id) {
        detections = { ...detections, byId: { ...detections.byId, [merge.detection_id]: { ...detections.byId[merge.detection_id], incident_id: id } } };
    }
    return { ...state, detections, incidents: { ...state.incidents, [id]: next } };
}

function appendRecovery(state, result) {
    const list = state.recoveries[result.incident_id] || [];
    const last = list[list.length - 1];
    if (last && JSON.stringify(last) === JSON.stringify(result)) return state;
    return { ...state, recoveries: { ...state.recoveries, [result.incident_id]: [...list, result] } };
}

function addActions(state, incidentId, actions) {
    const list = state.actions[incidentId] || [];
    const known = new Set(list.map(a => a.action_id));
    const fresh = actions.filter(a => !known.has(a.action_id));
    if (!fresh.length) return state;
    return { ...state, actions: { ...state.actions, [incidentId]: [...list, ...fresh] } };
}

function setComponentStatus(state, { component_id, status }) {
    const current = state.components[component_id] || { component_id };
    if (current.status === status) return state;
    return { ...state, components: { ...state.components, [component_id]: { ...current, status } } };
}

// ---------------------------------------------------------------- WS messages
export function applyMessage(state, message) {
    const data = message.data || {};
    switch (message.type) {
        case 'event':
            return addEvents(state, [{ seq: message.seq, event: data }]);
        case 'detection':
            return addDetections(state, [detectionFromMessage(message)]);
        case 'incident':
            return upsertIncident(state, data, { live: true });
        case 'incident_update':
            return patchIncident(state, data);
        case 'investigation': {
            const current = state.incidents[message.incident_id];
            if (!current) return state;
            return { ...state, incidents: { ...state.incidents, [message.incident_id]: { ...current, investigation: data } } };
        }
        case 'options':
            return { ...state, options: { ...state.options, [data.incident_id]: data } };
        case 'recovery':
            return appendRecovery(state, data);
        case 'action':
            return addActions(state, data.incident_id, [data]);
        case 'component_status':
            return setComponentStatus(state, data);
        default:
            return state;      // סוג לא מוכר – מתעלמים (תאימות קדימה)
    }
}

export function socReducer(state, action) {
    switch (action.type) {
        case 'ws':
            return {
                ...state,
                connection: {
                    ...state.connection, ws: action.status,
                    reconnects: state.connection.reconnects + (action.status === 'open' && state.connection.ws === 'closed' ? 1 : 0),
                },
            };
        case 'health':
            return { ...state, connection: { ...state.connection, backendUp: action.up } };
        case 'messages': {
            let next = state;
            for (const message of action.messages) next = applyMessage(next, message);
            return { ...next, connection: { ...next.connection, lastMessageAt: action.at } };
        }
        case 'reset':
            // הבקרה הופעלה מחדש: מזהים כמו evt-000001 מתחילים שוב, ולכן המטמון הישן היה גורם לסינון שגוי ככפילויות
            return {
                ...initialState,
                connection: {
                    ...initialState.connection, ws: state.connection.ws, backendUp: state.connection.backendUp,
                    reconnects: state.connection.reconnects, sync: 'syncing',
                    backendRestarts: state.connection.backendRestarts + 1, lastRestartAt: action.at,
                },
            };
        case 'sync/start':
            return { ...state, connection: { ...state.connection, sync: 'syncing', syncError: null } };
        case 'sync/error':
            return { ...state, connection: { ...state.connection, sync: 'error', syncError: action.error } };
        case 'sync/success': {
            let next = state;
            if (action.components) {
                const components = { ...next.components };
                for (const c of action.components) components[c.component_id] = { ...components[c.component_id], ...c };
                next = { ...next, components };
            }
            if (action.stats) next = { ...next, stats: action.stats };
            for (const incident of action.incidents || []) next = upsertIncident(next, incident);
            if (action.events) next = addEvents(next, action.events);
            if (action.detections) next = addDetections(next, action.detections);
            const gaps = action.gap ? [...next.connection.gaps, action.gap].slice(-20) : next.connection.gaps;
            return {
                ...next,
                connection: {
                    ...next.connection, sync: 'ok', lastSyncAt: action.at, gaps,
                    historyFromSeq: next.connection.historyFromSeq ?? action.historyFromSeq ?? null,
                },
            };
        }
        case 'stats':
            return { ...state, stats: action.stats };
        case 'incident/loaded':
            return upsertIncident(state, action.incident);
        case 'incident/options':
            return { ...state, options: { ...state.options, [action.incidentId]: action.options } };
        case 'incident/recoveries': {
            let next = state;
            for (const r of action.recoveries) next = appendRecovery(next, r);
            return next;
        }
        case 'incident/actions':
            return addActions(state, action.incidentId, action.actions);
        case 'detections/loaded':
            return addDetections(state, action.records);
        default:
            return state;
    }
}
