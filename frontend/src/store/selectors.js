// שליפות נגזרות מה-store (טהורות). המסכים עוטפים ב-useMemo.
import { assets } from '../data/assets';

const ASSET_ORDER = assets.map(a => a.component_id);

export const eventsList = state => state.events.order.map(id => state.events.byId[id]);

export const incidentsList = state => Object.values(state.incidents)
    .sort((a, b) => Date.parse(b.updated_at || b.created_at || 0) - Date.parse(a.updated_at || a.created_at || 0));

export const componentsList = state => Object.values(state.components)
    .sort((a, b) => ASSET_ORDER.indexOf(a.component_id) - ASSET_ORDER.indexOf(b.component_id));

export const detectionForEvent = (state, eventId) => {
    const id = state.detections.byTrigger[eventId];
    return id ? state.detections.byId[id] : null;
};

// אירוע → אילו אירועי אבטחה מכילים אותו כראיה (כולל אחרי קיבוץ)
export function incidentsByEvent(state) {
    const map = {};
    for (const incident of Object.values(state.incidents)) {
        for (const e of incident.events || []) (map[e.event_id] ||= []).push(incident.incident_id);
    }
    return map;
}

export const detectionsList = state => state.detections.order.map(id => state.detections.byId[id]);
