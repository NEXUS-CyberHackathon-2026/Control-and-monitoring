// השלמת נתונים מהבקרה (REST) – משותף ל-UI ולבדיקת האינטגרציה. בלי React.
import { controlApi, fetchAllAfter } from '../api/controlApi';
import { MAX_EVENTS, initialState } from './socReducer';

export const INITIAL_HISTORY = 2000;  // בטעינה ראשונה: כמה אירועים אחרונים להביא מההיסטוריה

// מעבר השלמה אחד: מה-seq האחרון שראינו (או INITIAL_HISTORY אחרונים בטעינה ראשונה / אחרי הפעלה מחדש של הבקרה)
export async function syncOnce(reason, getState, dispatch) {
    dispatch({ type: 'sync/start' });
    try {
        const [stats, components, incidents] = await Promise.all([
            controlApi.stats(), controlApi.components(), controlApi.incidents(),
        ]);
        let current = getState();
        if (stats.latest_seq < current.lastSeq) {
            // השרת "חזר אחורה" = הבקרה הופעלה מחדש. מנקים ומתחילים מחדש (לא ממזגים עם הנתונים הישנים)
            dispatch({ type: 'reset', at: Date.now() });
            current = initialState;
        }
        // מאיפה להמשיך: סוף הרצף הרציף (בלי חורים) ולא ה-seq הגבוה ביותר – הודעות WS חדשות יכולות להגיע
        // אחרי חיבור מחדש לפני שההשלמה רצה, וקפיצה עליהן הייתה מדלגת על הפער
        const eventSeqs = current.events.order.map(id => current.events.byId[id].seq);
        const detectionSeqs = current.detections.order.map(id => current.detections.byId[id].seq);
        let afterSeq = contiguousEnd(eventSeqs, current.connection.historyFromSeq);
        let detectionSeq = contiguousEnd(detectionSeqs, current.connection.historyFromSeq);
        let gap = null;
        let historyFromSeq = null;
        if (current.lastSeq === 0) {
            afterSeq = detectionSeq = Math.max(0, stats.latest_seq - INITIAL_HISTORY);
            historyFromSeq = afterSeq + 1;
        } else if (stats.latest_seq - afterSeq > MAX_EVENTS) {
            // ניתוק ארוך מאוד: מביאים את האחרונים ומסמנים במפורש את הטווח שלא נטען
            gap = { fromSeq: afterSeq + 1, toSeq: stats.latest_seq - MAX_EVENTS, reason };
            afterSeq = detectionSeq = stats.latest_seq - MAX_EVENTS;
        }
        const [events, detections] = await Promise.all([
            fetchAllAfter(controlApi.events, { afterSeq, maxItems: MAX_EVENTS }),
            fetchAllAfter(controlApi.detections, { afterSeq: detectionSeq, maxItems: MAX_EVENTS }),
        ]);
        dispatch({
            type: 'sync/success', at: Date.now(), stats, components, incidents, gap, historyFromSeq,
            events: events.items, detections: detections.items,
        });
    } catch (error) {
        dispatch({ type: 'sync/error', error: error.detail || error.message || 'sync failed' });
    }
}


// ה-seq האחרון שלפניו אין חורים (מתחילת ההיסטוריה המקומית). רשימה ממוינת לפי seq.
export function contiguousEnd(seqs, startSeq) {
    const known = seqs.filter(x => x != null);
    if (!known.length) return Math.max(0, (startSeq ?? 1) - 1);
    let end = Math.max(0, (startSeq ?? known[0]) - 1);
    const set = new Set(known);
    while (set.has(end + 1)) end += 1;
    return end;
}
