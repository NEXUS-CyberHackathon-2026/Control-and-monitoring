// בדיקות ל-reducer (node --test, בלי תלויות): כפילויות, סדר, ניתוק והשלמה, ועדכוני אירועים.
import assert from 'node:assert/strict';
import test from 'node:test';

import { initialState, socReducer } from './socReducer.js';
import { contiguousEnd } from './sync.js';

const ev = (n, extra = {}) => ({ event_id: `evt-${n}`, time: `2026-12-01T10:00:0${n % 10}Z`, source: 'city_system',
    component_id: 'tc-01', event_type: 'STATUS', details: {}, ...extra });
const msg = (type, data, extra = {}) => ({ type, incident_id: null, time: '2026-12-01T10:00:00Z', data, ...extra });
const apply = (state, ...messages) => socReducer(state, { type: 'messages', messages, at: 1 });

test('duplicate events from WS and REST are stored once, ordered by seq', () => {
    let s = apply(initialState, msg('event', ev(2), { seq: 2 }), msg('event', ev(2), { seq: 2 }));
    s = socReducer(s, { type: 'sync/success', at: 2, events: [{ seq: 1, event: ev(1) }, { seq: 2, event: ev(2) }] });
    assert.deepEqual(s.events.order, ['evt-1', 'evt-2']);
    assert.equal(s.lastSeq, 2);
    assert.equal(Object.keys(s.events.byId).length, 2);
});

test('detection message keeps the trigger event id and does not duplicate', () => {
    const det = { detection_id: 'det-a', verdict: 'attack', confidence: 0.9, components: ['tc-01'], evidence: ['evt-1'],
        reason: 'r', trigger_event_id: 'evt-1', window_start: 'a', window_end: 'b', analysis_available: true };
    let s = apply(initialState, msg('detection', det, { seq: 1 }), msg('detection', det, { seq: 1 }));
    assert.equal(s.detections.order.length, 1);
    assert.equal(s.detections.byTrigger['evt-1'], 'det-a');
    assert.equal(s.detections.byId['det-a'].detection.verdict, 'attack');
    assert.equal(s.detections.byId['det-a'].analysis_available, true);
});

test('older incident versions never overwrite newer ones', () => {
    const base = { incident_id: 'inc-1', status: 'detected', detection: { verdict: 'attack' }, events: [], detection_ids: [] };
    let s = apply(initialState, msg('incident', { ...base, status: 'containing', updated_at: '2026-12-02T10:00:05Z' }));
    s = apply(s, msg('incident', { ...base, status: 'investigating', updated_at: '2026-12-02T10:00:01Z' }));
    assert.equal(s.incidents['inc-1'].status, 'containing');
    assert.equal(s.alertFeed.length, 1);                 // רק יצירה חדשה מייצרת התראה בולטת
});

test('incident_update patches and links the merged detection', () => {
    const det = { detection_id: 'det-b', verdict: 'attack', confidence: 0.8, components: [], evidence: [], reason: 'r',
        trigger_event_id: 'evt-3' };
    let s = apply(initialState, msg('detection', det, { seq: 3 }),
        msg('incident', { incident_id: 'inc-1', status: 'containing', updated_at: '2026-12-02T10:00:00Z',
            detection: { verdict: 'attack' }, events: [], detection_ids: ['det-a'], detection_count: 1 }));
    s = apply(s, msg('incident_update', { incident_id: 'inc-1', status: 'containing', detection_count: 2,
        updated_at: '2026-12-02T10:00:09Z', components: ['tc-01'], categories: ['tampering'], external_ips: [],
        event_count: 4, merge: { detection_id: 'det-b', verdict: 'attack', confidence: 0.8, components: ['tc-01'], evidence: [] } }));
    assert.equal(s.incidents['inc-1'].detection_count, 2);
    assert.deepEqual(s.incidents['inc-1'].detection_ids, ['det-a', 'det-b']);
    assert.equal(s.detections.byId['det-b'].incident_id, 'inc-1');
    assert.equal(s.incidents['inc-1'].detection.verdict, 'attack');   // הזיהוי המקורי נשמר
});

test('update for an unknown incident creates a partial stub (full copy fetched later)', () => {
    const s = apply(initialState, msg('incident_update', { incident_id: 'inc-9', status: 'containing', detection_count: 5,
        updated_at: '2026-12-02T10:00:00Z', components: [], categories: [], external_ips: [], merge: {} }));
    assert.equal(s.incidents['inc-9'].partial, true);
});

test('recoveries and actions are de-duplicated; unknown message types ignored', () => {
    const r = { incident_id: 'inc-1', overall: 'recovering', progress_pct: 50, services: [] };
    let s = apply(initialState, msg('recovery', r), msg('recovery', r), msg('something_new', {}));
    assert.equal(s.recoveries['inc-1'].length, 1);
    s = apply(s, msg('action', { action_id: 'a1', incident_id: 'inc-1' }), msg('action', { action_id: 'a1', incident_id: 'inc-1' }));
    assert.equal(s.actions['inc-1'].length, 1);
});

test('event cache is bounded', () => {
    const items = Array.from({ length: 5100 }, (_, i) => ({ seq: i + 1, event: ev(i + 1) }));
    const s = socReducer(initialState, { type: 'sync/success', at: 1, events: items });
    assert.equal(s.events.order.length, 5000);
    assert.equal(s.events.order[0], 'evt-101');
    assert.equal(s.events.byId['evt-1'], undefined);
});

test('reset clears the cache after a backend restart but keeps connection info', () => {
    let s = apply(initialState, msg('event', ev(1), { seq: 1 }));
    s = socReducer({ ...s, connection: { ...s.connection, ws: 'open', reconnects: 2 } }, { type: 'reset', at: 5 });
    assert.equal(s.events.order.length, 0);
    assert.equal(s.lastSeq, 0);
    assert.equal(s.connection.ws, 'open');
    assert.equal(s.connection.reconnects, 2);
    assert.equal(s.connection.backendRestarts, 1);
    s = apply(s, msg('event', ev(1), { seq: 1 }));        // אותו מזהה אחרי ההפעלה מחדש – נקלט
    assert.equal(s.events.order.length, 1);
});

test('sync cursor stops at the first hole, not at the highest seq', () => {
    // 1..5 התקבלו, 6..9 פוספסו בניתוק, 10..11 כבר הגיעו ב-WS אחרי החיבור מחדש
    assert.equal(contiguousEnd([1, 2, 3, 4, 5, 10, 11], 1), 5);
    assert.equal(contiguousEnd([2001, 2002, 2003], 2001), 2003);
    assert.equal(contiguousEnd([], 2001), 2000);
});
